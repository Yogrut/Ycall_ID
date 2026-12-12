//! Local/remote participants share the social transaction rules. The durable
//! outbox commits with the user action, and the inbox commits with its effect.
use crate::{
    crypto::Secrets,
    federation::{realm, Account, Action, Event, LIFETIME},
    social::{self, AttachmentInput, MessageInput, Rule},
    store::{now, Auth, Store},
};
use anyhow::{bail, Context, Result};
use axum::http::StatusCode;
use base64::{engine::general_purpose::STANDARD, Engine};
use p256::{
    ecdsa::SigningKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
};
use rusqlite::{params, OptionalExtension, Transaction};
use sha2::{Digest, Sha256};
use uuid::Uuid;
fn local(tx: &Transaction<'_>, id: &str) -> Result<Account> {
    Ok(tx
        .query_row(
            "SELECT id,username FROM users WHERE id=?1 AND role='user' AND locked=0 AND banned=0",
            [id],
            |r| {
                Ok(Account {
                    id: r.get(0)?,
                    name: r.get(1)?,
                })
            },
        )
        .optional()?
        .ok_or(Rule(StatusCode::NOT_FOUND, "账户不可用"))?)
}
fn remote(tx: &Transaction<'_>, origin: &str, account: &Account) -> Result<String> {
    if Uuid::parse_str(&account.id)
        .map_err(|_| Rule(StatusCode::BAD_REQUEST, "远端账号标识无效"))?
        .to_string()
        != account.id
    {
        bail!(Rule(StatusCode::BAD_REQUEST, "远端账号标识无效"))
    }
    crate::store::username(&account.name)
        .map_err(|_| Rule(StatusCode::BAD_REQUEST, "远端账户名称无效"))?;
    let id = Uuid::new_v4().to_string();
    let name = format!("{}@{}", account.name, realm(origin));
    tx.execute("INSERT INTO social_participants(id,origin,account,name) VALUES(?1,?2,?3,?4) ON CONFLICT(origin,account) DO UPDATE SET name=excluded.name",params![id,origin,account.id,name])?;
    Ok(tx.query_row(
        "SELECT id FROM social_participants WHERE origin=?1 AND account=?2",
        params![origin, account.id],
        |r| r.get(0),
    )?)
}
fn target(tx: &Transaction<'_>, peer: &str) -> Result<Option<(String, String)>> {
    Ok(tx
        .query_row(
            "SELECT origin,account FROM social_participants WHERE id=?1 AND origin IS NOT NULL",
            [peer],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}
fn relation(tx: &Transaction<'_>, owner: &str, peer: &str) -> Result<Option<(String, bool)>> {
    Ok(tx
        .query_row(
            "SELECT token,active FROM federation_relations WHERE owner=?1 AND peer=?2",
            params![owner, peer],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?)
}
fn set_relation(
    tx: &Transaction<'_>,
    owner: &str,
    peer: &str,
    token: &str,
    active: bool,
) -> Result<()> {
    tx.execute("INSERT INTO federation_relations VALUES(?1,?2,?3,?4) ON CONFLICT(owner,peer) DO UPDATE SET token=excluded.token,active=excluded.active",params![owner,peer,token,active])?;
    Ok(())
}
fn enqueue(
    tx: &Transaction<'_>,
    secrets: &Secrets,
    owner: &str,
    peer: &str,
    event: &Event,
) -> Result<()> {
    if tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM federation_outbox WHERE id=?1)",
        [&event.id],
        |r| r.get::<_, bool>(0),
    )? {
        return Ok(());
    }
    let (count, bytes): (u32, u64) = tx.query_row(
        "SELECT count(*),COALESCE(SUM(length(payload)),0) FROM federation_outbox WHERE state='pending'",
        [], |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    let own: u32 = tx.query_row(
        "SELECT count(*) FROM federation_outbox WHERE owner=?1 AND state='pending'",
        [owner],
        |r| r.get(0),
    )?;
    let payload = serde_json::to_vec(event)?;
    if own >= 100 || count >= 1024 || bytes + payload.len() as u64 > 64 * 1024 * 1024 {
        bail!(Rule(
            StatusCode::TOO_MANY_REQUESTS,
            "远端待投递消息已达上限"
        ))
    }
    let payload = secrets.seal("federation-outbox", owner, &event.id, &payload)?;
    tx.execute("INSERT INTO federation_outbox(id,owner,peer,payload,created,next_at) VALUES(?1,?2,?3,?4,?5,?5)",params![event.id,owner,peer,payload,event.created])?;
    Ok(())
}
pub(crate) fn queue_message(
    tx: &Transaction<'_>,
    secrets: &Secrets,
    owner: &str,
    peer: &str,
    id: &str,
    input: MessageInput,
    file: Option<AttachmentInput>,
) -> Result<()> {
    let Some((_, recipient)) = target(tx, peer)? else {
        return Ok(());
    };
    let (token, active) = relation(tx, owner, peer)?.context("remote relationship missing")?;
    if !active {
        bail!(Rule(StatusCode::FORBIDDEN, "好友关系已结束"))
    }
    enqueue(
        tx,
        secrets,
        owner,
        peer,
        &Event {
            id: id.into(),
            created: now(),
            sender: local(tx, owner)?,
            recipient,
            relation: token,
            action: Action::Message {
                nonce: input.nonce,
                text: input.text.trim().into(),
                file,
            },
        },
    )
}
pub(crate) fn queue_relation(
    tx: &Transaction<'_>,
    secrets: &Secrets,
    owner: &str,
    peer: &str,
    remove: bool,
) -> Result<()> {
    let Some((_, recipient)) = target(tx, peer)? else {
        return Ok(());
    };
    let Some((token, active)) = relation(tx, owner, peer)? else {
        return Ok(());
    };
    if !active {
        return Ok(());
    }
    if remove {
        tx.execute("UPDATE federation_outbox SET state='cancelled',payload=X'' WHERE owner=?1 AND peer=?2 AND state='pending'",params![owner,peer])?;
        set_relation(tx, owner, peer, &token, false)?;
    }
    enqueue(
        tx,
        secrets,
        owner,
        peer,
        &Event {
            id: Uuid::new_v4().to_string(),
            created: now(),
            sender: local(tx, owner)?,
            recipient,
            relation: token,
            action: if remove {
                Action::Remove
            } else {
                Action::Accept
            },
        },
    )
}
pub(crate) struct Delivery {
    pub id: String,
    pub owner: String,
    pub peer: String,
    pub origin: String,
    pub created: i64,
    pub attempts: u32,
    pub allowed: bool,
    pub event: Event,
}
impl Store {
    pub async fn block_friend(&self, auth: Auth, peer: String, blocked: bool) -> Result<()> {
        self.run(move |db| {
            let tx = db.transaction()?;
            social::authenticated(&tx, &auth)?;
            let (a, b) = social::pair(&auth.user.id, &peer)?;
            if blocked {
                let count: u32 = tx.query_row(
                    "SELECT count(*) FROM social_blocks WHERE owner=?1",
                    [&auth.user.id],
                    |r| r.get(0),
                )?;
                if count >= 100 {
                    bail!(Rule(StatusCode::CONFLICT, "屏蔽名单已达上限"))
                }
                let exists: bool = tx.query_row(
                    "SELECT EXISTS(SELECT 1 FROM social_participants WHERE id=?1)",
                    [&peer],
                    |r| r.get(0),
                )?;
                if !exists {
                    bail!(Rule(StatusCode::NOT_FOUND, "账户不存在"))
                }
                tx.execute(
                    "INSERT OR IGNORE INTO social_blocks VALUES(?1,?2)",
                    params![auth.user.id, peer],
                )?;
                // Blocking suspends access without revoking accepted consent.
                // A reversible block must not send a federation Remove.
                tx.execute("UPDATE federation_outbox SET state='cancelled',payload=X'' WHERE owner=?1 AND peer=?2 AND state='pending'", params![auth.user.id,peer])?;
            } else {
                tx.execute(
                    "DELETE FROM social_blocks WHERE owner=?1 AND peer=?2",
                    params![auth.user.id, peer],
                )?;
            }
            social::bump(&tx, &a, &b)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub(crate) async fn federation_key(&self) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        let secrets = self.secrets.clone();
        let service = self.service_id().to_owned();
        self.run(move |db| {
            let tx = db.transaction()?;
            let blob: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT value FROM metadata WHERE name='federation-signing-key'",
                    [],
                    |r| r.get(0),
                )
                .optional()?;
            let private = if let Some(blob) = blob {
                secrets.open("federation-key", &service, "active", &blob)?
            } else {
                let key = SigningKey::random(&mut rand::rngs::OsRng);
                let private = key.to_pkcs8_der()?;
                let sealed =
                    secrets.seal("federation-key", &service, "active", private.as_bytes())?;
                tx.execute(
                    "INSERT INTO metadata VALUES('federation-signing-key',?1)",
                    [sealed],
                )?;
                private.as_bytes().to_vec()
            };
            tx.commit()?;
            Ok(zeroize::Zeroizing::new(private))
        })
        .await
    }
    pub async fn federation_public_key(&self) -> Result<String> {
        let private = self.federation_key().await?;
        let key = SigningKey::from_pkcs8_der(&private)?;
        Ok(STANDARD.encode(key.verifying_key().to_encoded_point(false).as_bytes()))
    }
    pub(crate) async fn bind_federation_origin(&self, origin: String) -> Result<()> {
        self.run(move |db| {
            let tx = db.transaction()?;
            let old: Option<String> = tx.query_row(
                "SELECT value FROM metadata WHERE name='federation-origin'", [], |r| r.get(0),
            ).optional()?;
            if old.as_ref().is_some_and(|o| o != &origin) {
                bail!("ID federation origin changed; restore the original address instead of readdressing accounts");
            }
            tx.execute("INSERT OR IGNORE INTO metadata VALUES('federation-origin',?1)", [origin])?;
            tx.commit()?;
            Ok(())
        }).await
    }
    pub(crate) async fn resolve_local(
        &self,
        name: String,
        slot: tokio::sync::OwnedSemaphorePermit,
    ) -> Result<Account> {
        let name = crate::store::username(&name)
            .map_err(|_| Rule(StatusCode::BAD_REQUEST, "账户名称无效"))?;
        self.run(move |db| {
            let _slot = slot;
            Ok(db.query_row(
                "SELECT id,username FROM users WHERE normalized=?1 AND role='user' AND locked=0 AND banned=0",
                [name], |r| Ok(Account { id: r.get(0)?, name: r.get(1)? }),
            ).optional()?.ok_or(Rule(StatusCode::NOT_FOUND, "账户不存在"))?)
        }).await
    }
    pub(crate) async fn request_remote_friend(
        &self,
        auth: Auth,
        origin: String,
        account: Account,
    ) -> Result<()> {
        let secrets = self.secrets.clone();
        self.run(move |db| {
            let tx = db.transaction()?;
            social::authenticated(&tx, &auth)?;
            let peer = remote(&tx, &origin, &account)?;
            social::request_link(&tx, &auth.user.id, &peer)?;
            let token = Uuid::new_v4().to_string();
            set_relation(&tx, &auth.user.id, &peer, &token, true)?;
            enqueue(
                &tx,
                &secrets,
                &auth.user.id,
                &peer,
                &Event {
                    id: token.clone(),
                    created: now(),
                    sender: local(&tx, &auth.user.id)?,
                    recipient: account.id,
                    relation: token,
                    action: Action::Request,
                },
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub(crate) async fn receive_event(
        &self,
        origin: String,
        event: Event,
        slot: tokio::sync::OwnedSemaphorePermit,
    ) -> Result<()> {
        for id in [
            &event.id,
            &event.sender.id,
            &event.recipient,
            &event.relation,
        ] {
            if Uuid::parse_str(id)
                .map_err(|_| Rule(StatusCode::BAD_REQUEST, "事件标识无效"))?
                .to_string()
                != *id
            {
                bail!(Rule(StatusCode::BAD_REQUEST, "事件标识无效"))
            }
        }
        if event.created > now() + 10 || event.created < now() - LIFETIME {
            bail!(Rule(StatusCode::BAD_REQUEST, "事件已过期"))
        }
        let digest = Sha256::digest(serde_json::to_vec(&event)?).to_vec();
        let secrets = self.secrets.clone();
        self.run(move |db| {
            // The incoming-body budget follows the started transaction if its
            // HTTP caller disappears during attachment decoding or encryption.
            let _slot = slot;
            let tx = db.transaction()?;
            let previous: Option<Vec<u8>> = tx.query_row(
                "SELECT digest FROM federation_inbox WHERE origin=?1 AND id=?2",
                params![origin, event.id], |r| r.get(0),
            ).optional()?;
            if let Some(previous) = previous {
                if previous != digest {
                    bail!(Rule(StatusCode::CONFLICT, "事件标识已用于其他内容"));
                }
                return Ok(());
            }
            local(&tx, &event.recipient)?;
            let peer = remote(&tx, &origin, &event.sender)?;
            let (a, b) = social::pair(&event.recipient, &peer)?;
            let blocked: bool = tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM social_blocks WHERE owner=?1 AND peer=?2)",
                params![event.recipient, peer], |r| r.get(0),
            )?;
            if !matches!(event.action, Action::Remove) && blocked {
                bail!(Rule(StatusCode::FORBIDDEN, "好友操作不可用"));
            }
            if matches!(event.action, Action::Request) {
                if event.relation != event.id {
                    bail!(Rule(StatusCode::BAD_REQUEST, "好友申请标识不匹配"));
                }
                social::request_link(&tx, &peer, &event.recipient)?;
                set_relation(&tx, &event.recipient, &peer, &event.relation, true)?;
            } else {
                let current = relation(&tx, &event.recipient, &peer)?;
                if !current.is_some_and(|(token, active)| active && token == event.relation) {
                    bail!(Rule(StatusCode::GONE, "好友关系已结束或已替换"));
                }
                match event.action {
                    Action::Accept => {
                        let changed = tx.execute(
                            "UPDATE social_links SET accepted=1 WHERE a=?1 AND b=?2 AND requested_by=?3",
                            params![a, b, event.recipient],
                        )?;
                        if changed != 1 {
                            bail!(Rule(StatusCode::CONFLICT, "好友申请不存在"));
                        }
                    }
                    Action::Remove => {
                        tx.execute("DELETE FROM social_links WHERE a=?1 AND b=?2", params![a, b])?;
                        tx.execute(
                            "UPDATE federation_outbox SET state='cancelled',payload=X'' WHERE owner=?1 AND peer=?2 AND state='pending'",
                            params![event.recipient, peer],
                        )?;
                        set_relation(&tx, &event.recipient, &peer, &event.relation, false)?;
                    }
                    Action::Message { nonce, text, file } => {
                        let used: u64 = tx.query_row(
                            "SELECT COALESCE(SUM(f.size),0) FROM social_message_files f JOIN social_messages m ON m.id=f.message WHERE m.a=?1 OR m.b=?1",
                            [&event.recipient], |r| r.get(0),
                        )?;
                        if file.as_ref().is_some_and(|f| used + ((f.data.len()/4)*3) as u64 > 256*1024*1024) {
                            bail!(Rule(StatusCode::PAYLOAD_TOO_LARGE, "接收附件存储已达上限"));
                        }
                        social::insert_message(&tx, &secrets, &peer, &event.recipient, MessageInput { nonce, text }, file)?;
                    }
                    Action::Request => unreachable!(),
                }
                social::bump(&tx, &a, &b)?;
            }
            tx.execute("INSERT INTO federation_inbox VALUES(?1,?2,?3,?4)", params![origin, event.id, digest, now()])?;
            tx.execute("DELETE FROM federation_inbox WHERE created<?1", [now()-2*LIFETIME])?;
            tx.commit()?;
            Ok(())
        }).await
    }

    pub(crate) async fn next_delivery(&self) -> Result<Option<Delivery>> {
        let secrets = self.secrets.clone();
        self.run(move |db| {
            let tx = db.transaction()?;
            tx.execute(
                "DELETE FROM federation_outbox WHERE state!='pending' AND created<?1",
                [now() - 7 * LIFETIME],
            )?;
            // Keep relationship events ahead of messages for that pair. A later
            // account ban cancels queued sends; already acknowledged sends remain history.
            let job = tx
                .query_row(
                    "SELECT o.id,o.owner,o.peer,p.origin,o.created,o.attempts,o.payload,
                        u.locked=0 AND u.banned=0
                 FROM federation_outbox o
                 JOIN social_participants p ON p.id=o.peer JOIN users u ON u.id=o.owner
                 WHERE o.state='pending' AND (o.next_at<=?1 OR o.created<?2 OR o.attempts>=10)
                   AND NOT EXISTS(SELECT 1 FROM federation_outbox older
                       WHERE older.owner=o.owner AND older.peer=o.peer
                         AND older.state='pending' AND older.rowid<o.rowid)
                 ORDER BY o.rowid LIMIT 1",
                    params![now(), now() - LIFETIME],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, String>(3)?,
                            r.get::<_, i64>(4)?,
                            r.get::<_, u32>(5)?,
                            r.get::<_, Vec<u8>>(6)?,
                            r.get::<_, bool>(7)?,
                        ))
                    },
                )
                .optional()?;
            let result = job
                .map(
                    |(id, owner, peer, origin, created, attempts, blob, allowed)| {
                        Ok(Delivery {
                            event: serde_json::from_slice(&secrets.open(
                                "federation-outbox",
                                &owner,
                                &id,
                                &blob,
                            )?)?,
                            id,
                            owner,
                            peer,
                            origin,
                            created,
                            attempts,
                            allowed,
                        })
                    },
                )
                .transpose();
            tx.commit()?;
            result
        })
        .await
    }
    pub(crate) async fn finish_delivery(&self, job: Delivery, state: String) -> Result<()> {
        self.run(move |db| {
            let tx = db.transaction()?;
            let delay = 60_i64 * (1_i64 << job.attempts.min(6));
            let changed = tx.execute(
                "UPDATE federation_outbox SET state=?2,attempts=attempts+1,next_at=?3,payload=CASE WHEN ?2='pending' THEN payload ELSE X'' END WHERE id=?1 AND state='pending'",
                params![job.id, state, now()+delay],
            )?;
            if changed > 0 {
                if matches!(state.as_str(), "rejected" | "expired" | "cancelled")
                    && matches!(job.event.action, Action::Request | Action::Accept)
                    && relation(&tx, &job.owner, &job.peer)?.is_some_and(|(token, active)| active && token==job.event.relation)
                {
                    let (a, b) = social::pair(&job.owner, &job.peer)?;
                    tx.execute("DELETE FROM social_links WHERE a=?1 AND b=?2", params![a,b])?;
                    set_relation(&tx, &job.owner, &job.peer, &job.event.relation, false)?;
                }
                social::bump(&tx, &job.owner, &job.peer)?;
            }
            tx.commit()?;
            Ok(())
        }).await
    }
}
