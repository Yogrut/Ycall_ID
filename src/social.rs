use crate::{
    app::{Api, ApiError, Shared},
    store::{now, Auth, Store},
};
use anyhow::{bail, Result};
use axum::{
    extract::{Path, Query, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use base64::{engine::general_purpose::STANDARD, Engine};
use rusqlite::{params, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};
use tsw_protocol::DirectAttachment;
const ATTACHMENT_JOBS: usize = 2;
pub struct Updates {
    pub changed: Notify,
    slots: Semaphore,
    attachments: std::sync::Arc<Semaphore>,
}
impl Default for Updates {
    fn default() -> Self {
        Self {
            changed: Notify::new(),
            slots: Semaphore::new(128),
            attachments: std::sync::Arc::new(Semaphore::new(ATTACHMENT_JOBS)),
        }
    }
}
impl Updates {
    pub(crate) fn idle(&self) -> bool {
        self.attachments.available_permits() == ATTACHMENT_JOBS
    }
}
#[derive(Debug)]
pub(crate) struct Rule(pub(crate) StatusCode, pub(crate) &'static str);
impl std::fmt::Display for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.1)
    }
}
impl std::error::Error for Rule {}
pub(crate) fn fail(error: anyhow::Error) -> ApiError {
    if error.is::<crate::store::Busy>() || error.is::<crate::store::SessionExpired>() {
        return ApiError::from(error);
    }
    if let Some(rule) = error.downcast_ref::<Rule>() {
        ApiError(rule.0, rule.1)
    } else {
        tracing::error!(%error,"social operation failed");
        ApiError(StatusCode::INTERNAL_SERVER_ERROR, "好友服务暂时不可用")
    }
}
pub(crate) fn authenticated(tx: &Transaction<'_>, auth: &Auth) -> Result<()> {
    match crate::store::check_session(tx, auth) {
        Ok(_) => Ok(()),
        Err(error) if error.is::<crate::store::SessionExpired>() => {
            bail!(Rule(StatusCode::UNAUTHORIZED, "登录已失效，请重新登录"))
        }
        Err(error) => Err(error),
    }
}
pub(crate) fn pair(user: &str, peer: &str) -> Result<(String, String)> {
    if user == peer {
        bail!(Rule(StatusCode::BAD_REQUEST, "不能添加自己或向自己私聊"));
    }
    Ok(if user < peer {
        (user.into(), peer.into())
    } else {
        (peer.into(), user.into())
    })
}
fn revision(tx: &Transaction<'_>, user: &str) -> Result<u64> {
    Ok(tx
        .query_row(
            "SELECT revision FROM social_revisions WHERE user_id=?1",
            [user],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(0))
}
pub(crate) fn bump(tx: &Transaction<'_>, a: &str, b: &str) -> Result<()> {
    for user in [a, b] {
        tx.execute("INSERT INTO social_revisions VALUES(?1,1) ON CONFLICT(user_id) DO UPDATE SET revision=revision+1",[user])?;
    }
    Ok(())
}
pub(crate) fn friends(tx: &Transaction<'_>, a: &str, b: &str) -> Result<()> {
    let accepted = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM social_links WHERE a=?1 AND b=?2 AND accepted=1)
         AND NOT EXISTS(SELECT 1 FROM users WHERE id IN (?1,?2) AND (locked=1 OR banned=1))
         AND NOT EXISTS(SELECT 1 FROM social_blocks WHERE (owner=?1 AND peer=?2) OR (owner=?2 AND peer=?1))",
        params![a, b],
        |r| r.get::<_, bool>(0),
    )?;
    if !accepted {
        bail!(Rule(StatusCode::FORBIDDEN, "仅可与已确认且可用的好友私聊"));
    }
    Ok(())
}
pub use tsw_protocol::{
    DirectMessage, DirectPage as MessagePage, SocialPerson as Person, SocialState as FriendState,
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FriendInput {
    pub username: String,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MessageInput {
    pub nonce: String,
    pub text: String,
}
const MAX_ATTACHMENT: usize = 8 * 1024 * 1024;
const ATTACHMENT_QUOTA: u64 = 256 * 1024 * 1024;
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AttachmentInput {
    pub name: String,
    pub data: String,
}
fn decode_file(file: &AttachmentInput) -> Result<Vec<u8>> {
    if file.name.is_empty()
        || file.name.len() > 255
        || file
            .name
            .chars()
            .any(|c| c.is_control() || c == '/' || c == '\\')
    {
        bail!(Rule(StatusCode::BAD_REQUEST, "附件名称无效"));
    }
    // Opaque E2EE envelopes include JWE/base64 overhead; the Web client still
    // enforces the original 8 MiB plaintext attachment limit.
    let limit = if file.name == ".ycall-e2ee-v1" {
        16 * 1024 * 1024
    } else {
        MAX_ATTACHMENT
    };
    if file.data.len() > limit.div_ceil(3) * 4 {
        bail!(Rule(StatusCode::PAYLOAD_TOO_LARGE, "附件超过 8 MiB 上限"));
    }
    let data = STANDARD
        .decode(&file.data)
        .map_err(|_| Rule(StatusCode::BAD_REQUEST, "附件数据无效"))?;
    if data.is_empty() || data.len() > limit {
        bail!(Rule(
            StatusCode::PAYLOAD_TOO_LARGE,
            "附件需为 1 字节至 8 MiB"
        ));
    }
    Ok(data)
}
fn attachment(
    tx: &Transaction<'_>,
    secrets: &crate::crypto::Secrets,
    context: &str,
    id: &str,
) -> Result<Option<DirectAttachment>> {
    let row: Option<(Vec<u8>, u64)> = tx
        .query_row(
            "SELECT name,size FROM social_message_files WHERE message=?1",
            [id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    row.map(|(name, size)| {
        Ok(DirectAttachment {
            id: id.into(),
            name: String::from_utf8(secrets.open("direct-file-name", context, id, &name)?)?,
            size,
        })
    })
    .transpose()
}
fn delivery(tx: &Transaction<'_>, id: &str) -> Result<Option<tsw_protocol::DirectDelivery>> {
    let value: Option<String> = tx
        .query_row(
            "SELECT state FROM federation_outbox WHERE id=?1",
            [id],
            |r| r.get(0),
        )
        .optional()?;
    value
        .map(|v| Ok(serde_json::from_value(serde_json::Value::String(v))?))
        .transpose()
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Page {
    pub before: Option<u64>,
    pub after: Option<u64>,
}
#[derive(Deserialize)]
pub struct Watch {
    pub after: u64,
}
#[derive(Debug, Serialize)]
pub struct Version {
    pub revision: u64,
}
pub(crate) fn insert_message(
    tx: &Transaction<'_>,
    secrets: &crate::crypto::Secrets,
    sender: &str,
    peer: &str,
    input: MessageInput,
    file: Option<AttachmentInput>,
) -> Result<DirectMessage> {
    if uuid::Uuid::parse_str(&input.nonce).is_err() {
        bail!(Rule(StatusCode::BAD_REQUEST, "消息标识无效"));
    }
    let text = input.text.trim().to_owned();
    if (text.is_empty() && file.is_none())
        || text.chars().count() > 4000
        || text
            .chars()
            .any(|c| c.is_control() && c != '\n' && c != '\t')
    {
        bail!(Rule(
            StatusCode::BAD_REQUEST,
            "消息需 1–4000 字且不能含控制字符"
        ));
    }
    let (a, b) = pair(sender, peer)?;
    friends(tx, &a, &b)?;
    // Decode and encrypt only on the bounded blocking database worker.
    let data = file.as_ref().map(decode_file).transpose()?;
    let context = format!("{a}:{b}");
    type StoredMessage = (u64, String, String, String, Vec<u8>, i64);
    let duplicate: Option<StoredMessage> = tx
        .query_row(
            "SELECT seq,id,a,b,body,created FROM social_messages WHERE sender=?1 AND nonce=?2",
            params![sender, input.nonce],
            |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                ))
            },
        )
        .optional()?;
    if let Some((seq, id, old_a, old_b, body, at)) = duplicate {
        if old_a != a
            || old_b != b
            || secrets.open("direct-message", &context, &id, &body)? != text.as_bytes()
        {
            bail!(Rule(StatusCode::CONFLICT, "消息标识已用于其他内容"));
        }
        let old_file = attachment(tx, secrets, &context, &id)?;
        if old_file.is_some() != file.is_some() {
            bail!(Rule(StatusCode::CONFLICT, "消息标识已用于其他内容"));
        }
        if let (Some(old), Some(new), Some(bytes)) = (&old_file, &file, &data) {
            let sealed: Vec<u8> = tx.query_row(
                "SELECT data FROM social_message_files WHERE message=?1",
                [&id],
                |r| r.get(0),
            )?;
            if old.name != new.name
                || secrets.open("direct-file-data", &context, &id, &sealed)? != *bytes
            {
                bail!(Rule(StatusCode::CONFLICT, "消息标识已用于其他内容"));
            }
        }
        return Ok(DirectMessage {
            delivery: None,
            seq,
            id,
            sender: sender.into(),
            nonce: input.nonce,
            text,
            at,
            file: old_file,
        });
    }
    let id = uuid::Uuid::new_v4().to_string();
    let at = now();
    let body = secrets.seal("direct-message", &context, &id, text.as_bytes())?;
    tx.execute(
                "INSERT INTO social_messages(id,a,b,sender,nonce,body,created) VALUES(?1,?2,?3,?4,?5,?6,?7)",
                params![id, a, b, sender, input.nonce, body, at],
            )?;
    let seq = tx.last_insert_rowid() as u64;
    let attached = if let (Some(file), Some(data)) = (file, data) {
        let used: u64 = tx.query_row(
            "SELECT COALESCE(SUM(size),0) FROM social_message_files WHERE sender=?1",
            [&sender],
            |r| r.get(0),
        )?;
        if used + data.len() as u64 > ATTACHMENT_QUOTA {
            bail!(Rule(StatusCode::PAYLOAD_TOO_LARGE, "私聊附件存储已达上限"));
        }
        let name = secrets.seal("direct-file-name", &context, &id, file.name.as_bytes())?;
        let sealed = secrets.seal("direct-file-data", &context, &id, &data)?;
        tx.execute(
                    "INSERT INTO social_message_files(message,sender,name,size,data) VALUES(?1,?2,?3,?4,?5)",
                    params![id, sender, name, data.len() as u64, sealed],
                )?;
        Some(DirectAttachment {
            id: id.clone(),
            name: file.name,
            size: data.len() as u64,
        })
    } else {
        None
    };
    // The text, attachment and revision become visible in the same commit.
    bump(tx, &a, &b)?;
    Ok(DirectMessage {
        delivery: None,
        seq,
        id,
        sender: sender.into(),
        nonce: input.nonce,
        text,
        at,
        file: attached,
    })
}

pub(crate) fn request_link(tx: &Transaction<'_>, sender: &str, peer: &str) -> Result<()> {
    let blocked: bool = tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM social_blocks WHERE (owner=?1 AND peer=?2) OR (owner=?2 AND peer=?1))",
        params![sender, peer], |r| r.get(0),
    )?;
    if blocked {
        bail!(Rule(StatusCode::FORBIDDEN, "好友申请不可用"));
    }
    let (a, b) = pair(sender, peer)?;
    if tx.query_row(
        "SELECT EXISTS(SELECT 1 FROM social_links WHERE a=?1 AND b=?2)",
        params![a, b],
        |r| r.get::<_, bool>(0),
    )? {
        bail!(Rule(
            StatusCode::CONFLICT,
            "已是好友或已有申请，请查看好友列表"
        ));
    }
    for user in [&a, &b] {
        if tx.query_row(
            "SELECT count(*) FROM social_links WHERE a=?1 OR b=?1",
            [user],
            |r| r.get::<_, u32>(0),
        )? >= 100
        {
            bail!(Rule(StatusCode::CONFLICT, "好友及申请数量已达 100 个上限"));
        }
    }
    tx.execute(
        "INSERT INTO social_links VALUES(?1,?2,?3,0,?4)",
        params![a, b, sender, now()],
    )?;
    bump(tx, &a, &b)?;
    Ok(())
}

impl Store {
    pub async fn social_version(&self, auth: Auth) -> Result<u64> {
        self.run(move |db| {
            let tx = db.transaction()?;
            authenticated(&tx, &auth)?;
            revision(&tx, &auth.user.id)
        })
        .await
    }
    pub async fn friend_state(&self, auth: Auth) -> Result<FriendState> {
        self.run(move |db| {
            let tx = db.transaction()?;
            authenticated(&tx, &auth)?;
            let version = revision(&tx, &auth.user.id)?;
            let mut result = FriendState {
                revision: version,
                friends: vec![],
                incoming: vec![],
                outgoing: vec![],
                blocked: None,
            };
            let mut query = tx.prepare(
                "SELECT p.id,p.name,l.accepted,l.requested_by,
                  EXISTS(SELECT 1 FROM sessions s WHERE s.user_id=u.id AND s.version=u.version
                    AND s.last_seen>=?2 AND s.created>=?3 AND (u.totp_secret IS NULL OR s.mfa=1))
                  AND COALESCE(u.locked=0 AND u.banned=0,0),p.origin,pr.avatar
                 FROM social_links l JOIN social_participants p ON p.id=CASE WHEN l.a=?1 THEN l.b ELSE l.a END
                 LEFT JOIN users u ON u.id=p.local_user
                 LEFT JOIN ycall_profiles pr ON pr.user_id=u.id
                 WHERE (l.a=?1 OR l.b=?1)
                   AND NOT EXISTS(SELECT 1 FROM social_blocks WHERE (owner=?1 AND peer=p.id) OR (owner=p.id AND peer=?1))
                 ORDER BY p.name,p.id",
            )?;
            let rows =
                query.query_map(params![auth.user.id, now() - 35, now() - 30 * 86400], |r| {
                    Ok((
                        Person {
                            id: r.get(0)?,
                            name: r.get(1)?,
                            online: r.get(4)?,
                            origin: r.get(5)?,
                            avatar: r.get(6)?,
                        },
                        r.get::<_, bool>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                })?;
            for row in rows {
                let (mut person, accepted, requested_by) = row?;
                if accepted {
                    result.friends.push(person);
                } else {
                    person.online = false;
                    if requested_by == auth.user.id {
                        result.outgoing.push(person);
                    } else {
                        result.incoming.push(person);
                    }
                }
            }
            let mut blocked = tx.prepare(
                "SELECT p.id,p.name,p.origin FROM social_blocks b JOIN social_participants p ON p.id=b.peer WHERE b.owner=?1 ORDER BY p.name,p.id",
            )?;
            let blocked = blocked.query_map([&auth.user.id], |r| {
                Ok(Person { id: r.get(0)?, name: r.get(1)?, origin: r.get(2)?, online: false, avatar: None })
            })?.collect::<rusqlite::Result<Vec<_>>>()?;
            if !blocked.is_empty() {
                result.blocked = Some(blocked);
            }
            Ok(result)
        })
        .await
    }
    pub async fn request_friend(&self, auth: Auth, username: String) -> Result<()> {
        let normalized = crate::store::username(&username)
            .map_err(|_| Rule(StatusCode::BAD_REQUEST, "请输入完整有效的账户名称"))?;
        self.run(move |db| {
            let tx = db.transaction()?;
            authenticated(&tx, &auth)?;
            let peer: Option<String> = tx
                .query_row(
                    "SELECT id FROM users WHERE normalized=?1 AND locked=0 AND banned=0",
                    [normalized],
                    |r| r.get(0),
                )
                .optional()?;
            let peer = peer.ok_or(Rule(StatusCode::NOT_FOUND, "未找到可添加的账户"))?;
            request_link(&tx, &auth.user.id, &peer)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub async fn accept_friend(&self, auth: Auth, peer: String) -> Result<()> {
        let secrets = self.secrets.clone();
        self.run(move |db| {
            let tx = db.transaction()?;
            authenticated(&tx, &auth)?;
            let (a, b) = pair(&auth.user.id, &peer)?;
            let request: Option<(String, bool)> = tx
                .query_row(
                    "SELECT requested_by,accepted FROM social_links WHERE a=?1 AND b=?2",
                    params![a, b],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            let (sender, accepted) =
                request.ok_or(Rule(StatusCode::NOT_FOUND, "好友申请不存在"))?;
            if !accepted {
                if sender == auth.user.id {
                    bail!(Rule(StatusCode::FORBIDDEN, "只有对方可以接受此申请"));
                }
                tx.execute(
                    "UPDATE social_links SET accepted=1 WHERE a=?1 AND b=?2",
                    params![a, b],
                )?;
                bump(&tx, &a, &b)?;
                crate::federation_store::queue_relation(
                    &tx,
                    &secrets,
                    &auth.user.id,
                    &peer,
                    false,
                )?;
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub async fn remove_friend(&self, auth: Auth, peer: String) -> Result<()> {
        let secrets = self.secrets.clone();
        self.run(move |db| {
            let tx = db.transaction()?;
            authenticated(&tx, &auth)?;
            let (a, b) = pair(&auth.user.id, &peer)?;
            if tx.execute(
                "DELETE FROM social_links WHERE a=?1 AND b=?2",
                params![a, b],
            )? > 0
            {
                bump(&tx, &a, &b)?;
            }
            crate::federation_store::queue_relation(&tx, &secrets, &auth.user.id, &peer, true)?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub async fn direct_messages(
        &self,
        auth: Auth,
        peer: String,
        page: Page,
    ) -> Result<MessagePage> {
        if page.before.is_some() && page.after.is_some()
            || page.before.is_some_and(|n| n > 9_007_199_254_740_991)
            || page.after.is_some_and(|n| n > 9_007_199_254_740_991)
        {
            bail!(Rule(StatusCode::BAD_REQUEST, "消息游标无效"));
        }
        let secrets = self.secrets.clone();
        self.run(move |db| {
            let tx = db.transaction()?;
            authenticated(&tx, &auth)?;
            let (a, b) = pair(&auth.user.id, &peer)?;
            friends(&tx, &a, &b)?;
            let sql = if page.after.is_some() {
                "SELECT seq,id,sender,nonce,body,created FROM social_messages
                 WHERE a=?1 AND b=?2 AND seq>?3 ORDER BY seq LIMIT 51"
            } else {
                "SELECT seq,id,sender,nonce,body,created FROM social_messages
                 WHERE a=?1 AND b=?2 AND seq<?3 ORDER BY seq DESC LIMIT 51"
            };
            let cursor = page.after.or(page.before).unwrap_or(9_007_199_254_740_991);
            let mut query = tx.prepare(sql)?;
            let rows = query.query_map(params![a, b, cursor], |r| {
                Ok((
                    r.get::<_, u64>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                    r.get::<_, Vec<u8>>(4)?,
                    r.get::<_, i64>(5)?,
                ))
            })?;
            let context = format!("{a}:{b}");
            let mut messages = vec![];
            for row in rows {
                let (seq, id, sender, nonce, body, at) = row?;
                let text =
                    String::from_utf8(secrets.open("direct-message", &context, &id, &body)?)?;
                let file = attachment(&tx, &secrets, &context, &id)?;
                messages.push(DirectMessage {
                    delivery: delivery(&tx, &id)?,
                    file,
                    seq,
                    id,
                    sender,
                    nonce,
                    text,
                    at,
                });
            }
            let more = messages.len() > 50;
            messages.truncate(50);
            if page.after.is_none() {
                messages.reverse();
            }
            Ok(MessagePage { messages, more })
        })
        .await
    }
    pub async fn send_direct(
        &self,
        auth: Auth,
        peer: String,
        input: MessageInput,
    ) -> Result<DirectMessage> {
        self.send_direct_file(auth, peer, input, None).await
    }
    pub async fn send_direct_file(
        &self,
        auth: Auth,
        peer: String,
        input: MessageInput,
        file: Option<AttachmentInput>,
    ) -> Result<DirectMessage> {
        let secrets = self.secrets.clone();
        self.run(move |db| {
            let tx = db.transaction()?;
            authenticated(&tx, &auth)?;
            let mut message = insert_message(
                &tx,
                &secrets,
                &auth.user.id,
                &peer,
                input.clone(),
                file.clone(),
            )?;
            crate::federation_store::queue_message(
                &tx,
                &secrets,
                &auth.user.id,
                &peer,
                &message.id,
                input,
                file,
            )?;
            message.delivery = delivery(&tx, &message.id)?;
            tx.commit()?;
            Ok(message)
        })
        .await
    }
    pub async fn direct_file(
        &self,
        auth: Auth,
        peer: String,
        id: String,
    ) -> Result<AttachmentInput> {
        let secrets = self.secrets.clone();
        self.run(move |db| {
            let tx = db.transaction()?;
            authenticated(&tx, &auth)?;
            let (a, b) = pair(&auth.user.id, &peer)?;
            friends(&tx, &a, &b)?;
            let context = format!("{a}:{b}");
            let row: Option<(Vec<u8>, Vec<u8>)> = tx.query_row(
                "SELECT f.name,f.data FROM social_message_files f JOIN social_messages m ON m.id=f.message
                 WHERE m.a=?1 AND m.b=?2 AND m.id=?3",
                params![a, b, id], |r| Ok((r.get(0)?, r.get(1)?)),
            ).optional()?;
            let (name, data) = row.ok_or(Rule(StatusCode::NOT_FOUND, "附件不存在"))?;
            Ok(AttachmentInput {
                name: String::from_utf8(secrets.open("direct-file-name", &context, &id, &name)?)?,
                data: STANDARD.encode(secrets.open("direct-file-data", &context, &id, &data)?),
            })
        }).await
    }
}
async fn auth(app: &Shared, headers: &HeaderMap) -> Api<Auth> {
    crate::app::auth_session(app, headers).await
}
pub async fn list(State(app): State<Shared>, headers: HeaderMap) -> Api<Json<FriendState>> {
    Ok(Json(
        app.store
            .friend_state(auth(&app, &headers).await?)
            .await
            .map_err(fail)?,
    ))
}
pub async fn request(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<FriendInput>,
) -> Api<StatusCode> {
    let auth = auth(&app, &headers).await?;
    if !app
        .limits
        .allow(&format!("friend-request:{}", auth.user.id), 10, 60)
    {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "好友申请过于频繁"));
    }
    if input.username.contains('@') {
        let service = app
            .federation
            .get()
            .ok_or(ApiError(StatusCode::BAD_REQUEST, "ID 联邦未开启"))?;
        service.request_friend(&app, auth, &input.username).await?;
    } else {
        app.store
            .request_friend(auth, input.username)
            .await
            .map_err(fail)?;
    }
    app.social.changed.notify_waiters();
    Ok(StatusCode::NO_CONTENT)
}
pub async fn accept(
    State(app): State<Shared>,
    headers: HeaderMap,
    Path(peer): Path<String>,
) -> Api<StatusCode> {
    app.store
        .accept_friend(auth(&app, &headers).await?, peer)
        .await
        .map_err(fail)?;
    app.social.changed.notify_waiters();
    Ok(StatusCode::NO_CONTENT)
}
pub async fn remove(
    State(app): State<Shared>,
    headers: HeaderMap,
    Path(peer): Path<String>,
) -> Api<StatusCode> {
    app.store
        .remove_friend(auth(&app, &headers).await?, peer)
        .await
        .map_err(fail)?;
    app.social.changed.notify_waiters();
    Ok(StatusCode::NO_CONTENT)
}
pub async fn block(
    State(app): State<Shared>,
    headers: HeaderMap,
    Path(peer): Path<String>,
) -> Api<StatusCode> {
    app.store
        .block_friend(auth(&app, &headers).await?, peer, true)
        .await
        .map_err(fail)?;
    app.social.changed.notify_waiters();
    Ok(StatusCode::NO_CONTENT)
}
pub async fn unblock(
    State(app): State<Shared>,
    headers: HeaderMap,
    Path(peer): Path<String>,
) -> Api<StatusCode> {
    app.store
        .block_friend(auth(&app, &headers).await?, peer, false)
        .await
        .map_err(fail)?;
    app.social.changed.notify_waiters();
    Ok(StatusCode::NO_CONTENT)
}
pub async fn history(
    State(app): State<Shared>,
    headers: HeaderMap,
    Path(peer): Path<String>,
    Query(page): Query<Page>,
) -> Api<Json<MessagePage>> {
    Ok(Json(
        app.store
            .direct_messages(auth(&app, &headers).await?, peer, page)
            .await
            .map_err(fail)?,
    ))
}
pub async fn send(
    State(app): State<Shared>,
    headers: HeaderMap,
    Path(peer): Path<String>,
    Json(input): Json<MessageInput>,
) -> Api<Json<DirectMessage>> {
    let auth = auth(&app, &headers).await?;
    if !app
        .limits
        .allow(&format!("direct-message:{}", auth.user.id), 60, 60)
    {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "私聊发送过于频繁"));
    }
    let message = app
        .store
        .send_direct(auth, peer, input)
        .await
        .map_err(fail)?;
    app.social.changed.notify_waiters();
    Ok(Json(message))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AttachmentMessage {
    pub nonce: String,
    pub text: String,
    pub file: AttachmentInput,
}
pub async fn send_attachment(
    State(app): State<Shared>,
    Path(peer): Path<String>,
    headers: HeaderMap,
    request: axum::extract::Request,
) -> Api<Json<DirectMessage>> {
    let auth = auth(&app, &headers).await?;
    let _slot = app
        .social
        .attachments
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "附件处理繁忙"))?;
    if !app
        .limits
        .allow(&format!("direct-message:{}", auth.user.id), 60, 60)
    {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "私聊发送过于频繁"));
    }
    // Acquire the bounded slot before buffering, parsing or decoding a small message attachment.
    let bytes = tokio::time::timeout(
        Duration::from_secs(30),
        axum::body::to_bytes(request.into_body(), 24 * 1024 * 1024),
    )
    .await
    .map_err(|_| ApiError(StatusCode::REQUEST_TIMEOUT, "附件接收超时"))?
    .map_err(|_| ApiError(StatusCode::PAYLOAD_TOO_LARGE, "附件请求超过上限"))?;
    // The worker retains its memory budget until the database job ends, even if HTTP disconnects.
    tokio::spawn(async move {
        let _slot = _slot;
        let input: AttachmentMessage =
            tokio::task::spawn_blocking(move || serde_json::from_slice(&bytes))
                .await
                .map_err(|e| fail(e.into()))?
                .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "附件请求无效"))?;
        let message = app
            .store
            .send_direct_file(
                auth,
                peer,
                MessageInput {
                    nonce: input.nonce,
                    text: input.text,
                },
                Some(input.file),
            )
            .await
            .map_err(fail)?;
        app.social.changed.notify_waiters();
        Ok(Json(message))
    })
    .await
    .map_err(|e| fail(e.into()))?
}
pub async fn download_attachment(
    State(app): State<Shared>,
    Path((peer, id)): Path<(String, String)>,
    headers: HeaderMap,
) -> Api<Json<AttachmentInput>> {
    let auth = auth(&app, &headers).await?;
    let _slot = app
        .social
        .attachments
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "附件处理繁忙"))?;
    tokio::spawn(async move {
        let _slot = _slot;
        Ok(Json(
            app.store.direct_file(auth, peer, id).await.map_err(fail)?,
        ))
    })
    .await
    .map_err(|e| fail(e.into()))?
}

pub async fn watch(
    State(app): State<Shared>,
    headers: HeaderMap,
    Query(cursor): Query<Watch>,
) -> Api<Json<Version>> {
    let auth = auth(&app, &headers).await?;
    let _slot = app.social.slots.try_acquire().map_err(|_| {
        ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "好友同步繁忙，请稍后重新连接",
        )
    })?;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let changed = app.social.changed.notified();
        tokio::pin!(changed);
        changed.as_mut().enable();
        let version = app.store.social_version(auth.clone()).await.map_err(fail)?;
        if version != cursor.after {
            return Ok(Json(Version { revision: version }));
        }
        tokio::select! {_=&mut changed=>{},_=tokio::time::sleep_until(deadline)=>{
            return Ok(Json(Version{revision:app.store.social_version(auth).await.map_err(fail)?}));
        }}
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{app::App, config::Config, crypto::Secrets, store::Login};
    #[test]
    fn social_overload_and_expired_sessions_keep_the_public_error_contract() {
        let overloaded = fail(anyhow::anyhow!(crate::store::Busy).context("social database queue"));
        assert_eq!(overloaded.0, StatusCode::SERVICE_UNAVAILABLE);
        let expired = fail(anyhow::anyhow!(crate::store::SessionExpired));
        assert_eq!(expired.0, StatusCode::UNAUTHORIZED);
        let failed = fail(anyhow::anyhow!("storage details must stay private"));
        assert_eq!(failed.0, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(!failed.1.contains("storage details"));
    }
    #[tokio::test]
    async fn watch_observes_commits_ignores_unrelated_wakes_and_releases_cancelled_slot() {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            admin: None,
            bind: "127.0.0.1:0".parse().unwrap(),
            database: dir.path().join("test.db"),
            master_key: dir.path().join("master.key"),
            origins: vec![],
            secure_cookie: false,
            registration: false,
            lock_threshold: 5,
            trusted_proxies: vec![],
        };
        let store = Store::open(
            &config.database,
            Secrets::load(&config.master_key).unwrap(),
            5,
        )
        .unwrap();
        store.init_web().await.unwrap();
        for name in ["alice", "bobby"] {
            store
                .create_user(
                    name.into(),
                    "test-password-123".into(),
                    tsw_protocol::Role::User,
                    "test".into(),
                )
                .await
                .unwrap();
        }
        let Login::Success { token } = store
            .login_code("alice".into(), "test-password-123".into(), String::new())
            .await
            .unwrap()
        else {
            panic!("login")
        };
        let auth = store.authenticate(&token).await.unwrap().unwrap();
        let app = App::new(config, store);
        let mut headers = HeaderMap::new();
        headers.insert("cookie", format!("tsw_session={token}").parse().unwrap());
        let spawn = |app: Shared, headers: HeaderMap, after| {
            tokio::spawn(async move { watch(State(app), headers, Query(Watch { after })).await })
        };
        let mut task = spawn(app.clone(), headers.clone(), 0);
        tokio::time::timeout(Duration::from_secs(1), async {
            while app.social.slots.available_permits() == 128 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        app.social.changed.notify_waiters();
        assert!(tokio::time::timeout(Duration::from_millis(50), &mut task)
            .await
            .is_err());
        app.store
            .request_friend(auth.clone(), "bobby".into())
            .await
            .unwrap();
        app.social.changed.notify_waiters();
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), task)
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .0
                .revision,
            1
        );
        let task = spawn(app.clone(), headers.clone(), 1);
        tokio::time::timeout(Duration::from_secs(1), async {
            while app.social.slots.available_permits() == 128 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert_eq!(app.social.slots.available_permits(), 128);
        // Cancellation releases the watch slot, but its started SQL read may
        // still own a worker permit. Wait for that job before testing attachments.
        tokio::time::timeout(Duration::from_secs(1), async {
            while !app.idle() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        let attachment = app.social.attachments.clone().try_acquire_owned().unwrap();
        assert!(!app.idle());
        drop(attachment);
        assert!(app.idle());
        app.store.logout(auth.session_hash).await.unwrap();
        assert_eq!(
            watch(State(app), headers, Query(Watch { after: 1 }))
                .await
                .unwrap_err()
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
}
