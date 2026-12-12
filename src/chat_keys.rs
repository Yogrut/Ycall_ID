//! Account-owned opaque chat-key backups and identity-signed public bundles.
//! Only accepted peers may fetch a bundle. Neither ID receives a chat private
//! key or unwrap key; the existing sealed identity is the signing authority.
use crate::{
    app::{Api, ApiError, Shared},
    social::{self, Rule},
    store::{Auth, Store},
};
use anyhow::{bail, Result};
use axum::{
    extract::{Path, State},
    http::{HeaderMap, StatusCode},
    Json,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use rusqlite::{params, OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Backup {
    pub bundle: String,
    pub sealed: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    aud: String,
    account: String,
    service: String,
    identity: String,
    uid: String,
    key: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct KeyReply {
    pub bundle: String,
}
pub(crate) enum PeerKey {
    Ready(String),
    Remote { origin: String, account: String },
}
fn verify_bundle(token: &str) -> Result<Claims> {
    if token.len() > 8192 {
        bail!("chat bundle too large")
    }
    let parts: Vec<_> = token.split('.').collect();
    if parts.len() != 3 {
        bail!("chat signature required")
    }
    let unverified: Claims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1])?)?;
    let public = STANDARD.decode(&unverified.identity)?;
    if public.len() != 65 || unverified.uid != crate::federation::key_id(&public) {
        bail!("invalid chat identity")
    }
    p256::PublicKey::from_sec1_bytes(&public)?;
    p256::PublicKey::from_sec1_bytes(&STANDARD.decode(&unverified.key)?)?;
    if uuid::Uuid::parse_str(&unverified.service)?.to_string() != unverified.service
        || uuid::Uuid::parse_str(&unverified.account)?.to_string() != unverified.account
    {
        bail!("invalid chat address")
    }
    let header = decode_header(token)?;
    if header.alg != Algorithm::ES256 || header.typ.as_deref() != Some("ycall-chat-key+jwt") {
        bail!("invalid chat signature header")
    }
    let mut validation = Validation::new(Algorithm::ES256);
    validation.required_spec_claims.clear();
    validation.validate_exp = false;
    validation.set_audience(&["ycall.chat.key.v1"]);
    Ok(decode::<Claims>(token, &DecodingKey::from_ec_der(&public), &validation)?.claims)
}
fn validate_backup(
    backup: &Backup,
    account: &str,
    service: &str,
    public: &str,
    uid: &str,
) -> Result<()> {
    if backup.sealed.len() > 4096 {
        bail!("chat backup too large")
    }
    let claims = verify_bundle(&backup.bundle)?;
    if claims.aud != "ycall.chat.key.v1"
        || claims.account != account
        || claims.service != service
        || claims.identity != public
        || claims.uid != uid
    {
        bail!("chat identity mismatch")
    }
    let parts: Vec<_> = backup.sealed.split('.').collect();
    if parts.len() != 5 || !parts[1].is_empty() {
        bail!("encrypted chat backup required")
    }
    let header: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0])?)?;
    if header
        != serde_json::json!({"alg":"dir","enc":"A256GCM","typ":"ycall.chat.backup.v1","scope":format!("{service}/{account}/{uid}")})
        || URL_SAFE_NO_PAD.decode(parts[2])?.len() != 12
        || URL_SAFE_NO_PAD.decode(parts[4])?.len() != 16
        || !(64..=512).contains(&URL_SAFE_NO_PAD.decode(parts[3])?.len())
    {
        bail!("invalid encrypted chat backup")
    }
    Ok(())
}
fn bundle(tx: &Transaction<'_>, user: &str) -> Result<String> {
    Ok(tx.query_row("SELECT k.bundle FROM social_chat_keys k JOIN sealed_identities i ON i.user_id=k.user_id AND i.uid=k.uid JOIN users u ON u.id=k.user_id WHERE k.user_id=?1 AND u.role='user' AND u.locked=0 AND u.banned=0", [user], |r| r.get(0)).optional()?.ok_or(Rule(StatusCode::CONFLICT,"对方尚未准备聊天密钥，请先打开好友"))?)
}
impl Store {
    pub(crate) async fn chat_backup(&self, auth: Auth) -> Result<Option<Backup>> {
        self.run(move |db| {
            let tx = db.transaction()?;
            social::authenticated(&tx, &auth)?;
            Ok(tx
                .query_row(
                    "SELECT bundle,sealed FROM social_chat_keys WHERE user_id=?1",
                    [auth.user.id],
                    |r| {
                        Ok(Backup {
                            bundle: r.get(0)?,
                            sealed: r.get(1)?,
                        })
                    },
                )
                .optional()?)
        })
        .await
    }
    pub(crate) async fn put_chat_backup(&self, auth: Auth, backup: Backup) -> Result<()> {
        let service = self.service_id().to_owned();
        self.run(move |db| {
            let tx = db.transaction()?;
            social::authenticated(&tx, &auth)?;
            if !matches!(auth.user.role, tsw_protocol::Role::User)
                || backup.bundle.len() > 8192
                || backup.sealed.len() > 4096
            {
                bail!(Rule(StatusCode::BAD_REQUEST, "聊天密钥无效"))
            }
            let (public, uid): (String, String) = tx
                .query_row(
                    "SELECT public_key,uid FROM sealed_identities WHERE user_id=?1",
                    [&auth.user.id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?
                .ok_or(Rule(StatusCode::CONFLICT, "请先解锁并同步身份"))?;
            validate_backup(&backup, &auth.user.id, &service, &public, &uid)
                .map_err(|_| Rule(StatusCode::BAD_REQUEST, "聊天密钥签名或加密封装无效"))?;
            let old: Option<(String, String)> = tx
                .query_row(
                    "SELECT bundle,sealed FROM social_chat_keys WHERE user_id=?1",
                    [&auth.user.id],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()?;
            if let Some(old) = old {
                if old != (backup.bundle.clone(), backup.sealed.clone()) {
                    bail!(Rule(
                        StatusCode::CONFLICT,
                        "聊天密钥已由其他设备创建，请重新打开好友"
                    ))
                }
            } else {
                tx.execute(
                    "INSERT INTO social_chat_keys VALUES(?1,?2,?3,?4)",
                    params![auth.user.id, uid, backup.bundle, backup.sealed],
                )?;
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub(crate) async fn chat_peer(&self, auth: Auth, peer: String) -> Result<PeerKey> {
        self.run(move |db| {
            let tx = db.transaction()?;
            social::authenticated(&tx, &auth)?;
            let (a, b) = social::pair(&auth.user.id, &peer)?;
            social::friends(&tx, &a, &b)?;
            let target: (Option<String>, Option<String>) = tx.query_row(
                "SELECT origin,account FROM social_participants WHERE id=?1",
                [&peer],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if let (Some(origin), Some(account)) = target {
                let cached: Option<String> = tx
                    .query_row(
                        "SELECT bundle FROM social_chat_peers WHERE owner=?1 AND peer=?2",
                        params![auth.user.id, peer],
                        |r| r.get(0),
                    )
                    .optional()?;
                Ok(cached.map_or(PeerKey::Remote { origin, account }, PeerKey::Ready))
            } else {
                Ok(PeerKey::Ready(bundle(&tx, &peer)?))
            }
        })
        .await
    }
    async fn cache_chat_peer(
        &self,
        auth: Auth,
        peer: String,
        remote: String,
        value: KeyReply,
    ) -> Result<()> {
        self.run(move |db| {
            let tx = db.transaction()?;
            social::authenticated(&tx,&auth)?;
            let (a,b) = social::pair(&auth.user.id,&peer)?;
            social::friends(&tx,&a,&b)?;
            let claims = verify_bundle(&value.bundle).map_err(|_| Rule(StatusCode::BAD_GATEWAY,"对方聊天密钥签名无效"))?;
            if claims.account != remote { bail!(Rule(StatusCode::BAD_GATEWAY,"对方聊天账号不匹配")) }
            // Keys are immutable for an account identity. Persist the signed
            // public bundle so known friends can be messaged while their ID is
            // offline, including after a local ID/client restart. Link removal
            // deletes this cache in the same database transaction.
            tx.execute("INSERT INTO social_chat_peers VALUES(?1,?2,?3) ON CONFLICT(owner,peer) DO UPDATE SET bundle=excluded.bundle",params![auth.user.id,peer,value.bundle])?;
            tx.commit()?;
            Ok(())
        }).await
    }
    pub(crate) async fn remote_chat_key(
        &self,
        origin: String,
        owner: String,
        peer: String,
        slot: tokio::sync::OwnedSemaphorePermit,
    ) -> Result<String> {
        self.run(move |db| {
            let _slot = slot;
            let tx = db.transaction()?;
            let mapped: String = tx
                .query_row(
                    "SELECT id FROM social_participants WHERE origin=?1 AND account=?2",
                    params![origin, owner],
                    |r| r.get(0),
                )
                .optional()?
                .ok_or(Rule(StatusCode::FORBIDDEN, "仅可查询好友密钥"))?;
            let (a, b) = social::pair(&mapped, &peer)?;
            social::friends(&tx, &a, &b)?;
            bundle(&tx, &peer)
        })
        .await
    }
}
pub async fn get(State(app): State<Shared>, headers: HeaderMap) -> Api<Json<Option<Backup>>> {
    let auth = crate::app::auth_session(&app, &headers).await?;
    Ok(Json(
        app.store.chat_backup(auth).await.map_err(social::fail)?,
    ))
}
pub async fn put(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(backup): Json<Backup>,
) -> Api<StatusCode> {
    let auth = crate::app::auth_session(&app, &headers).await?;
    app.store
        .put_chat_backup(auth, backup)
        .await
        .map_err(social::fail)?;
    Ok(StatusCode::NO_CONTENT)
}
pub async fn peer(
    State(app): State<Shared>,
    headers: HeaderMap,
    Path(peer): Path<String>,
) -> Api<Json<KeyReply>> {
    let auth = crate::app::auth_session(&app, &headers).await?;
    let target = app
        .store
        .chat_peer(auth.clone(), peer.clone())
        .await
        .map_err(social::fail)?;
    let PeerKey::Remote { origin, account } = target else {
        let PeerKey::Ready(bundle) = target else {
            unreachable!()
        };
        return Ok(Json(KeyReply { bundle }));
    };
    let service = app
        .federation
        .get()
        .ok_or(ApiError(StatusCode::SERVICE_UNAVAILABLE, "ID 联邦未开启"))?;
    let mut response = service
        .post(
            &origin,
            "keys",
            serde_json::json!({"owner":auth.user.id,"peer":account}),
        )
        .await
        .map_err(|_| {
            ApiError(
                StatusCode::CONFLICT,
                "对方 ID 暂时不可用，首次聊天需双方在线",
            )
        })?;
    if response.status() != StatusCode::OK {
        return Err(ApiError(StatusCode::CONFLICT, "对方聊天密钥不可用"));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| ApiError(StatusCode::BAD_GATEWAY, "对方密钥响应无效"))?
    {
        if bytes.len() + chunk.len() > 16384 {
            return Err(ApiError(StatusCode::BAD_GATEWAY, "对方密钥响应过大"));
        }
        bytes.extend_from_slice(&chunk);
    }
    let value: KeyReply = serde_json::from_slice(&bytes)
        .map_err(|_| ApiError(StatusCode::BAD_GATEWAY, "对方密钥响应无效"))?;
    app.store
        .cache_chat_peer(auth, peer, account, value.clone())
        .await
        .map_err(social::fail)?;
    Ok(Json(value))
}
pub(crate) async fn federated(
    State(app): State<Shared>,
    request: axum::extract::Request,
) -> Api<Json<Value>> {
    let (origin, value, slot) = crate::federation::payload(&app, request, "keys").await?;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Input {
        owner: String,
        peer: String,
    }
    let input: Input = serde_json::from_value(value)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "聊天密钥查询无效"))?;
    if input.owner.len() > 36 || input.peer.len() > 36 {
        return Err(ApiError(StatusCode::BAD_REQUEST, "账号标识无效"));
    }
    Ok(Json(
        serde_json::json!({"bundle":app.store.remote_chat_key(origin,input.owner,input.peer,slot).await.map_err(social::fail)?}),
    ))
}
