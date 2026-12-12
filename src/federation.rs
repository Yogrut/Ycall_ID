//! Optional ID-to-ID transport. Configured roots or bounded HTTPS discovery
//! authorize service signatures; user sessions and private keys never cross IDs.
use crate::{
    app::{Api, ApiError, Shared},
    config::origin,
    social::AttachmentInput,
    store::now,
};
use anyhow::{bail, Context, Result};
use axum::{
    extract::{DefaultBodyLimit, Request, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use jsonwebtoken::{decode, decode_header, encode, Algorithm, DecodingKey, Header, Validation};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    io::Read,
    sync::{Arc, RwLock},
    time::Duration,
};
use tokio::sync::{watch, Semaphore};

const SLOTS: usize = 4;
const WIRE_LIMIT: usize = 32 * 1024 * 1024;
pub(crate) const LIFETIME: i64 = 86400;
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub origin: String,
    #[serde(default)]
    pub peers: Vec<PeerSettings>,
    #[serde(default)]
    pub allow_loopback_http: bool,
    #[serde(default)]
    pub discovery: bool,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerSettings {
    pub origin: String,
    pub public_key: String,
}
impl Settings {
    pub fn load() -> Result<Option<Self>> {
        let Some(path) = std::env::var_os("YCALL_ID_FEDERATION_CONFIG") else {
            return Ok(None);
        };
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .context("open ID federation settings")?
            .take(65537)
            .read_to_end(&mut bytes)
            .context("read ID federation settings")?;
        if bytes.len() > 65536 {
            bail!("ID federation settings exceed 64 KiB")
        }
        Ok(Some(serde_json::from_slice(&bytes)?))
    }
}
pub(crate) fn realm(origin: &str) -> &str {
    origin.split_once("://").map_or(origin, |(_, v)| v)
}
pub(crate) fn public_key(raw: &str) -> Result<Vec<u8>> {
    let bytes = STANDARD.decode(raw)?;
    if bytes.len() != 65 || bytes[0] != 4 || STANDARD.encode(&bytes) != raw {
        bail!("invalid federation public key")
    }
    p256::PublicKey::from_sec1_bytes(&bytes)?;
    Ok(bytes)
}
pub(crate) fn key_id(raw: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(raw))
}
#[derive(Clone)]
pub(crate) struct Peer {
    pub root: String,
    pub keys: Vec<(String, DecodingKey, i64)>,
    pub refreshed: i64,
    pub configured: bool,
}
pub struct Service {
    pub(crate) origin: String,
    pub(crate) store: crate::store::Store,
    pub(crate) discovery: bool,
    pub(crate) development: bool,
    pub(crate) peers: RwLock<HashMap<String, Peer>>,
    pub(crate) client: reqwest::Client,
    incoming: Arc<Semaphore>,
    documents: Arc<Semaphore>,
    pub(crate) outgoing: Arc<Semaphore>,
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Account {
    pub id: String,
    pub name: String,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub(crate) enum Action {
    Request,
    Accept,
    Remove,
    Message {
        nonce: String,
        text: String,
        file: Option<AttachmentInput>,
    },
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Event {
    pub id: String,
    pub created: i64,
    pub sender: Account,
    pub recipient: String,
    pub relation: String,
    pub action: Action,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    iss: String,
    aud: String,
    iat: i64,
    exp: i64,
    action: String,
    payload: Value,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Lookup {
    username: String,
}

impl Service {
    /// Enable once. Manual pins take precedence over optional HTTPS discovery.
    /// Trust roots are stable; short-lived online keys carry root certificates.
    pub async fn initialize(app: &Shared, settings: Settings) -> Result<Arc<Self>> {
        let own = origin(&settings.origin)?;
        if settings.peers.len() > 64 {
            bail!("at most 64 trusted ID peers")
        }
        let mut peers = HashMap::new();
        for p in settings.peers {
            let address = origin(&p.origin)?;
            let bytes = public_key(&p.public_key)?;
            if realm(&address) == realm(&own)
                || peers.keys().any(|p: &String| realm(p) == realm(&address))
                || peers
                    .insert(
                        address.clone(),
                        Peer {
                            root: p.public_key,
                            keys: vec![(
                                key_id(&bytes),
                                DecodingKey::from_ec_der(&bytes),
                                i64::MAX,
                            )],
                            refreshed: 0,
                            configured: true,
                        },
                    )
                    .is_some()
            {
                bail!("duplicate federation peer")
            }
        }
        let service = Arc::new(Self {
            origin: own.clone(),
            store: app.store.clone(),
            discovery: settings.discovery,
            development: settings.allow_loopback_http,
            peers: RwLock::new(peers),
            client: reqwest::Client::builder()
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(15))
                .pool_max_idle_per_host(1)
                .build()?,
            incoming: Arc::new(Semaphore::new(SLOTS)),
            documents: Arc::new(Semaphore::new(SLOTS)),
            outgoing: Arc::new(Semaphore::new(SLOTS)),
        });
        // Changing the origin would readdress existing accounts and queued events.
        app.store.bind_federation_origin(own).await?;
        app.federation
            .set(service.clone())
            .map_err(|_| anyhow::anyhow!("federation already initialized"))?;
        Ok(service)
    }
    pub(crate) fn idle(&self) -> bool {
        self.incoming.available_permits() == SLOTS
            && self.outgoing.available_permits() == SLOTS
            && self.documents.available_permits() == SLOTS
    }
    fn verify(&self, sender: &str, action: &str, token: &str) -> Result<Value> {
        let peers = self
            .peers
            .read()
            .map_err(|_| anyhow::anyhow!("ID trust lock poisoned"))?;
        let peer = peers.get(sender).context("untrusted ID origin")?;
        let header = decode_header(token)?;
        let key = peer
            .keys
            .iter()
            .find(|(kid, _, until)| Some(kid.as_str()) == header.kid.as_deref() && *until > now())
            .context("untrusted signing key")?;
        if header.alg != Algorithm::ES256 || header.typ.as_deref() != Some("ycall-id+jwt") {
            bail!("invalid federation signing header")
        }
        let mut validation = Validation::new(Algorithm::ES256);
        validation.leeway = 10;
        validation.set_audience(&[&self.origin]);
        validation.set_issuer(&[sender]);
        validation.set_required_spec_claims(&["iss", "aud", "iat", "exp"]);
        let claims = decode::<Claims>(token, &key.1, &validation)?.claims;
        if claims.action != action
            || claims.iat > now() + 10
            || claims.exp.checked_sub(claims.iat) != Some(300)
        {
            bail!("invalid federation claims")
        }
        Ok(claims.payload)
    }
    pub(crate) async fn post(
        &self,
        target: &str,
        action: &str,
        payload: Value,
    ) -> Result<reqwest::Response> {
        self.discover(target, false).await?;
        let online = self.store.online_signer(self.origin.clone()).await?;
        let configured = self
            .peers
            .read()
            .map_err(|_| anyhow::anyhow!("ID trust lock poisoned"))?
            .get(target)
            .is_some_and(|p| p.configured);
        let client = if configured {
            self.client.clone()
        } else {
            crate::federation_keys::discovery_client(target, self.development).await?
        };
        let slot = self
            .outgoing
            .clone()
            .try_acquire_owned()
            .map_err(|_| crate::store::Busy)?;
        let mut header = Header::new(Algorithm::ES256);
        header.typ = Some("ycall-id+jwt".into());
        header.kid = Some(online.kid);
        let issued = now();
        let claims = Claims {
            iss: self.origin.clone(),
            aud: target.into(),
            iat: issued,
            exp: issued + 300,
            action: action.into(),
            payload,
        };
        let key = online.signing;
        // The slot follows the started signing task if its HTTP owner is cancelled.
        let (body, _slot) = tokio::task::spawn_blocking(move || {
            encode(&header, &claims, &key).map(|body| (body, slot))
        })
        .await??;
        Ok(client
            .post(format!("{target}/federation/v1/{action}"))
            .header("x-ycall-origin", &self.origin)
            .header("content-type", "application/jwt")
            .body(body)
            .send()
            .await?)
    }
    pub(crate) async fn request_friend(
        &self,
        app: &Shared,
        auth: crate::store::Auth,
        address: &str,
    ) -> Api<()> {
        let (name, host) = address
            .rsplit_once('@')
            .ok_or(ApiError(StatusCode::BAD_REQUEST, "请输入完整账户地址"))?;
        let name = crate::store::username(name)
            .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "账户名称无效"))?;
        // A configured realm already has a deployment-selected scheme. For an
        // unknown realm the caller supplies it explicitly; never probe HTTP or
        // silently upgrade a user-entered address to HTTPS.
        let target = if host.contains("://") {
            origin(host).map_err(|_| ApiError(StatusCode::BAD_REQUEST, "ID 地址无效"))?
        } else {
            // Normalize using each configured scheme: :80 is default only for
            // HTTP and :443 only for HTTPS; neither may silently change peers.
            let matches = |address: &str| {
                let scheme = address.split_once("://").expect("canonical ID origin").0;
                origin(&format!("{scheme}://{host}")).is_ok_and(|normalized| normalized == address)
            };
            if matches(&self.origin) {
                self.origin.clone()
            } else {
                let peers = self
                    .peers
                    .read()
                    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "ID 信任状态异常"))?;
                peers.keys().find(|p| matches(p)).cloned().ok_or(ApiError(
                    StatusCode::BAD_REQUEST,
                    "请填写对方完整地址，例如 name@https://id.example",
                ))?
            }
        };
        if target == self.origin {
            return app
                .store
                .request_friend(auth, name)
                .await
                .map_err(crate::social::fail);
        }
        let mut response = self
            .post(&target, "resolve", serde_json::json!({"username":name}))
            .await
            .map_err(|_| ApiError(StatusCode::BAD_GATEWAY, "无法连接对方 ID 服务"))?;
        if response.status() != StatusCode::OK {
            return Err(ApiError(
                StatusCode::BAD_REQUEST,
                "未找到可添加的账户或对方服务拒绝请求",
            ));
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| ApiError(StatusCode::BAD_GATEWAY, "对方 ID 响应无效"))?
        {
            if bytes.len() + chunk.len() > 4096 {
                return Err(ApiError(StatusCode::BAD_GATEWAY, "对方 ID 响应过大"));
            }
            bytes.extend_from_slice(&chunk);
        }
        let account: Account = serde_json::from_slice(&bytes)
            .map_err(|_| ApiError(StatusCode::BAD_GATEWAY, "对方账户响应无效"))?;
        app.store
            .request_remote_friend(auth, target, account)
            .await
            .map_err(crate::social::fail)
    }
    /// One bounded worker owns delivery. Shutdown cancels network waits; the
    /// transaction-owned database budget outlives a cancelled async caller.
    pub async fn run(
        self: Arc<Self>,
        app: Shared,
        mut stop: watch::Receiver<bool>,
    ) -> std::io::Result<()> {
        let mut rotation = tokio::time::interval(Duration::from_secs(3600));
        rotation.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            if *stop.borrow() {
                return Ok(());
            }
            let worked = tokio::select! {
                biased;
                _ = stop.changed() => return Ok(()),
                _ = rotation.tick() => {
                    tokio::select! {
                        _ = stop.changed() => return Ok(()),
                        result = self.store.online_signer(self.origin.clone()) => { result.map_err(std::io::Error::other)?; }
                    }
                    continue;
                },
                result = self.deliver_one(&app) => result.map_err(std::io::Error::other)?,
            };
            if !worked {
                tokio::select! {
                    _ = stop.changed() => return Ok(()),
                    _ = tokio::time::sleep(Duration::from_secs(2)) => {},
                }
            }
        }
    }
    pub async fn deliver_one(&self, app: &Shared) -> Result<bool> {
        let Some(job) = app.store.next_delivery().await? else {
            return Ok(false);
        };
        let status = if !job.allowed {
            "cancelled"
        } else if job.created + LIFETIME < now() || job.attempts >= 10 {
            "expired"
        } else {
            match self
                .post(&job.origin, "event", serde_json::to_value(&job.event)?)
                .await
            {
                Ok(r) if r.status() == StatusCode::NO_CONTENT => "delivered",
                Ok(r)
                    if r.status() == StatusCode::TOO_MANY_REQUESTS
                        || r.status().is_server_error() =>
                {
                    "pending"
                }
                Ok(_) => "rejected",
                Err(error) if transient(&error) => "pending",
                Err(_) => "rejected",
            }
        };
        app.store.finish_delivery(job, status.into()).await?;
        app.social.changed.notify_waiters();
        Ok(true)
    }
}

// Retry only transport interruption, overload or timeout. Configuration,
// signing and certificate errors need operator correction, not repeated sends.
fn transient(error: &anyhow::Error) -> bool {
    if error.is::<crate::store::Busy>() {
        return true;
    }
    error.chain().any(|source| {
        source
            .downcast_ref::<reqwest::Error>()
            .is_some_and(|e| e.is_timeout())
            || source.downcast_ref::<std::io::Error>().is_some_and(|e| {
                matches!(
                    e.kind(),
                    std::io::ErrorKind::ConnectionRefused
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::NotConnected
                        | std::io::ErrorKind::NetworkUnreachable
                        | std::io::ErrorKind::HostUnreachable
                )
            })
    })
}
pub(crate) async fn payload(
    app: &Shared,
    request: Request,
    action: &'static str,
) -> Api<(String, Value, tokio::sync::OwnedSemaphorePermit)> {
    let service = app
        .federation
        .get()
        .ok_or(ApiError(StatusCode::NOT_FOUND, "ID 联邦未开启"))?
        .clone();
    let sender = request
        .headers()
        .get("x-ycall-origin")
        .and_then(|v| v.to_str().ok())
        .filter(|v| {
            v.len() <= 512
                && *v != service.origin
                && origin(v).is_ok_and(|canonical| canonical == *v)
        })
        .ok_or(ApiError(StatusCode::FORBIDDEN, "ID 服务未获信任"))?
        .to_owned();
    if !app.limits.allow(&format!("federation:{sender}"), 240, 60) {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "ID 联邦请求过于频繁",
        ));
    }
    let slot = service
        .incoming
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "ID 联邦繁忙"))?;
    service
        .discover(&sender, false)
        .await
        .map_err(|_| ApiError(StatusCode::FORBIDDEN, "ID 服务验证失败"))?;
    let bytes = tokio::time::timeout(
        Duration::from_secs(15),
        axum::body::to_bytes(request.into_body(), WIRE_LIMIT),
    )
    .await
    .map_err(|_| ApiError(StatusCode::REQUEST_TIMEOUT, "ID 联邦请求超时"))?
    .map_err(|_| ApiError(StatusCode::PAYLOAD_TOO_LARGE, "ID 联邦请求过大"))?;
    let header = decode_header(
        std::str::from_utf8(&bytes)
            .map_err(|_| ApiError(StatusCode::FORBIDDEN, "ID 联邦签名无效"))?,
    )
    .map_err(|_| ApiError(StatusCode::FORBIDDEN, "ID 联邦签名无效"))?;
    let known = service
        .peers
        .read()
        .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "ID 信任状态异常"))?
        .get(&sender)
        .is_some_and(|p| {
            p.keys.iter().any(|(kid, _, until)| {
                Some(kid.as_str()) == header.kid.as_deref() && *until > now()
            })
        });
    if !known {
        if !app
            .limits
            .allow(&format!("federation-key-refresh:{sender}"), 1, 30)
        {
            return Err(ApiError(
                StatusCode::TOO_MANY_REQUESTS,
                "ID 密钥查询过于频繁",
            ));
        }
        service
            .discover(&sender, true)
            .await
            .map_err(|_| ApiError(StatusCode::FORBIDDEN, "ID 服务密钥验证失败"))?;
    }
    let origin = sender.clone();
    let (value, slot) = tokio::task::spawn_blocking(move || {
        service
            .verify(&origin, action, std::str::from_utf8(&bytes)?)
            .map(|value| (value, slot))
    })
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "ID 联邦验证失败"))?
    .map_err(|_| ApiError(StatusCode::FORBIDDEN, "ID 联邦签名无效"))?;
    Ok((sender, value, slot))
}
async fn resolve(State(app): State<Shared>, request: Request) -> Api<Json<Account>> {
    let (_, value, slot) = payload(&app, request, "resolve").await?;
    let input: Lookup = serde_json::from_value(value)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "账户查询无效"))?;
    Ok(Json(
        app.store
            .resolve_local(input.username, slot)
            .await
            .map_err(crate::social::fail)?,
    ))
}
async fn event(State(app): State<Shared>, request: Request) -> Api<StatusCode> {
    let (origin, value, slot) = payload(&app, request, "event").await?;
    let event: Event = serde_json::from_value(value)
        .map_err(|_| ApiError(StatusCode::BAD_REQUEST, "ID 联邦事件无效"))?;
    app.store
        .receive_event(origin, event, slot)
        .await
        .map_err(crate::social::fail)?;
    app.social.changed.notify_waiters();
    Ok(StatusCode::NO_CONTENT)
}
async fn key(State(app): State<Shared>) -> Api<Json<Value>> {
    let service = app
        .federation
        .get()
        .ok_or(ApiError(StatusCode::NOT_FOUND, "ID 联邦未开启"))?
        .clone();
    // Discovery must not consume incoming event slots (two IDs discovering one
    // another would deadlock). Keep its own small budget until storage/signing
    // finishes, including when the requesting HTTP connection is cancelled.
    let slot = service
        .documents
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError(StatusCode::TOO_MANY_REQUESTS, "ID 公钥查询繁忙"))?;
    tokio::spawn(async move {
        let _slot = slot;
        let document = service
            .store
            .online_signer(service.origin.clone())
            .await
            .map_err(ApiError::from)?
            .document;
        Ok(Json(serde_json::to_value(document).map_err(|_| {
            ApiError(StatusCode::INTERNAL_SERVER_ERROR, "ID 公钥响应失败")
        })?))
    })
    .await
    .map_err(|_| ApiError(StatusCode::INTERNAL_SERVER_ERROR, "ID 公钥查询失败"))?
}

pub fn router(app: Shared) -> Router {
    Router::new()
        .route("/federation/v1/key", get(key))
        .route("/.well-known/ycall-id", get(key))
        .route("/federation/v1/resolve", post(resolve))
        .route("/federation/v1/event", post(event))
        .route("/federation/v1/keys", post(crate::chat_keys::federated))
        .layer(DefaultBodyLimit::max(WIRE_LIMIT))
        .with_state(app)
}

#[cfg(test)]
mod tests {
    #[test]
    fn retry_classification_keeps_configuration_and_crypto_failures_terminal() {
        assert!(super::transient(
            &std::io::Error::from(std::io::ErrorKind::ConnectionRefused).into()
        ));
        assert!(super::transient(
            &std::io::Error::from(std::io::ErrorKind::TimedOut).into()
        ));
        assert!(!super::transient(
            &std::io::Error::from(std::io::ErrorKind::InvalidData).into()
        ));
        assert!(!super::transient(&anyhow::anyhow!("untrusted signing key")));
    }
}
