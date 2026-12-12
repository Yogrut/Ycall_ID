use crate::{
    app::{Api, ApiError, Shared},
    store::{check_session, now, Auth, Store},
};
use anyhow::{bail, Context, Result};
use axum::{
    extract::State,
    http::{HeaderMap, StatusCode},
    Json,
};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use hpke::{aead::AesGcm256, kdf::HkdfSha256, kem::DhP256HkdfSha256, Deserializable, Serializable};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use p256::PublicKey;
use rusqlite::{params, OptionalExtension, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

const COST: u32 = 310_000;
const AUDIENCE: &str = "ycall.identity.commit";

#[derive(Debug)]
struct Rule(StatusCode, &'static str);
impl std::fmt::Display for Rule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.1)
    }
}
impl std::error::Error for Rule {}
fn failure(error: anyhow::Error) -> ApiError {
    if error.is::<crate::store::Busy>() {
        return ApiError::from(error);
    }
    if error.is::<crate::store::SessionExpired>() {
        return ApiError(StatusCode::UNAUTHORIZED, "登录已失效，请重新登录");
    }
    if let Some(rule) = error.downcast_ref::<Rule>() {
        return ApiError(rule.0, rule.1);
    }
    tracing::error!(%error, "encrypted identity operation failed");
    ApiError(
        StatusCode::INTERNAL_SERVER_ERROR,
        "身份同步失败；请保留原身份与备份",
    )
}
fn invalid() -> anyhow::Error {
    Rule(
        StatusCode::BAD_REQUEST,
        "加密身份或持有证明无效；请检查客户端版本与本机时间",
    )
    .into()
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SealedIdentity {
    pub format: u8,
    pub public_key: String,
    pub uid: String,
    pub revision: u32,
    pub identity: String,
    pub unlock: String,
    pub recovery: String,
}
#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum IdentityState {
    Empty {
        service_id: String,
        account: String,
    },
    Legacy {
        service_id: String,
        account: String,
        public_key: String,
        uid: String,
        revision: u32,
    },
    Sealed {
        service_id: String,
        account: String,
        #[serde(rename = "box")]
        boxed: SealedIdentity,
    },
}
fn stored(tx: &Transaction<'_>, user: &str) -> Result<Option<SealedIdentity>> {
    Ok(tx.query_row("SELECT public_key,uid,revision,identity,unlock,recovery FROM sealed_identities WHERE user_id=?1", [user], |r| {
        Ok(SealedIdentity { format: 1, public_key: r.get(0)?, uid: r.get(1)?, revision: r.get(2)?, identity: r.get(3)?, unlock: r.get(4)?, recovery: r.get(5)? })
    }).optional()?)
}
fn public(input: &str) -> Result<(Vec<u8>, String)> {
    if input.len() != 88 {
        return Err(invalid());
    }
    let bytes = STANDARD.decode(input).map_err(|_| invalid())?;
    if bytes.len() != 65 || bytes[0] != 4 || STANDARD.encode(&bytes) != input {
        return Err(invalid());
    }
    PublicKey::from_sec1_bytes(&bytes).map_err(|_| invalid())?;
    let uid = URL_SAFE_NO_PAD.encode(Sha256::digest(&bytes));
    Ok((bytes, uid))
}
fn binding(service: &str, user: &str, uid: &str, key: &str, revision: u32) -> String {
    serde_json::json!([service, user, uid, key, revision]).to_string()
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct JweHeader {
    alg: String,
    enc: String,
    typ: String,
    ycall: String,
    part: String,
    p2c: Option<u32>,
    p2s: Option<String>,
}
fn jwe(value: &str, bind: &str, part: &str) -> Result<()> {
    if value.len() > 8192 {
        return Err(invalid());
    }
    let parts: Vec<_> = value.split('.').collect();
    if parts.len() != 5 || parts[0].len() > 2048 {
        return Err(invalid());
    }
    let decode_part = |index| URL_SAFE_NO_PAD.decode(parts[index]).map_err(|_| invalid());
    let header: JweHeader = serde_json::from_slice(&decode_part(0)?).map_err(|_| invalid())?;
    let password = part == "unlock";
    if header.alg
        != if password {
            "PBES2-HS512+A256KW"
        } else {
            "dir"
        }
        || header.enc != "A256GCM"
        || header.typ != "ycall.identity.v1"
        || header.ycall != bind
        || header.part != part
    {
        return Err(invalid());
    }
    if password {
        if header.p2c != Some(COST)
            || header
                .p2s
                .as_deref()
                .map(|s| URL_SAFE_NO_PAD.decode(s).map(|v| v.len()).unwrap_or(0))
                != Some(16)
            || decode_part(1)?.len() != 40
        {
            return Err(invalid());
        }
    } else if header.p2c.is_some() || header.p2s.is_some() || !parts[1].is_empty() {
        return Err(invalid());
    }
    let length = decode_part(3)?.len();
    if decode_part(2)?.len() != 12
        || decode_part(4)?.len() != 16
        || (part == "identity" && !(64..=1024).contains(&length))
        || (part != "identity" && length != 32)
    {
        return Err(invalid());
    }
    Ok(())
}
fn validate_box(boxed: &SealedIdentity, service: &str, user: &str) -> Result<()> {
    if boxed.format != 1
        || boxed.revision == 0
        || boxed.revision > i32::MAX as u32
        || public(&boxed.public_key)?.1 != boxed.uid
    {
        return Err(invalid());
    }
    let bind = binding(service, user, &boxed.uid, &boxed.public_key, boxed.revision);
    jwe(&boxed.identity, &bind, "identity")?;
    jwe(&boxed.unlock, &bind, "unlock")?;
    jwe(&boxed.recovery, &bind, "recovery")
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitInput {
    pub public_key: String,
    pub proof: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    iss: String,
    sub: String,
    aud: String,
    jti: String,
    iat: i64,
    exp: i64,
    #[serde(rename = "box")]
    boxed: SealedIdentity,
}
// JWT uses the JSON name "box", matching jose's payload, while Rust keeps a
// descriptive identifier for the encrypted object.

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationInput {
    pub recipient: String,
}
#[derive(Serialize)]
pub struct MigrationReply {
    pub public_key: String,
    pub uid: String,
    pub enc: String,
    pub ciphertext: String,
}

impl Store {
    pub async fn identity_state(&self, auth: Auth) -> Result<IdentityState> {
        let store = self.clone();
        self.run(move |db| {
            let tx = db.transaction()?;
            check_session(&tx, &auth)?;
            let service_id = store.service_id().to_owned();
            let account = auth.user.id;
            if let Some(boxed) = stored(&tx, &account)? {
                validate_box(&boxed, &service_id, &account)
                    .context("invalid stored identity ciphertext")?;
                return Ok(IdentityState::Sealed {
                    service_id,
                    account,
                    boxed,
                });
            }
            let legacy: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT private_key FROM ycall_identities WHERE user_id=?1",
                    [&account],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(legacy) = legacy {
                let bytes = Zeroizing::new(store.secrets.open(
                    "ycall-identity",
                    &account,
                    "primary",
                    &legacy,
                )?);
                use p256::pkcs8::DecodePrivateKey;
                let key = p256::SecretKey::from_pkcs8_der(&bytes)?;
                let public_key = STANDARD.encode(key.public_key().to_sec1_bytes());
                let uid = public(&public_key)?.1;
                return Ok(IdentityState::Legacy {
                    service_id,
                    account,
                    public_key,
                    uid,
                    revision: 0,
                });
            }
            Ok(IdentityState::Empty {
                service_id,
                account,
            })
        })
        .await
    }
    pub async fn migrate_identity(
        &self,
        auth: Auth,
        input: MigrationInput,
    ) -> Result<MigrationReply> {
        if input.recipient.len() != 88 {
            return Err(invalid());
        }
        let bytes = STANDARD.decode(&input.recipient).map_err(|_| invalid())?;
        let recipient = <DhP256HkdfSha256 as hpke::Kem>::PublicKey::from_bytes(&bytes)
            .map_err(|_| invalid())?;
        let store = self.clone();
        self.run(move |db| {
            let tx = db.transaction()?;
            check_session(&tx, &auth)?;
            let user = &auth.user.id;
            if stored(&tx, user)?.is_some() {
                bail!(Rule(
                    StatusCode::CONFLICT,
                    "身份已加密迁移，请重新加载并解锁"
                ));
            }
            let encrypted: Option<Vec<u8>> = tx
                .query_row(
                    "SELECT private_key FROM ycall_identities WHERE user_id=?1",
                    [user],
                    |r| r.get(0),
                )
                .optional()?;
            let encrypted = encrypted.ok_or_else(|| {
                anyhow::anyhow!(Rule(
                    StatusCode::CONFLICT,
                    "没有待迁移身份；不会自动创建替代身份"
                ))
            })?;
            let secret = Zeroizing::new(store.secrets.open(
                "ycall-identity",
                user,
                "primary",
                &encrypted,
            )?);
            use p256::pkcs8::DecodePrivateKey;
            let key = p256::SecretKey::from_pkcs8_der(&secret)?;
            let public_key = STANDARD.encode(key.public_key().to_sec1_bytes());
            let uid = public(&public_key)?.1;
            let aad = binding(store.service_id(), user, &uid, &public_key, 0);
            let (enc, ciphertext) =
                hpke::single_shot_seal::<AesGcm256, HkdfSha256, DhP256HkdfSha256>(
                    &hpke::OpModeS::Base,
                    &recipient,
                    b"Ycall/identity-migration/v1",
                    &secret,
                    aad.as_bytes(),
                )?;
            Ok(MigrationReply {
                public_key,
                uid,
                enc: STANDARD.encode(enc.to_bytes()),
                ciphertext: STANDARD.encode(ciphertext),
            })
        })
        .await
    }
    pub async fn commit_identity(&self, auth: Auth, input: CommitInput) -> Result<IdentityState> {
        if input.proof.len() > 16000 {
            return Err(invalid());
        }
        let (public_bytes, uid) = public(&input.public_key)?;
        let header = decode_header(&input.proof).map_err(|_| invalid())?;
        if header.alg != Algorithm::ES256 || header.typ.as_deref() != Some("JWT") {
            return Err(invalid());
        }
        let mut validation = Validation::new(Algorithm::ES256);
        validation.leeway = 10;
        validation.set_audience(&[AUDIENCE]);
        validation.set_issuer(&[self.service_id()]);
        validation.sub = Some(auth.user.id.clone());
        validation.set_required_spec_claims(&["exp", "iat", "iss", "sub", "aud"]);
        let proof = decode::<Proof>(
            &input.proof,
            &DecodingKey::from_ec_der(&public_bytes),
            &validation,
        )
        .map_err(|_| invalid())?
        .claims;
        if proof.iss != self.service_id()
            || proof.sub != auth.user.id
            || proof.aud != AUDIENCE
            || proof.jti != auth.csrf
            || proof.iat > now() + 10
            || proof.iat < now() - 130
            || proof.exp > proof.iat + 120
            || proof.exp <= proof.iat
            || proof.boxed.public_key != input.public_key
            || proof.boxed.uid != uid
        {
            return Err(invalid());
        }
        validate_box(&proof.boxed, self.service_id(), &auth.user.id)?;
        let store = self.clone();
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            check_session(&tx, &auth)?;
            let user = &auth.user.id;
            let boxed = proof.boxed;
            if let Some(current) = stored(&tx, user)? {
                if current.public_key != boxed.public_key || current.uid != boxed.uid || current.revision.checked_add(1) != Some(boxed.revision) {
                    bail!(Rule(StatusCode::CONFLICT, "身份或修订号已改变，请重新读取；不会覆盖现有身份"));
                }
            } else {
                if boxed.revision != 1 { return Err(invalid()); }
                let legacy: Option<Vec<u8>> = tx.query_row("SELECT private_key FROM ycall_identities WHERE user_id=?1", [user], |r| r.get(0)).optional()?;
                if let Some(legacy) = legacy {
                    use p256::pkcs8::DecodePrivateKey;
                    let bytes = Zeroizing::new(store.secrets.open("ycall-identity", user, "primary", &legacy)?);
                    let key = p256::SecretKey::from_pkcs8_der(&bytes)?;
                    if STANDARD.encode(key.public_key().to_sec1_bytes()) != boxed.public_key { bail!(Rule(StatusCode::CONFLICT, "迁移必须保留原身份公钥与 UID")); }
                }
            }
            tx.execute("INSERT INTO sealed_identities(user_id,public_key,uid,revision,identity,unlock,recovery) VALUES(?1,?2,?3,?4,?5,?6,?7) ON CONFLICT(user_id) DO UPDATE SET revision=excluded.revision,identity=excluded.identity,unlock=excluded.unlock,recovery=excluded.recovery", params![user, boxed.public_key, boxed.uid, boxed.revision, boxed.identity, boxed.unlock, boxed.recovery])?;
            tx.execute("DELETE FROM ycall_identities WHERE user_id=?1", [user])?;
            tx.execute("INSERT INTO audit(at,actor,subject,action) VALUES(?1,?2,?2,'identity_seal')", params![now(), user])?;
            tx.commit()?;
            Ok(IdentityState::Sealed { service_id: store.service_id().to_owned(), account: auth.user.id, boxed })
        }).await
    }
}
pub async fn get(State(app): State<Shared>, headers: HeaderMap) -> Api<Json<IdentityState>> {
    let auth = crate::app::auth_session(&app, &headers).await?;
    Ok(Json(app.store.identity_state(auth).await.map_err(failure)?))
}
pub async fn commit(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(value): Json<serde_json::Value>,
) -> Api<Json<IdentityState>> {
    let auth = crate::app::auth_session(&app, &headers).await?;
    if value.get("private_key").is_some() {
        return Err(ApiError(
            StatusCode::GONE,
            "明文身份同步已停用，请升级客户端并迁移原身份",
        ));
    }
    let input: CommitInput = serde_json::from_value(value).map_err(|_| failure(invalid()))?;
    let store = app.store.clone();
    crate::id_admin::mutation(&app, async move {
        Ok(Json(
            store.commit_identity(auth, input).await.map_err(failure)?,
        ))
    })
    .await
}
pub async fn migrate(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<MigrationInput>,
) -> Api<Json<MigrationReply>> {
    let auth = crate::app::auth_session(&app, &headers).await?;
    let store = app.store.clone();
    crate::id_admin::mutation(&app, async move {
        Ok(Json(
            store.migrate_identity(auth, input).await.map_err(failure)?,
        ))
    })
    .await
}
