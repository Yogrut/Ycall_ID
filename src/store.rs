use crate::crypto::{self, Secrets};
use anyhow::{bail, Context, Result};
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Semaphore;
use tsw_protocol::{Role, User};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;

const DATABASE_JOBS: usize = 64;
const PASSWORD_JOBS: usize = 4;

#[derive(Clone)]
pub struct Store {
    service_id: Arc<String>,
    db: Arc<Mutex<Connection>>,
    pub secrets: Secrets,
    hashes: Arc<Semaphore>,
    workers: Arc<Semaphore>,
    dummy: Arc<String>,
    threshold: u32,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Purpose {
    Client,
    Admin,
}
impl Purpose {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Client => "client",
            Self::Admin => "admin",
        }
    }
    fn lifetimes(self) -> (i64, i64) {
        match self {
            Self::Client => (30 * 86400, 7 * 86400),
            Self::Admin => (900, 900),
        }
    }
}
#[derive(Clone)]
pub struct Auth {
    pub(crate) purpose: Purpose,
    pub user: User,
    pub session_hash: Vec<u8>,
    pub csrf: String,
    pub totp_enabled: bool,
    pub totp_required: bool,
}
pub enum Login {
    Success { token: String },
    Invalid { locked_user: Option<String> },
    TotpRequired,
}
pub enum AccountResult<T> {
    Done(T),
    Denied { locked: bool },
}
pub enum Reauthentication {
    Verified,
    TotpRequired,
}
#[derive(Debug)]
pub(crate) struct SessionExpired;
impl std::fmt::Display for SessionExpired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("会话已失效")
    }
}
impl std::error::Error for SessionExpired {}
#[derive(Debug)]
pub(crate) struct Busy;
impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("账号服务繁忙")
    }
}
impl std::error::Error for Busy {}
#[derive(Debug)]
pub(crate) struct AccountState(pub &'static str);
impl std::fmt::Display for AccountState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for AccountState {}

#[derive(Debug)]
pub(crate) struct RegistrationClosed;
impl std::fmt::Display for RegistrationClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("注册未开放，请联系管理员")
    }
}
impl std::error::Error for RegistrationClosed {}

// The environment supplies the initial default; an explicit admin choice persists.
pub(crate) fn read_registration(db: &Connection, fallback: bool) -> Result<bool> {
    let value: Option<Vec<u8>> = db
        .query_row(
            "SELECT value FROM metadata WHERE name='registration-enabled'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    value.map_or(Ok(fallback), |value| Ok(serde_json::from_slice(&value)?))
}
pub(crate) fn check_session(tx: &rusqlite::Transaction<'_>, auth: &Auth) -> Result<(String, i64)> {
    let (age, idle) = auth.purpose.lifetimes();
    tx.query_row("SELECT u.password_hash,u.version FROM users u JOIN sessions s ON s.user_id=u.id WHERE u.id=?1 AND s.token_hash=?2 AND u.locked=0 AND u.banned=0 AND s.version=u.version AND s.created>=?3 AND s.last_seen>=?4 AND (u.totp_secret IS NULL OR s.mfa=1) AND s.purpose=?5 AND (?5='client' OR u.role='admin')", params![auth.user.id,auth.session_hash,now()-age,now()-idle,auth.purpose.name()], |r| Ok((r.get(0)?,r.get(1)?))).optional()?.ok_or_else(||anyhow::anyhow!(SessionExpired))
}
#[derive(Clone, Copy, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AdminLoginProtection {
    pub failures: u32,
    pub minutes: u32,
}
impl AdminLoginProtection {
    pub(crate) fn validate(&self) -> Result<()> {
        if !(1..=100).contains(&self.failures) || self.minutes > 10080 {
            bail!(AccountState(
                "错误次数需为 1–100，封禁时间需为 0–10080 分钟"
            ));
        }
        Ok(())
    }
}
pub(crate) fn read_admin_login_protection(
    db: &Connection,
    fallback: u32,
) -> Result<AdminLoginProtection> {
    let value: Option<Vec<u8>> = db
        .query_row(
            "SELECT value FROM metadata WHERE name='admin-login-protection'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let policy = value.map_or(
        Ok(AdminLoginProtection {
            failures: fallback,
            minutes: 0,
        }),
        |value| serde_json::from_slice(&value),
    )?;
    policy.validate()?;
    Ok(policy)
}
fn failed_attempt(
    tx: &rusqlite::Transaction<'_>,
    user: &str,
    threshold: u32,
    purpose: Purpose,
) -> Result<bool> {
    let policy = if purpose == Purpose::Admin {
        read_admin_login_protection(tx, threshold)?
    } else {
        AdminLoginProtection {
            failures: threshold,
            minutes: 0,
        }
    };
    let count: u32 = tx.query_row("SELECT failures FROM users WHERE id=?1", [user], |r| {
        r.get(0)
    })?;
    let count = count.saturating_add(1);
    let locked = count >= policy.failures;
    tx.execute(
        "UPDATE users SET failures=?2,locked=?3,version=version+?3 WHERE id=?1",
        params![user, count, locked],
    )?;
    if locked {
        let key = format!("login-lock-until:{user}");
        if policy.minutes > 0 {
            tx.execute("INSERT INTO metadata(name,value) VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET value=excluded.value", params![key, serde_json::to_vec(&(now() + i64::from(policy.minutes) * 60))?])?;
        } else {
            tx.execute("DELETE FROM metadata WHERE name=?1", [key])?;
        }
        tx.execute("DELETE FROM sessions WHERE user_id=?1", [user])?;
        tx.execute(
            "INSERT INTO audit(at,actor,subject,action) VALUES(?1,'account',?2,'lock')",
            params![now(), user],
        )?;
    }
    Ok(locked)
}
fn expire_admin_lock(tx: &rusqlite::Transaction<'_>, user: &str) -> Result<()> {
    let key = format!("login-lock-until:{user}");
    let deadline: Option<Vec<u8>> = tx
        .query_row("SELECT value FROM metadata WHERE name=?1", [&key], |r| {
            r.get(0)
        })
        .optional()?;
    if let Some(deadline) = deadline {
        if serde_json::from_slice::<i64>(&deadline)? <= now() {
            // Only locks with an explicit deadline expire. Old/manual locks have no deadline.
            tx.execute("UPDATE users SET locked=0,failures=0 WHERE id=?1", [user])?;
            tx.execute("DELETE FROM metadata WHERE name=?1", [key])?;
        }
    }
    Ok(())
}
pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}
pub fn username(input: &str) -> Result<String> {
    let normalized: String = input.trim().nfkc().flat_map(char::to_lowercase).collect();
    if !(3..=64).contains(&normalized.chars().count())
        || !normalized
            .chars()
            .all(|c| c.is_alphanumeric() || "_.-".contains(c))
    {
        bail!("用户名需为 3–64 个字母、数字、下划线、点或连字符");
    }
    Ok(normalized)
}
fn user_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<User> {
    Ok(User {
        id: row.get(0)?,
        username: row.get(1)?,
        role: if row.get::<_, String>(2)? == "admin" {
            Role::Admin
        } else {
            Role::User
        },
        locked: row.get(3)?,
        failures: row.get(4)?,
        banned: row.get(5)?,
    })
}
// Schema 4/6 records belong to retired communication features. Preserve their
// exact defaults for upgrades/backup without exposing them as current ID policy.
const LEGACY_PERMISSIONS: &str = r#"{"send_text":false,"upload_files":false,"download_files":false,"publish_screen":false,"view_screen":false,"kick_users":false,"ban_users":false,"unban_users":false}"#;
const LEGACY_FEATURE_LIMITS: &[u8] = br#"{"upload_bytes":50000000,"channel_publishers":2,"stream_viewers":4,"screen_height":1080,"screen_fps":30,"screen_kbps":6000}"#;

impl Store {
    pub fn service_id(&self) -> &str {
        &self.service_id
    }
    pub fn cookie_name(&self, admin: bool) -> String {
        format!(
            "ycall_{}_{}",
            if admin { "admin" } else { "client" },
            self.service_id.replace('-', "")
        )
    }
    pub fn open(path: &Path, secrets: Secrets, threshold: u32) -> Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent)?;
        }
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(5))?;
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA journal_mode=WAL;")?;
        let version: u32 = db.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if version > 11 {
            bail!("数据库版本高于应用版本，不能继续");
        }
        if version == 0 {
            db.execute_batch("BEGIN IMMEDIATE;
                CREATE TABLE users(id TEXT PRIMARY KEY, username TEXT NOT NULL, normalized TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('user','admin')),
                    locked INTEGER NOT NULL DEFAULT 0, failures INTEGER NOT NULL DEFAULT 0,
                    version INTEGER NOT NULL DEFAULT 0);
                CREATE TABLE sessions(token_hash BLOB PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    created INTEGER NOT NULL, last_seen INTEGER NOT NULL, version INTEGER NOT NULL);
                CREATE TABLE identities(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, secret BLOB NOT NULL);
                CREATE TABLE bookmarks(id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    name TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, nickname TEXT NOT NULL, password BLOB);
                CREATE INDEX bookmarks_user ON bookmarks(user_id);
                CREATE TABLE audit(id INTEGER PRIMARY KEY, at INTEGER NOT NULL, actor TEXT NOT NULL, subject TEXT NOT NULL, action TEXT NOT NULL);
                PRAGMA user_version=1; COMMIT;")?;
        }
        // Detect the wrong master key before accepting traffic, never replace identity data.
        let sample: Option<(String, Vec<u8>)> = db
            .query_row("SELECT user_id,secret FROM identities LIMIT 1", [], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?;
        if let Some((id, blob)) = sample {
            secrets.open("identity", &id, &id, &blob)?;
        }
        let bookmark_sample: Option<(String, String, Vec<u8>)> = db
            .query_row(
                "SELECT user_id,id,password FROM bookmarks WHERE password IS NOT NULL LIMIT 1",
                [],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        if let Some((user, id, blob)) = bookmark_sample {
            secrets.open("bookmark", &user, &id, &blob)?;
        }
        if version < 2 {
            let probe = secrets.seal("master", "site", "key-check", b"teamspeakweb:v1")?;
            let tx = db.unchecked_transaction()?;
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS metadata(name TEXT PRIMARY KEY,value BLOB NOT NULL);",
            )?;
            tx.execute(
                "INSERT OR IGNORE INTO metadata(name,value) VALUES('key-check',?1)",
                [probe],
            )?;
            tx.execute_batch("PRAGMA user_version=2;")?;
            tx.commit()?;
        }
        let probe: Vec<u8> = db.query_row(
            "SELECT value FROM metadata WHERE name='key-check'",
            [],
            |r| r.get(0),
        )?;
        if secrets.open("master", "site", "key-check", &probe)? != b"teamspeakweb:v1" {
            bail!("主密钥校验失败");
        }
        if version < 3 {
            db.execute_batch(
                "BEGIN IMMEDIATE;
                ALTER TABLE users ADD COLUMN totp_secret BLOB;
                ALTER TABLE users ADD COLUMN totp_pending BLOB;
                ALTER TABLE users ADD COLUMN totp_pending_until INTEGER;
                ALTER TABLE users ADD COLUMN totp_pending_session BLOB;
                ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT -1;
                ALTER TABLE sessions ADD COLUMN mfa INTEGER NOT NULL DEFAULT 0;
                PRAGMA user_version=3; COMMIT;",
            )?;
        }
        if version < 4 {
            let defaults = LEGACY_PERMISSIONS;
            let tx = db.unchecked_transaction()?;
            tx.execute_batch(&format!(
                "ALTER TABLE users ADD COLUMN permissions TEXT NOT NULL DEFAULT '{defaults}';
                ALTER TABLE users ADD COLUMN permission_revision INTEGER NOT NULL DEFAULT 0;
                ALTER TABLE users ADD COLUMN permissions_migrated INTEGER NOT NULL DEFAULT 0;
                ALTER TABLE audit ADD COLUMN reason TEXT NOT NULL DEFAULT '';
                ALTER TABLE audit ADD COLUMN details TEXT NOT NULL DEFAULT '';"
            ))?;
            tx.execute(
                "UPDATE users SET permissions=?1,permissions_migrated=(role='user')",
                [defaults],
            )?;
            tx.execute_batch("PRAGMA user_version=4;")?;
            tx.commit()?;
        }
        if version < 5 {
            db.execute_batch("BEGIN IMMEDIATE;
                ALTER TABLE users ADD COLUMN banned INTEGER NOT NULL DEFAULT 0;
                CREATE TABLE bans(id TEXT PRIMARY KEY,subject TEXT NOT NULL REFERENCES users(id),actor TEXT NOT NULL REFERENCES users(id),server_scope TEXT NOT NULL,reason TEXT NOT NULL,created INTEGER NOT NULL,lifted INTEGER);
                CREATE UNIQUE INDEX one_active_ban ON bans(subject) WHERE lifted IS NULL;
                PRAGMA user_version=5; COMMIT;")?;
        }
        if version < 6 {
            let tx = db.unchecked_transaction()?;
            tx.execute(
                "INSERT INTO metadata(name,value) VALUES('feature-limits',?1)",
                [LEGACY_FEATURE_LIMITS],
            )?;
            tx.execute_batch("PRAGMA user_version=6;")?;
            tx.commit()?;
        }
        if version < 7 {
            db.execute_batch("BEGIN IMMEDIATE; ALTER TABLE sessions ADD COLUMN purpose TEXT NOT NULL DEFAULT 'client' CHECK(purpose IN ('client','admin')); PRAGMA user_version=7; COMMIT;")?;
        }
        if version < 8 {
            db.execute_batch("BEGIN IMMEDIATE; CREATE TABLE IF NOT EXISTS sealed_identities(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, public_key TEXT NOT NULL, uid TEXT NOT NULL, revision INTEGER NOT NULL CHECK(revision>0), identity TEXT NOT NULL, unlock TEXT NOT NULL, recovery TEXT NOT NULL); PRAGMA user_version=8; COMMIT;")?;
        }
        if version < 9 {
            // Attachment payloads are owned by the existing private-message domain and included in SQLite backups.
            db.execute_batch("BEGIN IMMEDIATE;
                CREATE TABLE IF NOT EXISTS social_message_files(
                    message TEXT PRIMARY KEY REFERENCES social_messages(id) ON DELETE CASCADE,
                    sender TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    name BLOB NOT NULL, size INTEGER NOT NULL, data BLOB NOT NULL);
                CREATE INDEX IF NOT EXISTS social_message_files_sender ON social_message_files(sender);
                PRAGMA user_version=9; COMMIT;")?;
        }
        if version < 10 {
            crate::social_schema::upgrade(&db)?;
        }
        if version < 11 {
            // Add opaque client key backups without rewriting any old messages,
            // identity envelopes or account rows. Unfriend removes cached peer
            // keys at the link deletion boundary; block now suspends access only.
            db.execute_batch(
                "BEGIN IMMEDIATE;
                CREATE TABLE social_chat_keys(
                    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                    uid TEXT NOT NULL, bundle TEXT NOT NULL, sealed TEXT NOT NULL);
                CREATE TABLE social_chat_peers(
                    owner TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                    peer TEXT NOT NULL REFERENCES social_participants(id) ON DELETE CASCADE,
                    bundle TEXT NOT NULL, PRIMARY KEY(owner,peer));
                CREATE TRIGGER social_chat_peers_remove AFTER DELETE ON social_links BEGIN
                    DELETE FROM social_chat_peers WHERE
                        (owner=OLD.a AND peer=OLD.b) OR (owner=OLD.b AND peer=OLD.a);
                END;
                PRAGMA user_version=11; COMMIT;",
            )?;
        }
        let instance = Uuid::new_v4().to_string();
        db.execute(
            "INSERT OR IGNORE INTO metadata(name,value) VALUES('id-service-id',?1)",
            [&instance],
        )?;
        let service_id: String = db.query_row(
            "SELECT value FROM metadata WHERE name='id-service-id'",
            [],
            |r| r.get(0),
        )?;
        let service_id = Uuid::parse_str(&service_id)
            .context("invalid ID service identifier; restore the original database")?
            .to_string();
        let dummy = Arc::new(crypto::dummy_password_hash()?);
        Ok(Self {
            service_id: Arc::new(service_id),
            db: Arc::new(Mutex::new(db)),
            secrets,
            hashes: Arc::new(Semaphore::new(PASSWORD_JOBS)),
            workers: Arc::new(Semaphore::new(DATABASE_JOBS)),
            dummy,
            threshold,
        })
    }
    pub(crate) fn idle(&self) -> bool {
        self.workers.available_permits() == DATABASE_JOBS
            && self.hashes.available_permits() == PASSWORD_JOBS
    }
    pub async fn run<T: Send + 'static>(
        &self,
        work: impl FnOnce(&mut Connection) -> Result<T> + Send + 'static,
    ) -> Result<T> {
        let db = self.db.clone();
        let permit = self
            .workers
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!(Busy))?;
        // A canceled HTTP request cannot stop a started SQLite operation. Keep
        // its budget inside the blocking job until the transaction has ended.
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let mut connection = db
                .lock()
                .map_err(|_| anyhow::anyhow!("database lock poisoned"))?;
            work(&mut connection)
        })
        .await
        .context("database worker failed")?
    }
    pub(crate) async fn hash(&self, password: String) -> Result<String> {
        let permit = self
            .hashes
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!(Busy))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            crypto::hash_password(&password)
        })
        .await?
    }
    async fn verify_hash(&self, password: String, hash: String) -> Result<bool> {
        let permit = self
            .hashes
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!(Busy))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            if password.len() > 256 {
                return Ok(false);
            }
            crypto::verify_password(&password, &hash)
        })
        .await?
    }
    async fn account_snapshot(&self, auth: Auth) -> Result<(String, i64)> {
        self.run(move |db| {
            let tx = db.transaction()?;
            check_session(&tx, &auth)
        })
        .await
    }
    pub async fn start_totp(
        &self,
        auth: Auth,
        password: String,
    ) -> Result<AccountResult<tsw_protocol::TotpSetup>> {
        let expected = self.account_snapshot(auth.clone()).await?;
        let valid = self.verify_hash(password, expected.0.clone()).await?;
        let secrets = self.secrets.clone();
        let threshold = self.threshold;
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if check_session(&tx, &auth)? != expected { bail!(SessionExpired); }
            if !valid {
                let locked = failed_attempt(&tx, &auth.user.id, threshold, auth.purpose)?;
                tx.commit()?; return Ok(AccountResult::Denied { locked });
            }
            let available: bool = tx.query_row("SELECT totp_secret IS NULL FROM users WHERE id=?1", [&auth.user.id], |r| r.get(0))?;
            if !available { bail!(AccountState("账户已开启两步验证")); }
            let secret = crate::totp::secret();
            let expires = now() + 600;
            let setup = crate::totp::setup(&secret, &auth.user.username, expires)?;
            let blob = secrets.seal("totp-pending", &auth.user.id, &auth.user.id, &secret)?;
            tx.execute("UPDATE users SET totp_pending=?2,totp_pending_until=?3,totp_pending_session=?4 WHERE id=?1", params![auth.user.id,blob,expires,auth.session_hash])?;
            tx.commit()?; Ok(AccountResult::Done(setup))
        }).await
    }
    pub async fn confirm_totp(&self, auth: Auth, code: String) -> Result<AccountResult<String>> {
        let secrets = self.secrets.clone();
        let threshold = self.threshold;
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            check_session(&tx, &auth)?;
            let (blob, expires, session, enabled) = tx.query_row("SELECT totp_pending,totp_pending_until,totp_pending_session,totp_secret IS NOT NULL FROM users WHERE id=?1", [&auth.user.id], |r| Ok((r.get::<_,Option<Vec<u8>>>(0)?,r.get::<_,Option<i64>>(1)?,r.get::<_,Option<Vec<u8>>>(2)?,r.get::<_,bool>(3)?)))?;
            let Some(blob) = blob.filter(|_| !enabled && expires.is_some_and(|v| v > now()) && session.as_ref()==Some(&auth.session_hash)) else { bail!(AccountState("绑定已过期，请重新开始")); };
            let secret = secrets.open("totp-pending", &auth.user.id, &auth.user.id, &blob)?;
            let Some(step) = crate::totp::verify(&secret, &code, now(), -1)? else {
                let locked = failed_attempt(&tx, &auth.user.id, threshold, auth.purpose)?;
                tx.commit()?; return Ok(AccountResult::Denied { locked });
            };
            let sealed = secrets.seal("totp", &auth.user.id, &auth.user.id, &secret)?;
            tx.execute("UPDATE users SET totp_secret=?2,totp_last_step=?3,totp_pending=NULL,totp_pending_until=NULL,totp_pending_session=NULL,version=version+1,failures=0 WHERE id=?1", params![auth.user.id,sealed,step])?;
            tx.execute("DELETE FROM sessions WHERE user_id=?1", [&auth.user.id])?;
            let token = crypto::random_token();
            tx.execute("INSERT INTO sessions(token_hash,user_id,created,last_seen,version,mfa,purpose) SELECT ?1,id,?3,?3,version,1,?4 FROM users WHERE id=?2", params![crypto::digest(&token),auth.user.id,now(),auth.purpose.name()])?;
            tx.execute("INSERT INTO audit(at,actor,subject,action) VALUES(?1,?2,?2,'enable_totp')", params![now(),auth.user.id])?;
            tx.commit()?; Ok(AccountResult::Done(token))
        }).await
    }
    pub async fn change_password(
        &self,
        auth: Auth,
        input: tsw_protocol::ChangePasswordInput,
    ) -> Result<AccountResult<()>> {
        let expected = self.account_snapshot(auth.clone()).await?;
        let valid = self
            .verify_hash(input.current_password, expected.0.clone())
            .await?;
        let hash = self.hash(input.new_password).await?;
        let secrets = self.secrets.clone();
        let threshold = self.threshold;
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if check_session(&tx, &auth)? != expected { bail!(SessionExpired); }
            let (blob,last): (Option<Vec<u8>>,i64) = tx.query_row("SELECT totp_secret,totp_last_step FROM users WHERE id=?1", [&auth.user.id], |r| Ok((r.get(0)?,r.get(1)?)))?;
            let step = if valid { match blob.as_ref() {
                Some(blob) => crate::totp::verify(&secrets.open("totp", &auth.user.id, &auth.user.id, blob)?, &input.code, now(), last)?,
                None => Some(-1),
            }} else { None };
            if step.is_none() {
                let locked = failed_attempt(&tx, &auth.user.id, threshold, auth.purpose)?;
                tx.commit()?; return Ok(AccountResult::Denied { locked });
            }
            tx.execute("UPDATE users SET password_hash=?2,version=version+1,failures=0,totp_last_step=?3,totp_pending=NULL,totp_pending_until=NULL,totp_pending_session=NULL WHERE id=?1", params![auth.user.id,hash,step])?;
            tx.execute("DELETE FROM sessions WHERE user_id=?1", [&auth.user.id])?;
            tx.execute("INSERT INTO audit(at,actor,subject,action) VALUES(?1,?2,?2,'change_password')", params![now(),auth.user.id])?;
            tx.commit()?; Ok(AccountResult::Done(()))
        }).await
    }
    pub async fn reauthenticate(
        &self,
        auth: Auth,
        input: tsw_protocol::Credentials,
    ) -> Result<AccountResult<Reauthentication>> {
        let expected = self.account_snapshot(auth.clone()).await?;
        let valid = self.verify_hash(input.password, expected.0.clone()).await?
            && username(&input.username).ok() == username(&auth.user.username).ok();
        let secrets = self.secrets.clone();
        let threshold = self.threshold;
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if check_session(&tx, &auth)? != expected {
                bail!(SessionExpired);
            }
            let (blob, last): (Option<Vec<u8>>, i64) = tx.query_row(
                "SELECT totp_secret,totp_last_step FROM users WHERE id=?1",
                [&auth.user.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            if valid && blob.is_some() && input.code.is_empty() {
                return Ok(AccountResult::Done(Reauthentication::TotpRequired));
            }
            let step = if valid {
                match blob.as_ref() {
                    Some(blob) => crate::totp::verify(
                        &secrets.open("totp", &auth.user.id, &auth.user.id, blob)?,
                        &input.code,
                        now(),
                        last,
                    )?,
                    None => Some(-1),
                }
            } else {
                None
            };
            let Some(step) = step else {
                let locked = failed_attempt(&tx, &auth.user.id, threshold, auth.purpose)?;
                tx.commit()?;
                return Ok(AccountResult::Denied { locked });
            };
            tx.execute(
                "UPDATE users SET failures=0,totp_last_step=?2 WHERE id=?1",
                params![auth.user.id, step],
            )?;
            tx.execute(
                "INSERT INTO audit(at,actor,subject,action) VALUES(?1,?2,?2,'admin_login')",
                params![now(), auth.user.id],
            )?;
            tx.commit()?;
            Ok(AccountResult::Done(Reauthentication::Verified))
        })
        .await
    }
    pub async fn disable_totp(
        &self,
        auth: Auth,
        input: tsw_protocol::TotpDisableInput,
    ) -> Result<AccountResult<String>> {
        let expected = self.account_snapshot(auth.clone()).await?;
        let valid = self.verify_hash(input.password, expected.0.clone()).await?;
        let secrets = self.secrets.clone();
        let threshold = self.threshold;
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if check_session(&tx, &auth)? != expected { bail!(SessionExpired); }
            let (blob,last): (Option<Vec<u8>>,i64) = tx.query_row("SELECT totp_secret,totp_last_step FROM users WHERE id=?1", [&auth.user.id], |r| Ok((r.get(0)?,r.get(1)?)))?;
            let blob = blob.ok_or(AccountState("账户未开启两步验证"))?;
            if !valid || crate::totp::verify(&secrets.open("totp", &auth.user.id, &auth.user.id, &blob)?, &input.code, now(), last)?.is_none() {
                let locked = failed_attempt(&tx, &auth.user.id, threshold, auth.purpose)?;
                tx.commit()?; return Ok(AccountResult::Denied { locked });
            }
            tx.execute("UPDATE users SET totp_secret=NULL,totp_last_step=-1,totp_pending=NULL,totp_pending_until=NULL,totp_pending_session=NULL,version=version+1,failures=0 WHERE id=?1", [&auth.user.id])?;
            tx.execute("DELETE FROM sessions WHERE user_id=?1", [&auth.user.id])?;
            let token = crypto::random_token();
            tx.execute("INSERT INTO sessions(token_hash,user_id,created,last_seen,version,mfa,purpose) SELECT ?1,id,?3,?3,version,0,?4 FROM users WHERE id=?2", params![crypto::digest(&token),auth.user.id,now(),auth.purpose.name()])?;
            tx.execute("INSERT INTO audit(at,actor,subject,action) VALUES(?1,?2,?2,'disable_totp')", params![now(),auth.user.id])?;
            tx.commit()?; Ok(AccountResult::Done(token))
        }).await
    }
    pub async fn reset_totp(&self, subject: String) -> Result<()> {
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if tx.execute("UPDATE users SET totp_secret=NULL,totp_last_step=-1,totp_pending=NULL,totp_pending_until=NULL,totp_pending_session=NULL,version=version+1 WHERE id=?1", [&subject])? != 1 { bail!("账户不存在"); }
            tx.execute("DELETE FROM sessions WHERE user_id=?1", [&subject])?;
            tx.execute("INSERT INTO audit(at,actor,subject,action) VALUES(?1,'cli',?2,'reset_totp')", params![now(),subject])?;
            tx.commit()?; Ok(())
        }).await
    }
    pub async fn create_user(
        &self,
        name: String,
        password: String,
        role: Role,
        actor: String,
    ) -> Result<User> {
        self.create_account(name, password, role, actor, None).await
    }
    pub(crate) async fn registration_enabled(&self, fallback: bool) -> Result<bool> {
        self.run(move |db| read_registration(db, fallback)).await
    }
    pub(crate) async fn admin_login_protection(&self) -> Result<AdminLoginProtection> {
        let fallback = self.threshold;
        self.run(move |db| read_admin_login_protection(db, fallback))
            .await
    }
    pub(crate) async fn register_user(
        &self,
        name: String,
        password: String,
        fallback: bool,
    ) -> Result<User> {
        // Reject closed registration before hashing, then recheck in the insert transaction.
        if !self.registration_enabled(fallback).await? {
            bail!(RegistrationClosed);
        }
        self.create_account(
            name,
            password,
            Role::User,
            "registration".into(),
            Some(fallback),
        )
        .await
    }
    async fn create_account(
        &self,
        name: String,
        password: String,
        role: Role,
        actor: String,
        registration: Option<bool>,
    ) -> Result<User> {
        let normalized = username(&name)?;
        let name = name.trim().to_owned();
        let hash = self.hash(password).await?;
        let id = Uuid::new_v4().to_string();
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // A registration hashing while the administrator closes access must not slip through.
            if let Some(fallback) = registration {
                if !read_registration(&tx, fallback)? {
                    bail!(RegistrationClosed);
                }
            }
            let role_name = if matches!(role,Role::Admin) { "admin" } else { "user" };
            if tx.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE normalized=?1)", [&normalized], |row| row.get::<_,bool>(0))? {
                bail!(AccountState("用户名已存在，请登录或使用其他名称"));
            }
            tx.execute("INSERT INTO users(id,username,normalized,password_hash,role) VALUES(?1,?2,?3,?4,?5)", params![id,name,normalized,hash,role_name]).context("用户名已存在或账户创建失败")?;
            tx.execute("INSERT INTO audit(at,actor,subject,action) VALUES(?1,?2,?3,'create')", params![now(),actor,id])?;
            tx.commit()?; Ok(User { id, username: name, role, locked:false, banned:false, failures:0 })
        }).await
    }
    #[cfg(test)]
    pub async fn login(&self, name: String, password: String) -> Result<Login> {
        self.login_code(name, password, String::new()).await
    }
    pub async fn login_code(&self, name: String, password: String, code: String) -> Result<Login> {
        self.login_for(name, password, code, Purpose::Client).await
    }
    pub(crate) async fn admin_login(
        &self,
        name: String,
        password: String,
        code: String,
    ) -> Result<Login> {
        self.login_for(name, password, code, Purpose::Admin).await
    }
    async fn login_for(
        &self,
        name: String,
        password: String,
        code: String,
        purpose: Purpose,
    ) -> Result<Login> {
        if password.len() > 256 {
            return Ok(Login::Invalid { locked_user: None });
        }
        let normalized = username(&name).unwrap_or_default();
        let snapshot = self
            .run(move |db| {
                let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let id: Option<String> = tx.query_row("SELECT id FROM users WHERE normalized=?1 AND (?2='client' OR role='admin')", params![normalized,purpose.name()], |r|r.get(0)).optional()?;
                if let Some(id) = id { expire_admin_lock(&tx, &id)?; }
                let snapshot = tx
                    .query_row(
                        "SELECT id,password_hash,(locked OR banned),version FROM users WHERE normalized=?1 AND (?2='client' OR role='admin')",
                        params![normalized,purpose.name()],
                        |r| {
                            Ok((
                                r.get::<_, String>(0)?,
                                r.get::<_, String>(1)?,
                                r.get::<_, bool>(2)?,
                                r.get::<_, i64>(3)?,
                            ))
                        },
                    )
                    .optional()?;
                tx.commit()?;
                Ok(snapshot)
            })
            .await?;
        let hash = snapshot
            .as_ref()
            .filter(|s| !s.2)
            .map(|s| s.1.clone())
            .unwrap_or_else(|| self.dummy.as_ref().clone());
        let permit = self
            .hashes
            .clone()
            .try_acquire_owned()
            .map_err(|_| anyhow::anyhow!(Busy))?;
        let valid = tokio::task::spawn_blocking(move || {
            let _permit = permit;
            crypto::verify_password(&password, &hash)
        })
        .await??;
        let Some((id, expected_hash, _, expected_version)) = snapshot else {
            return Ok(Login::Invalid { locked_user: None });
        };
        let threshold = self.threshold;
        let secrets = self.secrets.clone();
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            let (current_hash, locked, version): (String,bool,i64) = tx.query_row("SELECT password_hash,(locked OR banned),version FROM users WHERE id=?1", [&id], |r| Ok((r.get(0)?,r.get(1)?,r.get(2)?)))?;
            if locked || current_hash != expected_hash || version != expected_version { return Ok(Login::Invalid { locked_user:None }); }
            let (blob, last_step): (Option<Vec<u8>>, i64) = tx.query_row("SELECT totp_secret,totp_last_step FROM users WHERE id=?1", [&id], |r| Ok((r.get(0)?,r.get(1)?)))?;
            if valid && blob.is_some() && code.is_empty() { return Ok(Login::TotpRequired); }
            let step = if valid { match blob.as_ref() {
                Some(blob) => crate::totp::verify(&secrets.open("totp", &id, &id, blob)?, &code, now(), last_step)?,
                None => Some(-1),
            }} else { None };
            let valid = valid && step.is_some();
            if !valid {
                let locked = failed_attempt(&tx, &id, threshold, purpose)?;
                tx.commit()?; return Ok(Login::Invalid { locked_user:locked.then_some(id) });
            }
            tx.execute("UPDATE users SET failures=0 WHERE id=?1", [&id])?;
            if blob.is_some() { tx.execute("UPDATE users SET totp_last_step=?2 WHERE id=?1", params![id,step])?; }
            let token = crypto::random_token();
            tx.execute("DELETE FROM sessions WHERE created<?1 OR last_seen<?2 OR (purpose='admin' AND created<?3)", params![now()-30*86400,now()-7*86400,now()-900])?;
            // Prevent unbounded session accumulation while allowing multiple devices.
            tx.execute("DELETE FROM sessions WHERE user_id=?1 AND purpose=?2 AND token_hash NOT IN (SELECT token_hash FROM sessions WHERE user_id=?1 AND purpose=?2 ORDER BY created DESC LIMIT 7)", params![id,purpose.name()])?;
            tx.execute("INSERT INTO sessions(token_hash,user_id,created,last_seen,version,mfa,purpose) VALUES(?1,?2,?3,?3,?4,?5,?6)", params![crypto::digest(&token),id,now(),version,blob.is_some(),purpose.name()])?;
            if purpose==Purpose::Admin {tx.execute("INSERT INTO audit(at,actor,subject,action) VALUES(?1,?2,?2,'id_admin_login')",params![now(),id])?;}
            tx.commit()?; Ok(Login::Success { token })
        }).await
    }
    pub async fn authenticate(&self, token: &str) -> Result<Option<Auth>> {
        self.authenticate_for(token, Purpose::Client).await
    }
    pub(crate) async fn authenticate_admin(&self, token: &str) -> Result<Option<Auth>> {
        self.authenticate_for(token, Purpose::Admin).await
    }
    async fn authenticate_for(&self, token: &str, purpose: Purpose) -> Result<Option<Auth>> {
        if token.len() != 43 {
            return Ok(None);
        }
        let csrf = self.secrets.csrf(token);
        let hash = crypto::digest(token);
        let query_hash = hash.clone();
        let (age, idle) = purpose.lifetimes();
        self.run(move |db| {
            let user = db.query_row("SELECT u.id,u.username,u.role,u.locked,u.failures,u.banned,u.totp_secret IS NOT NULL FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?1 AND u.locked=0 AND u.banned=0 AND s.version=u.version AND s.created>=?2 AND s.last_seen>=?3 AND (u.totp_secret IS NULL OR s.mfa=1) AND s.purpose=?4 AND (?4='client' OR u.role='admin')", params![query_hash,now()-age,now()-idle,purpose.name()], |r| Ok((user_row(r)?,r.get::<_,bool>(6)?))).optional()?;
            if let Some((user,totp_enabled)) = user {
                db.execute("UPDATE sessions SET last_seen=?2 WHERE token_hash=?1", params![hash,now()])?;
                let totp_required = false;
                Ok(Some(Auth { purpose,user,session_hash:hash,csrf,totp_enabled,totp_required }))
            } else { Ok(None) }
        }).await
    }
    pub async fn session_valid(&self, hash: Vec<u8>) -> Result<bool> {
        self.run(move |db| Ok(db.query_row("SELECT EXISTS(SELECT 1 FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=?1 AND u.locked=0 AND u.banned=0 AND s.version=u.version AND s.created>=?2 AND s.last_seen>=?3 AND (u.totp_secret IS NULL OR s.mfa=1) AND s.purpose='client')", params![hash,now()-30*86400,now()-7*86400], |r| r.get(0))?)).await
    }
    pub async fn logout(&self, hash: Vec<u8>) -> Result<()> {
        self.run(move |db| {
            db.execute("DELETE FROM sessions WHERE token_hash=?1", [hash])?;
            Ok(())
        })
        .await
    }
    pub async fn background(&self, page: crate::backgrounds::Page) -> Result<Option<Vec<u8>>> {
        self.run(move |db| {
            Ok(db
                .query_row(
                    "SELECT value FROM metadata WHERE name=?1",
                    [page.key()],
                    |r| r.get(0),
                )
                .optional()?)
        })
        .await
    }
    pub async fn users(&self) -> Result<Vec<User>> {
        self.run(|db| {
            let mut query = db.prepare(
                "SELECT id,username,role,locked,failures,banned FROM users ORDER BY normalized",
            )?;
            let users = query
                .query_map([], user_row)?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(users)
        })
        .await
    }
    pub async fn unlock(&self, actor: String, subject: String) -> Result<()> {
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if tx.execute(
                "UPDATE users SET failures=0,locked=0,version=version+1 WHERE id=?1",
                [&subject],
            )? != 1
            {
                bail!("账户不存在");
            }
            tx.execute(
                "DELETE FROM metadata WHERE name=?1",
                [format!("login-lock-until:{subject}")],
            )?;
            tx.execute("DELETE FROM sessions WHERE user_id=?1", [&subject])?;
            tx.execute(
                "INSERT INTO audit(at,actor,subject,action) VALUES(?1,?2,?3,'unlock')",
                params![now(), actor, subject],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub async fn reset_password(
        &self,
        actor: String,
        subject: String,
        password: String,
    ) -> Result<()> {
        let hash = self.hash(password).await?;
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            if tx.execute(
                "UPDATE users SET password_hash=?2,version=version+1 WHERE id=?1",
                params![subject, hash],
            )? != 1
            {
                bail!("账户不存在");
            }
            tx.execute("DELETE FROM sessions WHERE user_id=?1", [&subject])?;
            tx.execute(
                "INSERT INTO audit(at,actor,subject,action) VALUES(?1,?2,?3,'reset_password')",
                params![now(), actor, subject],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
    // CLI snapshots the existing database without migrating or generating secrets.
    pub fn backup_existing(source: &Path, destination: &Path) -> Result<()> {
        let db = Connection::open_with_flags(source, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
        db.busy_timeout(Duration::from_secs(5))?;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(destination)
            .context("备份目标已存在或不可创建")?;
        let mut target = Connection::open(destination)?;
        let backup = rusqlite::backup::Backup::new(&db, &mut target)?;
        backup.run_to_completion(32, Duration::from_millis(10), None)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::legacy_fixture::*;
    use super::*;
    #[tokio::test]
    async fn cancelled_sql_owner_keeps_shutdown_busy_until_the_transaction_finishes() {
        let store = store();
        let (entered, ready) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::channel();
        let (committed, finished) = tokio::sync::oneshot::channel();
        let worker = store.clone();
        let caller = tokio::spawn(async move {
            worker
                .run(move |db| {
                    let tx = db.transaction()?;
                    entered.send(()).unwrap();
                    blocked.recv_timeout(Duration::from_secs(5))?;
                    tx.execute("INSERT INTO metadata VALUES('cancelled-job',X'01')", [])?;
                    tx.commit()?;
                    committed.send(()).unwrap();
                    Ok(())
                })
                .await
        });
        ready.await.unwrap();
        assert!(!store.idle());
        caller.abort();
        assert!(caller.await.unwrap_err().is_cancelled());
        assert!(!store.idle());
        release.send(()).unwrap();
        finished.await.unwrap();
        tokio::time::timeout(Duration::from_secs(1), async {
            while !store.idle() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert_eq!(
            store
                .run(|db| Ok(db.query_row(
                    "SELECT value FROM metadata WHERE name='cancelled-job'",
                    [],
                    |r| r.get::<_, Vec<u8>>(0)
                )?))
                .await
                .unwrap(),
            vec![1]
        );
    }
    #[tokio::test]
    async fn cli_backup_preserves_old_schema_and_restore_keeps_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("old.sqlite");
        let snapshot = dir.path().join("snapshot.sqlite");
        let store = Store::open(&path, Secrets::testing(), 5).unwrap();
        let user = signed_in(&store, "ordinary", Role::User).await;
        let uid = store.identity(user.user.id.clone()).await.unwrap();
        store.run(|db|{db.execute_batch("DELETE FROM metadata WHERE name='feature-limits'; DROP TABLE bans; ALTER TABLE users DROP COLUMN banned; ALTER TABLE sessions DROP COLUMN purpose; DROP TRIGGER social_chat_peers_remove; DROP TABLE social_chat_keys; DROP TABLE social_chat_peers; PRAGMA user_version=4;")?;Ok(())}).await.unwrap();
        drop(store);
        Store::backup_existing(&path, &snapshot).unwrap();
        for file in [&path, &snapshot] {
            let db = Connection::open(file).unwrap();
            let version: u32 = db
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(version, 4);
        }
        assert!(Store::backup_existing(&path, &snapshot).is_err());
        let restored = Store::open(&snapshot, Secrets::testing(), 5).unwrap();
        assert_eq!(restored.identity(user.user.id.clone()).await.unwrap(), uid);
        assert!(restored.session_valid(user.session_hash).await.unwrap());
    }
    async fn signed_in(store: &Store, name: &str, role: Role) -> Auth {
        store
            .create_user(
                name.into(),
                "strong-password-123".into(),
                role,
                "test".into(),
            )
            .await
            .unwrap();
        let Login::Success { token } = store
            .login(name.into(), "strong-password-123".into())
            .await
            .unwrap()
        else {
            panic!()
        };
        store.authenticate(&token).await.unwrap().unwrap()
    }
    #[tokio::test]
    async fn backgrounds_persist_without_changing_accounts_bookmarks_or_identity() {
        use crate::backgrounds::Page;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("backgrounds.sqlite3");
        let store = Store::open(&path, Secrets::testing(), 5).unwrap();
        let user = signed_in(&store, "ordinary", Role::User).await;
        let bookmark = store
            .save_bookmark(
                user.user.id.clone(),
                None,
                BookmarkInput {
                    name: "server".into(),
                    host: "example.com".into(),
                    port: 9987,
                    nickname: "nickname".into(),
                    password: Some("server-password".into()),
                },
            )
            .await
            .unwrap();
        let before =
            serde_json::to_value(store.bookmarks(user.user.id.clone()).await.unwrap()).unwrap();
        let uid = store.identity(user.user.id.clone()).await.unwrap();
        // The retired editor is gone; seed historical bytes directly to test reads after upgrade.
        store
            .run(|db| {
                db.execute(
                    "INSERT INTO metadata(name,value) VALUES('background-login',?1)",
                    [vec![1u8, 2, 3]],
                )?;
                db.execute(
                    "INSERT INTO metadata(name,value) VALUES('background-home',?1)",
                    [vec![4u8, 5, 6]],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        drop(store);
        let store = Store::open(&path, Secrets::testing(), 5).unwrap();
        assert_eq!(
            store.background(Page::Login).await.unwrap(),
            Some(vec![1, 2, 3])
        );
        assert_eq!(
            store.background(Page::Home).await.unwrap(),
            Some(vec![4, 5, 6])
        );
        assert_eq!(store.identity(user.user.id.clone()).await.unwrap(), uid);
        assert_eq!(
            serde_json::to_value(store.bookmarks(user.user.id.clone()).await.unwrap()).unwrap(),
            before
        );
        assert_eq!(
            store
                .connection_bookmark(user.user.id.clone(), bookmark.id)
                .await
                .unwrap()
                .password
                .as_deref(),
            Some("server-password")
        );
        assert!(store.session_valid(user.session_hash).await.unwrap());
    }
    #[tokio::test]
    async fn v3_migration_preserves_accounts_sessions_bookmarks_identity_and_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("migration.sqlite");
        let store = Store::open(&path, Secrets::testing(), 5).unwrap();
        let admin = signed_in(&store, "administrator", Role::Admin).await;
        let user = signed_in(&store, "ordinary", Role::User).await;
        let identity = store.identity(user.user.id.clone()).await.unwrap();
        let saved = store
            .save_bookmark(
                user.user.id.clone(),
                None,
                BookmarkInput {
                    name: "Saved".into(),
                    host: "example.com".into(),
                    port: 9987,
                    nickname: "Nickname".into(),
                    password: Some("server-password".into()),
                },
            )
            .await
            .unwrap();
        store.run(move |db| {
            db.execute("INSERT INTO metadata(name,value) VALUES('preserve-config',x'1234')", [])?;
            db.execute_batch("DELETE FROM metadata WHERE name='feature-limits'; DROP TABLE bans; ALTER TABLE users DROP COLUMN banned; ALTER TABLE users DROP COLUMN permissions; ALTER TABLE users DROP COLUMN permission_revision; ALTER TABLE users DROP COLUMN permissions_migrated;
                ALTER TABLE audit DROP COLUMN reason; ALTER TABLE audit DROP COLUMN details; ALTER TABLE sessions DROP COLUMN purpose; DROP TRIGGER social_chat_peers_remove; DROP TABLE social_chat_keys; DROP TABLE social_chat_peers; PRAGMA user_version=3;")?;
            Ok(())
        }).await.unwrap();
        let before = store.bookmarks(user.user.id.clone()).await.unwrap();
        drop(store);
        let migrated = Store::open(&path, Secrets::testing(), 5).unwrap();
        assert_eq!(
            migrated
                .connection_bookmark(user.user.id.clone(), saved.id)
                .await
                .unwrap()
                .password
                .as_deref(),
            Some("server-password")
        );
        assert!(migrated
            .session_valid(user.session_hash.clone())
            .await
            .unwrap());
        assert!(migrated
            .session_valid(admin.session_hash.clone())
            .await
            .unwrap());
        let db = Connection::open(&path).unwrap();
        let (policy, policy_migrated): (String, bool) = db
            .query_row(
                "SELECT permissions,permissions_migrated FROM users WHERE id=?1",
                [&user.user.id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .unwrap();
        assert!(policy_migrated);
        assert_eq!(policy, LEGACY_PERMISSIONS);
        let limits: Vec<u8> = db
            .query_row(
                "SELECT value FROM metadata WHERE name='feature-limits'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(limits, LEGACY_FEATURE_LIMITS);
        assert_eq!(
            migrated.identity(user.user.id.clone()).await.unwrap(),
            identity
        );
        assert_eq!(
            serde_json::to_value(migrated.bookmarks(user.user.id.clone()).await.unwrap()).unwrap(),
            serde_json::to_value(before).unwrap()
        );
        migrated
            .run(|db| {
                let value: Vec<u8> = db.query_row(
                    "SELECT value FROM metadata WHERE name='preserve-config'",
                    [],
                    |r| r.get(0),
                )?;
                assert_eq!(value, [0x12, 0x34]);
                Ok(())
            })
            .await
            .unwrap();
        drop(migrated);
        let reopened = Store::open(&path, Secrets::testing(), 5).unwrap();
        assert_eq!(reopened.identity(user.user.id).await.unwrap(), identity);
    }
    #[tokio::test]
    async fn all_roles_can_choose_totp_and_disable_only_with_password_and_fresh_code() {
        for role in [Role::User, Role::Admin] {
            let store = store();
            store
                .create_user(
                    "alice".into(),
                    "strong-password-123".into(),
                    role,
                    "test".into(),
                )
                .await
                .unwrap();
            let Login::Success { token } = store
                .login("alice".into(), "strong-password-123".into())
                .await
                .unwrap()
            else {
                panic!()
            };
            let auth = store.authenticate(&token).await.unwrap().unwrap();
            assert!(!auth.totp_required && !auth.totp_enabled);
            assert!(store
                .session_valid(auth.session_hash.clone())
                .await
                .unwrap());
            let AccountResult::Done(setup) = store
                .start_totp(auth.clone(), "strong-password-123".into())
                .await
                .unwrap()
            else {
                panic!()
            };
            let secret = data_encoding::BASE32_NOPAD
                .decode(setup.secret.as_bytes())
                .unwrap();
            let first_code = crate::totp::code(&secret, now());
            let AccountResult::Done(verified) =
                store.confirm_totp(auth, first_code.clone()).await.unwrap()
            else {
                panic!()
            };
            assert!(matches!(
                store
                    .login("alice".into(), "strong-password-123".into())
                    .await
                    .unwrap(),
                Login::TotpRequired
            ));
            let auth = store.authenticate(&verified).await.unwrap().unwrap();
            assert!(auth.totp_enabled);
            let fresh_code = crate::totp::code(&secret, now() + 30);
            for (password, code) in [
                ("wrong-password", fresh_code.clone()),
                ("strong-password-123", first_code),
            ] {
                assert!(matches!(
                    store
                        .disable_totp(
                            auth.clone(),
                            tsw_protocol::TotpDisableInput {
                                password: password.into(),
                                code
                            }
                        )
                        .await
                        .unwrap(),
                    AccountResult::Denied { locked: false }
                ));
            }
            let AccountResult::Done(disabled) = store
                .disable_totp(
                    auth,
                    tsw_protocol::TotpDisableInput {
                        password: "strong-password-123".into(),
                        code: fresh_code,
                    },
                )
                .await
                .unwrap()
            else {
                panic!()
            };
            assert!(store.authenticate(&verified).await.unwrap().is_none());
            assert!(
                !store
                    .authenticate(&disabled)
                    .await
                    .unwrap()
                    .unwrap()
                    .totp_enabled
            );
            assert!(matches!(
                store
                    .login("alice".into(), "strong-password-123".into())
                    .await
                    .unwrap(),
                Login::Success { .. }
            ));
        }
    }
    #[tokio::test]
    async fn backend_reauthentication_requires_fresh_totp_and_shares_persistent_lock() {
        let store = store();
        let (user, auth, secret, token) = admin_setup(&store).await;
        let input = |code: String| tsw_protocol::Credentials {
            username: "admin".into(),
            password: "strong-password-123".into(),
            code,
        };
        assert!(matches!(
            store
                .reauthenticate(auth.clone(), input(String::new()))
                .await
                .unwrap(),
            AccountResult::Done(Reauthentication::TotpRequired)
        ));
        let code = crate::totp::code(&secret, now() + 30);
        assert!(matches!(
            store
                .reauthenticate(auth.clone(), input(code.clone()))
                .await
                .unwrap(),
            AccountResult::Done(Reauthentication::Verified)
        ));
        assert!(store.authenticate(&token).await.unwrap().is_some());
        assert!(matches!(
            store
                .reauthenticate(auth.clone(), input(code))
                .await
                .unwrap(),
            AccountResult::Denied { locked: false }
        ));
        for _ in 0..4 {
            let _ = store
                .reauthenticate(auth.clone(), input("xxxxxx".into()))
                .await
                .unwrap();
        }
        assert!(
            store
                .users()
                .await
                .unwrap()
                .into_iter()
                .find(|u| u.id == user.id)
                .unwrap()
                .locked
        );
        assert!(store.authenticate(&token).await.unwrap().is_none());
    }
    async fn admin_setup(store: &Store) -> (User, Auth, Vec<u8>, String) {
        let user = store
            .create_user(
                "admin".into(),
                "strong-password-123".into(),
                Role::Admin,
                "test".into(),
            )
            .await
            .unwrap();
        let Login::Success { token } = store
            .login("admin".into(), "strong-password-123".into())
            .await
            .unwrap()
        else {
            panic!()
        };
        let auth = store.authenticate(&token).await.unwrap().unwrap();
        assert!(!auth.totp_required);
        assert!(store
            .session_valid(auth.session_hash.clone())
            .await
            .unwrap());
        let AccountResult::Done(setup) = store
            .start_totp(auth.clone(), "strong-password-123".into())
            .await
            .unwrap()
        else {
            panic!()
        };
        let secret = data_encoding::BASE32_NOPAD
            .decode(setup.secret.as_bytes())
            .unwrap();
        let AccountResult::Done(verified) = store
            .confirm_totp(auth, crate::totp::code(&secret, now()))
            .await
            .unwrap()
        else {
            panic!()
        };
        assert!(store.authenticate(&token).await.unwrap().is_none());
        let auth = store.authenticate(&verified).await.unwrap().unwrap();
        assert!(auth.totp_enabled && !auth.totp_required);
        assert!(store
            .session_valid(auth.session_hash.clone())
            .await
            .unwrap());
        (user, auth, secret, verified)
    }
    #[tokio::test]
    async fn totp_login_replay_concurrency_and_persistent_lock() {
        let store = store();
        let (user, _, secret, verified) = admin_setup(&store).await;
        assert!(matches!(
            store
                .login("admin".into(), "strong-password-123".into())
                .await
                .unwrap(),
            Login::TotpRequired
        ));
        let code = crate::totp::code(&secret, now() + 30);
        let (a, b) = tokio::join!(
            store.login_code("admin".into(), "strong-password-123".into(), code.clone()),
            store.login_code("admin".into(), "strong-password-123".into(), code)
        );
        let successes = [a.unwrap(), b.unwrap()]
            .into_iter()
            .filter(|v| matches!(v, Login::Success { .. }))
            .count();
        assert_eq!(successes, 1);
        for _ in 0..5 {
            let _ = store
                .login_code(
                    "admin".into(),
                    "strong-password-123".into(),
                    "xxxxxx".into(),
                )
                .await
                .unwrap();
        }
        assert!(
            store
                .users()
                .await
                .unwrap()
                .into_iter()
                .find(|u| u.id == user.id)
                .unwrap()
                .locked
        );
        assert!(store.authenticate(&verified).await.unwrap().is_none());
        store
            .reset_password("cli".into(), user.id.clone(), "replacement-password".into())
            .await
            .unwrap();
        store.reset_totp(user.id.clone()).await.unwrap();
        assert!(matches!(
            store
                .login("admin".into(), "replacement-password".into())
                .await
                .unwrap(),
            Login::Invalid { .. }
        ));
        store.unlock("cli".into(), user.id).await.unwrap();
        let Login::Success { token } = store
            .login("admin".into(), "replacement-password".into())
            .await
            .unwrap()
        else {
            panic!()
        };
        assert!(
            !store
                .authenticate(&token)
                .await
                .unwrap()
                .unwrap()
                .totp_required
        );
    }
    #[tokio::test]
    async fn enrollment_requires_password_session_and_unexpired_pending_secret() {
        let store = store();
        let user = store
            .create_user(
                "admin".into(),
                "strong-password-123".into(),
                Role::Admin,
                "test".into(),
            )
            .await
            .unwrap();
        let Login::Success { token } = store
            .login("admin".into(), "strong-password-123".into())
            .await
            .unwrap()
        else {
            panic!()
        };
        let auth = store.authenticate(&token).await.unwrap().unwrap();
        assert!(matches!(
            store
                .start_totp(auth.clone(), "wrong".into())
                .await
                .unwrap(),
            AccountResult::Denied { locked: false }
        ));
        let AccountResult::Done(setup) = store
            .start_totp(auth.clone(), "strong-password-123".into())
            .await
            .unwrap()
        else {
            panic!()
        };
        assert_eq!(store.users().await.unwrap()[0].failures, 1);
        let raw = data_encoding::BASE32_NOPAD
            .decode(setup.secret.as_bytes())
            .unwrap();
        let id = user.id.clone();
        let encrypted: Vec<u8> = store
            .run(move |db| {
                Ok(
                    db.query_row("SELECT totp_pending FROM users WHERE id=?1", [id], |r| {
                        r.get(0)
                    })?,
                )
            })
            .await
            .unwrap();
        assert_ne!(encrypted, raw);
        let Login::Success { token: other } = store
            .login("admin".into(), "strong-password-123".into())
            .await
            .unwrap()
        else {
            panic!()
        };
        let other = store.authenticate(&other).await.unwrap().unwrap();
        assert!(store
            .confirm_totp(other, crate::totp::code(&raw, now()))
            .await
            .is_err());
        store
            .run(|db| {
                db.execute("UPDATE users SET totp_pending_until=0", [])?;
                Ok(())
            })
            .await
            .unwrap();
        assert!(store
            .confirm_totp(auth, crate::totp::code(&raw, now()))
            .await
            .is_err());
    }
    #[tokio::test]
    async fn password_changes_reauthenticate_require_totp_and_revoke_all_sessions() {
        let store = store();
        let (user, auth, secret, token) = admin_setup(&store).await;
        let input = tsw_protocol::ChangePasswordInput {
            current_password: "strong-password-123".into(),
            new_password: "replacement-password".into(),
            code: String::new(),
        };
        assert!(matches!(
            store
                .change_password(auth.clone(), input.clone())
                .await
                .unwrap(),
            AccountResult::Denied { locked: false }
        ));
        let mut input = input;
        input.code = crate::totp::code(&secret, now() + 30);
        assert!(matches!(
            store.change_password(auth, input).await.unwrap(),
            AccountResult::Done(())
        ));
        assert!(store.authenticate(&token).await.unwrap().is_none());
        store
            .reset_password("cli".into(), user.id, "replacement-again".into())
            .await
            .unwrap();
        assert!(matches!(
            store
                .login("admin".into(), "replacement-again".into())
                .await
                .unwrap(),
            Login::TotpRequired
        ));
        let ordinary = account(&store, "alice").await;
        let Login::Success { token } = store
            .login("alice".into(), "strong-password-123".into())
            .await
            .unwrap()
        else {
            panic!()
        };
        let auth = store.authenticate(&token).await.unwrap().unwrap();
        assert!(matches!(
            store
                .change_password(
                    auth,
                    tsw_protocol::ChangePasswordInput {
                        current_password: "strong-password-123".into(),
                        new_password: "alice-new-password".into(),
                        code: String::new()
                    }
                )
                .await
                .unwrap(),
            AccountResult::Done(())
        ));
        assert!(store.authenticate(&token).await.unwrap().is_none());
        assert!(matches!(
            store
                .login(ordinary.username, "alice-new-password".into())
                .await
                .unwrap(),
            Login::Success { .. }
        ));
    }
    #[tokio::test]
    async fn v2_database_migrates_without_changing_accounts_bookmarks_or_identity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let first = Store::open(&path, Secrets::testing(), 5).unwrap();
        let user = account(&first, "alice").await;
        let uid = first.identity(user.id.clone()).await.unwrap();
        let bookmark = first
            .save_bookmark(
                user.id.clone(),
                None,
                BookmarkInput {
                    name: "TS".into(),
                    host: "example.com".into(),
                    port: 9987,
                    nickname: "Alice".into(),
                    password: Some("server-secret".into()),
                },
            )
            .await
            .unwrap();
        first.run(|db|{db.execute_batch("DELETE FROM metadata WHERE name='feature-limits'; DROP TABLE bans; ALTER TABLE users DROP COLUMN banned; ALTER TABLE users DROP COLUMN permissions; ALTER TABLE users DROP COLUMN permission_revision; ALTER TABLE users DROP COLUMN permissions_migrated; ALTER TABLE audit DROP COLUMN reason; ALTER TABLE audit DROP COLUMN details; ALTER TABLE sessions DROP COLUMN mfa; ALTER TABLE users DROP COLUMN totp_secret; ALTER TABLE users DROP COLUMN totp_pending; ALTER TABLE users DROP COLUMN totp_pending_until; ALTER TABLE users DROP COLUMN totp_pending_session; ALTER TABLE users DROP COLUMN totp_last_step; ALTER TABLE sessions DROP COLUMN purpose; DROP TRIGGER social_chat_peers_remove; DROP TABLE social_chat_keys; DROP TABLE social_chat_peers; PRAGMA user_version=2;")?;Ok(())}).await.unwrap();
        drop(first);
        let second = Store::open(&path, Secrets::testing(), 5).unwrap();
        assert!(matches!(
            second
                .login("alice".into(), "strong-password-123".into())
                .await
                .unwrap(),
            Login::Success { .. }
        ));
        assert_eq!(second.identity(user.id.clone()).await.unwrap(), uid);
        assert_eq!(
            second
                .connection_bookmark(user.id, bookmark.id)
                .await
                .unwrap()
                .password
                .as_deref(),
            Some("server-secret")
        );
    }
    fn store() -> Store {
        Store::open(Path::new(":memory:"), Secrets::testing(), 5).unwrap()
    }
    #[test]
    fn wrong_master_key_is_detected_before_identities_exist() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("db");
        let first = Store::open(&db, Secrets::testing(), 5).unwrap();
        drop(first);
        let path = dir.path().join("different-key");
        let different = Secrets::load(&path).unwrap();
        assert!(Store::open(&db, different, 5).is_err());
    }
    async fn account(store: &Store, name: &str) -> User {
        store
            .create_user(
                name.into(),
                "strong-password-123".into(),
                Role::User,
                "test".into(),
            )
            .await
            .unwrap()
    }
    #[tokio::test]
    async fn lock_requires_explicit_unlock_and_revokes_sessions() {
        let store = store();
        let user = account(&store, "alice").await;
        let Login::Success { token, .. } = store
            .login("ALICE".into(), "strong-password-123".into())
            .await
            .unwrap()
        else {
            panic!()
        };
        for _ in 0..5 {
            assert!(matches!(
                store.login("alice".into(), "wrong".into()).await.unwrap(),
                Login::Invalid { .. }
            ));
        }
        assert!(store.authenticate(&token).await.unwrap().is_none());
        store
            .reset_password(
                "admin".into(),
                user.id.clone(),
                "replacement-password".into(),
            )
            .await
            .unwrap();
        assert!(matches!(
            store
                .login("alice".into(), "replacement-password".into())
                .await
                .unwrap(),
            Login::Invalid { .. }
        ));
        store.unlock("admin".into(), user.id).await.unwrap();
        assert!(matches!(
            store
                .login("alice".into(), "replacement-password".into())
                .await
                .unwrap(),
            Login::Success { .. }
        ));
    }
    #[tokio::test]
    async fn identity_persists_through_reopen_and_password_reset() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db");
        let first = Store::open(&path, Secrets::testing(), 5).unwrap();
        let user = account(&first, "alice").await;
        let identity = first.identity(user.id.clone()).await.unwrap();
        let uid = identity;
        first
            .reset_password("admin".into(), user.id.clone(), "new-password-123".into())
            .await
            .unwrap();
        drop(first);
        let second = Store::open(&path, Secrets::testing(), 5).unwrap();
        assert_eq!(second.identity(user.id).await.unwrap(), uid);
    }
    #[tokio::test]
    async fn concurrent_failures_cannot_bypass_lock() {
        let store = store();
        account(&store, "alice").await;
        let jobs = (0..8)
            .map(|_| {
                let store = store.clone();
                tokio::spawn(async move { store.login("alice".into(), "wrong".into()).await })
            })
            .collect::<Vec<_>>();
        for job in jobs {
            let _ = job.await.unwrap();
        }
        // Hash concurrency can reject overload, so ensure five actual password failures occur.
        for _ in 0..5 {
            let _ = store.login("alice".into(), "wrong".into()).await.unwrap();
        }
        let user = store.users().await.unwrap().remove(0);
        assert!(user.locked);
        assert_eq!(user.failures, 5);
    }
}

#[cfg(test)]
mod legacy_fixture;
