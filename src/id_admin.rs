use crate::{
    app::{Api, ApiError, Shared},
    rate::client_ip,
    store::{check_session, now, username, AccountResult, Auth, Login, Purpose, Store},
};
use anyhow::{bail, Result};
use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, Path, Query, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
    Json, Router,
};
use rusqlite::{params, Transaction, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{future::Future, net::SocketAddr, sync::Arc};
use subtle::ConstantTimeEq;
use tokio::sync::Semaphore;
use tsw_protocol::{Role, User};
use unicode_normalization::UnicodeNormalization;

const OPERATIONS: usize = 4;
pub struct Budget(Arc<Semaphore>);
impl Default for Budget {
    fn default() -> Self {
        Self(Arc::new(Semaphore::new(OPERATIONS)))
    }
}
impl Budget {
    pub fn idle(&self) -> bool {
        self.0.available_permits() == OPERATIONS
    }
}
#[derive(Debug)]
struct Policy(&'static str);
impl std::fmt::Display for Policy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Policy {}
fn failure(error: anyhow::Error) -> ApiError {
    if error.is::<crate::store::Busy>() {
        return ApiError::from(error);
    }
    if error
        .downcast_ref::<crate::store::SessionExpired>()
        .is_some()
    {
        return ApiError(StatusCode::UNAUTHORIZED, "管理会话已失效，请重新登录");
    }
    if error
        .downcast_ref::<crate::crypto::InvalidPassword>()
        .is_some()
    {
        return ApiError(
            StatusCode::BAD_REQUEST,
            "新密码需为 8–20 个字符，不限制字符组合",
        );
    }
    if let Some(state) = error.downcast_ref::<crate::store::AccountState>() {
        return ApiError(StatusCode::BAD_REQUEST, state.0);
    }

    if let Some(policy) = error.downcast_ref::<Policy>() {
        return ApiError(StatusCode::BAD_REQUEST, policy.0);
    }
    tracing::error!(%error,"ID administration failed");
    ApiError(
        StatusCode::INTERNAL_SERVER_ERROR,
        "账号管理操作失败，请查看服务端日志",
    )
}
async fn authenticate(app: &Shared, headers: &HeaderMap) -> Api<Auth> {
    let token = crate::sessions::token(headers, &app.store, true)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "请登录 ID 管理入口"))?;
    app.store
        .authenticate_admin(token)
        .await
        .map_err(|error| {
            tracing::warn!(%error,"ID admin session check failed");
            ApiError(StatusCode::SERVICE_UNAVAILABLE, "账号服务暂时不可用")
        })?
        .ok_or(ApiError(
            StatusCode::UNAUTHORIZED,
            "管理会话已失效，请重新登录",
        ))
}
async fn info(app: &Shared, auth: &Auth) -> Api<Value> {
    let registration = app
        .store
        .registration_enabled(app.config.registration)
        .await
        .map_err(failure)?;
    let login_protection = app.store.admin_login_protection().await.map_err(failure)?;
    Ok(
        json!({"user":auth.user,"csrf":auth.csrf,"totp_enabled":auth.totp_enabled,"service":"Ycall ID","registration":registration,"login_protection":login_protection}),
    )
}
async fn security(State(app): State<Shared>, request: Request, next: Next) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|v| v.0.ip());
    if !app.limits.allow("http-global", 1500, 60)
        || peer.is_some_and(|peer| {
            !app.limits.allow(
                &format!(
                    "http-ip:{}",
                    client_ip(peer, request.headers(), &app.config.trusted_proxies)
                ),
                240,
                60,
            )
        })
    {
        return ApiError(StatusCode::TOO_MANY_REQUESTS, "请求过于频繁").into_response();
    }
    if !matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) {
        let origin = request
            .headers()
            .get("origin")
            .and_then(|v| v.to_str().ok());
        if !origin.is_some_and(|value| {
            app.config
                .admin
                .as_ref()
                .is_some_and(|config| config.origins.iter().any(|o| o == value))
        }) {
            return ApiError(StatusCode::FORBIDDEN, "管理请求来源不允许").into_response();
        }
        if request.uri().path() != "/admin/api/login" {
            let auth = match authenticate(&app, request.headers()).await {
                Ok(auth) => auth,
                Err(error) => return error.into_response(),
            };
            if !request
                .headers()
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|value| bool::from(value.as_bytes().ct_eq(auth.csrf.as_bytes())))
            {
                return ApiError(StatusCode::FORBIDDEN, "管理请求验证失败").into_response();
            }
        }
    }
    next.run(request).await
}
async fn security_headers(mut response: Response) -> Response {
    for (name,value) in [("cache-control","no-store"),("x-content-type-options","nosniff"),("referrer-policy","no-referrer"),("content-security-policy","default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")] {response.headers_mut().insert(name,HeaderValue::from_static(value));}
    response
}
pub(crate) async fn mutation<T: Send + 'static>(
    app: &Shared,
    operation: impl Future<Output = Api<T>> + Send + 'static,
) -> Api<T> {
    let permit = app
        .admin_budget
        .0
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "账号操作繁忙，请稍后重试"))?;
    tokio::spawn(async move {
        let _permit = permit;
        operation.await
    })
    .await
    .map_err(|error| failure(error.into()))?
}
async fn login(
    State(app): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(input): Json<tsw_protocol::Credentials>,
) -> Api<Response> {
    let ip = client_ip(peer.ip(), &headers, &app.config.trusted_proxies);
    let name = username(&input.username).unwrap_or_default();
    if !app.limits.allow(&format!("auth-ip:{ip}"), 30, 60)
        || !app.limits.allow(&format!("auth-name:{name}"), 10, 60)
        || !app.limits.allow("auth-global", 120, 60)
    {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "登录尝试过于频繁"));
    }
    match app
        .store
        .admin_login(input.username, input.password, input.code)
        .await
        .map_err(failure)?
    {
        Login::Success { token } => {
            let auth = app
                .store
                .authenticate_admin(&token)
                .await
                .map_err(failure)?
                .ok_or(ApiError(StatusCode::UNAUTHORIZED, "管理会话已失效"))?;
            let mut response = Json(info(&app, &auth).await?).into_response();
            response.headers_mut().insert(
                "set-cookie",
                crate::sessions::cookie(&app.store, &token, app.config.admin_secure_cookie(), true),
            );
            Ok(response)
        }
        Login::TotpRequired => Err(ApiError(StatusCode::CONFLICT, "请输入验证器中的新动态码")),
        Login::Invalid { .. } => Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "管理员账户、密码或动态码错误，或账户不可用",
        )),
    }
}
async fn session(State(app): State<Shared>, headers: HeaderMap) -> Api<Json<Value>> {
    Ok(Json(
        info(&app, &authenticate(&app, &headers).await?).await?,
    ))
}
async fn logout(State(app): State<Shared>, headers: HeaderMap) -> Api<Response> {
    let auth = authenticate(&app, &headers).await?;
    app.store.logout(auth.session_hash).await.map_err(failure)?;
    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        "set-cookie",
        crate::sessions::cookie(&app.store, "", app.config.admin_secure_cookie(), true),
    );
    Ok(response)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Registration {
    enabled: bool,
}
async fn registration(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<Registration>,
) -> Api<Json<Value>> {
    let auth = authenticate(&app, &headers).await?;
    let store = app.store.clone();
    mutation(&app, async move {
        store
            .admin_registration(auth, input.enabled)
            .await
            .map_err(failure)?;
        Ok(Json(json!({"registration": input.enabled})))
    })
    .await
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Search {
    #[serde(default)]
    q: String,
    #[serde(default)]
    after: String,
}
#[derive(Serialize)]
pub(crate) struct UserPage {
    pub users: Vec<User>,
    pub next: Option<String>,
}
async fn users(
    State(app): State<Shared>,
    headers: HeaderMap,
    Query(search): Query<Search>,
) -> Api<Json<UserPage>> {
    let auth = authenticate(&app, &headers).await?;
    Ok(Json(
        app.store
            .admin_users(auth, search.q, search.after)
            .await
            .map_err(failure)?,
    ))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NewUser {
    username: String,
    password: String,
}
async fn create(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<NewUser>,
) -> Api<Json<User>> {
    let auth = authenticate(&app, &headers).await?;
    let store = app.store.clone();
    mutation(&app, async move {
        Ok(Json(
            store
                .admin_create(auth, input.username, input.password)
                .await
                .map_err(failure)?,
        ))
    })
    .await
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UserEdit {
    username: String,
    password: Option<String>,
    enabled: bool,
}
async fn update(
    State(app): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<UserEdit>,
) -> Api<StatusCode> {
    let auth = authenticate(&app, &headers).await?;
    let store = app.store.clone();
    mutation(&app, async move {
        store.admin_update(auth, id, input).await.map_err(failure)?;
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}
async fn login_protection(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(policy): Json<crate::store::AdminLoginProtection>,
) -> Api<Json<crate::store::AdminLoginProtection>> {
    let auth = authenticate(&app, &headers).await?;
    let store = app.store.clone();
    mutation(&app, async move {
        store
            .admin_set_login_protection(auth, policy)
            .await
            .map_err(failure)?;
        Ok(Json(policy))
    })
    .await
}
fn account<T>(value: AccountResult<T>) -> Api<T> {
    match value {
        AccountResult::Done(value) => Ok(value),
        AccountResult::Denied { locked } => Err(ApiError(
            if locked {
                StatusCode::UNAUTHORIZED
            } else {
                StatusCode::FORBIDDEN
            },
            "密码或动态码错误；连续错误会锁定账户",
        )),
    }
}
#[derive(Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum AccountUpdate {
    Username { username: String },
    Password { password: String },
}
async fn account_update(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<AccountUpdate>,
) -> Api<Response> {
    // Settings use the dedicated management session; login MFA, Origin and CSRF still apply.
    let auth = authenticate(&app, &headers).await?;
    let store = app.store.clone();
    let cookie = crate::sessions::cookie(&app.store, "", app.config.admin_secure_cookie(), true);
    mutation(&app, async move {
        store
            .admin_account_update(auth, input)
            .await
            .map_err(failure)?;
        let mut response = StatusCode::NO_CONTENT.into_response();
        response.headers_mut().insert("set-cookie", cookie);
        Ok(response)
    })
    .await
}
async fn remove(
    State(app): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api<StatusCode> {
    let auth = authenticate(&app, &headers).await?;
    let shared = app.clone();
    mutation(&app, async move {
        shared.store.admin_delete(auth, id).await.map_err(failure)?;
        shared.social.changed.notify_waiters();
        Ok(StatusCode::NO_CONTENT)
    })
    .await
}
async fn totp_start(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<tsw_protocol::TotpStartInput>,
) -> Api<Json<tsw_protocol::TotpSetup>> {
    let auth = authenticate(&app, &headers).await?;
    let store = app.store.clone();
    mutation(&app, async move {
        Ok(Json(account(
            store
                .start_totp(auth, input.password)
                .await
                .map_err(failure)?,
        )?))
    })
    .await
}
async fn renewed(app: &Shared, token: String) -> Api<Response> {
    let auth = app
        .store
        .authenticate_admin(&token)
        .await
        .map_err(failure)?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "管理会话已失效"))?;
    let mut response = Json(info(app, &auth).await?).into_response();
    response.headers_mut().insert(
        "set-cookie",
        crate::sessions::cookie(&app.store, &token, app.config.admin_secure_cookie(), true),
    );
    Ok(response)
}
async fn totp_confirm(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<tsw_protocol::TotpConfirmInput>,
) -> Api<Response> {
    let auth = authenticate(&app, &headers).await?;
    let shared = app.clone();
    mutation(&app, async move {
        let token = account(
            shared
                .store
                .confirm_totp(auth, input.code)
                .await
                .map_err(failure)?,
        )?;
        renewed(&shared, token).await
    })
    .await
}
async fn totp_disable(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<tsw_protocol::TotpDisableInput>,
) -> Api<Response> {
    let auth = authenticate(&app, &headers).await?;
    let shared = app.clone();
    mutation(&app, async move {
        let token = account(
            shared
                .store
                .disable_totp(auth, input)
                .await
                .map_err(failure)?,
        )?;
        renewed(&shared, token).await
    })
    .await
}
fn require_admin(tx: &Transaction<'_>, auth: &Auth) -> Result<()> {
    if auth.purpose != Purpose::Admin {
        bail!(Policy("需要独立 ID 管理会话"));
    }
    check_session(tx, auth)?;
    if tx.query_row("SELECT role FROM users WHERE id=?1", [&auth.user.id], |r| {
        r.get::<_, String>(0)
    })? != "admin"
    {
        bail!(Policy("需要 ID 管理员权限"));
    }
    Ok(())
}
impl Store {
    async fn admin_set_login_protection(
        &self,
        auth: Auth,
        policy: crate::store::AdminLoginProtection,
    ) -> Result<()> {
        policy.validate()?;
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            require_admin(&tx, &auth)?;
            tx.execute("INSERT INTO metadata(name,value) VALUES('admin-login-protection',?1) ON CONFLICT(name) DO UPDATE SET value=excluded.value", [serde_json::to_vec(&policy)?])?;
            tx.execute("INSERT INTO audit(at,actor,subject,action) VALUES(?1,?2,'admin-login-protection','configure')", params![now(),auth.user.id])?;
            tx.commit()?;
            Ok(())
        }).await
    }
    async fn admin_account_update(&self, auth: Auth, input: AccountUpdate) -> Result<()> {
        self.check_admin(auth.clone()).await?;
        let (name, hash, operation) = match input {
            AccountUpdate::Username { username: value } => {
                let normalized = username(&value)
                    .map_err(|_| Policy("用户名需为 3–64 个字母、数字、点、下划线或连字符"))?;
                (
                    Some((value.trim().to_owned(), normalized)),
                    None,
                    "change_username",
                )
            }
            AccountUpdate::Password { password } => {
                (None, Some(self.hash(password).await?), "change_password")
            }
        };
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            require_admin(&tx, &auth)?;
            if let Some((name, normalized)) = name {
                if tx.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE normalized=?1 AND id<>?2)", params![normalized,auth.user.id], |r|r.get::<_,bool>(0))? { bail!(Policy("用户名已存在")); }
                // Account names may change; the ID that owns encrypted data must remain stable.
                tx.execute("UPDATE users SET username=?2,normalized=?3,version=version+1 WHERE id=?1", params![auth.user.id,name,normalized])?;
            } else {
                tx.execute("UPDATE users SET password_hash=?2,version=version+1,failures=0,totp_pending=NULL,totp_pending_until=NULL,totp_pending_session=NULL WHERE id=?1", params![auth.user.id,hash])?;
            }
            tx.execute("DELETE FROM sessions WHERE user_id=?1", [&auth.user.id])?;
            tx.execute("INSERT INTO audit(at,actor,subject,action) VALUES(?1,?2,?2,?3)", params![now(),auth.user.id,operation])?;
            tx.commit()?;
            Ok(())
        }).await
    }
    async fn admin_registration(&self, auth: Auth, enabled: bool) -> Result<()> {
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            require_admin(&tx, &auth)?;
            tx.execute(
                "INSERT INTO metadata(name,value) VALUES('registration-enabled',?1) ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                [serde_json::to_vec(&enabled)?],
            )?;
            tx.execute(
                "INSERT INTO audit(at,actor,subject,action) VALUES(?1,?2,'registration',?3)",
                params![now(), auth.user.id, if enabled { "enable_registration" } else { "disable_registration" }],
            )?;
            tx.commit()?;
            Ok(())
        }).await
    }
    pub(crate) async fn admin_users(
        &self,
        auth: Auth,
        q: String,
        after: String,
    ) -> Result<UserPage> {
        let q: String = q.trim().nfkc().flat_map(char::to_lowercase).collect();
        if q.chars().count() > 64 || after.chars().count() > 64 {
            bail!(Policy("搜索条件过长"));
        }
        self.run(move |db| {
            let tx = db.transaction()?;
            require_admin(&tx, &auth)?;
            // Management accounts never consume a row or pagination cursor in the client user list.
            let mut query = tx.prepare(
                "SELECT id,username,locked,failures,banned,normalized FROM users
                 WHERE role='user' AND instr(normalized,?1)>0 AND normalized>?2
                 ORDER BY normalized LIMIT 101",
            )?;
            let rows = query
                .query_map(params![q, after], |r| {
                    Ok((
                        User {
                            id: r.get(0)?,
                            username: r.get(1)?,
                            role: Role::User,
                            locked: r.get(2)?,
                            failures: r.get(3)?,
                            banned: r.get(4)?,
                        },
                        r.get::<_, String>(5)?,
                    ))
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            let next = (rows.len() > 100).then(|| rows[99].1.clone());
            Ok(UserPage {
                users: rows.into_iter().take(100).map(|r| r.0).collect(),
                next,
            })
        })
        .await
    }
    async fn check_admin(&self, auth: Auth) -> Result<()> {
        self.run(move |db| {
            let tx = db.transaction()?;
            require_admin(&tx, &auth)
        })
        .await
    }
    pub(crate) async fn admin_create(
        &self,
        auth: Auth,
        name: String,
        password: String,
    ) -> Result<User> {
        self.check_admin(auth.clone()).await?;
        let normalized = username(&name)
            .map_err(|_| Policy("用户名需为 3–64 个字母、数字、点、下划线或连字符"))?;
        let name = name.trim().to_owned();
        let hash = self.hash(password).await?;
        let id = uuid::Uuid::new_v4().to_string();
        self.run(move |db|{let tx=db.transaction_with_behavior(TransactionBehavior::Immediate)?;require_admin(&tx,&auth)?;
            if tx.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE normalized=?1)",[&normalized],|r|r.get::<_,bool>(0))? {bail!(Policy("用户名已存在"));}
            tx.execute("INSERT INTO users(id,username,normalized,password_hash,role) VALUES(?1,?2,?3,?4,'user')",params![id,name,normalized,hash])?;
            tx.execute("INSERT INTO audit(at,actor,subject,action) VALUES(?1,?2,?3,'create')",params![now(),auth.user.id,id])?;tx.commit()?;
            Ok(User{id,username:name,role:Role::User,locked:false,banned:false,failures:0})
        }).await
    }
    pub(crate) async fn admin_update(
        &self,
        auth: Auth,
        subject: String,
        input: UserEdit,
    ) -> Result<()> {
        self.check_admin(auth.clone()).await?;
        let normalized = username(&input.username)
            .map_err(|_| Policy("用户名需为 3–64 个字母、数字、点、下划线或连字符"))?;
        let hash = match input.password.filter(|v| !v.is_empty()) {
            Some(password) => Some(self.hash(password).await?),
            None => None,
        };
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            require_admin(&tx, &auth)?;
            let role: String = tx.query_row("SELECT role FROM users WHERE id=?1", [&subject], |r|r.get(0)).optional()?.ok_or(Policy("账户不存在"))?;
            if role != "user" { bail!(Policy("管理员账户请在管理员设置中修改")); }
            if tx.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE normalized=?1 AND id<>?2)", params![normalized,subject], |r|r.get::<_,bool>(0))? { bail!(Policy("用户名已存在")); }
            tx.execute("UPDATE users SET username=?2,normalized=?3,banned=?4,password_hash=COALESCE(?5,password_hash),failures=CASE WHEN ?5 IS NULL THEN failures ELSE 0 END,version=version+1 WHERE id=?1", params![subject,input.username.trim(),normalized,!input.enabled,hash])?;
            tx.execute("DELETE FROM sessions WHERE user_id=?1", [&subject])?;
            tx.execute("INSERT INTO audit(at,actor,subject,action) VALUES(?1,?2,?3,'edit')", params![now(),auth.user.id,subject])?;
            tx.commit()?;
            Ok(())
        }).await
    }
    async fn admin_delete(&self, auth: Auth, subject: String) -> Result<()> {
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            require_admin(&tx, &auth)?;
            let role: String = tx.query_row("SELECT role FROM users WHERE id=?1", [&subject], |r|r.get(0)).optional()?.ok_or(Policy("账户不存在"))?;
            if role != "user" { bail!(Policy("不能删除管理员账户")); }
            // Notify remaining contacts after the same commit that removes their relationship.
            let peers = {
                let mut query = tx.prepare("SELECT CASE WHEN a=?1 THEN b ELSE a END FROM social_links WHERE a=?1 OR b=?1")?;
                let peers = query.query_map([&subject], |r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
                peers
            };
            for peer in peers {
                tx.execute("INSERT INTO social_revisions(user_id,revision) VALUES(?1,1) ON CONFLICT(user_id) DO UPDATE SET revision=revision+1", [peer])?;
            }
            // Legacy ban references lack ON DELETE CASCADE; other owned rows use existing foreign keys.
            tx.execute("DELETE FROM bans WHERE subject=?1 OR actor=?1", [&subject])?;
            tx.execute("DELETE FROM metadata WHERE name=?1", [format!("login-lock-until:{subject}")])?;
            tx.execute("DELETE FROM users WHERE id=?1", [&subject])?;
            tx.execute("INSERT INTO audit(at,actor,subject,action) VALUES(?1,?2,?3,'delete_user')", params![now(),auth.user.id,subject])?;
            tx.commit()?;
            Ok(())
        }).await
    }
}
use rusqlite::OptionalExtension;
pub fn router(app: Shared) -> Router {
    if app.config.admin.is_none() {
        return Router::new();
    }
    Router::new()
        .route(
            "/admin/",
            get(|| async { Html(include_str!("../admin/index.html")) }),
        )
        .route(
            "/admin/app.js",
            get(|| async {
                (
                    [("content-type", "text/javascript; charset=utf-8")],
                    include_str!("../admin/app.js"),
                )
            }),
        )
        .route(
            "/admin/password-policy.mjs",
            get(|| async {
                (
                    [("content-type", "text/javascript; charset=utf-8")],
                    include_str!("../admin/password-policy.mjs"),
                )
            }),
        )
        .route(
            "/admin/style.css",
            get(|| async {
                (
                    [("content-type", "text/css; charset=utf-8")],
                    include_str!("../admin/style.css"),
                )
            }),
        )
        .route("/admin/api/login", post(login))
        .route("/admin/api/session", get(session))
        .route("/admin/api/logout", post(logout))
        .route("/admin/api/registration", post(registration))
        .route("/admin/api/login-protection", post(login_protection))
        .route("/admin/api/users", get(users).post(create))
        .route("/admin/api/users/{id}", post(update).delete(remove))
        .route("/admin/api/account", post(account_update))
        .route("/admin/api/account/totp/start", post(totp_start))
        .route("/admin/api/account/totp/confirm", post(totp_confirm))
        .route("/admin/api/account/totp/disable", post(totp_disable))
        .route_layer(middleware::from_fn_with_state(app.clone(), security))
        .layer(middleware::map_response(security_headers))
        .layer(DefaultBodyLimit::max(16384))
        .with_state(app)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn cancelled_http_owner_does_not_release_budget_before_authorized_mutation_finishes() {
        let dir = tempfile::tempdir().unwrap();
        let config = crate::config::Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            admin: None,
            database: dir.path().join("test.sqlite3"),
            master_key: dir.path().join("master.key"),
            origins: vec!["http://localhost:5173".into()],
            secure_cookie: false,
            registration: false,
            lock_threshold: 5,
            trusted_proxies: vec![],
        };
        let store = Store::open(&config.database, crate::crypto::Secrets::testing(), 5).unwrap();
        store.init_web().await.unwrap();
        store
            .create_user(
                "operator".into(),
                "test-password-123".into(),
                Role::Admin,
                "test".into(),
            )
            .await
            .unwrap();
        let Login::Success { token } = store
            .admin_login("operator".into(), "test-password-123".into(), String::new())
            .await
            .unwrap()
        else {
            panic!("login")
        };
        let auth = store.authenticate_admin(&token).await.unwrap().unwrap();
        let app = crate::app::App::new(config, store.clone());
        let (entered, ready) = tokio::sync::oneshot::channel();
        let (release, resume) = tokio::sync::oneshot::channel();
        let server = app.clone();
        let persistence = store.clone();
        let handler = tokio::spawn(async move {
            mutation(&server, async move {
                entered.send(()).unwrap();
                resume.await.unwrap();
                persistence
                    .admin_create(auth, "retained-mutation".into(), "test-password-123".into())
                    .await
                    .map_err(failure)
            })
            .await
        });
        ready.await.unwrap();
        assert!(!app.admin_budget.idle());
        assert!(!app.idle());
        handler.abort();
        let _ = handler.await;
        assert!(!app.admin_budget.idle());
        assert!(!app.idle());
        release.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(3), async {
            while !app.admin_budget.idle() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        assert!(app.idle());
        assert_eq!(
            store
                .users()
                .await
                .unwrap()
                .iter()
                .filter(|user| user.username == "retained-mutation")
                .count(),
            1
        );
    }
}
