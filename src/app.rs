use crate::{
    config::Config,
    rate::{client_ip, Limits},
    store::{AccountResult, Auth, Login, Store},
};
use axum::{
    extract::{ConnectInfo, DefaultBodyLimit, Path, Request, State},
    http::{HeaderMap, HeaderValue, Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use serde_json::json;
use std::{net::SocketAddr, sync::Arc};
use subtle::ConstantTimeEq;
use tsw_protocol::*;
pub type Shared = Arc<App>;
pub struct App {
    pub config: Config,
    pub admin_budget: crate::id_admin::Budget,
    pub store: Store,
    pub limits: Limits,
    pub social: crate::social::Updates,
    pub federation: std::sync::OnceLock<Arc<crate::federation::Service>>,
}
impl App {
    /// Call after HTTP serving has drained. Started blocking jobs and detached
    /// authorized operations retain their budgets until their actual completion.
    pub fn idle(&self) -> bool {
        self.admin_budget.idle()
            && self.social.idle()
            && self.store.idle()
            && self.federation.get().is_none_or(|f| f.idle())
    }
    pub fn new(config: Config, store: Store) -> Shared {
        Arc::new(Self {
            config,
            admin_budget: crate::id_admin::Budget::default(),
            store,
            limits: Limits::default(),
            social: crate::social::Updates::default(),
            federation: std::sync::OnceLock::new(),
        })
    }
}
#[derive(Debug)]
pub struct ApiError(pub StatusCode, pub &'static str);
impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(json!({"error":self.1}))).into_response()
    }
}
impl From<anyhow::Error> for ApiError {
    fn from(error: anyhow::Error) -> Self {
        if error.is::<crate::store::RegistrationClosed>() {
            return Self(StatusCode::FORBIDDEN, "注册未开放，请联系管理员");
        }
        if error.downcast_ref::<crate::store::Busy>().is_some() {
            return Self(StatusCode::SERVICE_UNAVAILABLE, "账号服务繁忙，请稍后重试");
        }
        if error
            .downcast_ref::<crate::store::SessionExpired>()
            .is_some()
        {
            return Self(StatusCode::UNAUTHORIZED, "登录已失效，请重新登录");
        }
        if error.is::<crate::crypto::InvalidPassword>() {
            return Self(
                StatusCode::BAD_REQUEST,
                "新密码需为 8–20 个字符，不限制字符组合",
            );
        }
        if let Some(state) = error.downcast_ref::<crate::store::AccountState>() {
            return Self(StatusCode::BAD_REQUEST, state.0);
        }

        tracing::warn!(%error, "website operation failed");
        Self(
            StatusCode::BAD_REQUEST,
            "操作未完成，请检查输入、登录状态或服务器日志",
        )
    }
}
pub type Api<T> = Result<T, ApiError>;
pub(crate) async fn auth_session(app: &Shared, headers: &HeaderMap) -> Api<Auth> {
    let token = crate::sessions::token(headers, &app.store, false)
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "请先登录"))?;
    app.store
        .authenticate(token)
        .await
        .map_err(|_| ApiError(StatusCode::SERVICE_UNAVAILABLE, "登录服务暂时不可用"))?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "登录已失效，请重新登录"))
}
fn session_info(auth: Auth) -> SessionInfo {
    SessionInfo {
        user: auth.user,
        csrf: auth.csrf,
        totp_enabled: auth.totp_enabled,
        totp_required: auth.totp_required,
    }
}
async fn security(State(app): State<Shared>, request: Request, next: Next) -> Response {
    let peer = request
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|c| c.0.ip());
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
        return ApiError(StatusCode::TOO_MANY_REQUESTS, "请求过于频繁，请稍后重试").into_response();
    }
    if !matches!(
        *request.method(),
        Method::GET | Method::HEAD | Method::OPTIONS
    ) {
        let origin = request
            .headers()
            .get("origin")
            .and_then(|v| v.to_str().ok());
        // Native clients do not have a browser origin. This is a transport marker,
        // not authentication: cookies, CSRF, credentials and rate limits still apply.
        // Browsers cannot omit Origin/Fetch Metadata on a cross-site custom-header
        // POST, and CORS deliberately does not allow x-ycall-native in preflight.
        let native = origin.is_none()
            && !request.headers().contains_key("sec-fetch-site")
            && request
                .headers()
                .get("x-ycall-native")
                .is_some_and(|v| v == "1");
        if !native && !origin.is_some_and(|v| app.config.origins.iter().any(|o| o == v)) {
            return ApiError(StatusCode::FORBIDDEN, "请求来源不允许").into_response();
        }
        if !matches!(request.uri().path(), "/api/login" | "/api/register") {
            let auth = match auth_session(&app, request.headers()).await {
                Ok(auth) => auth,
                Err(e) => return e.into_response(),
            };
            if !request
                .headers()
                .get("x-csrf-token")
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| bool::from(v.as_bytes().ct_eq(auth.csrf.as_bytes())))
            {
                return ApiError(StatusCode::FORBIDDEN, "请求验证失败，请刷新页面").into_response();
            }
        }
    }
    let mut response = next.run(request).await;
    for (name, value) in [
        ("cache-control", "no-store"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("x-frame-options", "DENY"),
    ] {
        response
            .headers_mut()
            .insert(name, HeaderValue::from_static(value));
    }
    response
}
async fn login(
    State(app): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(input): Json<Credentials>,
) -> Api<Response> {
    let ip = client_ip(peer.ip(), &headers, &app.config.trusted_proxies);
    let name = crate::store::username(&input.username).unwrap_or_default();
    if !app.limits.allow(&format!("auth-ip:{ip}"), 30, 60)
        || !app.limits.allow(&format!("auth-name:{name}"), 10, 60)
        || !app.limits.allow("auth-global", 120, 60)
    {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "尝试过于频繁，请稍后重试",
        ));
    }
    match app
        .store
        .login_code(input.username, input.password, input.code)
        .await?
    {
        Login::Success { token, .. } => {
            let auth = app
                .store
                .authenticate(&token)
                .await?
                .ok_or(ApiError(StatusCode::UNAUTHORIZED, "登录已失效"))?;
            let mut response = Json(session_info(auth)).into_response();
            response.headers_mut().insert(
                "set-cookie",
                crate::sessions::cookie(&app.store, &token, app.config.secure_cookie, false),
            );
            Ok(response)
        }
        Login::Invalid { .. } => Err(ApiError(
            StatusCode::UNAUTHORIZED,
            "账户、密码或动态码错误，或账户已锁定；锁定后请联系管理员",
        )),
        Login::TotpRequired => Err(ApiError(
            StatusCode::CONFLICT,
            "请输入验证器中的 6 位动态码",
        )),
    }
}
async fn register(
    State(app): State<Shared>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(input): Json<CreateUser>,
) -> Api<StatusCode> {
    if !app.limits.allow(
        &format!(
            "register:{}",
            client_ip(peer.ip(), &headers, &app.config.trusted_proxies)
        ),
        3,
        300,
    ) {
        return Err(ApiError(StatusCode::TOO_MANY_REQUESTS, "注册过于频繁"));
    }
    app.store
        .register_user(input.username, input.password, app.config.registration)
        .await?;
    Ok(StatusCode::CREATED)
}
async fn me(State(app): State<Shared>, headers: HeaderMap) -> Api<Response> {
    let auth = auth_session(&app, &headers).await?;
    let mut response = Json(session_info(auth)).into_response();
    if crate::sessions::named(&headers, &app.store.cookie_name(false)).is_none() {
        if let Some(token) = crate::sessions::named(&headers, "tsw_session") {
            response.headers_mut().insert(
                "set-cookie",
                crate::sessions::cookie(&app.store, token, app.config.secure_cookie, false),
            );
        }
    }
    Ok(response)
}
async fn config(State(app): State<Shared>) -> Api<Json<SiteConfig>> {
    Ok(Json(SiteConfig {
        auth_version: 6,
        id_service_id: app.store.service_id().to_owned(),
        identity_sync_version: 1,
        registration: app
            .store
            .registration_enabled(app.config.registration)
            .await?,
        login_max_failures: app.config.lock_threshold,
    }))
}
async fn logout(State(app): State<Shared>, headers: HeaderMap) -> Api<Response> {
    let auth = auth_session(&app, &headers).await?;
    app.store.logout(auth.session_hash).await?;

    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        "set-cookie",
        crate::sessions::cookie(&app.store, "", app.config.secure_cookie, false),
    );
    Ok(response)
}
fn account_limit(app: &Shared, auth: &Auth) -> Api<()> {
    if !app
        .limits
        .allow(&format!("account:{}", auth.user.id), 10, 60)
    {
        return Err(ApiError(
            StatusCode::TOO_MANY_REQUESTS,
            "账户操作过于频繁，请稍后重试",
        ));
    }
    Ok(())
}
fn account_result<T>(result: AccountResult<T>) -> Api<T> {
    match result {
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
async fn start_totp(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<TotpStartInput>,
) -> Api<Json<TotpSetup>> {
    let auth = auth_session(&app, &headers).await?;
    account_limit(&app, &auth)?;
    Ok(Json(account_result(
        app.store.start_totp(auth, input.password).await?,
    )?))
}
async fn confirm_totp(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<TotpConfirmInput>,
) -> Api<Response> {
    let auth = auth_session(&app, &headers).await?;
    account_limit(&app, &auth)?;
    let token = account_result(app.store.confirm_totp(auth, input.code).await?)?;

    let auth = app
        .store
        .authenticate(&token)
        .await?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "登录已失效"))?;
    let mut response = Json(session_info(auth)).into_response();
    response.headers_mut().insert(
        "set-cookie",
        crate::sessions::cookie(&app.store, &token, app.config.secure_cookie, false),
    );
    Ok(response)
}
async fn disable_totp(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<TotpDisableInput>,
) -> Api<Response> {
    let auth = auth_session(&app, &headers).await?;
    account_limit(&app, &auth)?;
    let token = account_result(app.store.disable_totp(auth, input).await?)?;

    let auth = app
        .store
        .authenticate(&token)
        .await?
        .ok_or(ApiError(StatusCode::UNAUTHORIZED, "登录已失效"))?;
    let mut response = Json(session_info(auth)).into_response();
    response.headers_mut().insert(
        "set-cookie",
        crate::sessions::cookie(&app.store, &token, app.config.secure_cookie, false),
    );
    Ok(response)
}
async fn change_password(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<ChangePasswordInput>,
) -> Api<Response> {
    let auth = auth_session(&app, &headers).await?;
    account_limit(&app, &auth)?;
    account_result(app.store.change_password(auth, input).await?)?;

    let mut response = StatusCode::NO_CONTENT.into_response();
    response.headers_mut().insert(
        "set-cookie",
        crate::sessions::cookie(&app.store, "", app.config.secure_cookie, false),
    );
    Ok(response)
}

async fn bookmarks(
    State(app): State<Shared>,
    headers: HeaderMap,
) -> Api<Json<Vec<crate::bookmarks::Bookmark>>> {
    Ok(Json(
        app.store
            .web_bookmarks(auth_session(&app, &headers).await?)
            .await?,
    ))
}
async fn add_bookmark(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(input): Json<crate::bookmarks::Input>,
) -> Api<Json<crate::bookmarks::Bookmark>> {
    Ok(Json(
        app.store
            .save_web_bookmark(auth_session(&app, &headers).await?, None, input)
            .await?,
    ))
}
async fn edit_bookmark(
    State(app): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(input): Json<crate::bookmarks::Input>,
) -> Api<Json<crate::bookmarks::Bookmark>> {
    Ok(Json(
        app.store
            .save_web_bookmark(auth_session(&app, &headers).await?, Some(id), input)
            .await?,
    ))
}
async fn delete_bookmark(
    State(app): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api<StatusCode> {
    app.store
        .delete_web_bookmark(auth_session(&app, &headers).await?, id)
        .await?;
    Ok(StatusCode::NO_CONTENT)
}
async fn connect(
    State(app): State<Shared>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Api<Json<crate::bookmarks::Connection>> {
    Ok(Json(
        app.store
            .web_connection(auth_session(&app, &headers).await?, id)
            .await?,
    ))
}
async fn background(State(app): State<Shared>, Path(page): Path<String>) -> Api<Response> {
    let page = crate::backgrounds::Page::parse(&page)
        .ok_or(ApiError(StatusCode::NOT_FOUND, "页面不存在"))?;
    Ok(match app.store.background(page).await? {
        Some(bytes) => ([("content-type", "image/jpeg")], bytes).into_response(),
        None => Redirect::temporary("/default-background.jpg").into_response(),
    })
}
pub fn router(app: Shared) -> Router {
    Router::new()
        .route("/api/config", get(config))
        .route(
            "/api/health",
            get(|| async { Json(json!({"service":"ycall-web","status":"ok"})) }),
        )
        .route("/api/login", post(login))
        .route("/api/register", post(register))
        .route("/api/me", get(me))
        .route(
            "/api/profile",
            get(crate::profiles::get)
                .put(crate::profiles::put)
                .layer(DefaultBodyLimit::max(65536)),
        )
        .route(
            "/api/ycall-bookmarks/{id}/icon",
            axum::routing::put(crate::bookmarks::icon).layer(DefaultBodyLimit::max(65536)),
        )
        .route(
            "/api/social/friends",
            get(crate::social::list).post(crate::social::request),
        )
        .route(
            "/api/social/friends/{peer}",
            axum::routing::delete(crate::social::remove),
        )
        .route(
            "/api/social/friends/{peer}/accept",
            post(crate::social::accept),
        )
        .route(
            "/api/social/friends/{peer}/block",
            post(crate::social::block).delete(crate::social::unblock),
        )
        .route(
            "/api/social/messages/{peer}",
            get(crate::social::history).post(crate::social::send),
        )
        .route(
            "/api/account/ycall-identity/migrate",
            post(crate::sealed_identity::migrate),
        )
        .route(
            "/api/social/messages/{peer}/attachment",
            post(crate::social::send_attachment),
        )
        .route(
            "/api/social/messages/{peer}/{id}/attachment",
            get(crate::social::download_attachment),
        )
        .route(
            "/api/social/key",
            get(crate::chat_keys::get).put(crate::chat_keys::put),
        )
        .route(
            "/api/social/friends/{peer}/key",
            get(crate::chat_keys::peer),
        )
        .route("/api/social/watch", get(crate::social::watch))
        .route("/api/logout", post(logout))
        .route("/api/account/password", post(change_password))
        .route("/api/account/totp/start", post(start_totp))
        .route("/api/account/totp/confirm", post(confirm_totp))
        .route("/api/account/totp/disable", post(disable_totp))
        .route("/api/ycall-bookmarks", get(bookmarks).post(add_bookmark))
        .route(
            "/api/account/ycall-identity",
            get(crate::sealed_identity::get).put(crate::sealed_identity::commit),
        )
        .route(
            "/api/ycall-bookmarks/{id}",
            axum::routing::put(edit_bookmark).delete(delete_bookmark),
        )
        .route("/api/ycall-bookmarks/{id}/connect", post(connect))
        .route("/api/backgrounds/{page}", get(background))
        .fallback(|| async { ApiError(StatusCode::NOT_FOUND, "接口不存在") })
        .layer(DefaultBodyLimit::max(16384))
        .route_layer(middleware::from_fn_with_state(app.clone(), security))
        .route_layer(middleware::from_fn_with_state(app.clone(), cors))
        .with_state(app.clone())
        .merge(crate::federation::router(app))
}

async fn cors(State(app): State<Shared>, request: Request, next: Next) -> Response {
    let origin = request.headers().get("origin").cloned();
    let allowed = origin
        .as_ref()
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| app.config.origins.iter().any(|o| o == v));
    let preflight = request.method() == Method::OPTIONS
        && request
            .headers()
            .contains_key("access-control-request-method");
    let mut response = if origin.is_some() && !allowed {
        ApiError(StatusCode::FORBIDDEN, "请求来源不允许").into_response()
    } else if preflight {
        let method = request
            .headers()
            .get("access-control-request-method")
            .and_then(|v| v.to_str().ok());
        let headers_ok = request
            .headers()
            .get("access-control-request-headers")
            .map(|v| {
                v.to_str().ok().is_some_and(|v| {
                    v.split(',').all(|s| {
                        matches!(
                            s.trim().to_ascii_lowercase().as_str(),
                            "content-type" | "x-csrf-token"
                        )
                    })
                })
            })
            .unwrap_or(true);
        if allowed && headers_ok && matches!(method, Some("GET" | "POST" | "PUT" | "DELETE")) {
            StatusCode::NO_CONTENT.into_response()
        } else {
            ApiError(StatusCode::FORBIDDEN, "跨来源请求不允许").into_response()
        }
    } else {
        next.run(request).await
    };
    response
        .headers_mut()
        .append("vary", HeaderValue::from_static("Origin"));
    if allowed {
        response
            .headers_mut()
            .insert("access-control-allow-origin", origin.unwrap());
        response.headers_mut().insert(
            "access-control-allow-credentials",
            HeaderValue::from_static("true"),
        );
        if preflight {
            response.headers_mut().insert(
                "access-control-allow-methods",
                HeaderValue::from_static("GET, POST, PUT, DELETE"),
            );
            response.headers_mut().insert(
                "access-control-allow-headers",
                HeaderValue::from_static("Content-Type, X-CSRF-Token"),
            );
        }
    }
    response
        .headers_mut()
        .insert("cache-control", HeaderValue::from_static("no-store"));
    response
}
