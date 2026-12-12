use axum::{
    body::Body,
    extract::ConnectInfo,
    http::{Request, StatusCode},
    Router,
};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::net::SocketAddr;
use tower::ServiceExt;
use ycall_web::{
    app::{router, App},
    config::{AdminConfig, Config},
    crypto::Secrets,
    id_admin,
    store::Store,
};
struct Fixture {
    _dir: tempfile::TempDir,
    store: Store,
    config: Config,
    public: Router,
    admin: Router,
    admin_id: String,
    user_id: String,
}
struct Reply {
    status: StatusCode,
    body: Value,
    cookie: String,
}
impl Fixture {
    async fn new(enabled: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            admin: enabled.then(|| AdminConfig {
                bind: "127.0.0.1:0".parse().unwrap(),
                origins: vec!["https://admin.example".into()],
                secure_cookie: true,
            }),
            database: dir.path().join("accounts.sqlite3"),
            master_key: dir.path().join("master.key"),
            origins: vec!["https://web.example".into()],
            secure_cookie: true,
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
        let owner = store
            .create_user(
                "operator".into(),
                "test-password-123".into(),
                tsw_protocol::Role::Admin,
                "test".into(),
            )
            .await
            .unwrap();
        let user = store
            .create_user(
                "ordinary".into(),
                "test-password-123".into(),
                tsw_protocol::Role::User,
                "test".into(),
            )
            .await
            .unwrap();
        let app = App::new(config.clone(), store.clone());
        Self {
            _dir: dir,
            store,
            config,
            public: router(app.clone()),
            admin: id_admin::router(app),
            admin_id: owner.id,
            user_id: user.id,
        }
    }
    async fn request(
        &self,
        admin: bool,
        method: &str,
        path: &str,
        (cookie, csrf): (&str, &str),
        origin: &str,
        body: Value,
    ) -> Reply {
        let response = if admin {
            self.admin.clone()
        } else {
            self.public.clone()
        }
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header("cookie", cookie)
                .header("x-csrf-token", csrf)
                .header("origin", origin)
                .header("content-type", "application/json")
                .extension(ConnectInfo("127.0.0.1:1234".parse::<SocketAddr>().unwrap()))
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
        let status = response.status();
        let cookie = response
            .headers()
            .get("set-cookie")
            .map(|v| v.to_str().unwrap().to_owned())
            .unwrap_or_default();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Reply {
            status,
            body,
            cookie,
        }
    }
    async fn login(&self, admin: bool, name: &str) -> Reply {
        self.request(
            admin,
            "POST",
            if admin {
                "/admin/api/login"
            } else {
                "/api/login"
            },
            ("", ""),
            if admin {
                "https://admin.example"
            } else {
                "https://web.example"
            },
            json!({"username":name,"password":"test-password-123"}),
        )
        .await
    }
    async fn change(&self, session: &Reply, id: &str, value: Value) -> Reply {
        self.request(
            true,
            "POST",
            &format!("/admin/api/users/{id}"),
            (&session.cookie, session.body["csrf"].as_str().unwrap()),
            "https://admin.example",
            value,
        )
        .await
    }
}
#[tokio::test]
async fn user_deletion_requires_management_session_and_protects_administrators() {
    let f = Fixture::new(true).await;
    let admin = f.login(true, "operator").await;
    let client = f.login(false, "operator").await;
    let ordinary = f.login(false, "ordinary").await;
    let csrf = admin.body["csrf"].as_str().unwrap();
    let path = format!("/admin/api/users/{}", f.user_id);
    for (cookie, token, origin, expected) in [
        ("", "", "https://admin.example", 401),
        (
            client.cookie.as_str(),
            client.body["csrf"].as_str().unwrap(),
            "https://admin.example",
            401,
        ),
        (
            ordinary.cookie.as_str(),
            ordinary.body["csrf"].as_str().unwrap(),
            "https://admin.example",
            401,
        ),
        (admin.cookie.as_str(), "wrong", "https://admin.example", 403),
        (admin.cookie.as_str(), csrf, "https://web.example", 403),
    ] {
        assert_eq!(
            f.request(true, "DELETE", &path, (cookie, token), origin, Value::Null)
                .await
                .status,
            expected
        );
    }
    assert_eq!(
        f.request(
            false,
            "DELETE",
            &path,
            (&admin.cookie, csrf),
            "https://web.example",
            Value::Null
        )
        .await
        .status,
        404
    );
    let other_admin = f
        .store
        .create_user(
            "other-admin".into(),
            "test-password-123".into(),
            tsw_protocol::Role::Admin,
            "test".into(),
        )
        .await
        .unwrap();
    for id in [&f.admin_id, &other_admin.id, "missing"] {
        assert_eq!(
            f.request(
                true,
                "DELETE",
                &format!("/admin/api/users/{id}"),
                (&admin.cookie, csrf),
                "https://admin.example",
                Value::Null
            )
            .await
            .status,
            400
        );
    }
    assert_eq!(f.login(false, "ordinary").await.status, 200);
    let db = rusqlite::Connection::open(&f.config.database).unwrap();
    db.execute("UPDATE sessions SET last_seen=0 WHERE purpose='admin'", [])
        .unwrap();
    assert_eq!(
        f.request(
            true,
            "DELETE",
            &path,
            (&admin.cookie, csrf),
            "https://admin.example",
            Value::Null
        )
        .await
        .status,
        401
    );
    assert_eq!(f.store.users().await.unwrap().len(), 3);
}

#[tokio::test]
async fn user_deletion_is_atomic_cleans_owned_data_and_preserves_other_accounts() {
    let f = Fixture::new(true).await;
    let admin = f.login(true, "operator").await;
    let client = f.login(false, "ordinary").await;
    let peer = f
        .store
        .create_user(
            "remaining-peer".into(),
            "test-password-123".into(),
            tsw_protocol::Role::User,
            "test".into(),
        )
        .await
        .unwrap();
    let csrf = admin.body["csrf"].as_str().unwrap();
    let path = format!("/admin/api/users/{}", f.user_id);
    let key = std::fs::read(&f.config.master_key).unwrap();
    let service_id = f.store.service_id().to_owned();
    let db = rusqlite::Connection::open(&f.config.database).unwrap();
    db.execute_batch("PRAGMA foreign_keys=ON").unwrap();
    db.execute(
        "INSERT INTO identities(user_id,secret) VALUES(?1,x'0102')",
        [&f.user_id],
    )
    .unwrap();
    db.execute("INSERT INTO sealed_identities(user_id,public_key,uid,revision,identity,unlock,recovery) VALUES(?1,'test-key','test-uid',1,'identity','unlock','recovery')", [&f.user_id]).unwrap();
    for id in [&f.user_id, &peer.id] {
        db.execute("INSERT INTO bookmarks(id,user_id,name,host,port,nickname) VALUES(?1,?1,'bookmark','http://example.test',3040,'nick')", [id]).unwrap();
        db.execute(
            "INSERT INTO social_revisions(user_id,revision) VALUES(?1,7)",
            [id],
        )
        .unwrap();
    }
    let (a, b) = if f.user_id < peer.id {
        (&f.user_id, &peer.id)
    } else {
        (&peer.id, &f.user_id)
    };
    db.execute(
        "INSERT INTO social_links(a,b,requested_by,accepted,created) VALUES(?1,?2,?3,1,1)",
        rusqlite::params![a, b, f.user_id],
    )
    .unwrap();
    db.execute("INSERT INTO social_messages(id,a,b,sender,nonce,body,created) VALUES('target-message',?1,?2,?3,'nonce',x'0102',1)", rusqlite::params![a,b,f.user_id]).unwrap();
    db.execute("INSERT INTO social_message_files(message,sender,name,size,data) VALUES('target-message',?1,x'01',2,x'0102')", [&f.user_id]).unwrap();
    db.execute("INSERT INTO bans(id,subject,actor,server_scope,reason,created) VALUES('target-subject',?1,?2,'scope','reason',1),('target-actor',?2,?1,'scope','reason',1)", rusqlite::params![f.user_id,f.admin_id]).unwrap();
    db.execute(
        "INSERT INTO metadata(name,value) VALUES(?1,'123')",
        [format!("login-lock-until:{}", f.user_id)],
    )
    .unwrap();
    db.execute_batch("CREATE TRIGGER fail_delete_audit BEFORE INSERT ON audit WHEN NEW.action='delete_user' BEGIN SELECT RAISE(ABORT,'test-only-delete-audit'); END").unwrap();
    let failed = f
        .request(
            true,
            "DELETE",
            &path,
            (&admin.cookie, csrf),
            "https://admin.example",
            Value::Null,
        )
        .await;
    assert_eq!(failed.status, 500);
    assert!(!failed.body.to_string().contains("test-only-delete-audit"));
    assert_eq!(
        db.query_row("SELECT count(*) FROM identities", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        db.query_row("SELECT count(*) FROM social_links", [], |r| r
            .get::<_, i64>(0))
            .unwrap(),
        1
    );
    assert_eq!(
        db.query_row(
            "SELECT revision FROM social_revisions WHERE user_id=?1",
            [&peer.id],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        7
    );
    assert_eq!(
        f.request(
            false,
            "GET",
            "/api/me",
            (&client.cookie, ""),
            "https://web.example",
            Value::Null
        )
        .await
        .status,
        200
    );
    db.execute_batch("DROP TRIGGER fail_delete_audit").unwrap();
    assert_eq!(
        f.request(
            true,
            "DELETE",
            &path,
            (&admin.cookie, csrf),
            "https://admin.example",
            Value::Null
        )
        .await
        .status,
        204
    );
    for table in [
        "identities",
        "sealed_identities",
        "social_links",
        "social_messages",
        "social_message_files",
        "bans",
    ] {
        assert_eq!(
            db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r
                .get::<_, i64>(0))
                .unwrap(),
            0,
            "{table}"
        );
    }
    for table in ["users", "sessions", "bookmarks", "social_revisions"] {
        let column = if table == "users" { "id" } else { "user_id" };
        assert_eq!(
            db.query_row(
                &format!("SELECT count(*) FROM {table} WHERE {column}=?1"),
                [&f.user_id],
                |r| r.get::<_, i64>(0)
            )
            .unwrap(),
            0,
            "{table}"
        );
    }
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM metadata WHERE name=?1",
            [format!("login-lock-until:{}", f.user_id)],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    assert_eq!(
        db.query_row(
            "SELECT revision FROM social_revisions WHERE user_id=?1",
            [&peer.id],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        8
    );
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM bookmarks WHERE user_id=?1",
            [&peer.id],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        1
    );
    assert_eq!(
        db.query_row(
            "SELECT actor FROM audit WHERE action='delete_user' AND subject=?1",
            [&f.user_id],
            |r| r.get::<_, String>(0)
        )
        .unwrap(),
        f.admin_id
    );
    assert!(db
        .prepare("PRAGMA foreign_key_check")
        .unwrap()
        .query([])
        .unwrap()
        .next()
        .unwrap()
        .is_none());
    assert_eq!(
        f.request(
            false,
            "GET",
            "/api/me",
            (&client.cookie, ""),
            "https://web.example",
            Value::Null
        )
        .await
        .status,
        401
    );
    assert_eq!(f.login(false, "remaining-peer").await.status, 200);
    assert_eq!(f.login(true, "operator").await.status, 200);
    assert_eq!(std::fs::read(&f.config.master_key).unwrap(), key);
    assert_eq!(f.store.service_id(), service_id);
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        11
    );
}

#[tokio::test]
async fn registration_toggle_is_admin_only_and_keeps_listener_csrf_origin_boundaries() {
    let f = Fixture::new(true).await;
    let admin = f.login(true, "operator").await;
    let client = f.login(false, "operator").await;
    let csrf = admin.body["csrf"].as_str().unwrap();
    for (cookie, token, origin, expected) in [
        ("", "", "https://admin.example", 401),
        (
            client.cookie.as_str(),
            client.body["csrf"].as_str().unwrap(),
            "https://admin.example",
            401,
        ),
        (admin.cookie.as_str(), "wrong", "https://admin.example", 403),
        (admin.cookie.as_str(), csrf, "https://web.example", 403),
    ] {
        let rejected = f
            .request(
                true,
                "POST",
                "/admin/api/registration",
                (cookie, token),
                origin,
                json!({"enabled":true}),
            )
            .await;
        assert_eq!(rejected.status.as_u16(), expected);
    }
    assert_eq!(
        f.request(
            false,
            "POST",
            "/admin/api/registration",
            (&client.cookie, ""),
            "https://web.example",
            json!({"enabled":true})
        )
        .await
        .status,
        404
    );
    assert_eq!(
        f.request(
            true,
            "POST",
            "/admin/api/registration",
            (&admin.cookie, csrf),
            "https://admin.example",
            json!({"enabled":"true"})
        )
        .await
        .status,
        422
    );
    assert_eq!(
        f.request(
            true,
            "GET",
            "/admin/api/session",
            (&admin.cookie, ""),
            "https://admin.example",
            Value::Null
        )
        .await
        .body["registration"],
        false
    );
    f.store
        .unlock("test".into(), f.admin_id.clone())
        .await
        .unwrap();
    assert_eq!(
        f.request(
            true,
            "POST",
            "/admin/api/registration",
            (&admin.cookie, csrf),
            "https://admin.example",
            json!({"enabled":true})
        )
        .await
        .status,
        401
    );
    let disabled = Fixture::new(false).await;
    assert_eq!(
        disabled
            .request(
                true,
                "POST",
                "/admin/api/registration",
                ("", ""),
                "https://admin.example",
                json!({"enabled":true})
            )
            .await
            .status,
        404
    );
}

#[tokio::test]
async fn registration_toggle_controls_public_signup_persists_and_preserves_accounts() {
    let f = Fixture::new(true).await;
    let admin = f.login(true, "operator").await;
    let csrf = admin.body["csrf"].as_str().unwrap();
    assert_eq!(admin.body["registration"], false);
    for (enabled, name, expected) in [
        (true, "signup-one", 201),
        (false, "signup-denied", 403),
        (true, "signup-two", 201),
    ] {
        let changed = f
            .request(
                true,
                "POST",
                "/admin/api/registration",
                (&admin.cookie, csrf),
                "https://admin.example",
                json!({"enabled":enabled}),
            )
            .await;
        assert_eq!(changed.status, 200);
        assert_eq!(changed.body, json!({"registration":enabled}));
        assert_eq!(
            f.request(
                false,
                "GET",
                "/api/config",
                ("", ""),
                "https://web.example",
                Value::Null
            )
            .await
            .body["registration"],
            enabled
        );
        assert_eq!(
            f.request(
                true,
                "GET",
                "/admin/api/session",
                (&admin.cookie, ""),
                "https://admin.example",
                Value::Null
            )
            .await
            .body["registration"],
            enabled
        );
        let signup = f
            .request(
                false,
                "POST",
                "/api/register",
                ("", ""),
                "https://web.example",
                json!({"username":name,"password":"test-password-123"}),
            )
            .await;
        assert_eq!(signup.status.as_u16(), expected, "{name}: {}", signup.body);
        if !enabled {
            // Closing public signup must not prevent authorized account administration or login.
            assert_eq!(
                f.request(
                    true,
                    "POST",
                    "/admin/api/users",
                    (&admin.cookie, csrf),
                    "https://admin.example",
                    json!({"username":"managed-user","password":"test-password-123"})
                )
                .await
                .status,
                200
            );
            assert_eq!(f.login(false, "ordinary").await.status, 200);
        }
    }
    f.request(
        true,
        "POST",
        "/admin/api/registration",
        (&admin.cookie, csrf),
        "https://admin.example",
        json!({"enabled":false}),
    )
    .await;
    let reopened = Store::open(
        &f.config.database,
        Secrets::load(&f.config.master_key).unwrap(),
        5,
    )
    .unwrap();
    reopened.init_web().await.unwrap();
    assert_eq!(reopened.service_id(), f.store.service_id());
    let names: Vec<_> = reopened
        .users()
        .await
        .unwrap()
        .into_iter()
        .map(|u| u.username)
        .collect();
    assert_eq!(names.len(), 5);
    assert!(!names.iter().any(|n| n == "signup-denied"));
    let mut config = f.config.clone();
    config.registration = true; // Persisted choice wins over a changed deployment default.
    let response = router(App::new(config, reopened))
        .oneshot(
            Request::builder()
                .uri("/api/config")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(body["registration"], false);
    let db = rusqlite::Connection::open(&f.config.database).unwrap();
    let entries: i64 = db
        .query_row(
            "SELECT count(*) FROM audit WHERE subject='registration' AND actor=?1",
            [&f.admin_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(entries, 4);
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
            .unwrap(),
        11
    );
}

#[tokio::test]
async fn listener_routes_and_cookie_purposes_are_independent_even_for_the_same_administrator() {
    let f = Fixture::new(true).await;
    let client = f.login(false, "operator").await;
    let admin = f.login(true, "operator").await;
    assert_eq!(client.status, 200);
    assert_eq!(admin.status, 200);
    assert!(admin
        .cookie
        .starts_with(&format!("{}=", f.store.cookie_name(true))));
    assert!(admin
        .cookie
        .contains("Path=/admin; HttpOnly; SameSite=Strict; Max-Age=900; Secure"));
    for (method, path) in [
        ("GET", "/admin/"),
        ("GET", "/admin/app.js"),
        ("GET", "/admin/password-policy.mjs"),
        ("GET", "/admin/api/users"),
        ("POST", "/admin/api/login"),
        ("POST", "/api/admin/users"),
    ] {
        assert_eq!(
            f.request(
                false,
                method,
                path,
                (&client.cookie, ""),
                "https://web.example",
                json!({})
            )
            .await
            .status,
            404
        );
    }
    for path in [
        "/api/login",
        "/api/me",
        "/api/account/ycall-identity",
        "/api/ycall-bookmarks",
    ] {
        assert_eq!(
            f.request(
                true,
                "GET",
                path,
                (&admin.cookie, ""),
                "https://admin.example",
                Value::Null
            )
            .await
            .status,
            404
        );
    }
    let admin_token = admin
        .cookie
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .map(|(_, token)| token)
        .unwrap();
    let client_token = client
        .cookie
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .map(|(_, token)| token)
        .unwrap();
    assert_eq!(
        f.request(
            false,
            "GET",
            "/api/me",
            (&format!("{}={admin_token}", f.store.cookie_name(false)), ""),
            "https://web.example",
            Value::Null
        )
        .await
        .status,
        401
    );
    assert_eq!(
        f.request(
            true,
            "GET",
            "/admin/api/session",
            (&format!("{}={client_token}", f.store.cookie_name(true)), ""),
            "https://admin.example",
            Value::Null
        )
        .await
        .status,
        401
    );
    assert_eq!(f.login(true, "ordinary").await.status, 401);
    let csrf = admin.body["csrf"].as_str().unwrap();
    for (token, origin) in [
        ("wrong", "https://admin.example"),
        (csrf, "https://web.example"),
    ] {
        assert_eq!(
            f.request(
                true,
                "POST",
                "/admin/api/users",
                (&admin.cookie, token),
                origin,
                json!({"username":"forged","password":"test-password-123"})
            )
            .await
            .status,
            403
        );
    }
    assert_eq!(
        f.request(
            true,
            "POST",
            "/admin/api/logout",
            (&admin.cookie, csrf),
            "https://admin.example",
            json!({})
        )
        .await
        .status,
        204
    );
    assert_eq!(
        f.request(
            true,
            "GET",
            "/admin/api/session",
            (&admin.cookie, ""),
            "https://admin.example",
            Value::Null
        )
        .await
        .status,
        401
    );
    assert_eq!(
        f.request(
            false,
            "GET",
            "/api/me",
            (&client.cookie, ""),
            "https://web.example",
            Value::Null
        )
        .await
        .status,
        200
    );
    let disabled = Fixture::new(false).await;
    assert_eq!(
        disabled
            .request(true, "GET", "/admin/", ("", ""), "", Value::Null)
            .await
            .status,
        404
    );
    assert_eq!(disabled.login(false, "ordinary").await.status, 200);
}

#[tokio::test]
async fn administrator_create_reset_and_own_change_use_the_new_code_point_policy() {
    let f = Fixture::new(true).await;
    let admin = f.login(true, "operator").await;
    let csrf = admin.body["csrf"].as_str().unwrap();
    for (index, secret) in [
        "1".repeat(7),
        "1".repeat(8),
        "a".repeat(20),
        "a".repeat(21),
        "中".repeat(8),
        "😀".repeat(20),
        "😀".repeat(21),
    ]
    .into_iter()
    .enumerate()
    {
        let valid = (8..=20).contains(&secret.chars().count());
        let created = f
            .request(
                true,
                "POST",
                "/admin/api/users",
                (&admin.cookie, csrf),
                "https://admin.example",
                json!({"username":format!("boundary-{index}"),"password":secret}),
            )
            .await;
        assert_eq!(
            created.status.as_u16(),
            if valid { 200 } else { 400 },
            "{}",
            created.body
        );
        let reset = f
            .change(
                &admin,
                &f.user_id,
                json!({"username":"ordinary","password":secret,"enabled":true}),
            )
            .await;
        assert_eq!(
            reset.status.as_u16(),
            if valid { 204 } else { 400 },
            "{}",
            reset.body
        );
        if valid {
            assert!(matches!(
                f.store
                    .login_code("ordinary".into(), secret, String::new())
                    .await
                    .unwrap(),
                ycall_web::store::Login::Success { .. }
            ));
        }
    }
    // The new static module is served by ID itself, independently of Web.
    assert_eq!(
        f.request(
            true,
            "GET",
            "/admin/password-policy.mjs",
            ("", ""),
            "",
            Value::Null
        )
        .await
        .status,
        200
    );
    for secret in ["a".repeat(7), "😀".repeat(21), "abcdefgh".into()] {
        let valid = secret.chars().count() == 8;
        let changed = f
            .request(
                true,
                "POST",
                "/admin/api/account",
                (&admin.cookie, csrf),
                "https://admin.example",
                json!({"password":secret}),
            )
            .await;
        assert_eq!(
            changed.status.as_u16(),
            if valid { 204 } else { 400 },
            "{}",
            changed.body
        );
    }
    assert_eq!(
        f.request(
            true,
            "POST",
            "/admin/api/login",
            ("", ""),
            "https://admin.example",
            json!({"username":"operator","password":"abcdefgh","code":""})
        )
        .await
        .status,
        200
    );
}
#[tokio::test]
async fn user_edits_revoke_sessions_preserve_lock_semantics_and_reject_retired_operations() {
    let f = Fixture::new(true).await;
    let admin = f.login(true, "operator").await;
    let user = f.login(false, "ordinary").await;
    let edit = |password: Value, enabled| json!({"username":"ordinary","password":password,"enabled":enabled});
    assert_eq!(
        f.change(&admin, &f.admin_id, edit(Value::Null, false))
            .await
            .status,
        400
    );
    assert_eq!(
        f.change(&admin, &f.user_id, edit(Value::Null, false))
            .await
            .status,
        204
    );
    assert_eq!(
        f.request(
            false,
            "GET",
            "/api/me",
            (&user.cookie, ""),
            "https://web.example",
            Value::Null
        )
        .await
        .status,
        401
    );
    assert_eq!(f.login(false, "ordinary").await.status, 401);
    assert_eq!(
        f.change(&admin, &f.user_id, edit(Value::Null, true))
            .await
            .status,
        204
    );
    let db = rusqlite::Connection::open(&f.config.database).unwrap();
    db.execute(
        "UPDATE users SET locked=1,failures=5 WHERE id=?1",
        [&f.user_id],
    )
    .unwrap();
    assert_eq!(
        f.change(
            &admin,
            &f.user_id,
            edit(json!("replacement-password"), true)
        )
        .await
        .status,
        204
    );
    assert!(db
        .query_row("SELECT locked FROM users WHERE id=?1", [&f.user_id], |r| {
            r.get::<_, bool>(0)
        })
        .unwrap());
    for action in [
        "reset_totp",
        "revoke_sessions",
        "unlock",
        "reset_password",
        "set_enabled",
    ] {
        assert_eq!(
            f.change(&admin, &f.user_id, json!({"action":action}))
                .await
                .status,
            422
        );
    }
    // Local recovery remains available; removed panel actions are not kept as hidden API commands.
    f.store
        .unlock("cli".into(), f.user_id.clone())
        .await
        .unwrap();
    assert_eq!(
        f.request(
            false,
            "POST",
            "/api/login",
            ("", ""),
            "https://web.example",
            json!({"username":"ordinary","password":"replacement-password"})
        )
        .await
        .status,
        200
    );
    let csrf = admin.body["csrf"].as_str().unwrap();
    assert_eq!(
        f.request(
            true,
            "POST",
            "/admin/api/users",
            (&admin.cookie, csrf),
            "https://admin.example",
            json!({"username":"cannot-promote","password":"test-password-123","role":"admin"})
        )
        .await
        .status,
        422
    );
    assert_eq!(
        f.request(
            true,
            "POST",
            "/admin/api/users",
            (&admin.cookie, csrf),
            "https://admin.example",
            json!({"username":"new-person","password":"test-password-123"})
        )
        .await
        .body["role"],
        "user"
    );
    db.execute_batch("CREATE TRIGGER fail_admin_audit BEFORE INSERT ON audit BEGIN SELECT RAISE(ABORT,'test-only-id-audit'); END;").unwrap();
    let failed = f.change(&admin, &f.user_id, edit(Value::Null, false)).await;
    assert_eq!(failed.status, 500);
    assert!(!failed.body.to_string().contains("test-only-id-audit"));
    assert!(!db
        .query_row("SELECT banned FROM users WHERE id=?1", [&f.user_id], |r| {
            r.get::<_, bool>(0)
        })
        .unwrap());
    db.execute_batch("DROP TRIGGER fail_admin_audit;").unwrap();
    let actor: String = db
        .query_row(
            "SELECT actor FROM audit WHERE subject=?1 AND action='edit' LIMIT 1",
            [&f.user_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(actor, f.admin_id);
}

#[tokio::test]
async fn search_pagination_expiry_and_old_client_session_migration_preserve_data() {
    let f = Fixture::new(true).await;
    let client = f.login(false, "operator").await;
    let admin = f.login(true, "operator").await;
    f.store.run(|db| {
        let tx = db.transaction()?;
        for index in 0..101 {
            let name = format!("member{index:03}");
            tx.execute("INSERT INTO users(id,username,normalized,password_hash,role) VALUES(?1,?1,?1,'test-only-unused-hash','user')", [name])?;
        }
        for name in ["member000-admin", "member099-admin"] {
            tx.execute("INSERT INTO users(id,username,normalized,password_hash,role) VALUES(?1,?1,?1,'test-only-unused-hash','admin')", [name])?;
        }
        tx.commit()?;
        Ok(())
    }).await.unwrap();
    let all = f
        .request(
            true,
            "GET",
            "/admin/api/users",
            (&admin.cookie, ""),
            "https://admin.example",
            Value::Null,
        )
        .await;
    assert_eq!(all.status, 200);
    assert!(all.body["users"]
        .as_array()
        .unwrap()
        .iter()
        .all(|u| u["role"] == "user"));
    let administrators = f
        .request(
            true,
            "GET",
            "/admin/api/users?q=operator",
            (&admin.cookie, ""),
            "https://admin.example",
            Value::Null,
        )
        .await;
    assert_eq!(administrators.body["users"], json!([]));
    assert!(administrators.body["next"].is_null());
    let page = f
        .request(
            true,
            "GET",
            "/admin/api/users?q=MEMBER",
            (&admin.cookie, ""),
            "https://admin.example",
            Value::Null,
        )
        .await;
    assert_eq!(page.status, 200);
    assert_eq!(page.body["users"].as_array().unwrap().len(), 100);
    assert_eq!(page.body["next"], "member099");
    assert!(page.body["users"]
        .as_array()
        .unwrap()
        .iter()
        .all(|u| u["role"] == "user"));
    let next = f
        .request(
            true,
            "GET",
            "/admin/api/users?q=member&after=member099",
            (&admin.cookie, ""),
            "https://admin.example",
            Value::Null,
        )
        .await;
    assert_eq!(next.body["users"].as_array().unwrap().len(), 1);
    assert!(next.body["next"].is_null());
    assert_eq!(next.body["users"][0]["username"], "member100");
    assert!(!page.body.to_string().contains("hash"));
    let key_before = std::fs::read(&f.config.master_key).unwrap();
    let db = rusqlite::Connection::open(&f.config.database).unwrap();
    db.execute(
        "UPDATE sessions SET created=?1 WHERE purpose='admin'",
        [ycall_web::store::now() - 901],
    )
    .unwrap();
    assert_eq!(
        f.request(
            true,
            "GET",
            "/admin/api/session",
            (&admin.cookie, ""),
            "https://admin.example",
            Value::Null
        )
        .await
        .status,
        401
    );
    assert_eq!(
        f.request(
            false,
            "GET",
            "/api/me",
            (&client.cookie, ""),
            "https://web.example",
            Value::Null
        )
        .await
        .status,
        200
    );
    // Simulate an actual v6 session table, not a regenerated identity/account database.
    db.execute_batch("DELETE FROM sessions WHERE purpose='admin'; ALTER TABLE sessions DROP COLUMN purpose; DROP TRIGGER social_chat_peers_remove; DROP TABLE social_chat_keys; DROP TABLE social_chat_peers; PRAGMA user_version=6;").unwrap();
    let snapshot: Vec<(String, String)> = db
        .prepare("SELECT id,password_hash FROM users ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    drop(db);
    let restored = Store::open(
        &f.config.database,
        Secrets::load(&f.config.master_key).unwrap(),
        5,
    )
    .unwrap();
    let token = client
        .cookie
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .map(|(_, token)| token)
        .unwrap();
    assert!(restored.authenticate(token).await.unwrap().is_some());
    assert_eq!(std::fs::read(&f.config.master_key).unwrap(), key_before);
    let db = rusqlite::Connection::open(&f.config.database).unwrap();
    let after: Vec<(String, String)> = db
        .prepare("SELECT id,password_hash FROM users ORDER BY id")
        .unwrap()
        .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(snapshot, after);
    assert_eq!(
        db.pragma_query_value(None, "user_version", |r| r.get::<_, u32>(0))
            .unwrap(),
        11
    );
}
#[tokio::test]
async fn optional_totp_and_own_password_changes_keep_management_scope_and_revoke_both_kinds_of_session(
) {
    let f = Fixture::new(true).await;
    let public = f.login(false, "operator").await;
    let admin = f.login(true, "operator").await;
    // Use normal HTTP requests below so no helper invents a session purpose.
    let setup = f
        .request(
            true,
            "POST",
            "/admin/api/account/totp/start",
            (&admin.cookie, admin.body["csrf"].as_str().unwrap()),
            "https://admin.example",
            json!({"password":"test-password-123"}),
        )
        .await;
    assert_eq!(setup.status, 200);
    let secret = data_encoding::BASE32_NOPAD
        .decode(setup.body["secret"].as_str().unwrap().as_bytes())
        .unwrap();
    let generator = totp_rs::Builder::new()
        .with_secret(secret)
        .with_digits(6)
        .with_step_duration(30)
        .build()
        .unwrap();
    let code = generator
        .generate(ycall_web::store::now() as u64)
        .to_string();
    let confirmed = f
        .request(
            true,
            "POST",
            "/admin/api/account/totp/confirm",
            (&admin.cookie, admin.body["csrf"].as_str().unwrap()),
            "https://admin.example",
            json!({"code":code}),
        )
        .await;
    assert_eq!(confirmed.status, 200);
    assert_eq!(confirmed.body["totp_enabled"], true);
    assert_eq!(
        f.request(
            true,
            "POST",
            "/admin/api/account/totp/start",
            (&confirmed.cookie, confirmed.body["csrf"].as_str().unwrap()),
            "https://admin.example",
            json!({"password":"test-password-123"})
        )
        .await
        .status,
        400
    );

    assert_eq!(
        f.request(
            false,
            "GET",
            "/api/me",
            (&public.cookie, ""),
            "https://web.example",
            Value::Null
        )
        .await
        .status,
        401
    );
    let token = confirmed
        .cookie
        .split(';')
        .next()
        .unwrap()
        .split_once('=')
        .map(|(_, token)| token)
        .unwrap();
    assert_eq!(
        f.request(
            false,
            "GET",
            "/api/me",
            (&format!("{}={token}", f.store.cookie_name(false)), ""),
            "https://web.example",
            Value::Null
        )
        .await
        .status,
        401
    );
    let code = generator
        .generate((ycall_web::store::now() + 30) as u64)
        .to_string();
    let disabled = f
        .request(
            true,
            "POST",
            "/admin/api/account/totp/disable",
            (&confirmed.cookie, confirmed.body["csrf"].as_str().unwrap()),
            "https://admin.example",
            json!({"password":"test-password-123","code":code}),
        )
        .await;
    assert_eq!(disabled.status, 200);
    assert_eq!(disabled.body["totp_enabled"], false);
    let changed = f
        .request(
            true,
            "POST",
            "/admin/api/account",
            (&disabled.cookie, disabled.body["csrf"].as_str().unwrap()),
            "https://admin.example",
            json!({"password":"new-test-password"}),
        )
        .await;
    assert_eq!(changed.status, 204);
    assert_eq!(
        f.request(
            true,
            "GET",
            "/admin/api/session",
            (&disabled.cookie, ""),
            "https://admin.example",
            Value::Null
        )
        .await
        .status,
        401
    );
    assert_eq!(
        f.request(
            true,
            "POST",
            "/admin/api/login",
            ("", ""),
            "https://admin.example",
            json!({"username":"operator","password":"new-test-password"})
        )
        .await
        .status,
        200
    );
}

#[tokio::test]
async fn invalid_security_input_and_expired_enrollment_are_business_rejections() {
    let f = Fixture::new(true).await;
    let admin = f.login(true, "operator").await;
    let csrf = admin.body["csrf"].as_str().unwrap();
    let rejected = f
        .request(
            true,
            "POST",
            "/admin/api/account",
            (&admin.cookie, csrf),
            "https://admin.example",
            json!({"password":"short7!"}),
        )
        .await;
    assert_eq!(rejected.status, 400);
    let setup = f
        .request(
            true,
            "POST",
            "/admin/api/account/totp/start",
            (&admin.cookie, csrf),
            "https://admin.example",
            json!({"password":"test-password-123"}),
        )
        .await;
    assert_eq!(setup.status, 200);
    let db = rusqlite::Connection::open(&f.config.database).unwrap();
    db.execute(
        "UPDATE users SET totp_pending_until=0 WHERE id=?1",
        [&f.admin_id],
    )
    .unwrap();
    let expired = f
        .request(
            true,
            "POST",
            "/admin/api/account/totp/confirm",
            (&admin.cookie, csrf),
            "https://admin.example",
            json!({"code":"000000"}),
        )
        .await;
    assert_eq!(expired.status, 400);
    assert!(expired.body["error"].as_str().unwrap().contains("过期"));
    assert_eq!(
        f.request(
            true,
            "GET",
            "/admin/api/session",
            (&admin.cookie, ""),
            "https://admin.example",
            Value::Null
        )
        .await
        .status,
        200
    );
}

#[tokio::test]
async fn user_edit_is_atomic_preserves_identity_and_blank_password_and_protects_admin() {
    let f = Fixture::new(true).await;
    let admin = f.login(true, "operator").await;
    let old_user = f.login(false, "ordinary").await;
    let edit = |name: &str, password: Value, enabled| json!({"username":name,"password":password,"enabled":enabled});
    assert_eq!(
        f.change(&admin, &f.user_id, edit("renamed-user", Value::Null, true))
            .await
            .status,
        204
    );
    let renamed = f
        .store
        .users()
        .await
        .unwrap()
        .into_iter()
        .find(|u| u.id == f.user_id)
        .unwrap();
    assert_eq!(renamed.username, "renamed-user");
    assert!(matches!(renamed.role, tsw_protocol::Role::User));
    assert_eq!(f.login(false, "renamed-user").await.status, 200);
    assert_eq!(
        f.request(
            false,
            "GET",
            "/api/me",
            (&old_user.cookie, ""),
            "https://web.example",
            Value::Null
        )
        .await
        .status,
        401
    );
    assert_eq!(
        f.change(
            &admin,
            &f.user_id,
            edit("operator", json!("changed-pass-123"), false)
        )
        .await
        .status,
        400
    );
    assert_eq!(f.login(false, "renamed-user").await.status, 200); // Failed duplicate edit changed neither password nor enabled state.
    assert_eq!(
        f.change(
            &admin,
            &f.user_id,
            edit("renamed-user", json!("tiny"), false)
        )
        .await
        .status,
        400
    );
    assert_eq!(
        f.change(&admin, &f.admin_id, edit("attacker", Value::Null, false))
            .await
            .status,
        400
    );
    assert_eq!(
        f.change(
            &admin,
            &f.user_id,
            json!({"username":"renamed-user","password":null,"enabled":true,"role":"admin"})
        )
        .await
        .status,
        422
    );
    assert_eq!(
        f.change(
            &admin,
            &f.user_id,
            edit("renamed-user", json!("changed-pass-123"), false)
        )
        .await
        .status,
        204
    );
    assert_eq!(f.login(false, "renamed-user").await.status, 401);
    assert_eq!(
        f.change(&admin, &f.user_id, edit("renamed-user", json!(""), true))
            .await
            .status,
        204
    );
    let login = f
        .request(
            false,
            "POST",
            "/api/login",
            ("", ""),
            "https://web.example",
            json!({"username":"renamed-user","password":"changed-pass-123"}),
        )
        .await;
    assert_eq!(login.status, 200);
    assert_eq!(login.body["user"]["id"], f.user_id);
    let client = f.login(false, "operator").await;
    assert_eq!(
        f.request(
            true,
            "POST",
            &format!("/admin/api/users/{}", f.user_id),
            (&client.cookie, client.body["csrf"].as_str().unwrap()),
            "https://admin.example",
            edit("forbidden", Value::Null, false)
        )
        .await
        .status,
        401
    );
}

#[tokio::test]
async fn administrator_settings_use_one_session_authorized_endpoint_preserve_id_and_revoke_sessions(
) {
    let f = Fixture::new(true).await;
    let admin = f.login(true, "operator").await;
    let client = f.login(false, "operator").await;
    let csrf = admin.body["csrf"].as_str().unwrap();
    let route = "/admin/api/account";
    assert_eq!(
        f.request(
            true,
            "POST",
            route,
            (&admin.cookie, "wrong"),
            "https://admin.example",
            json!({"username":"new-operator"})
        )
        .await
        .status,
        403
    );
    assert_eq!(
        f.request(
            true,
            "POST",
            route,
            (&client.cookie, client.body["csrf"].as_str().unwrap()),
            "https://admin.example",
            json!({"username":"new-operator"})
        )
        .await
        .status,
        401
    );
    assert_eq!(
        f.request(
            true,
            "POST",
            route,
            (&admin.cookie, csrf),
            "https://web.example",
            json!({"username":"new-operator"})
        )
        .await
        .status,
        403
    );
    for body in [
        json!({}),
        json!({"username":"new-operator","password":"not-allowed-together"}),
        json!({"username":"new-operator","code":"123456"}),
    ] {
        assert_eq!(
            f.request(
                true,
                "POST",
                route,
                (&admin.cookie, csrf),
                "https://admin.example",
                body
            )
            .await
            .status,
            422
        );
    }
    assert_eq!(
        f.request(
            true,
            "POST",
            route,
            (&admin.cookie, csrf),
            "https://admin.example",
            json!({"username":"ordinary"})
        )
        .await
        .status,
        400
    );
    let renamed = f
        .request(
            true,
            "POST",
            route,
            (&admin.cookie, csrf),
            "https://admin.example",
            json!({"username":"new-operator"}),
        )
        .await;
    assert_eq!(renamed.status, 204);
    assert!(renamed.cookie.contains("Max-Age=0"));
    assert_eq!(
        f.request(
            true,
            "GET",
            "/admin/api/session",
            (&admin.cookie, ""),
            "https://admin.example",
            Value::Null
        )
        .await
        .status,
        401
    );
    assert_eq!(
        f.request(
            false,
            "GET",
            "/api/me",
            (&client.cookie, ""),
            "https://web.example",
            Value::Null
        )
        .await
        .status,
        401
    );
    let current = f.login(true, "new-operator").await;
    assert_eq!(current.status, 200);
    assert_eq!(current.body["user"]["id"], f.admin_id);
    assert_eq!(current.body["user"]["role"], "admin");
    assert_eq!(f.login(true, "operator").await.status, 401);
    for old in ["/admin/api/account/username", "/admin/api/account/password"] {
        assert_eq!(
            f.request(
                true,
                "POST",
                old,
                (&current.cookie, current.body["csrf"].as_str().unwrap()),
                "https://admin.example",
                json!({"username":"unused"})
            )
            .await
            .status,
            404
        );
    }
    let updated = f
        .request(
            true,
            "POST",
            route,
            (&current.cookie, current.body["csrf"].as_str().unwrap()),
            "https://admin.example",
            json!({"password":"new-admin-password"}),
        )
        .await;
    assert_eq!(updated.status, 204);
    assert_eq!(
        f.request(
            true,
            "POST",
            route,
            (&current.cookie, current.body["csrf"].as_str().unwrap()),
            "https://admin.example",
            json!({"username":"expired"})
        )
        .await
        .status,
        401
    );
    let login = f
        .request(
            true,
            "POST",
            "/admin/api/login",
            ("", ""),
            "https://admin.example",
            json!({"username":"new-operator","password":"new-admin-password"}),
        )
        .await;
    assert_eq!(login.status, 200);
    assert_eq!(login.body["user"]["id"], f.admin_id);
    let reopened = Store::open(
        &f.config.database,
        Secrets::load(&f.config.master_key).unwrap(),
        5,
    )
    .unwrap();
    assert_eq!(
        reopened
            .users()
            .await
            .unwrap()
            .into_iter()
            .find(|u| u.id == f.admin_id)
            .unwrap()
            .username,
        "new-operator"
    );
}

#[tokio::test]
async fn admin_login_protection_is_scoped_validated_persistent_and_authorized() {
    let f = Fixture::new(true).await;
    let admin = f.login(true, "operator").await;
    let client = f.login(false, "operator").await;
    let csrf = admin.body["csrf"].as_str().unwrap();
    let route = "/admin/api/login-protection";
    assert_eq!(
        admin.body["login_protection"],
        json!({"failures":5,"minutes":0})
    );
    for (cookie, token, origin, status) in [
        ("", "", "https://admin.example", 401),
        (
            client.cookie.as_str(),
            client.body["csrf"].as_str().unwrap(),
            "https://admin.example",
            401,
        ),
        (admin.cookie.as_str(), "wrong", "https://admin.example", 403),
        (admin.cookie.as_str(), csrf, "https://web.example", 403),
    ] {
        assert_eq!(
            f.request(
                true,
                "POST",
                route,
                (cookie, token),
                origin,
                json!({"failures":2,"minutes":1})
            )
            .await
            .status
            .as_u16(),
            status
        );
    }
    for value in [
        json!({"failures":0,"minutes":1}),
        json!({"failures":101,"minutes":1}),
        json!({"failures":3,"minutes":10081}),
    ] {
        assert_eq!(
            f.request(
                true,
                "POST",
                route,
                (&admin.cookie, csrf),
                "https://admin.example",
                value
            )
            .await
            .status,
            400
        );
    }
    assert_eq!(
        f.request(
            true,
            "POST",
            route,
            (&admin.cookie, csrf),
            "https://admin.example",
            json!({"failures":2,"minutes":60})
        )
        .await
        .status,
        200
    );
    assert_eq!(
        f.request(
            false,
            "POST",
            route,
            (&client.cookie, ""),
            "https://web.example",
            json!({"failures":2,"minutes":60})
        )
        .await
        .status,
        404
    );
    let reopened = Store::open(
        &f.config.database,
        Secrets::load(&f.config.master_key).unwrap(),
        50,
    )
    .unwrap();
    let app = App::new(f.config.clone(), reopened);
    let admin_router = id_admin::router(app);
    let response = admin_router
        .oneshot(
            Request::builder()
                .uri("/admin/api/session")
                .header("cookie", &admin.cookie)
                .extension(ConnectInfo("127.0.0.1:1234".parse::<SocketAddr>().unwrap()))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let value: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(
        value["login_protection"],
        json!({"failures":2,"minutes":60})
    );
    assert_eq!(
        f.request(
            false,
            "GET",
            "/api/config",
            ("", ""),
            "https://web.example",
            Value::Null
        )
        .await
        .body["login_max_failures"],
        5
    );
    let db = rusqlite::Connection::open(&f.config.database).unwrap();
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |r| r.get::<_, u32>(0))
            .unwrap(),
        11
    );
}

#[tokio::test]
async fn admin_timed_lock_expires_without_reviving_sessions_or_unlocking_legacy_or_disabled_accounts(
) {
    let f = Fixture::new(true).await;
    let admin = f.login(true, "operator").await;
    assert_eq!(
        f.request(
            true,
            "POST",
            "/admin/api/login-protection",
            (&admin.cookie, admin.body["csrf"].as_str().unwrap()),
            "https://admin.example",
            json!({"failures":2,"minutes":1})
        )
        .await
        .status,
        200
    );
    let wrong = json!({"username":"operator","password":"wrong-password"});
    let (a, b) = tokio::join!(
        f.request(
            true,
            "POST",
            "/admin/api/login",
            ("", ""),
            "https://admin.example",
            wrong.clone()
        ),
        f.request(
            true,
            "POST",
            "/admin/api/login",
            ("", ""),
            "https://admin.example",
            wrong
        )
    );
    assert_eq!(a.status, 401);
    assert_eq!(b.status, 401);
    assert_eq!(f.login(true, "operator").await.status, 401);
    assert_eq!(
        f.request(
            true,
            "GET",
            "/admin/api/session",
            (&admin.cookie, ""),
            "https://admin.example",
            Value::Null
        )
        .await
        .status,
        401
    );
    let db = rusqlite::Connection::open(&f.config.database).unwrap();
    let key = format!("login-lock-until:{}", f.admin_id);
    let deadline: Vec<u8> = db
        .query_row("SELECT value FROM metadata WHERE name=?1", [&key], |r| {
            r.get(0)
        })
        .unwrap();
    assert!(serde_json::from_slice::<i64>(&deadline).unwrap() > ycall_web::store::now());
    let (locked, count): (bool, u32) = db
        .query_row(
            "SELECT locked,failures FROM users WHERE id=?1",
            [&f.admin_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .unwrap();
    assert!(locked);
    assert_eq!(count, 2);
    db.execute(
        "UPDATE metadata SET value=?2 WHERE name=?1",
        rusqlite::params![key, serde_json::to_vec(&0i64).unwrap()],
    )
    .unwrap();
    let unlocked = f.login(true, "operator").await;
    assert_eq!(unlocked.status, 200);
    assert_eq!(
        f.request(
            true,
            "GET",
            "/admin/api/session",
            (&admin.cookie, ""),
            "https://admin.example",
            Value::Null
        )
        .await
        .status,
        401
    );
    assert_eq!(
        f.store
            .users()
            .await
            .unwrap()
            .into_iter()
            .find(|u| u.id == f.admin_id)
            .unwrap()
            .failures,
        0
    );
    // No deadline means a pre-existing/manual lock; a configured duration must not remove it.
    db.execute("UPDATE users SET locked=1 WHERE id=?1", [&f.admin_id])
        .unwrap();
    assert_eq!(f.login(true, "operator").await.status, 401);
    // Expiring a timed lock clears only locked, never the separate disabled flag.
    db.execute("UPDATE users SET banned=1 WHERE id=?1", [&f.admin_id])
        .unwrap();
    db.execute(
        "INSERT INTO metadata(name,value) VALUES(?1,?2)",
        rusqlite::params![key, serde_json::to_vec(&0i64).unwrap()],
    )
    .unwrap();
    assert_eq!(f.login(true, "operator").await.status, 401);
    assert!(
        f.store
            .users()
            .await
            .unwrap()
            .into_iter()
            .find(|u| u.id == f.admin_id)
            .unwrap()
            .banned
    );
}

#[tokio::test]
async fn authenticated_mfa_administrator_can_update_name_without_reprompting_credentials() {
    let f = Fixture::new(true).await;
    let admin = f.login(true, "operator").await;
    let setup = f
        .request(
            true,
            "POST",
            "/admin/api/account/totp/start",
            (&admin.cookie, admin.body["csrf"].as_str().unwrap()),
            "https://admin.example",
            json!({"password":"test-password-123"}),
        )
        .await;
    let secret = data_encoding::BASE32_NOPAD
        .decode(setup.body["secret"].as_str().unwrap().as_bytes())
        .unwrap();
    let generator = totp_rs::Builder::new()
        .with_secret(secret)
        .with_digits(6)
        .with_step_duration(30)
        .build()
        .unwrap();
    let stamp = ycall_web::store::now() as u64;
    let confirmed = f
        .request(
            true,
            "POST",
            "/admin/api/account/totp/confirm",
            (&admin.cookie, admin.body["csrf"].as_str().unwrap()),
            "https://admin.example",
            json!({"code":generator.generate(stamp).to_string()}),
        )
        .await;
    assert_eq!(confirmed.status, 200);
    assert_eq!(
        f.request(
            true,
            "POST",
            "/admin/api/account",
            (&confirmed.cookie, confirmed.body["csrf"].as_str().unwrap()),
            "https://admin.example",
            json!({"username":"totp-renamed"})
        )
        .await
        .status,
        204
    );
    let no_code = f
        .request(
            true,
            "POST",
            "/admin/api/login",
            ("", ""),
            "https://admin.example",
            json!({"username":"totp-renamed","password":"test-password-123"}),
        )
        .await;
    assert_eq!(no_code.status, 409);
    assert!(no_code.cookie.is_empty());
    // Incorrect credentials cannot reveal the MFA step or create a management session.
    let wrong_password = f
        .request(
            true,
            "POST",
            "/admin/api/login",
            ("", ""),
            "https://admin.example",
            json!({"username":"totp-renamed","password":"wrong-password"}),
        )
        .await;
    assert_eq!(wrong_password.status, 401);
    assert!(wrong_password.cookie.is_empty());
    let replay = f.request(true,"POST","/admin/api/login",("",""),"https://admin.example",json!({"username":"totp-renamed","password":"test-password-123","code":generator.generate(stamp).to_string()})).await;
    assert_eq!(replay.status, 401);
    assert!(replay.cookie.is_empty());
    let db = rusqlite::Connection::open(&f.config.database).unwrap();
    assert_eq!(
        db.query_row(
            "SELECT count(*) FROM sessions WHERE user_id=?1",
            [&f.admin_id],
            |r| r.get::<_, i64>(0)
        )
        .unwrap(),
        0
    );
    let before: u32 = db
        .query_row(
            "SELECT failures FROM users WHERE id=?1",
            [&f.admin_id],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(
        f.request(
            true,
            "POST",
            "/admin/api/login",
            ("", ""),
            "https://admin.example",
            json!({"username":"totp-renamed","password":"test-password-123"})
        )
        .await
        .status,
        409
    );
    assert_eq!(
        db.query_row(
            "SELECT failures FROM users WHERE id=?1",
            [&f.admin_id],
            |r| r.get::<_, u32>(0)
        )
        .unwrap(),
        before
    );
    let with_code=f.request(true,"POST","/admin/api/login",("",""),"https://admin.example",json!({"username":"totp-renamed","password":"test-password-123","code":generator.generate(stamp+30).to_string()})).await;
    assert_eq!(with_code.status, 200);
    assert_eq!(with_code.body["user"]["id"], f.admin_id);
}
