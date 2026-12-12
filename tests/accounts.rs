#[path = "support/legacy_identity.rs"]
mod legacy_identity;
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
    config::Config,
    crypto::Secrets,
    store::{Login, Store},
};

struct Fixture {
    _dir: tempfile::TempDir,
    store: Store,
    router: Router,
    config: Config,
}

#[tokio::test]
async fn bookmark_default_channel_migrates_preserving_credentials_and_remains_account_scoped() {
    let f = Fixture::new().await;
    let (cookie, csrf) = f.login("alice").await;
    let (status, saved, _) = f
        .request(
            "POST",
            "/api/ycall-bookmarks",
            &cookie,
            &csrf,
            "https://web.example",
            bookmark(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let id = saved["id"].as_str().unwrap().to_owned();
    let old = f
        .store
        .run(|db| {
            let data: (String, Vec<u8>) =
                db.query_row("SELECT id,password FROM ycall_bookmarks", [], |r| {
                    Ok((r.get(0)?, r.get(1)?))
                })?;
            db.execute_batch("ALTER TABLE ycall_bookmarks DROP COLUMN default_channel;")?;
            Ok(data)
        })
        .await
        .unwrap();
    f.store.init_web().await.unwrap();
    f.store.init_web().await.unwrap();
    let restored = f
        .request(
            "GET",
            "/api/ycall-bookmarks",
            &cookie,
            "",
            "https://web.example",
            Value::Null,
        )
        .await
        .1;
    assert_eq!(restored[0]["id"], id);
    assert_eq!(restored[0]["default_channel"], "");
    let path = format!("/api/ycall-bookmarks/{id}");
    let mut input = bookmark();
    input["default_channel"] = json!(" PUBG ");
    input.as_object_mut().unwrap().remove("password");
    assert_eq!(
        f.request(
            "PUT",
            &path,
            &cookie,
            &csrf,
            "https://web.example",
            input.clone()
        )
        .await
        .1["default_channel"],
        "PUBG"
    );
    input.as_object_mut().unwrap().remove("default_channel");
    assert_eq!(
        f.request(
            "PUT",
            &path,
            &cookie,
            &csrf,
            "https://web.example",
            input.clone()
        )
        .await
        .1["default_channel"],
        "PUBG"
    );
    let connection = f
        .request(
            "POST",
            &(path.clone() + "/connect"),
            &cookie,
            &csrf,
            "https://web.example",
            Value::Null,
        )
        .await
        .1;
    assert_eq!(connection["default_channel"], "PUBG");
    assert!(connection["password"].is_string());
    let (other, other_csrf) = f.login("bobby").await;
    assert!(!f
        .request(
            "PUT",
            &path,
            &other,
            &other_csrf,
            "https://web.example",
            input.clone()
        )
        .await
        .0
        .is_success());
    for invalid in ["a".repeat(65), "bad\nchannel".into()] {
        input["default_channel"] = json!(invalid);
        assert_eq!(
            f.request(
                "PUT",
                &path,
                &cookie,
                &csrf,
                "https://web.example",
                input.clone()
            )
            .await
            .0,
            StatusCode::BAD_REQUEST
        );
    }
    input["default_channel"] = json!("");
    assert_eq!(
        f.request("PUT", &path, &cookie, &csrf, "https://web.example", input)
            .await
            .1["default_channel"],
        ""
    );
    let preserved = f
        .store
        .run(|db| {
            Ok(
                db.query_row("SELECT id,password FROM ycall_bookmarks", [], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
                })?,
            )
        })
        .await
        .unwrap();
    assert_eq!(preserved, old);
}
#[tokio::test]
async fn bookmark_channel_password_migrates_encrypts_and_preserves_independent_credentials() {
    let f = Fixture::new().await;
    let (cookie, csrf) = f.login("alice").await;
    let (status, saved, _) = f
        .request(
            "POST",
            "/api/ycall-bookmarks",
            &cookie,
            &csrf,
            "https://web.example",
            bookmark(),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let id = saved["id"].as_str().unwrap().to_owned();
    let path = format!("/api/ycall-bookmarks/{id}");
    let connect = format!("{path}/connect");
    let old: (String, Vec<u8>) = f
        .store
        .run(|db| {
            let old = db.query_row("SELECT id,password FROM ycall_bookmarks", [], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })?;
            db.execute_batch("ALTER TABLE ycall_bookmarks DROP COLUMN default_channel_password;")?;
            Ok(old)
        })
        .await
        .unwrap();
    f.store.init_web().await.unwrap();
    f.store.init_web().await.unwrap();
    let connection = f
        .request(
            "POST",
            &connect,
            &cookie,
            &csrf,
            "https://web.example",
            Value::Null,
        )
        .await
        .1;
    assert!(connection["default_channel_password"].is_null());
    let original_server_password = connection["password"].clone();
    let mut input = bookmark();
    input.as_object_mut().unwrap().remove("password");
    input["default_channel"] = json!("PUBG");
    input["default_channel_password"] = json!("channel-only-test");
    let (status, saved, _) = f
        .request(
            "PUT",
            &path,
            &cookie,
            &csrf,
            "https://web.example",
            input.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{saved}");
    assert!(saved.get("default_channel_password").is_none());
    let (retained, encrypted): ((String, Vec<u8>), Vec<u8>) = f
        .store
        .run(|db| {
            Ok(db.query_row(
                "SELECT id,password,default_channel_password FROM ycall_bookmarks",
                [],
                |r| Ok(((r.get(0)?, r.get(1)?), r.get(2)?)),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(retained, old);
    assert!(!encrypted
        .windows(b"channel-only-test".len())
        .any(|w| w == b"channel-only-test"));
    let connection = f
        .request(
            "POST",
            &connect,
            &cookie,
            &csrf,
            "https://web.example",
            Value::Null,
        )
        .await
        .1;
    assert_eq!(connection["password"], original_server_password);
    assert_eq!(connection["default_channel_password"], "channel-only-test");
    let listed = f
        .request(
            "GET",
            "/api/ycall-bookmarks",
            &cookie,
            "",
            "https://web.example",
            Value::Null,
        )
        .await
        .1;
    assert!(listed[0].get("default_channel_password").is_none());
    let (other, other_csrf) = f.login("bobby").await;
    for (method, url, who, token) in [
        (
            "POST",
            connect.as_str(),
            other.as_str(),
            other_csrf.as_str(),
        ),
        ("PUT", path.as_str(), other.as_str(), other_csrf.as_str()),
        ("POST", connect.as_str(), "", ""),
        ("PUT", path.as_str(), cookie.as_str(), "wrong-csrf"),
    ] {
        assert!(!f
            .request(
                method,
                url,
                who,
                token,
                "https://web.example",
                input.clone()
            )
            .await
            .0
            .is_success());
    }
    input
        .as_object_mut()
        .unwrap()
        .remove("default_channel_password");
    input["password"] = json!("server-replacement-test");
    assert_eq!(
        f.request(
            "PUT",
            &path,
            &cookie,
            &csrf,
            "https://web.example",
            input.clone()
        )
        .await
        .0,
        StatusCode::OK
    );
    let preserved: Vec<u8> = f
        .store
        .run(|db| {
            Ok(db.query_row(
                "SELECT default_channel_password FROM ycall_bookmarks",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(
        preserved, encrypted,
        "omitted channel credential must not be rewritten"
    );
    let connection = f
        .request(
            "POST",
            &connect,
            &cookie,
            &csrf,
            "https://web.example",
            Value::Null,
        )
        .await
        .1;
    assert_eq!(connection["password"], "server-replacement-test");
    assert_eq!(connection["default_channel_password"], "channel-only-test");
    input.as_object_mut().unwrap().remove("password");
    input["default_channel_password"] = json!("密".repeat(86));
    assert_eq!(
        f.request(
            "PUT",
            &path,
            &cookie,
            &csrf,
            "https://web.example",
            input.clone()
        )
        .await
        .0,
        StatusCode::BAD_REQUEST
    );
    input["default_channel_password"] = json!("");
    assert_eq!(
        f.request("PUT", &path, &cookie, &csrf, "https://web.example", input)
            .await
            .0,
        StatusCode::OK
    );
    let connection = f
        .request(
            "POST",
            &connect,
            &cookie,
            &csrf,
            "https://web.example",
            Value::Null,
        )
        .await
        .1;
    assert!(connection["default_channel_password"].is_null());
    assert_eq!(connection["password"], "server-replacement-test");
    let mut fresh = bookmark();
    fresh["default_channel_password"] = json!("new-channel-test");
    let (status, created, _) = f
        .request(
            "POST",
            "/api/ycall-bookmarks",
            &other,
            &other_csrf,
            "https://web.example",
            fresh,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let fresh_path = format!(
        "/api/ycall-bookmarks/{}/connect",
        created["id"].as_str().unwrap()
    );
    let fresh_connection = f
        .request(
            "POST",
            &fresh_path,
            &other,
            &other_csrf,
            "https://web.example",
            Value::Null,
        )
        .await
        .1;
    assert_eq!(
        fresh_connection["default_channel_password"],
        "new-channel-test"
    );
    f.store
        .run(|db| {
            db.execute(
                "UPDATE ycall_bookmarks SET default_channel_password=password",
                [],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    assert!(
        !f.request(
            "POST",
            &connect,
            &cookie,
            &csrf,
            "https://web.example",
            Value::Null
        )
        .await
        .0
        .is_success(),
        "a Server-password ciphertext cannot be reused as a channel password"
    );
}

impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            admin: None,
            bind: "127.0.0.1:0".parse().unwrap(),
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
        Self {
            _dir: dir,
            router: router(App::new(config.clone(), store.clone())),
            store,
            config,
        }
    }
    async fn request(
        &self,
        method: &str,
        path: &str,
        cookie: &str,
        csrf: &str,
        origin: &str,
        body: Value,
    ) -> (StatusCode, Value, Option<String>) {
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header("cookie", cookie)
            .header("x-csrf-token", csrf)
            .header("content-type", "application/json")
            .extension(ConnectInfo(
                "127.0.0.1:12000".parse::<SocketAddr>().unwrap(),
            ))
            .body(Body::from(body.to_string()))
            .unwrap();
        if !origin.is_empty() {
            request
                .headers_mut()
                .insert("origin", origin.parse().unwrap());
        }
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let cookie = response
            .headers()
            .get("set-cookie")
            .map(|v| v.to_str().unwrap().to_owned());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
            cookie,
        )
    }
    async fn login(&self, name: &str) -> (String, String) {
        let (status, value, cookie) = self
            .request(
                "POST",
                "/api/login",
                "",
                "",
                "https://web.example",
                json!({"username":name,"password":"test-password-123"}),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{value}");
        let cookie = cookie.unwrap();
        assert!(cookie.contains("HttpOnly; SameSite=None"));
        assert!(cookie.contains("; Secure"));
        (
            cookie.split(';').next().unwrap().into(),
            value["csrf"].as_str().unwrap().into(),
        )
    }
}
fn bookmark() -> Value {
    json!({"name":"Voice","address":"https://10.1.1.3:8443","nickname":"Alice","password":"server-secret"})
}

#[tokio::test]
async fn retired_communication_permissions_do_not_control_account_authentication() {
    let f = Fixture::new().await;
    let db = rusqlite::Connection::open(&f.config.database).unwrap();
    // Retired policy bytes remain available for historical backup/rollback, but
    // are not an input to ID login or a grant of authority on any Server.
    db.execute(
        "UPDATE users SET permissions='retired-policy' WHERE username='alice'",
        [],
    )
    .unwrap();
    let (cookie, _) = f.login("alice").await;
    let (status, me, _) = f
        .request(
            "GET",
            "/api/me",
            &cookie,
            "",
            "https://web.example",
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert!(me.get("permissions").is_none());
    let retained: String = db
        .query_row(
            "SELECT permissions FROM users WHERE username='alice'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(retained, "retired-policy");
}

#[tokio::test]
async fn http_bookmarks_preserve_remote_addresses_and_passwords() {
    let f = Fixture::new().await;
    let (cookie, csrf) = f.login("alice").await;
    for address in [
        "http://192.168.1.2:3040",
        "http://voice.example:3040",
        "https://voice.example",
    ] {
        let mut input = bookmark();
        input["address"] = json!(address);
        let (status, saved, _) = f
            .request(
                "POST",
                "/api/ycall-bookmarks",
                &cookie,
                &csrf,
                "https://web.example",
                input,
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{saved}");
        assert_eq!(saved["address"], address);
        let path = format!(
            "/api/ycall-bookmarks/{}/connect",
            saved["id"].as_str().unwrap()
        );
        let (status, connection, _) = f
            .request(
                "POST",
                &path,
                &cookie,
                &csrf,
                "https://web.example",
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(connection["address"], address);
        assert_eq!(connection["password"], "server-secret");
    }
}

#[tokio::test]
async fn registration_has_an_empty_created_response_and_duplicate_does_not_replace_credentials() {
    let mut f = Fixture::new().await;
    f.config.registration = true;
    f.router = router(App::new(f.config.clone(), f.store.clone()));
    let (status, body, _) = f
        .request(
            "POST",
            "/api/register",
            "",
            "",
            "https://web.example",
            json!({"username":"registered-once","password":"12345678"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(body, Value::Null);
    let (status, body, _) = f
        .request(
            "POST",
            "/api/register",
            "",
            "",
            "https://web.example",
            json!({"username":"registered-once","password":"abcdefgh"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "用户名已存在，请登录或使用其他名称");
    assert!(matches!(
        f.store
            .login_code("registered-once".into(), "12345678".into(), String::new())
            .await
            .unwrap(),
        Login::Success { .. }
    ));
    assert!(matches!(
        f.store
            .login_code("registered-once".into(), "abcdefgh".into(), String::new())
            .await
            .unwrap(),
        Login::Invalid { .. }
    ));
}

#[tokio::test]
async fn registration_new_password_policy_accepts_unicode_boundaries_and_simple_values() {
    for (index, secret) in [
        "1".repeat(7),
        "1".repeat(8),
        "a".repeat(20),
        "a".repeat(21),
        "中".repeat(7),
        "中".repeat(8),
        "😀".repeat(20),
        "😀".repeat(21),
        "        ".into(),
        " e\u{301}中😀abc ".into(),
    ]
    .into_iter()
    .enumerate()
    {
        let mut f = Fixture::new().await;
        f.config.registration = true;
        f.router = router(App::new(f.config.clone(), f.store.clone()));
        let valid = (8..=20).contains(&secret.chars().count());
        let name = format!("boundary-{index}");
        let (status, value, _) = f
            .request(
                "POST",
                "/api/register",
                "",
                "",
                "https://web.example",
                json!({"username":name,"password":secret}),
            )
            .await;
        assert_eq!(
            status,
            if valid {
                StatusCode::CREATED
            } else {
                StatusCode::BAD_REQUEST
            },
            "{value}"
        );
        assert!(!value.to_string().contains(&secret));
        if valid {
            assert!(matches!(
                f.store
                    .login_code(name, secret, String::new())
                    .await
                    .unwrap(),
                Login::Success { .. }
            ));
        } else {
            assert!(value["error"].as_str().unwrap().contains("8–20"));
        }
    }
}

#[tokio::test]
async fn old_long_login_password_survives_reopen_and_changes_without_replacing_identity() {
    use argon2::{
        password_hash::{PasswordHasher, SaltString},
        Argon2, Params,
    };
    use p256::pkcs8::EncodePrivateKey;
    let f = Fixture::new().await;
    let old = " old-e\u{301}-😀-".repeat(8);
    // Model a pre-policy database hash without going through the new-secret API.
    let hash = Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        Params::new(19_456, 2, 1, None).unwrap(),
    )
    .hash_password(
        old.as_bytes(),
        &SaltString::generate(&mut rand::rngs::OsRng),
    )
    .unwrap()
    .to_string();
    f.store
        .run(move |db| {
            db.execute(
                "UPDATE users SET password_hash=?1 WHERE username='alice'",
                [hash],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let reopened = Store::open(
        &f.config.database,
        Secrets::load(&f.config.master_key).unwrap(),
        5,
    )
    .unwrap();
    let Login::Success { token } = reopened
        .login_code("alice".into(), old.clone(), String::new())
        .await
        .unwrap()
    else {
        panic!("long legacy login")
    };
    let auth = reopened.authenticate(&token).await.unwrap().unwrap();
    legacy_identity::seed(
        &reopened,
        auth.user.id.clone(),
        p256::SecretKey::random(&mut rand::rngs::OsRng)
            .to_pkcs8_der()
            .unwrap()
            .as_bytes()
            .to_vec(),
    )
    .await;
    let identity = serde_json::to_value(reopened.identity_state(auth).await.unwrap()).unwrap();
    let uid = identity["uid"].clone();
    let (status, value, cookie) = f
        .request(
            "POST",
            "/api/login",
            "",
            "",
            "https://web.example",
            json!({"username":"alice","password":old}),
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    let cookie = cookie.unwrap().split(';').next().unwrap().to_string();
    let csrf = value["csrf"].as_str().unwrap();
    for invalid in ["a".repeat(7), "😀".repeat(21)] {
        let (status, value, _) = f
            .request(
                "POST",
                "/api/account/password",
                &cookie,
                csrf,
                "https://web.example",
                json!({"current_password":old,"new_password":invalid,"code":""}),
            )
            .await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{value}");
        assert!(value["error"].as_str().unwrap().contains("8–20"));
    }
    let (status, _, _) = f
        .request(
            "POST",
            "/api/account/password",
            &cookie,
            csrf,
            "https://web.example",
            json!({"current_password":old,"new_password":"😀".repeat(20),"code":""}),
        )
        .await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert!(reopened.authenticate(&token).await.unwrap().is_none());
    let Login::Success { token } = reopened
        .login_code("alice".into(), "😀".repeat(20), String::new())
        .await
        .unwrap()
    else {
        panic!()
    };
    let auth = reopened.authenticate(&token).await.unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(reopened.identity_state(auth).await.unwrap()).unwrap()["uid"],
        uid
    );
    // CLI reset uses the same Store path; rejection leaves credentials/identity intact.
    for invalid in ["1".repeat(7), "a".repeat(21)] {
        assert!(reopened
            .reset_password(
                "cli".into(),
                value["user"]["id"].as_str().unwrap().into(),
                invalid
            )
            .await
            .is_err());
    }
    reopened
        .reset_password(
            "cli".into(),
            value["user"]["id"].as_str().unwrap().into(),
            "12345678".into(),
        )
        .await
        .unwrap();
    let Login::Success { token } = reopened
        .login_code("alice".into(), "12345678".into(), String::new())
        .await
        .unwrap()
    else {
        panic!()
    };
    let auth = reopened.authenticate(&token).await.unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(reopened.identity_state(auth).await.unwrap()).unwrap()["uid"],
        uid
    );
}

fn portable_identity() -> Value {
    use base64::Engine;
    use p256::pkcs8::EncodePrivateKey;
    let key = p256::SecretKey::random(&mut rand::rngs::OsRng);
    json!({"private_key":base64::engine::general_purpose::STANDARD.encode(key.to_pkcs8_der().unwrap().as_bytes())})
}

#[tokio::test]
async fn identity_sync_requires_session_csrf_origin_and_is_account_scoped() {
    let f = Fixture::new().await;
    let path = "/api/account/ycall-identity";
    for method in ["GET", "PUT"] {
        assert_eq!(
            f.request(
                method,
                path,
                "",
                "",
                "https://web.example",
                portable_identity()
            )
            .await
            .0,
            StatusCode::UNAUTHORIZED
        );
    }
    let (alice, csrf) = f.login("alice").await;
    let (bobby, _other_csrf) = f.login("bobby").await;
    for (token, origin) in [
        ("wrong", "https://web.example"),
        (csrf.as_str(), "https://evil.example"),
    ] {
        assert_eq!(
            f.request("PUT", path, &alice, token, origin, portable_identity())
                .await
                .0,
            StatusCode::FORBIDDEN
        );
    }
    assert_eq!(
        f.request("GET", path, &alice, "", "https://web.example", Value::Null)
            .await
            .1["state"],
        "empty"
    );
    for body in [
        json!({"private_key":"bad"}),
        json!({"private_key":"AA=="}),
        json!({"private_key":"a".repeat(1025)}),
        json!({"private_key":"bad","user_id":"forged"}),
    ] {
        assert!(!f
            .request("PUT", path, &alice, &csrf, "https://web.example", body)
            .await
            .0
            .is_success());
    }
    use base64::Engine;
    for cookie in [&alice, &bobby] {
        let auth = f
            .store
            .authenticate(cookie.split_once('=').unwrap().1)
            .await
            .unwrap()
            .unwrap();
        let candidate = base64::engine::general_purpose::STANDARD
            .decode(portable_identity()["private_key"].as_str().unwrap())
            .unwrap();
        // This seeds the old on-disk format inside the disposable fixture only.
        legacy_identity::seed(&f.store, auth.user.id, candidate).await;
    }
    let (status, first, _) = f
        .request("GET", path, &alice, "", "https://web.example", Value::Null)
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["state"], "legacy");
    assert_eq!(first["uid"].as_str().unwrap().len(), 43);
    assert!(first.get("private_key").is_none());
    let (_, other, _) = f
        .request("GET", path, &bobby, "", "https://web.example", Value::Null)
        .await;
    assert_ne!(first["uid"], other["uid"]);
    assert_eq!(
        f.request(
            "PUT",
            path,
            &alice,
            &csrf,
            "https://web.example",
            portable_identity()
        )
        .await
        .0,
        StatusCode::GONE
    );
    assert_eq!(
        f.request("GET", path, &alice, "", "https://web.example", Value::Null)
            .await
            .1,
        first
    );
    let auth = f
        .store
        .authenticate(alice.split_once('=').map(|(_, token)| token).unwrap())
        .await
        .unwrap()
        .unwrap();
    f.request(
        "POST",
        "/api/logout",
        &alice,
        &csrf,
        "https://web.example",
        Value::Null,
    )
    .await;
    assert_eq!(
        f.request("GET", path, &alice, "", "https://web.example", Value::Null)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert!(f.store.identity_state(auth).await.is_err());
}

#[tokio::test]
async fn login_csrf_ownership_logout_and_direct_requests_are_enforced() {
    let f = Fixture::new().await;
    for (method, path, body) in [
        ("GET", "/api/ycall-bookmarks", Value::Null),
        ("POST", "/api/ycall-bookmarks", bookmark()),
        ("POST", "/api/ycall-bookmarks/forged/connect", Value::Null),
    ] {
        assert_eq!(
            f.request(method, path, "", "", "https://web.example", body)
                .await
                .0,
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        f.request(
            "POST",
            "/api/login",
            "",
            "",
            "https://evil.example",
            json!({"username":"alice","password":"test-password-123"})
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (alice, csrf) = f.login("alice").await;
    assert_eq!(
        f.request(
            "POST",
            "/api/ycall-bookmarks",
            &alice,
            "wrong",
            "https://web.example",
            bookmark()
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, value, _) = f
        .request(
            "POST",
            "/api/ycall-bookmarks",
            &alice,
            &csrf,
            "https://web.example",
            bookmark(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["has_password"], true);
    assert!(value.get("password").is_none());
    let id = value["id"].as_str().unwrap();
    let (bob, bob_csrf) = f.login("bobby").await;
    assert_eq!(
        f.request(
            "GET",
            "/api/ycall-bookmarks",
            &bob,
            "",
            "https://web.example",
            Value::Null
        )
        .await
        .1,
        json!([])
    );
    for (method, suffix, body) in [
        ("POST", "/connect", Value::Null),
        ("PUT", "", bookmark()),
        ("DELETE", "", Value::Null),
    ] {
        assert!(!f
            .request(
                method,
                &format!("/api/ycall-bookmarks/{id}{suffix}"),
                &bob,
                &bob_csrf,
                "https://web.example",
                body
            )
            .await
            .0
            .is_success());
    }
    let path = format!("/api/ycall-bookmarks/{id}/connect");
    assert_eq!(
        f.request(
            "POST",
            &path,
            &alice,
            &csrf,
            "https://web.example",
            Value::Null
        )
        .await
        .1["password"],
        "server-secret"
    );
    assert_eq!(
        f.request(
            "POST",
            "/api/logout",
            &alice,
            &csrf,
            "https://web.example",
            Value::Null
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        f.request(
            "POST",
            &path,
            &alice,
            &csrf,
            "https://web.example",
            Value::Null
        )
        .await
        .0,
        StatusCode::UNAUTHORIZED
    );
    for path in ["/admin/", "/api/admin/users", "/api/ws", "/api/ycall/ws"] {
        assert_eq!(
            f.request("GET", path, "", "", "", Value::Null).await.0,
            StatusCode::NOT_FOUND
        );
    }
}

#[tokio::test]
async fn bookmarks_restart_and_legacy_data_and_hashes_are_preserved() {
    let f = Fixture::new().await;
    let (cookie, csrf) = f.login("alice").await;
    let token = cookie.split_once('=').map(|(_, token)| token).unwrap();
    let auth = f.store.authenticate(token).await.unwrap().unwrap();
    let user = auth.user.id.clone();
    let blob = f
        .store
        .secrets
        .seal("identity", &user, &user, b"legacy-identity-fixture")
        .unwrap();
    let raw = blob.clone();
    let account = user.clone();
    f.store
        .run(move |db| {
            db.execute(
                "INSERT INTO identities(user_id,secret) VALUES(?1,?2)",
                rusqlite::params![account, raw],
            )?;
            Ok(())
        })
        .await
        .unwrap();
    let legacy_user = user.clone();
    let legacy_password = f
        .store
        .secrets
        .seal("bookmark", &user, "legacy", b"old-secret")
        .unwrap();
    let original_legacy_password = legacy_password.clone();
    f.store.run(move |db| {
        db.execute("INSERT INTO bookmarks(id,user_id,name,host,port,nickname,password) VALUES('legacy',?1,'Old TS','example.com',9987,'Alice',?2)",rusqlite::params![legacy_user,legacy_password])?;
        Ok(())
    }).await.unwrap();
    let user_for_hash = user.clone();
    let hash: String = f
        .store
        .run(move |db| {
            Ok(db.query_row(
                "SELECT password_hash FROM users WHERE id=?1",
                [user_for_hash],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    let (_, saved, _) = f
        .request(
            "POST",
            "/api/ycall-bookmarks",
            &cookie,
            &csrf,
            "https://web.example",
            bookmark(),
        )
        .await;
    let id = saved["id"].as_str().unwrap();
    let store = Store::open(
        &f.config.database,
        Secrets::load(&f.config.master_key).unwrap(),
        5,
    )
    .unwrap();
    store.init_web().await.unwrap();
    assert_eq!(store.web_bookmarks(auth.clone()).await.unwrap().len(), 1);
    let old_password: Vec<u8> = store
        .run(|db| {
            Ok(db.query_row(
                "SELECT password FROM bookmarks WHERE id='legacy'",
                [],
                |r| r.get(0),
            )?)
        })
        .await
        .unwrap();
    assert_eq!(old_password, original_legacy_password);
    let id_owned = id.to_owned();
    let account = user.clone();
    let (stored_identity, stored_hash, secret): (Vec<u8>, String, Vec<u8>) = store
        .run(move |db| {
            Ok((
                db.query_row(
                    "SELECT secret FROM identities WHERE user_id=?1",
                    [&account],
                    |r| r.get(0),
                )?,
                db.query_row(
                    "SELECT password_hash FROM users WHERE id=?1",
                    [&account],
                    |r| r.get(0),
                )?,
                db.query_row(
                    "SELECT password FROM ycall_bookmarks WHERE id=?1",
                    [id_owned],
                    |r| r.get(0),
                )?,
            ))
        })
        .await
        .unwrap();
    assert_eq!(stored_identity, blob);
    assert_eq!(stored_hash, hash);
    assert_ne!(secret, b"server-secret");
    let mut input: ycall_web::bookmarks::Input = serde_json::from_value(bookmark()).unwrap();
    input.password = None;
    input.name = "renamed".into();
    store
        .save_web_bookmark(auth.clone(), Some(id.into()), input)
        .await
        .unwrap();
    assert_eq!(
        store
            .web_connection(auth.clone(), id.into())
            .await
            .unwrap()
            .password
            .as_deref(),
        Some("server-secret")
    );
    let mut input: ycall_web::bookmarks::Input = serde_json::from_value(bookmark()).unwrap();
    input.password = Some(String::new());
    store
        .save_web_bookmark(auth.clone(), Some(id.into()), input)
        .await
        .unwrap();
    assert!(store
        .web_connection(auth.clone(), id.into())
        .await
        .unwrap()
        .password
        .is_none());
    store.delete_web_bookmark(auth, id.into()).await.unwrap();
    assert_eq!(
        store
            .run(move |db| Ok(db.query_row(
                "SELECT count(*) FROM bookmarks WHERE user_id=?1",
                [user],
                |r| r.get::<_, u32>(0)
            )?))
            .await
            .unwrap(),
        1
    );
}

#[test]
fn server_origin_rejects_unsafe_or_ambiguous_addresses() {
    assert!(ycall_web::config::origin(&"a".repeat(513)).is_err());
    assert_eq!(
        ycall_web::config::origin("http://10.1.1.3:3040").unwrap(),
        "http://10.1.1.3:3040"
    );
    assert_eq!(
        ycall_web::config::origin("http://voice.example:3040").unwrap(),
        "http://voice.example:3040"
    );
    for value in [
        "legion.et.net:3040",
        "10.1.1.3:3040",
        "http:legion.et.net:3040",
        "https://user:pass@example.com",
        "https://example.com/path",
        "https://example.com?x=1",
        "https://example.com/#x",
        "ftp://example.com",
        "https://example.com:0",
    ] {
        assert!(ycall_web::config::origin(value).is_err(), "{value}");
    }
    assert_eq!(
        ycall_web::config::origin("https://VOICE.example:443").unwrap(),
        "https://voice.example"
    );
}

#[tokio::test]
async fn account_lock_revokes_all_sessions_and_password_reset_does_not_unlock() {
    let f = Fixture::new().await;
    let (cookie, _) = f.login("alice").await;
    let auth = f
        .store
        .authenticate(cookie.split_once('=').map(|(_, token)| token).unwrap())
        .await
        .unwrap()
        .unwrap();
    for _ in 0..5 {
        assert!(matches!(
            f.store
                .login_code("alice".into(), "wrong-password".into(), String::new())
                .await
                .unwrap(),
            Login::Invalid { .. }
        ));
    }
    assert!(!f.store.session_valid(auth.session_hash).await.unwrap());
    f.store
        .reset_password(
            "cli".into(),
            auth.user.id.clone(),
            "new-password-123".into(),
        )
        .await
        .unwrap();
    assert!(matches!(
        f.store
            .login_code("alice".into(), "new-password-123".into(), String::new())
            .await
            .unwrap(),
        Login::Invalid { .. }
    ));
    f.store.unlock("cli".into(), auth.user.id).await.unwrap();
    assert!(matches!(
        f.store
            .login_code("alice".into(), "new-password-123".into(), String::new())
            .await
            .unwrap(),
        Login::Success { .. }
    ));
}

#[tokio::test]
async fn bookmark_capacity_and_revoked_auth_are_checked_inside_operations() {
    let f = Fixture::new().await;
    let (cookie, _) = f.login("alice").await;
    let auth = f
        .store
        .authenticate(cookie.split_once('=').map(|(_, token)| token).unwrap())
        .await
        .unwrap()
        .unwrap();
    let mut ids = Vec::new();
    for _ in 0..20 {
        let value = f
            .store
            .save_web_bookmark(
                auth.clone(),
                None,
                serde_json::from_value(bookmark()).unwrap(),
            )
            .await
            .unwrap();
        ids.push(value.id);
    }
    assert!(f
        .store
        .save_web_bookmark(
            auth.clone(),
            None,
            serde_json::from_value(bookmark()).unwrap(),
        )
        .await
        .is_err());
    f.store.logout(auth.session_hash.clone()).await.unwrap();
    assert!(f.store.web_bookmarks(auth.clone()).await.is_err());
    assert!(f
        .store
        .save_web_bookmark(
            auth.clone(),
            Some(ids[0].clone()),
            serde_json::from_value(bookmark()).unwrap(),
        )
        .await
        .is_err());
    assert!(f
        .store
        .delete_web_bookmark(auth.clone(), ids[0].clone())
        .await
        .is_err());
    assert!(f.store.web_connection(auth, ids[0].clone()).await.is_err());
}

#[tokio::test]
async fn id_instances_keep_cookies_sessions_and_database_identifiers_separate() {
    let first = Fixture::new().await;
    let second = Fixture::new().await;
    let (cookie_a, csrf_a) = first.login("alice").await;
    let (cookie_b, _) = second.login("alice").await;
    assert_ne!(first.store.service_id(), second.store.service_id());
    assert_ne!(
        cookie_a.split_once('=').unwrap().0,
        cookie_b.split_once('=').unwrap().0
    );
    let both = format!("{cookie_a}; {cookie_b}");
    for fixture in [&first, &second] {
        let (status, me, _) = fixture
            .request(
                "GET",
                "/api/me",
                &both,
                "",
                "https://web.example",
                Value::Null,
            )
            .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(me["user"]["username"], "alice");
    }
    assert_eq!(
        second
            .request(
                "GET",
                "/api/me",
                &cookie_a,
                "",
                "https://web.example",
                Value::Null
            )
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        first
            .request(
                "POST",
                "/api/logout",
                &both,
                &csrf_a,
                "https://web.example",
                Value::Null
            )
            .await
            .0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        second
            .request(
                "GET",
                "/api/me",
                &both,
                "",
                "https://web.example",
                Value::Null
            )
            .await
            .0,
        StatusCode::OK
    );
    let snapshot = second._dir.path().join("backup.sqlite3");
    Store::backup_existing(&second.config.database, &snapshot).unwrap();
    let restored = Store::open(
        &snapshot,
        Secrets::load(&second.config.master_key).unwrap(),
        5,
    )
    .unwrap();
    assert_eq!(restored.service_id(), second.store.service_id());
    assert!(restored
        .authenticate(cookie_b.split_once('=').unwrap().1)
        .await
        .unwrap()
        .is_some());
    let token = cookie_b.split_once('=').unwrap().1;
    let (_, _, migrated) = second
        .request(
            "GET",
            "/api/me",
            &format!("tsw_session={token}"),
            "",
            "https://web.example",
            Value::Null,
        )
        .await;
    assert!(migrated
        .unwrap()
        .starts_with(&format!("{}=", second.store.cookie_name(false))));
    let foreign_token = cookie_a.split_once('=').unwrap().1;
    let forged = format!("{}={foreign_token}", second.store.cookie_name(false));
    assert_eq!(
        second
            .request(
                "GET",
                "/api/me",
                &forged,
                "",
                "https://web.example",
                Value::Null
            )
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn public_cors_requires_exact_origins_and_bounded_headers_and_keeps_csrf() {
    let f = Fixture::new().await;
    for (origin, method, headers, expected) in [
        (
            "https://web.example",
            "POST",
            "content-type,x-csrf-token",
            204,
        ),
        ("https://evil.example", "POST", "content-type", 403),
        (
            "https://web.example.evil.example",
            "POST",
            "content-type",
            403,
        ),
        ("null", "POST", "content-type", 403),
        ("https://web.example", "PATCH", "content-type", 403),
        ("https://web.example", "POST", "authorization", 403),
    ] {
        let response = f
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("OPTIONS")
                    .uri("/api/login")
                    .header("origin", origin)
                    .header("access-control-request-method", method)
                    .header("access-control-request-headers", headers)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status().as_u16(), expected);
        if expected == 204 {
            assert_eq!(response.headers()["access-control-allow-origin"], origin);
            assert_eq!(
                response.headers()["access-control-allow-credentials"],
                "true"
            );
            assert_eq!(response.headers()["cache-control"], "no-store");
        } else if origin != "https://web.example" {
            assert!(response
                .headers()
                .get("access-control-allow-origin")
                .is_none());
        }
    }
    let (cookie, _) = f.login("alice").await;
    assert_eq!(
        f.request(
            "POST",
            "/api/logout",
            &cookie,
            "",
            "https://web.example",
            Value::Null
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let response = f
        .router
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/config")
                .header("origin", "https://web.example")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        response.headers()["access-control-allow-origin"],
        "https://web.example"
    );
    let config: Value =
        serde_json::from_slice(&response.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(config["id_service_id"], f.store.service_id());
    for forbidden in ["database", "master_key", "bind", "upstream"] {
        assert!(config.get(forbidden).is_none());
    }
}

#[tokio::test]
async fn avatars_and_bookmark_icons_are_bounded_account_scoped_and_do_not_rewrite_credentials() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let f = Fixture::new().await;
    let (cookie, csrf) = f.login("alice").await;
    let (other, other_csrf) = f.login("bobby").await;
    let mut seed = 1_u32;
    let noise = image::RgbImage::from_fn(96, 96, |_, _| {
        let mut rgb = [0; 3];
        for byte in &mut rgb {
            seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
            *byte = (seed >> 24) as u8;
        }
        image::Rgb(rgb)
    });
    let mut bytes = std::io::Cursor::new(Vec::new());
    image::DynamicImage::ImageRgb8(noise)
        .write_to(&mut bytes, image::ImageFormat::Png)
        .unwrap();
    let icon = format!(
        "data:image/png;base64,{}",
        STANDARD.encode(bytes.into_inner())
    );
    assert!(icon.len() > 16384);
    let (status, value, _) = f
        .request(
            "PUT",
            "/api/profile",
            &cookie,
            &csrf,
            "https://web.example",
            json!({"avatar":icon}),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{value}");
    assert_eq!(value["avatar"], icon);
    assert_eq!(
        f.request(
            "GET",
            "/api/profile",
            &cookie,
            "",
            "https://web.example",
            Value::Null
        )
        .await
        .1["avatar"],
        icon
    );
    assert!(f
        .request(
            "GET",
            "/api/profile",
            &other,
            "",
            "https://web.example",
            Value::Null
        )
        .await
        .1["avatar"]
        .is_null());
    let saved = f
        .request(
            "POST",
            "/api/ycall-bookmarks",
            &cookie,
            &csrf,
            "https://web.example",
            bookmark(),
        )
        .await
        .1;
    let path = format!(
        "/api/ycall-bookmarks/{}/icon",
        saved["id"].as_str().unwrap()
    );
    let secret: Vec<u8> = f
        .store
        .run(|db| Ok(db.query_row("SELECT password FROM ycall_bookmarks", [], |r| r.get(0))?))
        .await
        .unwrap();
    assert_eq!(
        f.request(
            "PUT",
            &path,
            &cookie,
            &csrf,
            "https://web.example",
            json!({"icon":icon})
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert!(!f
        .request(
            "PUT",
            &path,
            &other,
            &other_csrf,
            "https://web.example",
            json!({"icon":null})
        )
        .await
        .0
        .is_success());
    assert!(!f
        .request(
            "PUT",
            "/api/profile",
            &cookie,
            "bad-csrf",
            "https://web.example",
            json!({"avatar":null})
        )
        .await
        .0
        .is_success());
    assert!(!f
        .request(
            "GET",
            "/api/profile",
            "",
            "",
            "https://web.example",
            Value::Null
        )
        .await
        .0
        .is_success());
    let listed = f
        .request(
            "GET",
            "/api/ycall-bookmarks",
            &cookie,
            "",
            "https://web.example",
            Value::Null,
        )
        .await
        .1;
    assert_eq!(listed[0]["icon"], icon);
    assert_eq!(listed[0]["name"], saved["name"]);
    let retained: Vec<u8> = f
        .store
        .run(|db| Ok(db.query_row("SELECT password FROM ycall_bookmarks", [], |r| r.get(0))?))
        .await
        .unwrap();
    assert_eq!(retained, secret);
    let mut too_wide = std::io::Cursor::new(Vec::new());
    image::DynamicImage::new_rgb8(129, 1)
        .write_to(&mut too_wide, image::ImageFormat::Png)
        .unwrap();
    for bad in [
        "https://external.invalid/image.png".to_owned(),
        "data:image/svg+xml;base64,PHN2Zy8+".into(),
        "data:image/png;base64,eA==".into(),
        format!(
            "data:image/png;base64,{}",
            STANDARD.encode(too_wide.into_inner())
        ),
        "x".repeat(44001),
    ] {
        assert!(!f
            .request(
                "PUT",
                "/api/profile",
                &cookie,
                &csrf,
                "https://web.example",
                json!({"avatar":bad})
            )
            .await
            .0
            .is_success());
        assert!(!f
            .request(
                "PUT",
                &path,
                &cookie,
                &csrf,
                "https://web.example",
                json!({"icon":bad})
            )
            .await
            .0
            .is_success());
    }
    assert_eq!(
        f.request(
            "GET",
            "/api/profile",
            &cookie,
            "",
            "https://web.example",
            Value::Null
        )
        .await
        .1["avatar"],
        icon
    );
    f.store.init_web().await.unwrap();
    assert_eq!(
        f.request(
            "GET",
            "/api/profile",
            &cookie,
            "",
            "https://web.example",
            Value::Null
        )
        .await
        .1["avatar"],
        icon
    );
}

#[tokio::test]
async fn native_transport_keeps_browser_origin_and_csrf_boundaries() {
    let f = Fixture::new().await;
    async fn post(
        f: &Fixture,
        path: &str,
        cookie: &str,
        csrf: &str,
        origin: Option<&str>,
        metadata: bool,
        body: Value,
    ) -> (StatusCode, Value, Option<String>) {
        let mut request = Request::builder()
            .method("POST")
            .uri(path)
            .header("content-type", "application/json")
            .header("x-ycall-native", "1")
            .header("cookie", cookie)
            .header("x-csrf-token", csrf)
            .extension(ConnectInfo(
                "127.0.0.1:12345".parse::<SocketAddr>().unwrap(),
            ));
        if let Some(origin) = origin {
            request = request.header("origin", origin);
        }
        if metadata {
            request = request.header("sec-fetch-site", "cross-site");
        }
        let response = f
            .router
            .clone()
            .oneshot(request.body(Body::from(body.to_string())).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let cookie = response
            .headers()
            .get("set-cookie")
            .map(|v| v.to_str().unwrap().to_owned());
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&body).unwrap_or(Value::Null),
            cookie,
        )
    }
    let input = json!({"username":"alice","password":"test-password-123"});
    assert_eq!(
        post(
            &f,
            "/api/login",
            "",
            "",
            Some("https://evil.example"),
            false,
            input.clone()
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(&f, "/api/login", "", "", None, true, input.clone())
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, session, cookie) = post(&f, "/api/login", "", "", None, false, input).await;
    assert_eq!(status, StatusCode::OK, "{session}");
    let cookie = cookie.unwrap();
    let cookie = cookie.split(';').next().unwrap();
    assert_eq!(
        post(&f, "/api/logout", cookie, "", None, false, Value::Null)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        post(
            &f,
            "/api/logout",
            cookie,
            session["csrf"].as_str().unwrap(),
            None,
            false,
            Value::Null
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    let preflight = Request::builder()
        .method("OPTIONS")
        .uri("/api/login")
        .header("origin", "https://web.example")
        .header("access-control-request-method", "POST")
        .header(
            "access-control-request-headers",
            "x-ycall-native,content-type",
        )
        .body(Body::empty())
        .unwrap();
    assert_eq!(
        f.router.clone().oneshot(preflight).await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
}
