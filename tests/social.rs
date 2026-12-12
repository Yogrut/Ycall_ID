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
        for name in ["alice", "bobby", "charlie"] {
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

use ycall_web::social::{MessageInput, Page};
use ycall_web::store::Auth;
async fn auth(f: &Fixture, name: &str) -> Auth {
    let Login::Success { token, .. } = f
        .store
        .login_code(name.into(), "test-password-123".into(), String::new())
        .await
        .unwrap()
    else {
        panic!("login")
    };
    f.store.authenticate(&token).await.unwrap().unwrap()
}
fn input(text: &str) -> MessageInput {
    MessageInput {
        nonce: uuid::Uuid::new_v4().to_string(),
        text: text.into(),
    }
}
async fn linked(f: &Fixture) -> (Auth, Auth) {
    let a = auth(f, "alice").await;
    let b = auth(f, "bobby").await;
    f.store
        .request_friend(a.clone(), "ＢＯＢＢＹ".into())
        .await
        .unwrap();
    f.store
        .accept_friend(b.clone(), a.user.id.clone())
        .await
        .unwrap();
    (a, b)
}
#[tokio::test]
async fn consent_scope_revocation_and_presence() {
    let f = Fixture::new().await;
    let a = auth(&f, "alice").await;
    let b = auth(&f, "bobby").await;
    let c = auth(&f, "charlie").await;
    assert!(f
        .store
        .request_friend(a.clone(), "alice".into())
        .await
        .is_err());
    assert!(f
        .store
        .request_friend(a.clone(), "absent".into())
        .await
        .is_err());
    assert!(f
        .store
        .send_direct(a.clone(), b.user.id.clone(), input("before consent"))
        .await
        .is_err());
    f.store
        .request_friend(a.clone(), "bobby".into())
        .await
        .unwrap();
    assert!(f
        .store
        .accept_friend(a.clone(), b.user.id.clone())
        .await
        .is_err());
    assert!(f
        .store
        .accept_friend(c.clone(), a.user.id.clone())
        .await
        .is_err());
    assert!(f
        .store
        .request_friend(b.clone(), "alice".into())
        .await
        .is_err());
    assert_eq!(
        f.store
            .friend_state(a.clone())
            .await
            .unwrap()
            .outgoing
            .len(),
        1
    );
    assert_eq!(
        f.store
            .friend_state(b.clone())
            .await
            .unwrap()
            .incoming
            .len(),
        1
    );
    f.store
        .accept_friend(b.clone(), a.user.id.clone())
        .await
        .unwrap();
    assert!(f.store.friend_state(a.clone()).await.unwrap().friends[0].online);
    f.store.logout(b.session_hash.clone()).await.unwrap();
    assert!(!f.store.friend_state(a.clone()).await.unwrap().friends[0].online);
    let sent = f
        .store
        .send_direct(a.clone(), b.user.id.clone(), input("离线留言"))
        .await
        .unwrap();
    assert!(f
        .store
        .direct_messages(c, a.user.id.clone(), Page::default())
        .await
        .is_err());
    assert!(f
        .store
        .direct_messages(b.clone(), a.user.id.clone(), Page::default())
        .await
        .is_err());
    let b = auth(&f, "bobby").await;
    assert_eq!(
        f.store
            .direct_messages(b.clone(), a.user.id.clone(), Page::default())
            .await
            .unwrap()
            .messages[0]
            .id,
        sent.id
    );
    f.store
        .remove_friend(b.clone(), a.user.id.clone())
        .await
        .unwrap();
    assert!(f
        .store
        .direct_messages(a.clone(), b.user.id.clone(), Page::default())
        .await
        .is_err());
    assert!(f
        .store
        .send_direct(b.clone(), a.user.id.clone(), input("removed"))
        .await
        .is_err());
    f.store
        .request_friend(a.clone(), "bobby".into())
        .await
        .unwrap();
    f.store
        .accept_friend(b.clone(), a.user.id.clone())
        .await
        .unwrap();
    assert_eq!(
        f.store
            .direct_messages(b, a.user.id, Page::default())
            .await
            .unwrap()
            .messages[0]
            .text,
        "离线留言"
    );
}
#[tokio::test]
async fn idempotency_pagination_encryption_and_reopen() {
    let f = Fixture::new().await;
    let (a, b) = linked(&f).await;
    let first = input("秘密内容 unique content");
    let (x, y) = tokio::join!(
        f.store
            .send_direct(a.clone(), b.user.id.clone(), first.clone()),
        f.store
            .send_direct(a.clone(), b.user.id.clone(), first.clone())
    );
    let x = x.unwrap();
    assert_eq!(x.id, y.unwrap().id);
    assert!(f
        .store
        .send_direct(
            a.clone(),
            b.user.id.clone(),
            MessageInput {
                nonce: first.nonce.clone(),
                text: "different".into()
            }
        )
        .await
        .is_err());
    for i in 0..54 {
        f.store
            .send_direct(a.clone(), b.user.id.clone(), input(&format!("message {i}")))
            .await
            .unwrap();
    }
    let latest = f
        .store
        .direct_messages(a.clone(), b.user.id.clone(), Page::default())
        .await
        .unwrap();
    assert_eq!(latest.messages.len(), 50);
    assert!(latest.more);
    let older = f
        .store
        .direct_messages(
            a.clone(),
            b.user.id.clone(),
            Page {
                before: Some(latest.messages[0].seq),
                after: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(older.messages.len(), 5);
    assert!(!older.more);
    assert_eq!(older.messages[0].id, x.id);
    let page = f
        .store
        .direct_messages(
            a.clone(),
            b.user.id.clone(),
            Page {
                after: Some(0),
                before: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(page.messages.len(), 50);
    assert!(page.more);
    assert_eq!(page.messages[0].id, x.id);
    let rest = f
        .store
        .direct_messages(
            a.clone(),
            b.user.id.clone(),
            Page {
                after: Some(page.messages[49].seq),
                before: None,
            },
        )
        .await
        .unwrap();
    assert_eq!(rest.messages.len(), 5);
    assert!(!rest.more);
    assert!(f
        .store
        .direct_messages(
            a.clone(),
            b.user.id.clone(),
            Page {
                after: Some(0),
                before: Some(1)
            }
        )
        .await
        .is_err());
    let db = rusqlite::Connection::open(&f.config.database).unwrap();
    let body: Vec<u8> = db
        .query_row(
            "SELECT body FROM social_messages WHERE id=?1",
            [&x.id],
            |r| r.get(0),
        )
        .unwrap();
    assert!(!body
        .windows("秘密内容 unique content".len())
        .any(|w| w == "秘密内容 unique content".as_bytes()));
    drop(db);
    let reopened = Store::open(
        &f.config.database,
        Secrets::load(&f.config.master_key).unwrap(),
        5,
    )
    .unwrap();
    reopened.init_web().await.unwrap();
    assert_eq!(
        reopened
            .direct_messages(
                b.clone(),
                a.user.id.clone(),
                Page {
                    after: Some(0),
                    before: None
                }
            )
            .await
            .unwrap()
            .messages[0]
            .text,
        "秘密内容 unique content"
    );
    let wrong = f._dir.path().join("wrong.key");
    assert!(Store::open(&f.config.database, Secrets::load(&wrong).unwrap(), 5).is_err());
    for text in ["", "\u{0001}"] {
        assert!(f
            .store
            .send_direct(a.clone(), b.user.id.clone(), input(text))
            .await
            .is_err());
    }
    assert!(f
        .store
        .send_direct(a.clone(), b.user.id.clone(), input(&"字".repeat(4001)))
        .await
        .is_err());
    let ban = b.user.id.clone();
    f.store
        .run(move |db| {
            db.execute("UPDATE users SET banned=1 WHERE id=?1", [ban])?;
            Ok(())
        })
        .await
        .unwrap();
    assert!(f
        .store
        .send_direct(a.clone(), b.user.id.clone(), input("banned"))
        .await
        .is_err());
    assert!(f
        .store
        .direct_messages(b, a.user.id, Page::default())
        .await
        .is_err());
}
#[tokio::test]
async fn http_auth_csrf_limits_and_watch() {
    let f = Fixture::new().await;
    let (a, b) = linked(&f).await;
    let (cookie, csrf) = f.login("alice").await;
    let path = format!("/api/social/messages/{}", b.user.id);
    let body = json!({"nonce":uuid::Uuid::new_v4().to_string(),"text":"router message"});
    for (c, t, o, expected) in [
        ("", "", "https://web.example", StatusCode::UNAUTHORIZED),
        (
            cookie.as_str(),
            "",
            "https://web.example",
            StatusCode::FORBIDDEN,
        ),
        (
            cookie.as_str(),
            csrf.as_str(),
            "https://evil.example",
            StatusCode::FORBIDDEN,
        ),
    ] {
        assert_eq!(
            f.request("POST", &path, c, t, o, body.clone()).await.0,
            expected
        );
    }
    for _ in 0..60 {
        assert_eq!(
            f.request(
                "POST",
                &path,
                &cookie,
                &csrf,
                "https://web.example",
                body.clone()
            )
            .await
            .0,
            StatusCode::OK
        );
    }
    assert_eq!(
        f.request("POST", &path, &cookie, &csrf, "https://web.example", body)
            .await
            .0,
        StatusCode::TOO_MANY_REQUESTS
    );
    let revision = f.store.social_version(a).await.unwrap();
    let version = f
        .request(
            "GET",
            "/api/social/watch?after=0",
            &cookie,
            "",
            "",
            Value::Null,
        )
        .await;
    assert_eq!(version.0, StatusCode::OK);
    assert_eq!(version.1["revision"], revision);
    for _ in 0..10 {
        assert_eq!(
            f.request(
                "POST",
                "/api/social/friends",
                &cookie,
                &csrf,
                "https://web.example",
                json!({"username":"absent"})
            )
            .await
            .0,
            StatusCode::NOT_FOUND
        );
    }
    assert_eq!(
        f.request(
            "POST",
            "/api/social/friends",
            &cookie,
            &csrf,
            "https://web.example",
            json!({"username":"absent"})
        )
        .await
        .0,
        StatusCode::TOO_MANY_REQUESTS
    );
}
#[tokio::test]
async fn relationship_limit_counts_pending_requests_in_both_directions() {
    let f = Fixture::new().await;
    let a = auth(&f, "alice").await;
    let c = auth(&f, "charlie").await;
    f.store.run(|db| {
        let tx=db.transaction()?;
        for n in 0..100 {
            let name=format!("friend{n}");
            tx.execute("INSERT INTO users(id,username,normalized,password_hash,role) SELECT ?1,?2,?2,password_hash,'user' FROM users WHERE normalized='bobby'",rusqlite::params![uuid::Uuid::new_v4().to_string(),name])?;
        }
        tx.commit()?;Ok(())
    }).await.unwrap();
    for n in 0..100 {
        f.store
            .request_friend(a.clone(), format!("friend{n}"))
            .await
            .unwrap();
    }
    assert_eq!(
        f.store
            .friend_state(a.clone())
            .await
            .unwrap()
            .outgoing
            .len(),
        100
    );
    assert!(f.store.request_friend(a, "bobby".into()).await.is_err());
    assert!(f.store.request_friend(c, "alice".into()).await.is_err());
}

#[tokio::test]
async fn message_attachments_are_atomic_encrypted_idempotent_and_friend_scoped() {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use ycall_web::social::AttachmentInput;
    let f = Fixture::new().await;
    let (a, b) = linked(&f).await;
    let peer = b.user.id.clone();
    let c = auth(&f, "charlie").await;
    let old = f
        .store
        .send_direct(a.clone(), b.user.id.clone(), input("old text"))
        .await
        .unwrap();
    let (cookie, csrf) = f.login("alice").await;
    let bytes = b"private attachment contents".repeat(1300);
    let nonce = uuid::Uuid::new_v4().to_string();
    let payload = json!({"nonce":nonce,"text":"","file":{"name":"private.png","data":STANDARD.encode(&bytes)}});
    let path = format!("/api/social/messages/{}/attachment", b.user.id);
    assert_eq!(
        f.request(
            "POST",
            &path,
            &cookie,
            "wrong",
            "https://web.example",
            payload.clone()
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let (status, message, _) = f
        .request(
            "POST",
            &path,
            &cookie,
            &csrf,
            "https://web.example",
            payload.clone(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{message}");
    assert_eq!(message["file"]["size"], bytes.len());
    let id = message["id"].as_str().unwrap().to_owned();
    assert_eq!(
        f.request(
            "POST",
            &path,
            &cookie,
            &csrf,
            "https://web.example",
            payload.clone()
        )
        .await
        .1,
        message
    );
    let mut changed = payload.clone();
    changed["file"]["data"] = json!(STANDARD.encode(b"changed"));
    assert_eq!(
        f.request(
            "POST",
            &path,
            &cookie,
            &csrf,
            "https://web.example",
            changed
        )
        .await
        .0,
        StatusCode::CONFLICT
    );
    assert!(f
        .store
        .send_direct(
            a.clone(),
            b.user.id.clone(),
            MessageInput {
                nonce,
                text: String::new()
            }
        )
        .await
        .is_err());
    let page = f
        .store
        .direct_messages(b.clone(), a.user.id.clone(), Page::default())
        .await
        .unwrap();
    assert_eq!(page.messages.len(), 2);
    assert_eq!(page.messages[0].id, old.id);
    assert!(page.messages[0].file.is_none());
    let (b_cookie, b_csrf) = f.login("bobby").await;
    let download_path = format!("/api/social/messages/{}/{id}/attachment", a.user.id);
    let (status, http_file, _) = f
        .request(
            "GET",
            &download_path,
            &b_cookie,
            &b_csrf,
            "https://web.example",
            Value::Null,
        )
        .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(http_file["name"], "private.png");
    assert_eq!(
        STANDARD
            .decode(http_file["data"].as_str().unwrap())
            .unwrap(),
        bytes
    );
    let downloaded = f
        .store
        .direct_file(b.clone(), a.user.id.clone(), id.clone())
        .await
        .unwrap();
    assert_eq!(STANDARD.decode(downloaded.data).unwrap(), bytes);
    assert!(f
        .store
        .direct_file(c, a.user.id.clone(), id.clone())
        .await
        .is_err());
    let check = id.clone();
    f.store
        .run(move |db| {
            let (name, data): (Vec<u8>, Vec<u8>) = db.query_row(
                "SELECT name,data FROM social_message_files WHERE message=?1",
                [check],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            assert!(!name.windows(7).any(|w| w == b"private"));
            assert!(!data.windows(7).any(|w| w == b"private"));
            assert_eq!(
                db.query_row("SELECT COUNT(*) FROM social_message_files", [], |r| r
                    .get::<_, u32>(0))?,
                1
            );
            Ok(())
        })
        .await
        .unwrap();
    let backup = f._dir.path().join("attachment-backup.sqlite3");
    Store::backup_existing(&f.config.database, &backup).unwrap();
    let restored = Store::open(&backup, Secrets::load(&f.config.master_key).unwrap(), 5).unwrap();
    restored.init_web().await.unwrap();
    assert!(restored
        .direct_file(b.clone(), a.user.id.clone(), id.clone())
        .await
        .is_ok());
    f.store
        .remove_friend(b.clone(), a.user.id.clone())
        .await
        .unwrap();
    assert!(f
        .store
        .direct_file(b.clone(), a.user.id.clone(), id)
        .await
        .is_err());
    let legacy = f._dir.path().join("legacy-v8.sqlite3");
    Store::backup_existing(&f.config.database, &legacy).unwrap();
    let db = rusqlite::Connection::open(&legacy).unwrap();
    db.execute(
        "DELETE FROM social_messages WHERE id=?1",
        [&message["id"].as_str().unwrap()],
    )
    .unwrap();
    db.execute_batch("DROP TABLE social_message_files; DROP TRIGGER social_chat_peers_remove; DROP TABLE social_chat_keys; DROP TABLE social_chat_peers; PRAGMA user_version=8;")
        .unwrap();
    drop(db);
    let migrated = Store::open(&legacy, Secrets::load(&f.config.master_key).unwrap(), 5).unwrap();
    migrated.init_web().await.unwrap();
    assert_eq!(
        serde_json::to_value(migrated.identity_state(a.clone()).await.unwrap()).unwrap(),
        serde_json::to_value(f.store.identity_state(a.clone()).await.unwrap()).unwrap()
    );
    migrated
        .request_friend(a.clone(), "bobby".into())
        .await
        .unwrap();
    migrated
        .accept_friend(b.clone(), a.user.id.clone())
        .await
        .unwrap();
    let history = migrated
        .direct_messages(a.clone(), peer.clone(), Page::default())
        .await
        .unwrap();
    assert_eq!(history.messages.len(), 1);
    assert_eq!(history.messages[0].id, old.id);
    assert_eq!(history.messages[0].text, "old text");
    // No nonce or message is reserved when payload validation or quota fails.
    let bad = AttachmentInput {
        name: "bad.bin".into(),
        data: STANDARD.encode(vec![0; 8 * 1024 * 1024 + 1]),
    };
    assert!(restored
        .send_direct_file(a.clone(), peer.clone(), input(""), Some(bad))
        .await
        .is_err());
    restored
        .run(|db| {
            db.execute("UPDATE social_message_files SET size=268435456", [])?;
            Ok(())
        })
        .await
        .unwrap();
    let failed = restored
        .send_direct_file(
            a.clone(),
            peer.clone(),
            input(""),
            Some(AttachmentInput {
                name: "new.bin".into(),
                data: STANDARD.encode(b"new"),
            }),
        )
        .await;
    assert!(failed.unwrap_err().to_string().contains("存储已达上限"));
    assert_eq!(
        restored
            .direct_messages(a, peer, Page::default())
            .await
            .unwrap()
            .messages
            .len(),
        2
    );
}

#[tokio::test]
async fn block_preserves_consent_unblock_restores_and_profile_updates_friend_projection() {
    let f = Fixture::new().await;
    let (a, b) = linked(&f).await;
    f.store
        .send_direct(a.clone(), b.user.id.clone(), input("history"))
        .await
        .unwrap();
    let before = f.store.social_version(a.clone()).await.unwrap();
    let mut png = std::io::Cursor::new(Vec::new());
    image::DynamicImage::new_rgb8(2, 2)
        .write_to(&mut png, image::ImageFormat::Png)
        .unwrap();
    use base64::Engine;
    let avatar = format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(png.into_inner())
    );
    f.store
        .profile(
            b.clone(),
            Some(ycall_web::profiles::Profile {
                avatar: Some(avatar.clone()),
            }),
        )
        .await
        .unwrap();
    assert!(f.store.social_version(a.clone()).await.unwrap() > before);
    assert_eq!(
        f.store.friend_state(a.clone()).await.unwrap().friends[0]
            .avatar
            .as_deref(),
        Some(avatar.as_str())
    );
    f.store
        .block_friend(a.clone(), b.user.id.clone(), true)
        .await
        .unwrap();
    assert!(f
        .store
        .friend_state(a.clone())
        .await
        .unwrap()
        .friends
        .is_empty());
    assert!(f
        .store
        .send_direct(b.clone(), a.user.id.clone(), input("blocked"))
        .await
        .is_err());
    f.store
        .block_friend(a.clone(), b.user.id.clone(), false)
        .await
        .unwrap();
    assert_eq!(
        f.store.friend_state(a.clone()).await.unwrap().friends.len(),
        1
    );
    f.store
        .send_direct(b.clone(), a.user.id.clone(), input("restored"))
        .await
        .unwrap();
}
