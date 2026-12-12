//! Real HTTP between two independently stored temporary IDs. No installed
//! server, browser profile, deployment environment or user database is used.
use anyhow::Result;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{future::IntoFuture, time::Duration};
use tokio::{net::TcpListener, sync::watch, task::JoinHandle};
use ycall_web::{
    app::{self, App, Shared},
    config::Config,
    crypto::Secrets,
    federation::{PeerSettings, Service, Settings},
    store::Store,
};

struct Login {
    id: String,
    cookie: String,
    csrf: String,
}
struct Node {
    _dir: tempfile::TempDir,
    app: Shared,
    origin: String,
    key: String,
    client: reqwest::Client,
    listener: Option<TcpListener>,
    server: Option<JoinHandle<std::io::Result<()>>>,
    stop: Option<watch::Sender<bool>>,
}
impl Node {
    async fn new(name: &str) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin = format!("http://{}", listener.local_addr().unwrap());
        let config = Config {
            bind: listener.local_addr().unwrap(),
            admin: None,
            database: directory.path().join("id.sqlite3"),
            master_key: directory.path().join("master.key"),
            origins: vec!["http://web.test".into()],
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
        store
            .create_user(
                name.into(),
                "test-password-123".into(),
                tsw_protocol::Role::User,
                "test".into(),
            )
            .await
            .unwrap();
        let key = store.federation_public_key().await.unwrap();
        Self {
            _dir: directory,
            app: App::new(config, store),
            origin,
            key,
            client: reqwest::Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(5))
                .build()
                .unwrap(),
            listener: Some(listener),
            server: None,
            stop: None,
        }
    }
    async fn configure(&self, other: &Self) {
        Service::initialize(
            &self.app,
            Settings {
                origin: self.origin.clone(),
                peers: vec![PeerSettings {
                    origin: other.origin.clone(),
                    public_key: other.key.clone(),
                }],
                allow_loopback_http: false,
                discovery: false,
            },
        )
        .await
        .unwrap();
    }
    async fn start(&mut self) {
        let listener = match self.listener.take() {
            Some(v) => v,
            None => TcpListener::bind(self.app.config.bind).await.unwrap(),
        };
        let (stop, mut receiver) = watch::channel(false);
        self.stop = Some(stop);
        let router = app::router(self.app.clone())
            .into_make_service_with_connect_info::<std::net::SocketAddr>();
        self.server = Some(tokio::spawn(
            axum::serve(listener, router)
                .with_graceful_shutdown(async move {
                    let _ = receiver.changed().await;
                })
                .into_future(),
        ));
    }
    async fn stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.send(true).unwrap();
        }
        if let Some(server) = self.server.take() {
            tokio::time::timeout(Duration::from_secs(3), server)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
        }
    }
    async fn login(&self, name: &str) -> Login {
        let response = self
            .client
            .post(format!("{}/api/login", self.origin))
            .header("origin", "http://web.test")
            .json(&json!({"username":name,"password":"test-password-123"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let cookie = response.headers()["set-cookie"]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let body: Value = response.json().await.unwrap();
        Login {
            id: body["user"]["id"].as_str().unwrap().into(),
            cookie,
            csrf: body["csrf"].as_str().unwrap().into(),
        }
    }
    async fn call(&self, method: &str, path: &str, auth: &Login, body: Value) -> (u16, Value) {
        let response = self
            .client
            .request(method.parse().unwrap(), format!("{}{path}", self.origin))
            .header("origin", "http://web.test")
            .header("cookie", &auth.cookie)
            .header("x-csrf-token", &auth.csrf)
            .json(&body)
            .send()
            .await
            .unwrap();
        let code = response.status().as_u16();
        let bytes = response.bytes().await.unwrap();
        (code, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
    async fn state(&self, auth: &Login) -> Value {
        let (code, state) = self
            .call("GET", "/api/social/friends", auth, Value::Null)
            .await;
        assert_eq!(code, 200, "{state}");
        state
    }
    async fn pump(&self) {
        for _ in 0..20 {
            if !self
                .app
                .federation
                .get()
                .unwrap()
                .deliver_one(&self.app)
                .await
                .unwrap()
            {
                return;
            }
        }
        panic!("outbox did not reach a finite idle state")
    }
    async fn signed(&self, target: &str, action: &str, payload: Value, expired: bool) -> String {
        let blob = self
            .app
            .store
            .run(|db| {
                Ok(db.query_row(
                    "SELECT value FROM metadata WHERE name='federation-signing-key'",
                    [],
                    |r| r.get::<_, Vec<u8>>(0),
                )?)
            })
            .await
            .unwrap();
        let secret = zeroize::Zeroizing::new(
            self.app
                .store
                .secrets
                .open(
                    "federation-key",
                    self.app.store.service_id(),
                    "active",
                    &blob,
                )
                .unwrap(),
        );
        let mut header = Header::new(Algorithm::ES256);
        header.typ = Some("ycall-id+jwt".into());
        header.kid =
            Some(URL_SAFE_NO_PAD.encode(Sha256::digest(STANDARD.decode(&self.key).unwrap())));
        let iat = ycall_web::store::now() - if expired { 600 } else { 0 };
        encode(&header,&json!({"iss":self.origin,"aud":target,"iat":iat,"exp":iat+300,"action":action,"payload":payload}),&EncodingKey::from_ec_der(&secret)).unwrap()
    }
    async fn receive(&self, source: &Node, token: String) -> u16 {
        self.client
            .post(format!("{}/federation/v1/event", self.origin))
            .header("x-ycall-origin", &source.origin)
            .body(token)
            .send()
            .await
            .unwrap()
            .status()
            .as_u16()
    }
}
impl Drop for Node {
    fn drop(&mut self) {
        if let Some(task) = &self.server {
            task.abort();
        }
    }
}
async fn pair() -> (Node, Node, Login, Login, String, String) {
    let mut a = Node::new("alice").await;
    let mut b = Node::new("bobby").await;
    a.configure(&b).await;
    b.configure(&a).await;
    a.start().await;
    b.start().await;
    let alice = a.login("alice").await;
    let bob = b.login("bobby").await;
    let address = format!("bobby@{}", b.origin);
    assert_eq!(
        a.call(
            "POST",
            "/api/social/friends",
            &alice,
            json!({"username":address})
        )
        .await
        .0,
        204
    );
    a.pump().await;
    let bob_on_a = a.state(&alice).await["outgoing"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    let alice_on_b = b.state(&bob).await["incoming"][0]["id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(bob_on_a, bob.id);
    assert_ne!(alice_on_b, alice.id);
    assert_eq!(
        b.call(
            "POST",
            &format!("/api/social/friends/{alice_on_b}/accept"),
            &bob,
            Value::Null
        )
        .await
        .0,
        204
    );
    b.pump().await;
    assert_eq!(
        a.state(&alice).await["friends"].as_array().unwrap().len(),
        1
    );
    (a, b, alice, bob, bob_on_a, alice_on_b)
}
#[tokio::test]
async fn two_ids_confirm_chat_attach_deduplicate_and_revoke_without_voice_servers() -> Result<()> {
    let (mut a, mut b, alice, bob, bob_on_a, alice_on_b) = pair().await;
    let input = json!({"nonce":uuid::Uuid::new_v4().to_string(),"text":"cross ID private message"});
    let path = format!("/api/social/messages/{bob_on_a}");
    let (code, message) = a.call("POST", &path, &alice, input.clone()).await;
    assert_eq!(code, 200, "{message}");
    assert_eq!(message["delivery"], "pending");
    let duplicate = a.call("POST", &path, &alice, input.clone()).await.1;
    assert_eq!(duplicate["id"], message["id"]);
    a.pump().await;
    let history = a.call("GET", &path, &alice, Value::Null).await.1;
    assert_eq!(history["messages"][0]["delivery"], "delivered");
    let other_path = format!("/api/social/messages/{alice_on_b}");
    let history = b.call("GET", &other_path, &bob, Value::Null).await.1;
    assert_eq!(history["messages"].as_array().unwrap().len(), 1);
    assert_eq!(history["messages"][0]["text"], input["text"]);
    let file = json!({"name":"small.txt","data":STANDARD.encode(b"attachment bytes")});
    let (code, sent) = b
        .call(
            "POST",
            &format!("{other_path}/attachment"),
            &bob,
            json!({"nonce":uuid::Uuid::new_v4().to_string(),"text":"reply","file":file}),
        )
        .await;
    assert_eq!(code, 200, "{sent}");
    b.pump().await;
    let history = a.call("GET", &path, &alice, Value::Null).await.1;
    let received = &history["messages"][1];
    assert_eq!(received["text"], "reply");
    let file_path = format!("{path}/{}/attachment", received["id"].as_str().unwrap());
    assert_eq!(a.call("GET", &file_path, &alice, Value::Null).await.1, file);
    a.app
        .store
        .create_user(
            "charlie".into(),
            "test-password-123".into(),
            tsw_protocol::Role::User,
            "test".into(),
        )
        .await?;
    let charlie = a.login("charlie").await;
    assert_eq!(a.call("GET", &path, &charlie, Value::Null).await.0, 403);
    assert_eq!(
        a.call("GET", &file_path, &charlie, Value::Null).await.0,
        403
    );
    assert_eq!(
        b.call(
            "POST",
            &format!("/api/social/friends/{alice_on_b}/block"),
            &bob,
            Value::Null
        )
        .await
        .0,
        204
    );
    b.pump().await;
    // A block is private and reversible, not a federated unfriend.
    assert_eq!(
        a.state(&alice).await["friends"].as_array().unwrap().len(),
        1
    );
    let blocked_message =
        json!({"nonce":uuid::Uuid::new_v4().to_string(),"text":"blocked delivery"});
    assert_eq!(a.call("POST", &path, &alice, blocked_message).await.0, 200);
    a.pump().await;
    let blocked_history = a.call("GET", &path, &alice, Value::Null).await.1;
    assert_eq!(
        blocked_history["messages"]
            .as_array()
            .unwrap()
            .last()
            .unwrap()["delivery"],
        "rejected"
    );
    assert_eq!(b.state(&bob).await["blocked"].as_array().unwrap().len(), 1);
    assert_eq!(
        b.call(
            "DELETE",
            &format!("/api/social/friends/{alice_on_b}/block"),
            &bob,
            Value::Null
        )
        .await
        .0,
        204
    );
    assert!(b.state(&bob).await.get("blocked").is_none());
    assert_eq!(b.state(&bob).await["friends"].as_array().unwrap().len(), 1);
    assert_eq!(
        a.call(
            "POST",
            &path,
            &alice,
            json!({"nonce":uuid::Uuid::new_v4().to_string(),"text":"restored"})
        )
        .await
        .0,
        200
    );
    a.pump().await;
    let restored = b.call("GET", &other_path, &bob, Value::Null).await.1;
    assert_eq!(
        restored["messages"].as_array().unwrap().last().unwrap()["text"],
        "restored"
    );
    let db = rusqlite::Connection::open(&a.app.config.database)?;
    assert_eq!(
        db.query_row("SELECT count(*) FROM users WHERE id=?1", [bob_on_a], |r| {
            r.get::<_, u32>(0)
        })?,
        0
    );
    let sealed: Vec<u8> =
        db.query_row("SELECT body FROM social_messages LIMIT 1", [], |r| r.get(0))?;
    assert!(!String::from_utf8_lossy(&sealed).contains("cross ID private message"));
    a.stop().await;
    b.stop().await;
    Ok(())
}
#[tokio::test]
async fn offline_delivery_survives_reopen_and_expires_with_a_finite_budget() -> Result<()> {
    let (mut a, mut b, alice, bob, bob_on_a, alice_on_b) = pair().await;
    b.stop().await;
    let path = format!("/api/social/messages/{bob_on_a}");
    let (code, sent) = a
        .call(
            "POST",
            &path,
            &alice,
            json!({"nonce":uuid::Uuid::new_v4().to_string(),"text":"offline retained"}),
        )
        .await;
    assert_eq!(code, 200, "{sent}");
    a.pump().await;
    assert_eq!(
        a.call("GET", &path, &alice, Value::Null).await.1["messages"][0]["delivery"],
        "pending"
    );
    a.stop().await;
    let config = a.app.config.clone();
    let original_key = a.key.clone();
    let store = Store::open(&config.database, Secrets::load(&config.master_key)?, 5)?;
    store.init_web().await?;
    a.app = App::new(config, store);
    a.configure(&b).await;
    a.start().await;
    assert_eq!(a.app.store.federation_public_key().await?, original_key);
    a.app
        .store
        .run(|db| {
            db.execute(
                "UPDATE federation_outbox SET next_at=0 WHERE state='pending'",
                [],
            )?;
            Ok(())
        })
        .await?;
    b.start().await;
    a.pump().await;
    assert_eq!(
        b.call(
            "GET",
            &format!("/api/social/messages/{alice_on_b}"),
            &bob,
            Value::Null
        )
        .await
        .1["messages"][0]["text"],
        "offline retained"
    );
    b.stop().await;
    let (code, sent) = a
        .call(
            "POST",
            &path,
            &alice,
            json!({"nonce":uuid::Uuid::new_v4().to_string(),"text":"must expire"}),
        )
        .await;
    assert_eq!(code, 200, "{sent}");
    a.app
        .store
        .run(|db| {
            db.execute(
                "UPDATE federation_outbox SET attempts=10 WHERE state='pending'",
                [],
            )?;
            Ok(())
        })
        .await?;
    a.pump().await;
    assert_eq!(
        a.call("GET", &path, &alice, Value::Null).await.1["messages"][1]["delivery"],
        "expired"
    );
    a.stop().await;
    Ok(())
}
#[tokio::test]
async fn signed_events_reject_forgery_replay_changes_wrong_audience_and_old_relationships(
) -> Result<()> {
    let (mut a, mut b, alice, bob, bob_on_a, alice_on_b) = pair().await;
    let db = rusqlite::Connection::open(&a.app.config.database)?;
    let relation: String = db.query_row(
        "SELECT token FROM federation_relations WHERE owner=?1 AND peer=?2",
        rusqlite::params![alice.id, bob_on_a],
        |r| r.get(0),
    )?;
    let event = json!({"id":uuid::Uuid::new_v4().to_string(),"created":ycall_web::store::now(),"sender":{"id":alice.id,"name":"alice"},"recipient":bob.id,"relation":relation,"action":{"type":"message","nonce":uuid::Uuid::new_v4().to_string(),"text":"signed once","file":null}});
    let token = a.signed(&b.origin, "event", event.clone(), false).await;
    assert_eq!(b.receive(&a, token.clone()).await, 204);
    assert_eq!(b.receive(&a, token.clone()).await, 204);
    let history = b
        .call(
            "GET",
            &format!("/api/social/messages/{alice_on_b}"),
            &bob,
            Value::Null,
        )
        .await
        .1;
    assert_eq!(history["messages"].as_array().unwrap().len(), 1);
    let mut changed = event.clone();
    changed["action"]["text"] = json!("same event other body");
    assert_eq!(
        b.receive(&a, a.signed(&b.origin, "event", changed, false).await)
            .await,
        409
    );
    assert_eq!(
        b.receive(&a, a.signed(&a.origin, "event", event.clone(), false).await)
            .await,
        403
    );
    assert_eq!(
        b.receive(
            &a,
            a.signed(&b.origin, "resolve", event.clone(), false).await
        )
        .await,
        403
    );
    assert_eq!(
        b.receive(&a, a.signed(&b.origin, "event", event.clone(), true).await)
            .await,
        403
    );
    let forged = encode(
        &Header::new(Algorithm::HS256),
        &event,
        &EncodingKey::from_secret(b"not-the-ID-key"),
    )?;
    assert_eq!(b.receive(&a, forged).await, 403);
    assert_eq!(
        b.client
            .post(format!("{}/federation/v1/event", b.origin))
            .header("x-ycall-origin", "https://unknown.example")
            .body(token)
            .send()
            .await?
            .status(),
        403
    );
    assert_eq!(
        b.call(
            "DELETE",
            &format!("/api/social/friends/{alice_on_b}"),
            &bob,
            Value::Null
        )
        .await
        .0,
        204
    );
    let mut stale = event;
    stale["id"] = json!(uuid::Uuid::new_v4().to_string());
    stale["action"]["nonce"] = json!(uuid::Uuid::new_v4().to_string());
    assert_eq!(
        b.receive(&a, a.signed(&b.origin, "event", stale, false).await)
            .await,
        410
    );
    a.stop().await;
    b.stop().await;
    Ok(())
}

#[tokio::test]
async fn banned_sender_cancels_queued_messages_before_network_delivery() -> Result<()> {
    let (mut a, mut b, alice, bob, bob_on_a, alice_on_b) = pair().await;
    let path = format!("/api/social/messages/{bob_on_a}");
    assert_eq!(
        a.call(
            "POST",
            &path,
            &alice,
            json!({
                "nonce": uuid::Uuid::new_v4().to_string(), "text": "cancel after ban"
            })
        )
        .await
        .0,
        200
    );
    let owner = alice.id.clone();
    a.app
        .store
        .run(move |db| {
            db.execute("UPDATE users SET banned=1 WHERE id=?1", [owner])?;
            Ok(())
        })
        .await?;
    a.pump().await;
    let (state, bytes): (String, usize) = a
        .app
        .store
        .run(|db| {
            Ok(db.query_row(
                "SELECT state,length(payload) FROM federation_outbox WHERE state='cancelled'",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?)
        })
        .await?;
    assert_eq!(state, "cancelled");
    assert_eq!(bytes, 0);
    assert_eq!(
        b.call(
            "GET",
            &format!("/api/social/messages/{alice_on_b}"),
            &bob,
            Value::Null
        )
        .await
        .1["messages"],
        json!([])
    );
    a.stop().await;
    b.stop().await;
    Ok(())
}

#[tokio::test]
async fn outbox_overload_rolls_back_the_message_and_shutdown_cancels_network_wait() -> Result<()> {
    let (mut a, mut b, alice, _bob, bob_on_a, _alice_on_b) = pair().await;
    let owner = alice.id.clone();
    let peer = bob_on_a.clone();
    a.app.store.run(move |db| {
        let tx = db.transaction()?;
        for _ in 0..100 {
            tx.execute("INSERT INTO federation_outbox(id,owner,peer,payload,created,next_at) VALUES(?1,?2,?3,X'',?4,?4)", rusqlite::params![uuid::Uuid::new_v4().to_string(),owner,peer,ycall_web::store::now()])?;
        }
        tx.commit()?;
        Ok(())
    }).await?;
    let path = format!("/api/social/messages/{bob_on_a}");
    assert_eq!(
        a.call(
            "POST",
            &path,
            &alice,
            json!({"nonce":uuid::Uuid::new_v4().to_string(),"text":"overload must not insert"})
        )
        .await
        .0,
        429
    );
    assert_eq!(
        a.call("GET", &path, &alice, Value::Null).await.1["messages"],
        json!([])
    );
    a.app
        .store
        .run(|db| {
            db.execute("DELETE FROM federation_outbox WHERE state='pending'", [])?;
            Ok(())
        })
        .await?;
    assert_eq!(
        a.call(
            "POST",
            &path,
            &alice,
            json!({"nonce":uuid::Uuid::new_v4().to_string(),"text":"cancel network wait"})
        )
        .await
        .0,
        200
    );
    b.stop().await;
    let silent = TcpListener::bind(b.app.config.bind).await?;
    let (stop, receiver) = watch::channel(false);
    let worker = tokio::spawn(
        a.app
            .federation
            .get()
            .unwrap()
            .clone()
            .run(a.app.clone(), receiver),
    );
    let (_socket, _) = tokio::time::timeout(Duration::from_secs(3), silent.accept()).await??;
    stop.send(true)?;
    tokio::time::timeout(Duration::from_secs(1), worker).await???;
    let state: String = a
        .app
        .store
        .run(|db| {
            Ok(db.query_row(
                "SELECT state FROM federation_outbox WHERE state='pending'",
                [],
                |r| r.get(0),
            )?)
        })
        .await?;
    assert_eq!(state, "pending");
    a.stop().await;
    Ok(())
}

#[tokio::test]
async fn federation_is_optional_pinned_and_rejects_silent_readdressing() -> Result<()> {
    let mut a = Node::new("alice").await;
    a.start().await;
    assert_eq!(
        a.client
            .get(format!("{}/federation/v1/key", a.origin))
            .send()
            .await?
            .status(),
        404
    );
    for setting in [
        Settings {
            origin: "ftp://192.0.2.1".into(),
            peers: vec![],
            allow_loopback_http: true,
            discovery: false,
        },
        Settings {
            origin: "192.168.2.131:3042".into(),
            peers: vec![],
            allow_loopback_http: false,
            discovery: false,
        },
        Settings {
            origin: a.origin.clone(),
            peers: vec![PeerSettings {
                origin: "https://example.test".into(),
                public_key: "invalid".into(),
            }],
            allow_loopback_http: true,
            discovery: false,
        },
        Settings {
            origin: a.origin.clone(),
            peers: vec![PeerSettings {
                origin: a.origin.clone(),
                public_key: a.key.clone(),
            }],
            allow_loopback_http: true,
            discovery: false,
        },
    ] {
        assert!(Service::initialize(&a.app, setting).await.is_err());
    }
    let b = Node::new("bobby").await;
    a.configure(&b).await;
    let config = a.app.config.clone();
    let store = Store::open(&config.database, Secrets::load(&config.master_key)?, 5)?;
    store.init_web().await?;
    let reopened = App::new(config, store);
    assert!(Service::initialize(
        &reopened,
        Settings {
            origin: "https://different.example".into(),
            peers: vec![],
            allow_loopback_http: false,
            discovery: false,
        }
    )
    .await
    .is_err());
    a.stop().await;
    Ok(())
}

#[tokio::test]
async fn http_deployment_uses_explicit_roots_without_guessing_unknown_schemes() -> Result<()> {
    let mut a = Node::new("alice").await;
    let b = Node::new("bobby").await;
    Service::initialize(
        &a.app,
        Settings {
            origin: a.origin.clone(),
            peers: vec![],
            discovery: true,
            allow_loopback_http: false,
        },
    )
    .await?;
    a.start().await;
    let alice = a.login("alice").await;
    assert_eq!(
        a.call(
            "POST",
            "/api/social/friends",
            &alice,
            json!({"username":format!("bobby@{}", b.origin.strip_prefix("http://").unwrap())})
        )
        .await
        .0,
        400
    );
    assert_eq!(
        a.call(
            "POST",
            "/api/social/friends",
            &alice,
            json!({"username":format!("bobby@{}", b.origin)})
        )
        .await
        .0,
        502
    );
    let count: u32 = a
        .app
        .store
        .run(|db| {
            Ok(db.query_row(
                "SELECT count(*) FROM metadata WHERE name LIKE 'federation-pin:%'",
                [],
                |r| r.get(0),
            )?)
        })
        .await?;
    assert_eq!(
        count, 0,
        "an unauthenticated HTTP response must not establish trust"
    );
    a.stop().await;

    // Explicit private HTTP origins and pinned roots are deployment choices,
    // independent of the legacy loopback-only discovery test option.
    Service::initialize(
        &b.app,
        Settings {
            origin: "http://192.168.2.131:3042".into(),
            peers: vec![PeerSettings {
                origin: "http://10.1.1.3:3042".into(),
                public_key: a.key.clone(),
            }],
            discovery: false,
            allow_loopback_http: false,
        },
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn discovery_without_peer_entries_pins_roots_across_restart() -> Result<()> {
    let mut a = Node::new("alice").await;
    let mut b = Node::new("bobby").await;
    b.origin = format!("http://localhost:{}", b.app.config.bind.port());
    for node in [&a, &b] {
        Service::initialize(
            &node.app,
            Settings {
                origin: node.origin.clone(),
                peers: vec![],
                allow_loopback_http: true,
                discovery: true,
            },
        )
        .await?;
    }
    a.start().await;
    b.start().await;
    let alice = a.login("alice").await;
    assert_eq!(
        a.call(
            "POST",
            "/api/social/friends",
            &alice,
            json!({"username":format!("bobby@{}",b.origin.to_ascii_uppercase())})
        )
        .await
        .0,
        204
    );
    a.pump().await;
    let bob = b.login("bobby").await;
    assert_eq!(b.state(&bob).await["incoming"].as_array().unwrap().len(), 1);
    let pins: u32 = a
        .app
        .store
        .run(|db| {
            Ok(db.query_row(
                "SELECT count(*) FROM metadata WHERE name LIKE 'federation-pin:%'",
                [],
                |r| r.get(0),
            )?)
        })
        .await?;
    assert_eq!(pins, 1);
    // Rotate the remote trust root, which automatic online-key renewal never
    // does. A restarted client service must reject this replacement as well.
    b.app.store.run(|db|{db.execute("DELETE FROM metadata WHERE name IN ('federation-signing-key','federation-online-key')",[])?;Ok(())}).await?;
    let old_key = b.key.clone();
    let changed: Value = b
        .client
        .get(format!("{}/.well-known/ycall-id", b.origin))
        .send()
        .await?
        .json()
        .await?;
    assert_ne!(changed["public_key"], old_key);
    a.stop().await;
    let config = a.app.config.clone();
    let store = Store::open(&config.database, Secrets::load(&config.master_key)?, 5)?;
    store.init_web().await?;
    a.app = App::new(config, store);
    Service::initialize(
        &a.app,
        Settings {
            origin: a.origin.clone(),
            peers: vec![],
            allow_loopback_http: true,
            discovery: true,
        },
    )
    .await?;
    a.start().await;
    let status = a
        .call(
            "POST",
            "/api/social/friends",
            &alice,
            json!({"username":format!("bobby@{}",b.origin)}),
        )
        .await
        .0;
    assert_eq!(status, 502);
    a.stop().await;
    assert!(ycall_web::cli::command(
        a.app.config.clone(),
        &[
            "federation-trust".into(),
            b.origin.clone(),
            "invalid".into()
        ]
    )
    .await
    .is_err());
    let result = ycall_web::cli::command(
        a.app.config.clone(),
        &[
            "federation-trust".into(),
            b.origin.clone(),
            changed["public_key"].as_str().unwrap().into(),
        ],
    )
    .await?;
    assert!(result.is_none());
    let config = a.app.config.clone();
    let store = Store::open(&config.database, Secrets::load(&config.master_key)?, 5)?;
    store.init_web().await?;
    a.app = App::new(config, store);
    Service::initialize(
        &a.app,
        Settings {
            origin: a.origin.clone(),
            peers: vec![],
            allow_loopback_http: true,
            discovery: true,
        },
    )
    .await?;
    a.start().await;
    // Transport trust is restored; the original pending friendship is still
    // present and rejects a duplicate request rather than losing user data.
    assert_eq!(
        a.call(
            "POST",
            "/api/social/friends",
            &alice,
            json!({"username":format!("bobby@{}",b.origin)})
        )
        .await
        .0,
        409
    );
    a.stop().await;
    b.stop().await;
    Ok(())
}

#[tokio::test]
async fn online_rotation_preserves_trust_and_delivery_across_restart() -> Result<()> {
    let (mut a, mut b, alice, bob, bob_on_a, alice_on_b) = pair().await;
    let before: Value = b
        .client
        .get(format!("{}/.well-known/ycall-id", b.origin))
        .send()
        .await?
        .json()
        .await?;
    let secrets = b.app.store.secrets.clone();
    let service = b.app.store.service_id().to_owned();
    b.app
        .store
        .run(move |db| {
            let blob: Vec<u8> = db.query_row(
                "SELECT value FROM metadata WHERE name='federation-online-key'",
                [],
                |r| r.get(0),
            )?;
            let clear = zeroize::Zeroizing::new(secrets.open(
                "federation-key",
                &service,
                "online",
                &blob,
            )?);
            let mut saved: Value = serde_json::from_slice(&clear)?;
            saved["created"] = json!(ycall_web::store::now() - 31 * 86400);
            let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&saved)?);
            let sealed = secrets.seal("federation-key", &service, "online", &bytes)?;
            db.execute(
                "UPDATE metadata SET value=?1 WHERE name='federation-online-key'",
                [sealed],
            )?;
            Ok(())
        })
        .await?;
    let after: Value = b
        .client
        .get(format!("{}/.well-known/ycall-id", b.origin))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(before["public_key"], after["public_key"]);
    assert_ne!(before["keys"][0], after["keys"][0]);
    assert_eq!(after["keys"].as_array().unwrap().len(), 2);
    assert_eq!(b.call("POST",&format!("/api/social/messages/{alice_on_b}"),&bob,json!({"nonce":uuid::Uuid::new_v4().to_string(),"text":"after automatic signing rotation"})).await.0,200);
    b.pump().await;
    let received = a
        .call(
            "GET",
            &format!("/api/social/messages/{bob_on_a}"),
            &alice,
            Value::Null,
        )
        .await
        .1;
    assert_eq!(
        received["messages"][0]["text"],
        "after automatic signing rotation"
    );
    b.stop().await;
    let config = b.app.config.clone();
    let store = Store::open(&config.database, Secrets::load(&config.master_key)?, 5)?;
    store.init_web().await?;
    b.app = App::new(config, store);
    b.configure(&a).await;
    b.start().await;
    let reopened: Value = b
        .client
        .get(format!("{}/.well-known/ycall-id", b.origin))
        .send()
        .await?
        .json()
        .await?;
    assert_eq!(after, reopened);
    a.stop().await;
    b.stop().await;
    Ok(())
}

// Optional real Chromium proof; the Rust test owns the two temporary databases,
// public listeners and delivery workers, and stops them even when the UI fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires Node, web dependencies and Playwright/Chromium"]
async fn real_browser_two_id_friends_chat_and_attachment() -> Result<()> {
    let mut a = Node::new("alice").await;
    let mut b = Node::new("bobby").await;
    let web_a = TcpListener::bind("127.0.0.1:0").await?;
    let web_b = TcpListener::bind("127.0.0.1:0").await?;
    let port_a = web_a.local_addr()?.port();
    let port_b = web_b.local_addr()?.port();
    std::sync::Arc::get_mut(&mut a.app)
        .unwrap()
        .config
        .origins
        .push(format!("http://127.0.0.1:{port_a}"));
    std::sync::Arc::get_mut(&mut b.app)
        .unwrap()
        .config
        .origins
        .push(format!("http://127.0.0.1:{port_b}"));
    a.configure(&b).await;
    b.configure(&a).await;
    a.start().await;
    b.start().await;
    let (stop, receiver) = watch::channel(false);
    let worker_a = tokio::spawn(
        a.app
            .federation
            .get()
            .unwrap()
            .clone()
            .run(a.app.clone(), receiver.clone()),
    );
    let worker_b = tokio::spawn(
        b.app
            .federation
            .get()
            .unwrap()
            .clone()
            .run(b.app.clone(), receiver),
    );
    drop((web_a, web_b));
    let result = async {
        for phase in ["seed", "offline", "receive"] {
            if phase == "offline" {
                b.stop().await;
            }
            if phase == "receive" {
                b.start().await;
                // Advance only the temporary test outbox's known retry time;
                // production delivery keeps its bounded exponential schedule.
                a.app
                    .store
                    .run(|db| {
                        db.execute(
                            "UPDATE federation_outbox SET next_at=?1 WHERE state='pending'",
                            [ycall_web::store::now()],
                        )?;
                        Ok(())
                    })
                    .await?;
                a.pump().await;
            }
            let mut command = tokio::process::Command::new("node");
            command
                .current_dir(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../web"))
                .arg("tests/federation-browser-proof.mjs")
                .args([
                    &a.origin,
                    &b.origin,
                    &port_a.to_string(),
                    &port_b.to_string(),
                    phase,
                ])
                .kill_on_drop(true);
            #[cfg(windows)]
            command.creation_flags(0x08000000);
            let result = tokio::time::timeout(Duration::from_secs(90), command.output()).await??;
            anyhow::ensure!(
                result.status.success(),
                "phase {phase}: {}\n{}",
                String::from_utf8_lossy(&result.stdout),
                String::from_utf8_lossy(&result.stderr)
            );
            println!("{}", String::from_utf8_lossy(&result.stdout));
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;
    stop.send(true)?;
    tokio::time::timeout(Duration::from_secs(3), worker_a).await???;
    tokio::time::timeout(Duration::from_secs(3), worker_b).await???;
    a.stop().await;
    b.stop().await;
    result?;
    for node in [&a, &b] {
        let secrets = node.app.store.secrets.clone();
        node.app.store.run(move |db| {
            let mut query=db.prepare("SELECT m.a||':'||m.b,m.id,m.body,f.name,f.data FROM social_messages m JOIN social_message_files f ON f.message=m.id")?;
            let rows=query.query_map([],|r|Ok((r.get::<_,String>(0)?,r.get::<_,String>(1)?,r.get::<_,Vec<u8>>(2)?,r.get::<_,Vec<u8>>(3)?,r.get::<_,Vec<u8>>(4)?)))?;
            let mut count=0;
            for row in rows {
                let (context,id,text,name,data)=row?;
                assert_eq!(secrets.open("direct-message",&context,&id,&text)?,b"ycall.e2ee.v1");
                assert_eq!(secrets.open("direct-file-name",&context,&id,&name)?,b".ycall-e2ee-v1");
                let opaque=secrets.open("direct-file-data",&context,&id,&data)?;
                let text=String::from_utf8(opaque)?;
                for clear in ["Browser federation hello","Browser federation reply","cross-id.txt","two ID attachment","Encrypted while remote ID offline"] { assert!(!text.contains(clear)); }
                let envelope:Value=serde_json::from_str(&text)?;
                assert!(envelope["jwe"]["ciphertext"].is_string());
                assert!(envelope["proof"].is_string());
                count+=1;
            }
            assert!(count>=4);
            let backups:u32=db.query_row("SELECT count(*) FROM social_chat_keys",[],|r|r.get(0))?;
            assert_eq!(backups,1);
            Ok(())
        }).await?;
    }
    let cache: u32 = b
        .app
        .store
        .run(|db| Ok(db.query_row("SELECT count(*) FROM social_chat_peers", [], |r| r.get(0))?))
        .await?;
    assert_eq!(cache, 0);
    Ok(())
}
