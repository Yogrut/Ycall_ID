#[path = "support/legacy_identity.rs"]
mod legacy_identity;
use axum::{body::Body, http::Request, Router};
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use http_body_util::BodyExt;
use p256::{pkcs8::EncodePrivateKey, SecretKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tower::ServiceExt;
use ycall_web::{
    app::{router, App},
    config::Config,
    crypto::Secrets,
    sealed_identity::{CommitInput, MigrationInput, SealedIdentity},
    store::{Auth, Login, Store},
};

struct Fixture {
    _dir: tempfile::TempDir,
    config: Config,
    store: Store,
    router: Router,
    auth: Auth,
    token: String,
}
impl Fixture {
    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let config = Config {
            bind: "127.0.0.1:0".parse().unwrap(),
            admin: None,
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
        store
            .create_user(
                "fixture-user".into(),
                "fixture-password-123".into(),
                tsw_protocol::Role::User,
                "test".into(),
            )
            .await
            .unwrap();
        let Login::Success { token } = store
            .login_code(
                "fixture-user".into(),
                "fixture-password-123".into(),
                String::new(),
            )
            .await
            .unwrap()
        else {
            panic!("fixture login failed")
        };
        let auth = store.authenticate(&token).await.unwrap().unwrap();
        Self {
            _dir: dir,
            router: router(App::new(config.clone(), store.clone())),
            config,
            store,
            auth,
            token,
        }
    }
    async fn request(&self, method: &str, path: &str, value: Value) -> (u16, Value) {
        let request = Request::builder()
            .method(method)
            .uri(path)
            .header("origin", "https://web.example")
            .header(
                "cookie",
                format!("{}={}", self.store.cookie_name(false), self.token),
            )
            .header("x-csrf-token", &self.auth.csrf)
            .header("content-type", "application/json")
            .body(Body::from(value.to_string()))
            .unwrap();
        let response = self.router.clone().oneshot(request).await.unwrap();
        let status = response.status().as_u16();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(Value::Null),
        )
    }
    async fn legacy(&self, key: &SecretKey) {
        legacy_identity::seed(
            &self.store,
            self.auth.user.id.clone(),
            key.to_pkcs8_der().unwrap().as_bytes().to_vec(),
        )
        .await;
    }
    fn proof(&self, key: &SecretKey, boxed: &SealedIdentity) -> String {
        let claims = json!({"iss":self.store.service_id(),"sub":self.auth.user.id,"aud":"ycall.identity.commit","jti":self.auth.csrf,"iat":ycall_web::store::now(),"exp":ycall_web::store::now()+120,"box":boxed});
        jsonwebtoken::encode(
            &jsonwebtoken::Header::new(jsonwebtoken::Algorithm::ES256),
            &claims,
            &jsonwebtoken::EncodingKey::from_ec_der(key.to_pkcs8_der().unwrap().as_bytes()),
        )
        .unwrap()
    }
    fn boxed(&self, key: &SecretKey, revision: u32) -> SealedIdentity {
        let public = key.public_key().to_sec1_bytes();
        let public_key = STANDARD.encode(&public);
        let uid = URL_SAFE_NO_PAD.encode(Sha256::digest(&public));
        let bind = json!([
            self.store.service_id(),
            self.auth.user.id,
            uid,
            public_key,
            revision
        ])
        .to_string();
        // The ID validates opaque ciphertext structure, ownership, signatures,
        // and CAS. Actual JWE decryption is tested by the Node/browser interop.
        let jwe = |part: &str| {
            let password = part == "unlock";
            let mut header = json!({"alg":if password {"PBES2-HS512+A256KW"} else {"dir"},"enc":"A256GCM","typ":"ycall.identity.v1","ycall":bind,"part":part});
            if password {
                header["p2c"] = json!(310000);
                header["p2s"] = json!(URL_SAFE_NO_PAD.encode([1; 16]));
            }
            format!(
                "{}.{}.{}.{}.{}",
                URL_SAFE_NO_PAD.encode(header.to_string()),
                if password {
                    URL_SAFE_NO_PAD.encode([1; 40])
                } else {
                    String::new()
                },
                URL_SAFE_NO_PAD.encode([1; 12]),
                URL_SAFE_NO_PAD.encode(vec![1; if part == "identity" { 128 } else { 32 }]),
                URL_SAFE_NO_PAD.encode([1; 16])
            )
        };
        SealedIdentity {
            format: 1,
            public_key,
            uid,
            revision,
            identity: jwe("identity"),
            unlock: jwe("unlock"),
            recovery: jwe("recovery"),
        }
    }
}
fn key() -> SecretKey {
    SecretKey::random(&mut rand::thread_rng())
}
const PATH: &str = "/api/account/ycall-identity";

#[tokio::test]
async fn legacy_http_never_returns_pkcs8_and_plaintext_initialization_is_retired() {
    let f = Fixture::new().await;
    let original = key();
    f.legacy(&original).await;
    let (status, value) = f.request("GET", PATH, Value::Null).await;
    assert_eq!(status, 200);
    assert_eq!(value["state"], "legacy");
    assert!(value.get("private_key").is_none());
    let encoded = STANDARD.encode(original.to_pkcs8_der().unwrap().as_bytes());
    assert!(!value.to_string().contains(&encoded));
    assert_eq!(
        f.request("PUT", PATH, json!({"private_key":encoded}))
            .await
            .0,
        410
    );
    assert_eq!(
        STANDARD.encode(original.public_key().to_sec1_bytes()),
        value["public_key"]
    );
    assert!(f
        .store
        .migrate_identity(
            f.auth.clone(),
            MigrationInput {
                recipient: "bad".into()
            }
        )
        .await
        .is_err());
}

#[tokio::test]
async fn commit_requires_original_key_and_atomically_retires_only_its_legacy_record() {
    let f = Fixture::new().await;
    let original = key();
    f.legacy(&original).await;
    let other = key();
    let wrong = f.boxed(&other, 1);
    assert_eq!(
        f.request(
            "PUT",
            PATH,
            json!({"public_key":wrong.public_key,"proof":f.proof(&other,&wrong)})
        )
        .await
        .0,
        409
    );
    let boxed = f.boxed(&original, 1);
    let proof = f.proof(&original, &boxed);
    let (status, saved) = f
        .request(
            "PUT",
            PATH,
            json!({"public_key":boxed.public_key,"proof":proof}),
        )
        .await;
    assert_eq!(status, 200, "{saved}");
    assert_eq!(saved["state"], "sealed");
    assert_eq!(saved["box"]["uid"], boxed.uid);
    let user = f.auth.user.id.clone();
    assert_eq!(
        f.store
            .run(move |db| Ok(db.query_row(
                "SELECT count(*) FROM ycall_identities WHERE user_id=?1",
                [user],
                |r| r.get::<_, u32>(0)
            )?))
            .await
            .unwrap(),
        0
    );
    assert_eq!(
        f.request(
            "PUT",
            PATH,
            json!({"public_key":boxed.public_key,"proof":proof})
        )
        .await
        .0,
        409
    );
    let rotated = f.boxed(&original, 2);
    assert_eq!(
        f.request(
            "PUT",
            PATH,
            json!({"public_key":rotated.public_key,"proof":f.proof(&original,&rotated)})
        )
        .await
        .0,
        200
    );
    let backup = f._dir.path().join("backup.sqlite3");
    Store::backup_existing(&f.config.database, &backup).unwrap();
    let restored = Store::open(&backup, Secrets::load(&f.config.master_key).unwrap(), 5).unwrap();
    restored.init_web().await.unwrap();
    let restored =
        serde_json::to_value(restored.identity_state(f.auth.clone()).await.unwrap()).unwrap();
    assert_eq!(restored["box"]["uid"], boxed.uid);
    assert_eq!(restored["box"]["revision"], 2);
    assert_eq!(restored["service_id"], f.store.service_id());
}

#[tokio::test]
async fn audit_failure_rolls_back_legacy_retirement_and_ciphertext_commit() {
    let f = Fixture::new().await;
    let original = key();
    f.legacy(&original).await;
    f.store.run(|db|{db.execute_batch("CREATE TRIGGER abort_identity BEFORE INSERT ON audit WHEN NEW.action='identity_seal' BEGIN SELECT RAISE(ABORT,'fixture rollback'); END;")?;Ok(())}).await.unwrap();
    let boxed = f.boxed(&original, 1);
    assert_eq!(
        f.request(
            "PUT",
            PATH,
            json!({"public_key":boxed.public_key,"proof":f.proof(&original,&boxed)})
        )
        .await
        .0,
        500
    );
    let (status, value) = f.request("GET", PATH, Value::Null).await;
    assert_eq!(status, 200);
    assert_eq!(value["state"], "legacy");
    assert_eq!(value["uid"], boxed.uid);
}

#[tokio::test]
async fn signatures_bind_issuer_account_session_and_bounded_jwe_parameters() {
    let f = Fixture::new().await;
    let original = key();
    let boxed = f.boxed(&original, 1);
    let good = f.proof(&original, &boxed);
    let mut bad = good.clone().into_bytes();
    let last = bad.len() - 8;
    bad[last] = if bad[last] == b'A' { b'B' } else { b'A' };
    assert!(f
        .store
        .commit_identity(
            f.auth.clone(),
            CommitInput {
                public_key: boxed.public_key.clone(),
                proof: String::from_utf8(bad).unwrap()
            }
        )
        .await
        .is_err());
    let other = Fixture::new().await;
    assert!(other
        .store
        .commit_identity(
            other.auth.clone(),
            CommitInput {
                public_key: boxed.public_key.clone(),
                proof: good.clone()
            }
        )
        .await
        .is_err());
    let mut changed = boxed.clone();
    let parts: Vec<_> = changed.unlock.split('.').collect();
    let mut header: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).unwrap()).unwrap();
    header["p2c"] = json!(u32::MAX);
    changed.unlock = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        parts[1..].join(".")
    );
    assert!(f
        .store
        .commit_identity(
            f.auth.clone(),
            CommitInput {
                public_key: changed.public_key.clone(),
                proof: f.proof(&original, &changed)
            }
        )
        .await
        .is_err());
    f.store.logout(f.auth.session_hash.clone()).await.unwrap();
    assert_eq!(
        f.request(
            "PUT",
            PATH,
            json!({"public_key":boxed.public_key,"proof":good})
        )
        .await
        .0,
        401
    );
    assert_eq!(f.request("GET", PATH, Value::Null).await.0, 401);
}

#[tokio::test]
#[ignore = "requires Node and installed web dependencies; run explicitly for crypto interop"]
async fn rust_hpke_and_jwt_interoperate_with_browser_libraries_preserving_uid() {
    use std::{process::Stdio, time::Duration};
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    let mut f = Fixture::new().await;
    let original = key();
    f.legacy(&original).await;
    let (_, legacy) = f.request("GET", PATH, Value::Null).await;
    let web = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../web")
        .canonicalize()
        .unwrap();
    let mut command = tokio::process::Command::new(
        std::env::var("YCALL_TEST_NODE").unwrap_or_else(|_| "node".into()),
    );
    command
        .arg("tests/identity-interop.ts")
        .current_dir(&web)
        .env_clear();
    for name in ["SystemRoot", "WINDIR", "TEMP", "TMP", "PATH"] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = BufReader::new(child.stdout.take().unwrap());
    async fn exchange(
        input: &mut tokio::process::ChildStdin,
        output: &mut BufReader<tokio::process::ChildStdout>,
        value: Value,
    ) -> Value {
        let mut bytes = serde_json::to_vec(&value).unwrap();
        bytes.push(b'\n');
        input.write_all(&bytes).await.unwrap();
        input.flush().await.unwrap();
        let mut line = String::new();
        assert!(
            tokio::time::timeout(Duration::from_secs(20), output.read_line(&mut line))
                .await
                .unwrap()
                .unwrap()
                > 0,
            "interop child ended before response"
        );
        let result: Value = serde_json::from_str(&line).unwrap();
        assert!(
            result.get("error").is_none(),
            "interop operation failed: {}",
            result["error"]
        );
        result
    }
    let recipient=exchange(&mut input,&mut output,json!({"op":"prepare","context":{"service":f.store.service_id(),"account":f.auth.user.id,"public_key":legacy["public_key"],"uid":legacy["uid"],"revision":0}})).await;
    let (status, handoff) = f
        .request("POST", &format!("{PATH}/migrate"), recipient)
        .await;
    assert_eq!(status, 200, "{handoff}");
    assert!(handoff.get("private_key").is_none());
    let prepared = exchange(
        &mut input,
        &mut output,
        json!({"op":"seal","reply":handoff,"csrf":f.auth.csrf}),
    )
    .await;
    let request = json!({"public_key":legacy["public_key"],"proof":prepared["proof"]});
    let (status, saved) = f.request("PUT", PATH, request.clone()).await;
    assert_eq!(status, 200, "{saved}");
    assert_eq!(saved["box"]["uid"], legacy["uid"]);
    let decoded = exchange(
        &mut input,
        &mut output,
        json!({"op":"unlock","box":saved["box"]}),
    )
    .await;
    assert_eq!(decoded["uid"], legacy["uid"]);
    assert_eq!(decoded["recovered"], legacy["uid"]);
    assert_eq!(decoded["nonexportable"], true);
    assert_eq!(decoded["wrongPasswordRejected"], true);
    assert_eq!(f.request("PUT", PATH, request).await.0, 409);
    let rotated = exchange(
        &mut input,
        &mut output,
        json!({"op":"rotate","csrf":f.auth.csrf}),
    )
    .await;
    let (status, saved) = f
        .request(
            "PUT",
            PATH,
            json!({"public_key":legacy["public_key"],"proof":rotated["proof"]}),
        )
        .await;
    assert_eq!(status, 200, "{saved}");
    assert_eq!(saved["box"]["uid"], legacy["uid"]);
    assert_eq!(saved["box"]["revision"], 2);
    let decoded = exchange(
        &mut input,
        &mut output,
        json!({"op":"unlock","box":saved["box"]}),
    )
    .await;
    assert_eq!(decoded["uid"], legacy["uid"]);
    let before_reset = saved["box"].clone();
    f.store
        .reset_password(
            "fixture-cli".into(),
            f.auth.user.id.clone(),
            "new-fixture-login".into(),
        )
        .await
        .unwrap();
    assert_eq!(f.request("GET", PATH, Value::Null).await.0, 401);
    let Login::Success { token } = f
        .store
        .login_code(
            "fixture-user".into(),
            "new-fixture-login".into(),
            String::new(),
        )
        .await
        .unwrap()
    else {
        panic!("fixture recovery login failed")
    };
    f.auth = f.store.authenticate(&token).await.unwrap().unwrap();
    f.token = token;
    let (status, after_reset) = f.request("GET", PATH, Value::Null).await;
    assert_eq!(status, 200);
    assert_eq!(after_reset["box"], before_reset);
    let decoded = exchange(
        &mut input,
        &mut output,
        json!({"op":"unlock", "box":after_reset["box"]}),
    )
    .await;
    assert_eq!(decoded["uid"], legacy["uid"]);
    drop(input);
    assert!(tokio::time::timeout(Duration::from_secs(5), child.wait())
        .await
        .unwrap()
        .unwrap()
        .success());
}

#[tokio::test]
async fn simultaneous_initializers_select_one_ciphertext_without_replacing_its_identity() {
    let f = Fixture::new().await;
    let first = key();
    let second = key();
    let a = f.boxed(&first, 1);
    let b = f.boxed(&second, 1);
    let (left, right) = tokio::join!(
        f.store.commit_identity(
            f.auth.clone(),
            CommitInput {
                public_key: a.public_key.clone(),
                proof: f.proof(&first, &a)
            }
        ),
        f.store.commit_identity(
            f.auth.clone(),
            CommitInput {
                public_key: b.public_key.clone(),
                proof: f.proof(&second, &b)
            }
        )
    );
    assert_ne!(left.is_ok(), right.is_ok());
    let winner = if left.is_ok() { a } else { b };
    let value =
        serde_json::to_value(f.store.identity_state(f.auth.clone()).await.unwrap()).unwrap();
    assert_eq!(value["box"]["uid"], winner.uid);
    assert_eq!(value["box"]["identity"], winner.identity);
}
