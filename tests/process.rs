use serde_json::{json, Value};
use std::{net::SocketAddr, process::Stdio, time::Duration};
use tokio::io::{AsyncBufReadExt, BufReader};
use ycall_web::{config::Config, crypto::Secrets, store::Store};

struct Fixture {
    dir: tempfile::TempDir,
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
            origins: vec!["http://localhost:5173".into()],
            secure_cookie: false,
            registration: false,
            lock_threshold: 5,
            trusted_proxies: vec![],
        };
        // Synthetic server-only marker; never a real deployment key.
        std::fs::write(&config.master_key, b"YCALL_TEST_SECRET_MARKER_1234567").unwrap();
        let store = Store::open(
            &config.database,
            Secrets::load(&config.master_key).unwrap(),
            5,
        )
        .unwrap();
        store.init_web().await.unwrap();
        store
            .create_user(
                "website-test".into(),
                "test-password-123".into(),
                serde_json::from_value(json!("user")).unwrap(),
                "test".into(),
            )
            .await
            .unwrap();
        Self { dir, config }
    }
    fn command(&self) -> tokio::process::Command {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_ycall-web"));
        command
            .env_clear()
            .current_dir(self.dir.path())
            .args(["serve"])
            .env(
                "YCALL_DATABASE",
                self.dir.path().join("never-open-voice.sqlite3"),
            )
            .env("YCALL_BIND", "invalid-unused-server-bind")
            .env("YCALL_WEB_DATABASE", &self.config.database)
            .env("YCALL_WEB_MASTER_KEY", &self.config.master_key)
            .env("YCALL_WEB_ORIGINS", "http://localhost:5173")
            .env("YCALL_WEB_BIND", "127.0.0.1:0")
            .env("YCALL_WEB_SECURE_COOKIE", "false")
            .env("YCALL_WEB_REGISTRATION", "false")
            .env("YCALL_ID_ADMIN_ENABLED", "false")
            .env("YCALL_ID_ADMIN_BIND", "invalid-unused-management-bind")
            .env("YCALL_ID_ADMIN_ORIGINS", "invalid-unused-management-origin")
            .env("RUST_LOG", "ycall_web=info")
            .env("NO_COLOR", "1")
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        // Preserve OS socket/temp support, never deployment/account configuration.
        for name in ["SystemRoot", "WINDIR", "TEMP", "TMP"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        command
    }
    async fn start(&self) -> (tokio::process::Child, String) {
        self.start_with(&[]).await
    }
    async fn start_with(&self, overrides: &[(&str, &str)]) -> (tokio::process::Child, String) {
        let mut command = self.command();
        for (key, value) in overrides {
            command.env(key, value);
        }
        let mut child = command.spawn().unwrap();
        let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
        let address = tokio::time::timeout(Duration::from_secs(15), async {
            while let Some(line) = lines.next_line().await.unwrap() {
                if line.contains("Ycall website account service ready") {
                    // Disable ANSI in the child so addresses are unambiguous.
                    let address = line.split("address=").nth(1).unwrap().trim();
                    return address.parse::<SocketAddr>().unwrap();
                }
            }
            panic!("server exited before listening");
        })
        .await
        .unwrap();
        (child, format!("http://{address}"))
    }
}

#[tokio::test]
async fn server_secret_marker_is_absent_from_public_authenticated_responses_and_logs() {
    use base64::{
        engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
        Engine,
    };
    use tokio::io::AsyncReadExt;
    let fixture = Fixture::new().await;
    let marker = std::fs::read(&fixture.config.master_key).unwrap();
    let variants = [
        String::from_utf8(marker.clone()).unwrap(),
        STANDARD.encode(&marker),
        URL_SAFE_NO_PAD.encode(&marker),
        marker.iter().map(|b| format!("{b:02x}")).collect(),
    ];
    let mut child = fixture
        .command()
        .env("YCALL_INTERNAL_TEST_SECRET", &variants[0])
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let mut logs = String::new();
    let base = tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(line) = lines.next_line().await.unwrap() {
            logs.push_str(&line);
            if line.contains("Ycall website account service ready") {
                let address: SocketAddr = line
                    .split("address=")
                    .nth(1)
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
                return format!("http://{address}");
            }
        }
        panic!("ID did not start")
    })
    .await
    .unwrap();
    let http = reqwest::Client::new();
    for path in [
        "/api/config",
        "/api/me",
        "/api/account/ycall-identity",
        "/admin/",
        "/api/admin/users",
    ] {
        let response = http.get(format!("{base}{path}")).send().await.unwrap();
        let headers = format!("{:?}", response.headers());
        let body = response.text().await.unwrap();
        for value in &variants {
            assert!(
                !headers.contains(value) && !body.contains(value),
                "server marker leaked at {path}"
            );
        }
    }
    let (cookie, _) = login(&http, &base).await;
    for path in [
        "/api/config",
        "/api/me",
        "/api/ycall-bookmarks",
        "/api/account/ycall-identity",
    ] {
        let response = http
            .get(format!("{base}{path}"))
            .header("cookie", &cookie)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let headers = format!("{:?}", response.headers());
        let body = response.text().await.unwrap();
        for value in &variants {
            assert!(
                !headers.contains(value) && !body.contains(value),
                "server marker leaked at authenticated {path}"
            );
        }
    }
    child.kill().await.unwrap();
    child.wait().await.unwrap();
    while let Some(line) = lines.next_line().await.unwrap() {
        logs.push_str(&line);
    }
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut logs)
        .await
        .unwrap();
    for value in variants {
        assert!(!logs.contains(&value), "server marker leaked into logs");
    }
}

async fn login(http: &reqwest::Client, base: &str) -> (String, String) {
    login_at_origin(http, base, "http://localhost:5173").await
}
async fn login_at_origin(http: &reqwest::Client, base: &str, origin: &str) -> (String, String) {
    let response = http
        .post(format!("{base}/api/login"))
        .header("origin", origin)
        .json(&json!({"username":"website-test","password":"test-password-123"}))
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
        .to_owned();
    let body: Value = response.json().await.unwrap();
    (cookie, body["csrf"].as_str().unwrap().to_owned())
}

#[tokio::test]
async fn deployment_cookie_choice_allows_lan_http_and_https_without_disabling_session_checks() {
    let fixture = Fixture::new().await;
    let http = reqwest::Client::new();
    for (origin, policy, secure) in [
        ("http://192.168.1.2:8080", "auto", false),
        ("https://chat.example", "auto", true),
        ("https://chat.example", "false", false),
    ] {
        // HTTPS cases simulate the allowed browser origin behind a TLS terminator;
        // this test exercises the backend policy, not a real certificate handshake.
        let (mut child, base) = fixture
            .start_with(&[
                ("YCALL_WEB_ORIGINS", origin),
                ("YCALL_WEB_SECURE_COOKIE", policy),
            ])
            .await;
        let response = http
            .post(format!("{base}/api/login"))
            .header("origin", origin)
            .json(&json!({"username":"website-test","password":"test-password-123"}))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let cookie = response.headers()["set-cookie"].to_str().unwrap();
        assert_eq!(
            cookie.split(';').any(|part| part.trim() == "Secure"),
            secure
        );
        assert!(cookie.contains("HttpOnly"));
        assert!(cookie.contains(if secure {
            "SameSite=None"
        } else {
            "SameSite=Strict"
        }));
        let cookie = cookie.split(';').next().unwrap().to_owned();
        assert_eq!(
            http.get(format!("{base}/api/me"))
                .header("cookie", &cookie)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        let body = json!({"name":"LAN","address":"http://192.168.1.3:3040","nickname":"Tester"});
        assert_eq!(
            http.post(format!("{base}/api/ycall-bookmarks"))
                .header("origin", origin)
                .header("cookie", &cookie)
                .json(&body)
                .send()
                .await
                .unwrap()
                .status(),
            403
        );
        let info: Value = response.json().await.unwrap();
        assert_eq!(
            http.post(format!("{base}/api/ycall-bookmarks"))
                .header("origin", origin)
                .header("cookie", &cookie)
                .header("x-csrf-token", info["csrf"].as_str().unwrap())
                .json(&body)
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
        assert_eq!(
            http.get(format!("{base}/api/me"))
                .send()
                .await
                .unwrap()
                .status(),
            401
        );
        child.kill().await.unwrap();
        child.wait().await.unwrap();
    }
}

#[tokio::test]
async fn id_runs_without_server_and_retains_accounts_bookmarks_and_master_key() {
    let fixture = Fixture::new().await;
    let key = std::fs::read(&fixture.config.master_key).unwrap();
    let http = reqwest::Client::new();
    let (mut child, base) = fixture.start().await;
    for path in ["/api/health"] {
        assert_eq!(
            http.get(format!("{base}{path}"))
                .send()
                .await
                .unwrap()
                .status(),
            200
        );
    }
    assert_eq!(
        http.get(format!("{base}/api/me"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    assert_eq!(
        http.get(format!("{base}/admin/"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        http.get(format!("{base}/api/admin/login"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        http.get(format!("{base}/api/ycall/health"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert!(!fixture.dir.path().join("never-open-voice.sqlite3").exists());
    let (cookie, csrf) = login(&http, &base).await;
    let bookmark = json!({"name":"Retained","address":"http://localhost:3040","nickname":"Tester","password":"secret"});
    let write = || {
        http.post(format!("{base}/api/ycall-bookmarks"))
            .header("origin", "http://localhost:5173")
            .header("cookie", &cookie)
            .json(&bookmark)
    };
    assert_eq!(write().send().await.unwrap().status(), 403);
    assert_eq!(
        write()
            .header("x-csrf-token", &csrf)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    child.kill().await.unwrap();
    child.wait().await.unwrap();
    let (mut child, base) = fixture.start().await;
    let (cookie, _) = login(&http, &base).await;
    let values: Value = http
        .get(format!("{base}/api/ycall-bookmarks"))
        .header("cookie", cookie)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(values.as_array().unwrap().len(), 1);
    assert_eq!(values[0]["name"], "Retained");
    assert_eq!(std::fs::read(&fixture.config.master_key).unwrap(), key);
    child.kill().await.unwrap();
    child.wait().await.unwrap();
}

#[tokio::test]
async fn missing_original_account_key_fails_without_replacing_it() {
    let fixture = Fixture::new().await;
    std::fs::rename(
        &fixture.config.master_key,
        fixture.dir.path().join("original.key"),
    )
    .unwrap();
    let result = tokio::time::timeout(Duration::from_secs(15), fixture.command().output())
        .await
        .unwrap()
        .unwrap();
    assert!(!result.status.success());
    assert!(String::from_utf8_lossy(&result.stderr).contains("master key is missing"));
    assert!(!fixture.config.master_key.exists());
}

#[tokio::test]
async fn separate_id_listeners_enforce_routes_and_do_not_issue_interchangeable_sessions() {
    let fixture = Fixture::new().await;
    let store = Store::open(
        &fixture.config.database,
        Secrets::load(&fixture.config.master_key).unwrap(),
        5,
    )
    .unwrap();
    store
        .create_user(
            "id-operator".into(),
            "test-password-123".into(),
            serde_json::from_value(json!("admin")).unwrap(),
            "test".into(),
        )
        .await
        .unwrap();
    let mut child = fixture
        .command()
        .env("YCALL_ID_ADMIN_ENABLED", "true")
        .env("YCALL_ID_ADMIN_BIND", "127.0.0.1:0")
        .env("YCALL_ID_ADMIN_ORIGINS", "http://localhost:3043")
        .env("YCALL_ID_ADMIN_SECURE_COOKIE", "auto")
        .env("YCALL_WEB_ORIGINS", "https://chat.example")
        .env("YCALL_WEB_SECURE_COOKIE", "auto")
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let (public, admin) = tokio::time::timeout(Duration::from_secs(15), async {
        let mut public = None;
        let mut admin = None;
        while let Some(line) = lines.next_line().await.unwrap() {
            if line.contains("listener ready") || line.contains("account service ready") {
                let address = line
                    .split("address=")
                    .nth(1)
                    .unwrap()
                    .trim()
                    .parse::<SocketAddr>()
                    .unwrap();
                if line.contains("administration listener ready") {
                    admin = Some(format!("http://{address}"));
                } else {
                    public = Some(format!("http://{address}"));
                }
                if let (Some(public), Some(admin)) = (&public, &admin) {
                    return (public.clone(), admin.clone());
                }
            }
        }
        panic!("both listeners must become ready")
    })
    .await
    .unwrap();
    assert_ne!(public, admin);
    let http = reqwest::Client::new();
    assert_eq!(
        http.get(format!("{public}/admin/"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    assert_eq!(
        http.get(format!("{admin}/api/me"))
            .send()
            .await
            .unwrap()
            .status(),
        404
    );
    let page = http.get(format!("{admin}/admin/")).send().await.unwrap();
    assert_eq!(page.status(), 200);
    assert_eq!(page.headers()["cache-control"], "no-store");
    assert!(page.text().await.unwrap().contains("Ycall ID 管理"));
    let response = http
        .post(format!("{admin}/admin/api/login"))
        .header("origin", "http://localhost:3043")
        .json(&json!({"username":"id-operator","password":"test-password-123"}))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert!(!response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .contains("; Secure"));
    let cookie = response.headers()["set-cookie"]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned();
    let info: Value = response.json().await.unwrap();
    assert!(!info.to_string().contains("private_key"));
    assert!(!info.to_string().contains("test-password-123"));
    let users = http
        .get(format!("{admin}/admin/api/users"))
        .header("cookie", &cookie)
        .send()
        .await
        .unwrap();
    assert_eq!(users.status(), 200);
    let users: Value = users.json().await.unwrap();
    assert_eq!(users["users"].as_array().unwrap().len(), 1);
    assert_eq!(users["users"][0]["role"], "user");
    assert_ne!(users["users"][0]["id"], info["user"]["id"]);
    assert_eq!(
        http.get(format!("{public}/api/me"))
            .header("cookie", cookie.replace("ycall_admin_", "ycall_client_"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let (client, csrf) = login_at_origin(&http, &public, "https://chat.example").await;
    assert_eq!(
        http.get(format!("{admin}/admin/api/session"))
            .header("cookie", client.replace("ycall_client_", "ycall_admin_"))
            .send()
            .await
            .unwrap()
            .status(),
        401
    );
    let logout = http
        .post(format!("{admin}/admin/api/logout"))
        .header("origin", "http://localhost:3043")
        .header("cookie", &cookie)
        .header("x-csrf-token", info["csrf"].as_str().unwrap())
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(logout.status(), 204);
    assert_eq!(
        http.get(format!("{public}/api/me"))
            .header("cookie", &client)
            .send()
            .await
            .unwrap()
            .status(),
        200
    );
    assert!(!csrf.is_empty());
    child.kill().await.unwrap();
    child.wait().await.unwrap();
    assert!(!fixture.dir.path().join("never-open-voice.sqlite3").exists());
}

#[tokio::test]
async fn invalid_cli_arguments_never_create_account_data_or_master_key() {
    let dir = tempfile::tempdir().unwrap();
    for args in [
        vec!["unknown-command"],
        vec!["create-admin"],
        vec!["serve", "unexpected"],
    ] {
        let mut command = tokio::process::Command::new(env!("CARGO_BIN_EXE_ycall-web"));
        command
            .env_clear()
            .current_dir(dir.path())
            .args(args)
            .env("YCALL_WEB_DATABASE", dir.path().join("accounts.sqlite3"))
            .env("YCALL_WEB_MASTER_KEY", dir.path().join("master.key"));
        for name in ["SystemRoot", "WINDIR", "TEMP", "TMP"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        let output = command.output().await.unwrap();
        assert!(!output.status.success());
        assert!(String::from_utf8_lossy(&output.stderr).contains("Commands:"));
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }
}
