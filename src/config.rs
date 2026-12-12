use anyhow::{bail, Context, Result};
use std::{net::SocketAddr, path::PathBuf};

#[derive(Clone)]
pub struct Config {
    pub bind: SocketAddr,
    pub admin: Option<AdminConfig>,
    pub database: PathBuf,
    pub master_key: PathBuf,
    pub origins: Vec<String>,
    pub secure_cookie: bool,
    pub registration: bool,
    pub lock_threshold: u32,
    pub trusted_proxies: Vec<ipnet::IpNet>,
}

#[derive(Clone)]
pub struct AdminConfig {
    pub bind: SocketAddr,
    pub origins: Vec<String>,
    pub secure_cookie: bool,
}

pub fn origin(input: &str) -> Result<String> {
    if input.len() > 512 {
        bail!("服务器地址过长");
    }
    let (scheme, _) = input
        .split_once("://")
        .context("请填写完整服务器地址，以 http:// 或 https:// 开头")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        bail!("服务器地址须以 http:// 或 https:// 开头");
    }
    let url = url::Url::parse(input).context("请输入完整服务器地址")?;
    if url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
        || url.path() != "/"
        || url.port() == Some(0)
        || !matches!(url.scheme(), "http" | "https")
    {
        bail!("服务器地址须为 HTTP 或 HTTPS 来源，不能包含路径或账户密码");
    }
    Ok(url.origin().ascii_serialization())
}

fn value(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.to_owned())
}
fn boolean(name: &str, default: bool) -> Result<bool> {
    match std::env::var(name).ok().as_deref() {
        None => Ok(default),
        Some("true" | "1") => Ok(true),
        Some("false" | "0") => Ok(false),
        _ => bail!("{name} must be true or false"),
    }
}
fn cookie_security(setting: &str, origins: &[String]) -> Result<bool> {
    match setting {
        "auto" => Ok(origins.iter().all(|origin| origin.starts_with("https://"))),
        "true" | "1" => Ok(true),
        "false" | "0" => Ok(false),
        _ => bail!("Cookie 配置须为 auto、true 或 false"),
    }
}
impl Config {
    pub fn admin_secure_cookie(&self) -> bool {
        self.admin
            .as_ref()
            .map_or(self.secure_cookie, |admin| admin.secure_cookie)
    }
    pub fn load() -> Result<Self> {
        let origins = value(
            "YCALL_WEB_ORIGINS",
            "http://localhost:5173,http://127.0.0.1:5173",
        )
        .split(',')
        .map(|s| origin(s.trim()))
        .collect::<Result<Vec<_>>>()?;
        let secure_cookie = cookie_security(&value("YCALL_WEB_SECURE_COOKIE", "auto"), &origins)
            .context("YCALL_WEB_SECURE_COOKIE")?;
        let lock_threshold = value("YCALL_WEB_LOGIN_MAX_FAILURES", "5").parse()?;
        if !(1..=100).contains(&lock_threshold) {
            bail!("登录失败上限须为 1–100");
        }
        let admin = if boolean("YCALL_ID_ADMIN_ENABLED", false)? {
            let origins = value(
                "YCALL_ID_ADMIN_ORIGINS",
                "http://localhost:3043,http://127.0.0.1:3043",
            )
            .split(',')
            .map(|s| origin(s.trim()))
            .collect::<Result<Vec<_>>>()?;
            let secure_cookie =
                cookie_security(&value("YCALL_ID_ADMIN_SECURE_COOKIE", "auto"), &origins)
                    .context("YCALL_ID_ADMIN_SECURE_COOKIE")?;
            Some(AdminConfig {
                bind: value("YCALL_ID_ADMIN_BIND", "127.0.0.1:3043").parse()?,
                origins,
                secure_cookie,
            })
        } else {
            None
        };
        Ok(Self {
            admin,
            bind: value("YCALL_WEB_BIND", "127.0.0.1:3042").parse()?,
            database: value("YCALL_WEB_DATABASE", "data/tsw.sqlite3").into(),
            master_key: value("YCALL_WEB_MASTER_KEY", "data/master.key").into(),
            origins,
            secure_cookie,
            registration: boolean("YCALL_WEB_REGISTRATION", false)?,
            lock_threshold,
            trusted_proxies: value("YCALL_WEB_TRUSTED_PROXIES", "")
                .split(',')
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.trim().parse())
                .collect::<std::result::Result<_, _>>()?,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_and_https_cookie_policies_follow_the_selected_origins_and_explicit_override() {
        let http = vec!["http://192.168.1.2:8080".into()];
        let https = vec!["https://chat.example".into()];
        assert!(!cookie_security("auto", &http).unwrap());
        assert!(cookie_security("auto", &https).unwrap());
        assert!(!cookie_security("auto", &[http[0].clone(), https[0].clone()]).unwrap());
        assert!(!cookie_security("false", &https).unwrap());
        assert!(cookie_security("true", &http).unwrap());
        assert!(cookie_security("invalid", &http).is_err());
    }
}
