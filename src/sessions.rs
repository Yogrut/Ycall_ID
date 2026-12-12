use crate::store::Store;
use axum::http::{HeaderMap, HeaderValue};

pub(crate) fn named<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get("cookie")?
        .to_str()
        .ok()?
        .split(';')
        .map(str::trim)
        .find_map(|part| {
            part.split_once('=')
                .filter(|(key, _)| *key == name)
                .map(|(_, token)| token)
        })
}
pub(crate) fn token<'a>(headers: &'a HeaderMap, store: &Store, admin: bool) -> Option<&'a str> {
    named(headers, &store.cookie_name(admin))
        // Only the pre-split client cookie is eligible for migration, and the
        // original database must authenticate it. Never reuse it for admin.
        .or_else(|| {
            if admin {
                None
            } else {
                named(headers, "tsw_session")
            }
        })
}
pub(crate) fn cookie(store: &Store, token: &str, secure: bool, admin: bool) -> HeaderValue {
    HeaderValue::from_str(&format!(
        "{}={token}; Path={}; HttpOnly; SameSite={}; Max-Age={}{}",
        store.cookie_name(admin),
        if admin { "/admin" } else { "/" },
        if secure && !admin { "None" } else { "Strict" },
        if token.is_empty() {
            0
        } else if admin {
            900
        } else {
            2592000
        },
        if secure { "; Secure" } else { "" },
    ))
    .expect("validated cookie name and generated token")
}
