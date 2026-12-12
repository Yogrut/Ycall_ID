use crate::crypto;
use axum::http::HeaderMap;
use std::net::IpAddr;
use std::{
    collections::HashMap,
    sync::Mutex,
    time::{Duration, Instant},
};
#[derive(Default)]
pub struct Limits(Mutex<HashMap<Vec<u8>, (Instant, u32)>>);
impl Limits {
    pub fn allow(&self, key: &str, max: u32, seconds: u64) -> bool {
        let now = Instant::now();
        let mut entries = self.0.lock().unwrap();
        entries.retain(|_, (start, _)| now.duration_since(*start) < Duration::from_secs(300));
        let key = crypto::digest(key);
        if !entries.contains_key(&key) && entries.len() >= 8192 {
            return false;
        }
        let entry = entries.entry(key).or_insert((now, 0));
        if now.duration_since(entry.0) >= Duration::from_secs(seconds) {
            *entry = (now, 0);
        }
        if entry.1 >= max {
            return false;
        }
        entry.1 += 1;
        true
    }
}
pub fn client_ip(peer: IpAddr, headers: &HeaderMap, trusted_proxies: &[ipnet::IpNet]) -> IpAddr {
    let trusted = |ip: IpAddr| trusted_proxies.iter().any(|net| net.contains(&ip));
    if !trusted(peer) {
        return peer;
    }
    let Some(value) = headers.get("x-forwarded-for").and_then(|h| h.to_str().ok()) else {
        return peer;
    };
    let chain: Option<Vec<IpAddr>> = value
        .split(',')
        .take(16)
        .map(|s| s.trim().parse().ok())
        .collect();
    let Some(chain) = chain else { return peer };
    if chain.len() == 16 {
        return peer;
    }
    let mut current = peer;
    for ip in chain.into_iter().rev() {
        if !trusted(current) {
            break;
        }
        current = ip;
    }
    current
}
