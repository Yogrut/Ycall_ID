//! Federation service trust: stable pinned roots certify short-lived online
//! signing keys. Discovery trusts Web PKI once and persists that root; it never
//! follows redirects or lets a later DNS answer select a private destination.
use crate::{
    config::origin,
    federation::{key_id, public_key, Service},
    store::{now, Store},
};
use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD, Engine};
use jsonwebtoken::{decode, encode, Algorithm, DecodingKey, EncodingKey, Header, Validation};
use p256::{
    ecdsa::SigningKey,
    pkcs8::{DecodePrivateKey, EncodePrivateKey},
};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};
use zeroize::Zeroize;

const PERIOD: i64 = 30 * 86400;
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Document {
    pub version: u8,
    pub origin: String,
    pub public_key: String,
    pub kid: String,
    pub keys: Vec<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Certificate {
    iss: String,
    aud: String,
    iat: i64,
    exp: i64,
    public_key: String,
    kid: String,
}
#[derive(Serialize, Deserialize)]
struct Saved {
    created: i64,
    private: String,
    document: Document,
}
impl Drop for Saved {
    fn drop(&mut self) {
        self.private.zeroize();
    }
}
pub(crate) struct Online {
    pub signing: EncodingKey,
    pub kid: String,
    pub document: Document,
}
impl Store {
    /// Host CLI only: an explicit, out-of-band verified root replacement.
    /// Automatic discovery never calls this or silently overwrites an old pin.
    pub async fn trust_federation_root(&self, address: String, key: String) -> Result<()> {
        let address = origin(&address)?;
        public_key(&key)?;
        self.run(move |db| {
            let tx = db.transaction()?;
            let name = format!("federation-pin:{address}");
            let (exists,count): (bool,u32) = tx.query_row("SELECT EXISTS(SELECT 1 FROM metadata WHERE name=?1),(SELECT count(*) FROM metadata WHERE name LIKE 'federation-pin:%')",[&name],|r|Ok((r.get(0)?,r.get(1)?)))?;
            if !exists && count >= 64 { bail!("discovered ID limit reached") }
            tx.execute("INSERT INTO metadata VALUES(?1,?2) ON CONFLICT(name) DO UPDATE SET value=excluded.value",[name,key])?;
            tx.commit()?;
            Ok(())
        }).await
    }
    pub(crate) async fn online_signer(&self, address: String) -> Result<Online> {
        let root = self.federation_key().await?;
        let secrets = self.secrets.clone();
        let service = self.service_id().to_owned();
        self.run(move |db| {
            let tx = db.transaction()?;
            let blob: Option<Vec<u8>> = tx.query_row(
                "SELECT value FROM metadata WHERE name='federation-online-key'",
                [], |row| row.get(0),
            ).optional()?;
            let saved: Option<Saved> = blob.map(|blob| {
                let clear = zeroize::Zeroizing::new(secrets.open("federation-key", &service, "online", &blob)?);
                serde_json::from_slice(&clear).map_err(anyhow::Error::from)
            }).transpose()?;
            if saved.as_ref().is_some_and(|saved| saved.document.origin != address || saved.created > now()+10) {
                bail!("federation signer state mismatch")
            }
            let current = saved.as_ref().is_some_and(|saved| saved.created.checked_add(PERIOD).is_some_and(|until| until > now()));
            let mut saved = if current {
                saved.context("online signer missing")?
            } else {
                let previous = saved.as_ref().map(|saved| saved.document.keys.as_slice()).unwrap_or_default();
                let next = issue_online(address, &root, previous)?;
                let clear = zeroize::Zeroizing::new(serde_json::to_vec(&next)?);
                let blob = secrets.seal("federation-key", &service, "online", &clear)?;
                tx.execute(
                    "INSERT INTO metadata VALUES('federation-online-key',?1) ON CONFLICT(name) DO UPDATE SET value=excluded.value",
                    [blob],
                )?;
                next
            };
            let private = zeroize::Zeroizing::new(STANDARD.decode(&saved.private)?);
            saved.private.zeroize();
            let key = SigningKey::from_pkcs8_der(&private)?;
            let online = Online {
                signing: EncodingKey::from_ec_der(&private),
                kid: key_id(key.verifying_key().to_encoded_point(false).as_bytes()),
                document: saved.document.clone(),
            };
            // A failed commit cannot publish a key that a restarted ID loses.
            tx.commit()?;
            Ok(online)
        }).await
    }
    pub(crate) async fn pin_federation_root(&self, origin: String, key: String) -> Result<()> {
        self.run(move |db| {
            let tx = db.transaction()?;
            let name = format!("federation-pin:{origin}");
            let old: Option<String> = tx
                .query_row("SELECT value FROM metadata WHERE name=?1", [&name], |r| {
                    r.get(0)
                })
                .optional()?;
            if old.as_ref().is_some_and(|old| old != &key) {
                bail!("ID root key changed; verify the service before replacing trust")
            }
            let count: u32 = tx.query_row(
                "SELECT count(*) FROM metadata WHERE name LIKE 'federation-pin:%'",
                [],
                |r| r.get(0),
            )?;
            if old.is_none() && count >= 64 {
                bail!("discovered ID limit reached")
            }
            tx.execute(
                "INSERT OR IGNORE INTO metadata VALUES(?1,?2)",
                [&name, &key],
            )?;
            tx.commit()?;
            Ok(())
        })
        .await
    }
}

// Issuance is separate from persistence: all key generation/signing executes
// inside Store's blocking budget, and only the caller's committed state is used.
fn issue_online(address: String, root: &[u8], previous: &[String]) -> Result<Saved> {
    let root_key = SigningKey::from_pkcs8_der(root)?;
    let root_bytes = root_key.verifying_key().to_encoded_point(false);
    let key = SigningKey::random(&mut rand::rngs::OsRng);
    let public = key.verifying_key().to_encoded_point(false);
    let created = now();
    let certificate = Certificate {
        iss: address.clone(),
        aud: "ycall.federation.signing.v1".into(),
        iat: created,
        exp: created + PERIOD + 7 * 86400,
        public_key: STANDARD.encode(public.as_bytes()),
        kid: key_id(public.as_bytes()),
    };
    let mut header = Header::new(Algorithm::ES256);
    header.typ = Some("ycall-signing-key+jwt".into());
    let mut certificates = vec![encode(
        &header,
        &certificate,
        &EncodingKey::from_ec_der(root),
    )?];
    let mut validation = Validation::new(Algorithm::ES256);
    validation.validate_exp = false;
    validation.set_audience(&["ycall.federation.signing.v1"]);
    validation.set_issuer(&[&address]);
    for token in previous {
        let certificate = decode::<Certificate>(
            token,
            &DecodingKey::from_ec_der(root_bytes.as_bytes()),
            &validation,
        )?
        .claims;
        if certificate.exp > created && certificates.len() < 2 {
            certificates.push(token.clone());
        }
    }
    Ok(Saved {
        created,
        private: STANDARD.encode(key.to_pkcs8_der()?.as_bytes()),
        document: Document {
            version: 1,
            origin: address,
            kid: key_id(root_bytes.as_bytes()),
            public_key: STANDARD.encode(root_bytes.as_bytes()),
            keys: certificates,
        },
    })
}

pub(crate) fn certified_keys(
    document: &Document,
    address: &str,
    root: &str,
) -> Result<Vec<(String, DecodingKey, i64)>> {
    if document.version != 1
        || document.origin != address
        || document.public_key != root
        || document.keys.is_empty()
        || document.keys.len() > 2
        || document.kid != key_id(&public_key(root)?)
    {
        bail!("invalid ID key document")
    }
    let mut keys = vec![(
        document.kid.clone(),
        DecodingKey::from_ec_der(&public_key(root)?),
        i64::MAX,
    )];
    for token in &document.keys {
        let header = jsonwebtoken::decode_header(token)?;
        if header.alg != Algorithm::ES256 || header.typ.as_deref() != Some("ycall-signing-key+jwt")
        {
            bail!("invalid signing certificate header")
        }
        let mut validation = Validation::new(Algorithm::ES256);
        validation.leeway = 10;
        // A document may retain the preceding key after its grace period. Its
        // signature and scope still need verification, but an expired previous
        // certificate must not invalidate the current online signing key.
        validation.validate_exp = false;
        validation.set_audience(&["ycall.federation.signing.v1"]);
        validation.set_issuer(&[address]);
        let c = decode::<Certificate>(token, &keys[0].1, &validation)?.claims;
        if c.iat > now() + 10
            || c.exp.checked_sub(c.iat) != Some(PERIOD + 7 * 86400)
            || c.kid != key_id(&public_key(&c.public_key)?)
        {
            bail!("invalid signing certificate")
        }
        if c.exp > now() {
            keys.push((
                c.kid,
                DecodingKey::from_ec_der(&public_key(&c.public_key)?),
                c.exp,
            ));
        }
    }
    if keys.len() == 1 {
        bail!("ID has no current online signing certificate")
    }
    Ok(keys)
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !(v.is_private()
                || v.is_loopback()
                || v.is_link_local()
                || v.is_multicast()
                || v.is_broadcast()
                || v.is_unspecified()
                || a == 0
                || a >= 240
                || (a == 100 && (64..=127).contains(&b))
                || (a == 192 && ((b == 0 && (c == 0 || c == 2)) || (b == 88 && c == 99)))
                || (a == 198 && (b == 18 || b == 19 || b == 51))
                || (a == 203 && b == 0 && c == 113))
        }
        IpAddr::V6(v) => {
            // Public unicast only; mapped IPv4 and special/transition prefixes
            // must not bypass the IPv4 private-address checks.
            let s = v.segments();
            s[0] & 0xe000 == 0x2000
                && !(s[0] == 0x2001 && s[1] < 0x0200)
                && !(s[0] == 0x2001 && s[1] == 0x0db8)
                && s[0] != 0x2002
        }
    }
}
pub(crate) async fn discovery_client(address: &str, development: bool) -> Result<reqwest::Client> {
    let canonical = origin(address)?;
    let url = url::Url::parse(&canonical)?;
    let host = url
        .host_str()
        .context("ID host missing")?
        .trim_matches(['[', ']']);
    let port = url.port_or_known_default().context("ID port missing")?;
    let addresses: Vec<SocketAddr> = tokio::time::timeout(
        Duration::from_secs(5),
        tokio::net::lookup_host((host, port)),
    )
    .await??
    .take(17)
    .collect();
    // Unconfigured first contact uses TLS to authenticate the initial root.
    // HTTP/private deployments use an explicitly configured peer root instead;
    // loopback HTTP here is solely an opt-in isolated test fixture.
    if url.scheme() == "http"
        && !(development && !addresses.is_empty() && addresses.iter().all(|a| a.ip().is_loopback()))
    {
        bail!("HTTP ID discovery needs a configured peer public key")
    }
    if addresses.is_empty()
        || addresses.len() > 16
        || addresses
            .iter()
            .any(|a| !(public_ip(a.ip()) || development && a.ip().is_loopback()))
    {
        bail!("ID discovery requires public network addresses")
    }
    Ok(reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .retry(reqwest::retry::never())
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(15))
        .resolve_to_addrs(host, &addresses)
        .build()?)
}
impl Service {
    pub(crate) async fn discover(&self, address: &str, force: bool) -> Result<()> {
        let address = origin(address)?;
        if address == self.origin {
            bail!("cannot discover this ID as a remote peer")
        }
        let existing = self
            .peers
            .read()
            .map_err(|_| anyhow::anyhow!("ID trust lock poisoned"))?
            .get(&address)
            .cloned();
        if !force && existing.as_ref().is_some_and(|p| p.refreshed + 300 > now()) {
            return Ok(());
        }
        if existing.is_none() && !self.discovery {
            bail!("ID peer is not configured")
        }
        let _slot = self
            .outgoing
            .clone()
            .try_acquire_owned()
            .map_err(|_| crate::store::Busy)?;
        let client = if existing.as_ref().is_some_and(|p| p.configured) {
            self.client.clone()
        } else {
            discovery_client(&address, self.development).await?
        };
        let mut response = client
            .get(format!("{address}/.well-known/ycall-id"))
            .send()
            .await?
            .error_for_status()?;
        if response.status() != reqwest::StatusCode::OK {
            bail!("ID discovery requires a direct 200 response")
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if bytes.len() + chunk.len() > 16384 {
                bail!("ID discovery response exceeds 16 KiB")
            }
            bytes.extend_from_slice(&chunk);
        }
        let document: Document = serde_json::from_slice(&bytes)?;
        let root = existing
            .as_ref()
            .map_or_else(|| document.public_key.clone(), |peer| peer.root.clone());
        let expected = root.clone();
        let source = address.clone();
        // Verification is bounded blocking work. The network budget follows
        // the started task if this request is cancelled during signature work.
        let (keys, _slot) = tokio::task::spawn_blocking(move || {
            certified_keys(&document, &source, &expected).map(|keys| (keys, _slot))
        })
        .await??;
        self.store
            .pin_federation_root(address.clone(), root.clone())
            .await?;
        let mut peers = self
            .peers
            .write()
            .map_err(|_| anyhow::anyhow!("ID trust lock poisoned"))?;
        if peers.len() >= 64 && !peers.contains_key(&address) {
            bail!("ID peer limit reached")
        }
        // Recheck after network I/O so concurrent first contact cannot replace a pin.
        if peers.get(&address).is_some_and(|p| p.root != root) {
            bail!("ID root changed concurrently")
        }
        peers.insert(
            address,
            crate::federation::Peer {
                root,
                keys,
                refreshed: now(),
                configured: existing.is_some_and(|p| p.configured),
            },
        );
        Ok(())
    }
}
#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn expired_previous_certificate_does_not_break_the_current_key() -> anyhow::Result<()> {
        use super::*;
        let directory = tempfile::tempdir()?;
        let store = Store::open(
            &directory.path().join("id.sqlite3"),
            crate::crypto::Secrets::testing(),
            5,
        )?;
        store.init_web().await?;
        let address = "https://id.example";
        let active = store.online_signer(address.into()).await?;
        let root = store.federation_key().await?;
        let old = SigningKey::random(&mut rand::rngs::OsRng);
        let public = old.verifying_key().to_encoded_point(false);
        let exp = now() - 86400;
        let certificate = Certificate {
            iss: address.into(),
            aud: "ycall.federation.signing.v1".into(),
            iat: exp - PERIOD - 7 * 86400,
            exp,
            public_key: STANDARD.encode(public.as_bytes()),
            kid: key_id(public.as_bytes()),
        };
        let mut header = Header::new(Algorithm::ES256);
        header.typ = Some("ycall-signing-key+jwt".into());
        let expired = encode(&header, &certificate, &EncodingKey::from_ec_der(&root))?;
        let mut document = active.document;
        document.keys.push(expired.clone());
        let verified = certified_keys(&document, address, &document.public_key)?;
        assert_eq!(verified.len(), 2);
        assert_eq!(verified[1].0, active.kid);
        document.keys = vec![expired];
        assert!(certified_keys(&document, address, &document.public_key).is_err());
        document.keys = vec!["forged".into()];
        assert!(certified_keys(&document, address, &document.public_key).is_err());
        Ok(())
    }
    #[test]
    fn discovery_excludes_private_and_special_networks() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.2.131",
            "169.254.169.254",
            "100.64.0.1",
            "198.18.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "2002:7f00:1::",
            "2001:db8::1",
        ] {
            assert!(!super::public_ip(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"] {
            assert!(super::public_ip(ip.parse().unwrap()), "{ip}");
        }
    }
}
