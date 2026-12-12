use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use anyhow::{bail, Context, Result};
use argon2::{
    password_hash::{PasswordHash, PasswordHasher, PasswordVerifier, SaltString},
    Argon2, Params,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::Path,
};

#[derive(Clone)]
pub struct Secrets([u8; 32]);

impl Secrets {
    pub fn load(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            fs::create_dir_all(parent)?;
        }
        match OpenOptions::new().write(true).create_new(true).open(path) {
            Ok(mut file) => {
                let mut key = [0; 32];
                OsRng.fill_bytes(&mut key);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    file.set_permissions(fs::Permissions::from_mode(0o600))?;
                }
                file.write_all(&key)?;
                file.sync_all()?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
        let mut key = Vec::new();
        OpenOptions::new()
            .read(true)
            .open(path)?
            .read_to_end(&mut key)?;
        if key.len() != 32 {
            bail!("主密钥长度不正确；不能自动替换已有密钥");
        }
        Ok(Self(
            key.try_into().map_err(|_| anyhow::anyhow!("invalid key"))?,
        ))
    }
    #[cfg(test)]
    pub fn testing() -> Self {
        Self([9; 32])
    }
    pub fn seal(
        &self,
        purpose: &str,
        user: &str,
        record: &str,
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let mut nonce = [0; 12];
        OsRng.fill_bytes(&mut nonce);
        let aad = format!("tsw:v1:{purpose}:{user}:{record}");
        let cipher =
            Aes256Gcm::new_from_slice(&self.0).map_err(|_| anyhow::anyhow!("invalid key"))?;
        let mut blob = vec![1];
        blob.extend_from_slice(&nonce);
        blob.extend(
            cipher
                .encrypt(
                    Nonce::from_slice(&nonce),
                    Payload {
                        msg: plaintext,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| anyhow::anyhow!("credential encryption failed"))?,
        );
        Ok(blob)
    }
    pub fn open(&self, purpose: &str, user: &str, record: &str, blob: &[u8]) -> Result<Vec<u8>> {
        // Version byte + 12-byte nonce + 16-byte tag also represents an authenticated empty message.
        if blob.len() < 29 || blob[0] != 1 {
            bail!("凭据格式不正确");
        }
        let aad = format!("tsw:v1:{purpose}:{user}:{record}");
        let cipher =
            Aes256Gcm::new_from_slice(&self.0).map_err(|_| anyhow::anyhow!("invalid key"))?;
        cipher
            .decrypt(
                Nonce::from_slice(&blob[1..13]),
                Payload {
                    msg: &blob[13..],
                    aad: aad.as_bytes(),
                },
            )
            .map_err(|_| anyhow::anyhow!("凭据解密失败；请检查主密钥和备份"))
    }
    pub fn csrf(&self, token: &str) -> String {
        let mut mac =
            <Hmac<Sha256> as Mac>::new_from_slice(&self.0).expect("HMAC accepts this key length");
        mac.update(b"tsw:csrf:v1:");
        mac.update(token.as_bytes());
        URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
    }
}

pub fn random_token() -> String {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}
pub fn digest(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}
fn hasher() -> Argon2<'static> {
    Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        Params::new(19_456, 2, 1, None).expect("constant Argon2 parameters"),
    )
}
#[derive(Debug)]
pub(crate) struct InvalidPassword;
impl std::fmt::Display for InvalidPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("新密码需为 8–20 个字符，不限制字符组合")
    }
}
impl std::error::Error for InvalidPassword {}
pub fn validate_new_password(password: &str) -> Result<()> {
    if !(8..=20).contains(&password.chars().count()) || password.len() > 256 {
        bail!(InvalidPassword);
    }
    Ok(())
}
pub fn hash_password(password: &str) -> Result<String> {
    validate_new_password(password)?;
    hash_secret(password)
}
// This random dummy is never a user-selected password or a login credential.
pub(crate) fn dummy_password_hash() -> Result<String> {
    hash_secret(&random_token())
}
fn hash_secret(password: &str) -> Result<String> {
    hasher()
        .hash_password(password.as_bytes(), &SaltString::generate(&mut OsRng))
        .map(|hash| hash.to_string())
        .map_err(|error| anyhow::anyhow!(error.to_string()))
}
pub fn verify_password(password: &str, hash: &str) -> Result<bool> {
    let parsed = PasswordHash::new(hash)
        .map_err(|error| anyhow::anyhow!(error.to_string()))
        .context("stored password hash invalid")?;
    Ok(hasher()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn new_password_policy_counts_code_points_without_changing_input() {
        for unit in ["a", "1", "中", "😀"] {
            for count in [7, 8, 20, 21] {
                let secret = unit.repeat(count);
                assert_eq!(
                    validate_new_password(&secret).is_ok(),
                    (8..=20).contains(&count)
                );
            }
        }
        for secret in ["        ", " e\u{301}中😀abc "] {
            let hash = hash_password(secret).unwrap();
            assert!(verify_password(secret, &hash).unwrap());
            assert!(!verify_password(secret.trim(), &hash).unwrap());
        }
    }
    #[test]
    fn historical_long_hashes_and_random_dummy_do_not_use_new_secret_policy() {
        let secret = "旧密码😀".repeat(12);
        assert!(validate_new_password(&secret).is_err());
        let hash = hash_secret(&secret).unwrap();
        assert!(verify_password(&secret, &hash).unwrap());
        assert!(!verify_password(&secret.chars().take(20).collect::<String>(), &hash).unwrap());
        assert!(dummy_password_hash().unwrap().starts_with("$argon2id$"));
    }
    #[test]
    fn encryption_binds_account_and_record() {
        let secrets = Secrets::testing();
        let empty = secrets.seal("direct-message", "a:b", "empty", b"").unwrap();
        assert_eq!(empty.len(), 29);
        assert!(secrets
            .open("direct-message", "a:b", "empty", &empty)
            .unwrap()
            .is_empty());
        assert!(secrets
            .open("direct-message", "a:c", "empty", &empty)
            .is_err());
        assert!(secrets
            .open("direct-message", "a:b", "empty", &empty[..28])
            .is_err());
        let blob = secrets.seal("bookmark", "a", "1", b"secret").unwrap();
        assert_eq!(
            secrets.open("bookmark", "a", "1", &blob).unwrap(),
            b"secret"
        );
        assert!(secrets.open("bookmark", "b", "1", &blob).is_err());
        assert!(secrets.open("identity", "a", "1", &blob).is_err());
        let mut damaged = blob;
        damaged[15] ^= 1;
        assert!(secrets.open("bookmark", "a", "1", &damaged).is_err());
    }
    #[test]
    fn bad_existing_key_is_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key");
        fs::write(&path, b"bad").unwrap();
        assert!(Secrets::load(&path).is_err());
        assert_eq!(fs::read(path).unwrap(), b"bad");
    }
}
