use anyhow::Result;
use base64::{engine::general_purpose::STANDARD, Engine};
use data_encoding::BASE32_NOPAD;
use rand::{rngs::OsRng, RngCore};
use subtle::ConstantTimeEq;
use totp_rs::{Builder, Totp};
use tsw_protocol::TotpSetup;

fn generator(secret: &[u8], account: &str) -> Result<Totp> {
    Ok(Builder::new()
        .with_secret(secret.to_vec())
        .with_digits(6)
        .with_step_duration(30)
        .with_skew(0)
        .with_issuer(Some("Ycall"))
        .with_account_name(account)
        .build()?)
}
pub fn secret() -> Vec<u8> {
    let mut bytes = vec![0; 20];
    OsRng.fill_bytes(&mut bytes);
    bytes
}
pub fn setup(secret: &[u8], account: &str, expires: i64) -> Result<TotpSetup> {
    let url = generator(secret, account)?.to_url()?;
    let qr = qrcode::QrCode::new(url.as_bytes())?
        .render::<qrcode::render::svg::Color>()
        .min_dimensions(200, 200)
        .build();
    Ok(TotpSetup {
        secret: BASE32_NOPAD.encode(secret),
        qr: format!("data:image/svg+xml;base64,{}", STANDARD.encode(qr)),
        expires_at: expires as f64,
    })
}
// Return the accepted step so callers can consume it atomically in SQLite.
pub fn verify(secret: &[u8], code: &str, time: i64, last_step: i64) -> Result<Option<i64>> {
    if code.len() != 6 || !code.bytes().all(|c| c.is_ascii_digit()) || time < 30 {
        return Ok(None);
    }
    let generator = generator(secret, "account")?;
    let step = time / 30;
    let mut accepted = None;
    for candidate in [step - 1, step, step + 1] {
        let generated = generator.generate((candidate * 30) as u64).to_string();
        if bool::from(generated.as_bytes().ct_eq(code.as_bytes())) && candidate > last_step {
            accepted = Some(candidate);
        }
    }
    Ok(accepted)
}
#[cfg(test)]
pub fn code(secret: &[u8], time: i64) -> String {
    generator(secret, "test")
        .unwrap()
        .generate(time as u64)
        .to_string()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rfc_vector_window_and_replay() {
        let secret = b"12345678901234567890";
        assert_eq!(code(secret, 59), "287082");
        assert_eq!(verify(secret, "287082", 59, -1).unwrap(), Some(1));
        assert_eq!(verify(secret, "287082", 59, 1).unwrap(), None);
        assert_eq!(verify(secret, "287082", 120, -1).unwrap(), None);
        assert_eq!(verify(secret, "287082", 89, -1).unwrap(), Some(1));
        assert_eq!(verify(secret, "28708x", 59, -1).unwrap(), None);
    }
}
