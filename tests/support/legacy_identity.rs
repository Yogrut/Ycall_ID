use p256::{pkcs8::DecodePrivateKey, SecretKey};
use rusqlite::params;
use ycall_web::store::Store;

// Seed the historical on-disk format, without exposing a private-key read API.
pub async fn seed(store: &Store, user: String, bytes: Vec<u8>) {
    SecretKey::from_pkcs8_der(&bytes).unwrap();
    let blob = store
        .secrets
        .seal("ycall-identity", &user, "primary", &bytes)
        .unwrap();
    store
        .run(move |db| {
            db.execute(
                "INSERT INTO ycall_identities(user_id,private_key) VALUES(?1,?2)",
                params![user, blob],
            )?;
            Ok(())
        })
        .await
        .unwrap();
}
