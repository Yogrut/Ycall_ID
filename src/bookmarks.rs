use crate::{
    config::origin,
    store::{Auth, Store},
};
use anyhow::{bail, Context, Result};
use rusqlite::{params, OptionalExtension, TransactionBehavior};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
pub struct Bookmark {
    pub id: String,
    pub name: String,
    pub address: String,
    pub nickname: String,
    pub has_password: bool,
    pub default_channel: String,
    pub icon: Option<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Input {
    pub name: String,
    pub address: String,
    pub nickname: String,
    pub password: Option<String>,
    pub default_channel_password: Option<String>,
    pub default_channel: Option<String>,
}
#[derive(Serialize)]
pub struct Connection {
    pub address: String,
    pub nickname: String,
    pub password: Option<String>,
    pub default_channel_password: Option<String>,
    pub default_channel: String,
}
fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<Bookmark> {
    Ok(Bookmark {
        id: r.get(0)?,
        name: r.get(1)?,
        address: r.get(2)?,
        nickname: r.get(3)?,
        has_password: r.get(4)?,
        default_channel: r.get(5)?,
        icon: r.get(6)?,
    })
}
fn label(value: &str, max: usize) -> Result<String> {
    let value = value.trim();
    if value.is_empty() || value.chars().count() > max || value.chars().any(char::is_control) {
        bail!("书签名称或昵称不正确");
    }
    Ok(value.to_owned())
}
impl Store {
    pub async fn init_web(&self) -> Result<()> {
        self.run(|db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // Separate protocol namespace; legacy bookmarks and identities remain untouched.
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS ycall_bookmarks(
                id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                name TEXT NOT NULL, address TEXT NOT NULL, nickname TEXT NOT NULL, password BLOB,
                default_channel TEXT NOT NULL DEFAULT '', default_channel_password BLOB, icon TEXT);
                CREATE TABLE IF NOT EXISTS ycall_profiles(user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE, avatar TEXT);
                CREATE INDEX IF NOT EXISTS ycall_bookmarks_user ON ycall_bookmarks(user_id);
                CREATE TABLE IF NOT EXISTS ycall_identities(
                user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                private_key BLOB NOT NULL);",
            )?;
            // Namespaced bookmark schema: upgrade existing rows additively, keeping
            // encrypted passwords, owners, IDs and core account schema unchanged.
            let present: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('ycall_bookmarks') WHERE name='default_channel')", [], |r| r.get(0))?;
            if !present { tx.execute_batch("ALTER TABLE ycall_bookmarks ADD COLUMN default_channel TEXT NOT NULL DEFAULT '';")?; }
            let present: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('ycall_bookmarks') WHERE name='default_channel_password')", [], |r| r.get(0))?;
            if !present { tx.execute_batch("ALTER TABLE ycall_bookmarks ADD COLUMN default_channel_password BLOB;")?; }
            let present: bool = tx.query_row("SELECT EXISTS(SELECT 1 FROM pragma_table_info('ycall_bookmarks') WHERE name='icon')", [], |r| r.get(0))?;
            if !present { tx.execute_batch("ALTER TABLE ycall_bookmarks ADD COLUMN icon TEXT;")?; }
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub async fn web_bookmarks(&self, auth: Auth) -> Result<Vec<Bookmark>> {
        self.run(move |db| {
            let tx = db.transaction()?;
            crate::store::check_session(&tx, &auth)?;
            let mut query = tx.prepare("SELECT id,name,address,nickname,password IS NOT NULL,default_channel,icon FROM ycall_bookmarks WHERE user_id=?1 ORDER BY name,id")?;
            let values = query.query_map([auth.user.id], row)?.collect::<rusqlite::Result<_>>()?;
            Ok(values)
        })
        .await
    }
    pub async fn save_web_bookmark(
        &self,
        auth: Auth,
        id: Option<String>,
        input: Input,
    ) -> Result<Bookmark> {
        let name = label(&input.name, 80)?;
        let nickname = label(&input.nickname, 64)?;
        let address = origin(&input.address)?;
        let default_channel = input.default_channel.map(|v| v.trim().to_owned());
        if default_channel
            .as_ref()
            .is_some_and(|v| v.chars().count() > 64 || v.chars().any(char::is_control))
        {
            bail!("默认频道名称不能超过 64 个字符或包含控制字符");
        }
        if input.password.as_ref().is_some_and(|p| p.len() > 256) {
            bail!("服务器密码过长");
        }
        if input
            .default_channel_password
            .as_ref()
            .is_some_and(|p| p.len() > 256)
        {
            bail!("默认频道密码过长");
        }
        let new = id.is_none();
        let id = id.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        // Omitted credentials preserve stored values; an explicit empty string clears
        // only that credential. Separate purposes prevent swapping the two ciphertexts.
        let seal = |password: Option<String>, purpose: &str| {
            password
                .map(|p| {
                    if p.is_empty() {
                        Ok(None)
                    } else {
                        self.secrets
                            .seal(purpose, &auth.user.id, &id, p.as_bytes())
                            .map(Some)
                    }
                })
                .transpose()
        };
        let secret = seal(input.password, "ycall-bookmark")?;
        let channel_secret = seal(input.default_channel_password, "ycall-bookmark-channel")?;
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            crate::store::check_session(&tx, &auth)?;
            let user = auth.user.id;
            if new {
                let count: u32 = tx.query_row(
                    "SELECT count(*) FROM ycall_bookmarks WHERE user_id=?1",
                    [&user],
                    |r| r.get(0),
                )?;
                if count >= 20 {
                    bail!("书签数量已达到 20 个上限");
                }
                tx.execute(
                    "INSERT INTO ycall_bookmarks(id,user_id,name,address,nickname,password,default_channel,default_channel_password)
                     VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
                    params![id, user, name, address, nickname, secret.flatten(), default_channel.unwrap_or_default(), channel_secret.flatten()],
                )?;
            } else {
                let updated = tx.execute(
                    "UPDATE ycall_bookmarks SET name=?3,address=?4,nickname=?5,default_channel=COALESCE(?6,default_channel)
                     WHERE id=?1 AND user_id=?2",
                    params![id, user, name, address, nickname, default_channel],
                )?;
                if updated != 1 {
                    bail!("书签不存在");
                }
                if let Some(secret) = secret {
                    tx.execute(
                        "UPDATE ycall_bookmarks SET password=?3 WHERE id=?1 AND user_id=?2",
                        params![id, user, secret],
                    )?;
                }
                if let Some(secret) = channel_secret {
                    tx.execute(
                        "UPDATE ycall_bookmarks SET default_channel_password=?3 WHERE id=?1 AND user_id=?2",
                        params![id, user, secret],
                    )?;
                }
            }
            let value = tx.query_row(
                "SELECT id,name,address,nickname,password IS NOT NULL,default_channel,icon
                 FROM ycall_bookmarks WHERE id=?1 AND user_id=?2",
                params![id, user],
                row,
            )?;
            tx.commit()?;
            Ok(value)
        })
        .await
    }
    pub async fn delete_web_bookmark(&self, auth: Auth, id: String) -> Result<()> {
        self.run(move |db| {
            let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
            crate::store::check_session(&tx, &auth)?;
            if tx.execute(
                "DELETE FROM ycall_bookmarks WHERE id=?1 AND user_id=?2",
                params![id, auth.user.id],
            )? != 1
            {
                bail!("书签不存在");
            }
            tx.commit()?;
            Ok(())
        })
        .await
    }
    pub async fn web_connection(&self, auth: Auth, id: String) -> Result<Connection> {
        let secrets = self.secrets.clone();
        self.run(move |db| {
            let tx = db.transaction()?;
            crate::store::check_session(&tx, &auth)?;
            let user = auth.user.id;
            let (bookmark, password, channel_password) = tx
                .query_row(
                    "SELECT id,name,address,nickname,password IS NOT NULL,default_channel,icon,password,default_channel_password
                 FROM ycall_bookmarks WHERE id=?1 AND user_id=?2",
                    params![id, user],
                    |r| Ok((row(r)?, r.get::<_, Option<Vec<u8>>>(7)?, r.get::<_, Option<Vec<u8>>>(8)?)),
                )
                .optional()?
                .context("书签不存在")?;
            let open = |password: Option<Vec<u8>>, purpose: &str| {
                password.map(|p| {
                    let bytes = secrets.open(purpose, &user, &id, &p)?;
                    Ok::<_, anyhow::Error>(String::from_utf8(bytes)?)
                }).transpose()
            };
            let password = open(password, "ycall-bookmark")?;
            let default_channel_password = open(channel_password, "ycall-bookmark-channel")?;
            Ok(Connection {
                address: bookmark.address,
                nickname: bookmark.nickname,
                password,
                default_channel_password,
                default_channel: bookmark.default_channel,
            })
        })
        .await
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IconInput {
    pub icon: Option<String>,
}
pub async fn icon(
    axum::extract::State(app): axum::extract::State<crate::app::Shared>,
    headers: axum::http::HeaderMap,
    axum::extract::Path(id): axum::extract::Path<String>,
    axum::Json(input): axum::Json<IconInput>,
) -> crate::app::Api<axum::http::StatusCode> {
    let auth = crate::app::auth_session(&app, &headers).await?;
    app.store
        .run(move |db| {
            let tx = db.transaction()?;
            crate::store::check_session(&tx, &auth)?;
            crate::pictures::validate(input.icon.as_deref())?;
            if tx.execute(
                "UPDATE ycall_bookmarks SET icon=?3 WHERE id=?1 AND user_id=?2",
                params![id, auth.user.id, input.icon],
            )? != 1
            {
                bail!("书签不存在");
            }
            tx.commit()?;
            Ok(())
        })
        .await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}
