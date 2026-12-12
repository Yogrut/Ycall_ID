// Historical rows for migration/backup tests only. No retired gateway API.
use super::*;
use serde::Serialize;

pub(super) struct BookmarkInput {
    pub name: String,
    pub host: String,
    pub port: u16,
    pub nickname: String,
    pub password: Option<String>,
}
#[derive(Serialize)]
pub(super) struct Bookmark {
    pub id: String,
    pub name: String,
    pub host: String,
    pub port: u16,
    pub nickname: String,
    pub has_password: bool,
}
pub(super) struct ConnectionBookmark {
    pub password: Option<String>,
}
impl Store {
    pub(super) async fn save_bookmark(
        &self,
        user: String,
        id: Option<String>,
        input: BookmarkInput,
    ) -> Result<Bookmark> {
        assert!(
            id.is_none(),
            "migration fixtures only insert historical records"
        );
        let id = Uuid::new_v4().to_string();
        let secret = input
            .password
            .as_ref()
            .map(|p| self.secrets.seal("bookmark", &user, &id, p.as_bytes()))
            .transpose()?;
        self.run(move |db| {
            db.execute("INSERT INTO bookmarks(id,user_id,name,host,port,nickname,password) VALUES(?1,?2,?3,?4,?5,?6,?7)",params![id,user,input.name,input.host,input.port,input.nickname,secret])?;
            Ok(Bookmark { id, name: input.name, host: input.host, port: input.port, nickname: input.nickname, has_password: secret.is_some() })
        }).await
    }
    pub(super) async fn bookmarks(&self, user: String) -> Result<Vec<Bookmark>> {
        self.run(move |db| {
            let mut q=db.prepare("SELECT id,name,host,port,nickname,password IS NOT NULL FROM bookmarks WHERE user_id=?1 ORDER BY name,id")?;
            let rows=q.query_map([user], |r| Ok(Bookmark { id:r.get(0)?,name:r.get(1)?,host:r.get(2)?,port:r.get(3)?,nickname:r.get(4)?,has_password:r.get(5)? }))?.collect::<rusqlite::Result<Vec<_>>>()?;
            Ok(rows)
        }).await
    }
    pub(super) async fn connection_bookmark(
        &self,
        user: String,
        id: String,
    ) -> Result<ConnectionBookmark> {
        let secrets = self.secrets.clone();
        self.run(move |db| {
            let blob: Option<Vec<u8>> = db.query_row(
                "SELECT password FROM bookmarks WHERE user_id=?1 AND id=?2",
                params![user, id],
                |r| r.get(0),
            )?;
            Ok(ConnectionBookmark {
                password: blob
                    .map(|v| -> Result<String> {
                        Ok(String::from_utf8(
                            secrets.open("bookmark", &user, &id, &v)?,
                        )?)
                    })
                    .transpose()?,
            })
        })
        .await
    }
    pub(super) async fn identity(&self, user: String) -> Result<serde_json::Value> {
        let secrets = self.secrets.clone();
        self.run(move |db| {
            let blob: Option<Vec<u8>> = db
                .query_row(
                    "SELECT secret FROM identities WHERE user_id=?1",
                    [&user],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(blob) = blob {
                return Ok(serde_json::from_slice(
                    &secrets.open("identity", &user, &user, &blob)?,
                )?);
            }
            let value = serde_json::json!({"test_record":Uuid::new_v4().to_string(),"counter":0});
            let blob = secrets.seal("identity", &user, &user, &serde_json::to_vec(&value)?)?;
            db.execute(
                "INSERT INTO identities(user_id,secret) VALUES(?1,?2)",
                params![user, blob],
            )?;
            Ok(value)
        })
        .await
    }
}
