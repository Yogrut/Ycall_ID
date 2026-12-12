use crate::{
    app::{auth_session, Api, Shared},
    store::Store,
};
use anyhow::Result;
use axum::{extract::State, http::HeaderMap, Json};
use rusqlite::{params, OptionalExtension};
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub avatar: Option<String>,
}
impl Store {
    pub async fn profile(
        &self,
        auth: crate::store::Auth,
        update: Option<Profile>,
    ) -> Result<Profile> {
        self.run(move |db| {
            let tx = db.transaction()?;
            crate::store::check_session(&tx, &auth)?;
            if let Some(profile) = update {
                crate::pictures::validate(profile.avatar.as_deref())?;
                tx.execute("INSERT INTO ycall_profiles(user_id,avatar) VALUES(?1,?2) ON CONFLICT(user_id) DO UPDATE SET avatar=excluded.avatar", params![auth.user.id,profile.avatar])?;
                // Publish the existing profile through the social revision.
                tx.execute("INSERT INTO social_revisions(user_id,revision) SELECT CASE WHEN a=?1 THEN b ELSE a END,1 FROM social_links WHERE (a=?1 OR b=?1) AND accepted=1 ON CONFLICT(user_id) DO UPDATE SET revision=revision+1", [&auth.user.id])?;
            }
            let avatar = tx.query_row("SELECT avatar FROM ycall_profiles WHERE user_id=?1", [auth.user.id], |r| r.get::<_,Option<String>>(0)).optional()?.flatten();
            tx.commit()?;
            Ok(Profile { avatar })
        }).await
    }
}
pub async fn get(State(app): State<Shared>, headers: HeaderMap) -> Api<Json<Profile>> {
    Ok(Json(
        app.store
            .profile(auth_session(&app, &headers).await?, None)
            .await?,
    ))
}
pub async fn put(
    State(app): State<Shared>,
    headers: HeaderMap,
    Json(profile): Json<Profile>,
) -> Api<Json<Profile>> {
    let profile = app
        .store
        .profile(auth_session(&app, &headers).await?, Some(profile))
        .await?;
    app.social.changed.notify_waiters();
    Ok(Json(profile))
}
