use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Clone, Debug, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    User,
    Admin,
}

#[derive(Clone, Debug, Serialize, Deserialize, TS)]
pub struct User {
    pub id: String,
    pub username: String,
    pub role: Role,
    pub locked: bool,
    pub banned: bool,
    pub failures: u32,
}

#[derive(Clone, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct Credentials {
    pub username: String,
    pub password: String,
    #[serde(default)]
    pub code: String,
}

#[derive(Clone, Serialize, Deserialize, TS)]
pub struct SessionInfo {
    pub user: User,
    pub csrf: String,
    pub totp_enabled: bool,
    pub totp_required: bool,
}

#[derive(Clone, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct ChangePasswordInput {
    pub current_password: String,
    pub new_password: String,
    #[serde(default)]
    pub code: String,
}

#[derive(Clone, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct TotpStartInput {
    pub password: String,
}

#[derive(Clone, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct TotpConfirmInput {
    pub code: String,
}
#[derive(Clone, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct TotpDisableInput {
    pub password: String,
    pub code: String,
}

#[derive(Clone, Serialize, Deserialize, TS)]
pub struct TotpSetup {
    pub secret: String,
    pub qr: String,
    pub expires_at: f64,
}

#[derive(Clone, Serialize, Deserialize, TS)]
#[serde(deny_unknown_fields)]
pub struct CreateUser {
    pub username: String,
    pub password: String,
}

#[derive(Clone, Serialize, Deserialize, TS)]
pub struct SiteConfig {
    pub auth_version: u32,
    pub id_service_id: String,
    pub identity_sync_version: u32,
    pub registration: bool,
    pub login_max_failures: u32,
}

#[derive(Clone, Debug, Serialize, Deserialize, TS)]
pub struct SocialPerson {
    pub id: String,
    pub name: String,
    pub online: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub avatar: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, TS)]
pub struct SocialState {
    #[ts(type = "number")]
    pub revision: u64,
    pub friends: Vec<SocialPerson>,
    pub incoming: Vec<SocialPerson>,
    pub outgoing: Vec<SocialPerson>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub blocked: Option<Vec<SocialPerson>>,
}
#[derive(Clone, Debug, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
pub enum DirectDelivery {
    Pending,
    Delivered,
    Rejected,
    Expired,
    Cancelled,
}
#[derive(Clone, Debug, Serialize, Deserialize, TS)]
pub struct DirectAttachment {
    pub id: String,
    pub name: String,
    #[ts(type = "number")]
    pub size: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, TS)]
pub struct DirectMessage {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub delivery: Option<DirectDelivery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub file: Option<DirectAttachment>,
    #[ts(type = "number")]
    pub seq: u64,
    pub id: String,
    pub sender: String,
    pub nonce: String,
    pub text: String,
    #[ts(type = "number")]
    pub at: i64,
}
#[derive(Clone, Debug, Serialize, Deserialize, TS)]
pub struct DirectPage {
    pub messages: Vec<DirectMessage>,
    pub more: bool,
}

/// Write account DTOs to a caller-owned directory; ID never locates Client sources.
pub fn export_types(output: &std::path::Path) -> Result<(), ts_rs::ExportError> {
    let directory = ts_rs::Config::default().with_out_dir(output);
    SocialState::export_all(&directory)?;
    DirectPage::export_all(&directory)?;
    SessionInfo::export_all(&directory)?;
    TotpSetup::export_all(&directory)?;
    SiteConfig::export_all(&directory)
}

#[cfg(test)]
mod tests {
    #[test]
    fn rejects_unknown_operations_and_fields() {
        assert!(serde_json::from_str::<super::Credentials>(
            r#"{"username":"a","password":"p","role":"admin"}"#
        )
        .is_err());
    }
}
