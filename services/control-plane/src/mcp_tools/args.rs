//! What each tool takes.

use super::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PageArgs {
    pub(super) cursor: Option<String>,
    pub(super) limit: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SecretNamesArgs {
    pub(super) project_id: Uuid,
    pub(super) environment_id: Uuid,
    pub(super) cursor: Option<String>,
    pub(super) limit: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GrantsArgs {
    pub(super) agent_id: Uuid,
    pub(super) cursor: Option<String>,
    pub(super) limit: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RevokeGrantArgs {
    pub(super) grant_id: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewProjectArgs {
    pub(super) name: String,
    #[serde(default)]
    pub(super) description: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ProjectPatchArgs {
    pub(super) project_id: Uuid,
    pub(super) name: Option<String>,
    pub(super) description: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewEnvironmentArgs {
    pub(super) project_id: Uuid,
    pub(super) name: String,
    #[serde(default)]
    pub(super) description: String,
    #[serde(default)]
    pub(super) production: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct EnvironmentPatchArgs {
    pub(super) project_id: Uuid,
    pub(super) environment_id: Uuid,
    pub(super) name: Option<String>,
    pub(super) description: Option<String>,
    pub(super) production: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewSecretArgs {
    pub(super) project_id: Uuid,
    pub(super) environment_id: Uuid,
    pub(super) name: String,
    #[serde(default)]
    pub(super) description: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NoArgs {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewAgentArgs {
    pub(super) name: String,
    #[serde(default)]
    pub(super) description: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewGrantArgs {
    pub(super) agent_id: Uuid,
    pub(super) project_id: Uuid,
    pub(super) environment_id: Uuid,
    pub(super) secret_id: Uuid,
    pub(super) expires_in_days: Option<u16>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewBindingArgs {
    pub(super) project_id: Uuid,
    pub(super) environment_id: Uuid,
    pub(super) secret_id: Uuid,
    pub(super) name: String,
    pub(super) origin: String,
    pub(super) header: Option<String>,
    pub(super) template: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewServerArgs {
    pub(super) slug: String,
    pub(super) name: String,
    pub(super) catalog_id: Option<String>,
    pub(super) url: Option<String>,
    pub(super) project_id: Option<Uuid>,
    pub(super) environment_id: Option<Uuid>,
    pub(super) secret_id: Option<Uuid>,
    pub(super) header: Option<String>,
    pub(super) template: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct NewInviteArgs {
    pub(super) email: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExplainArgs {
    // Looked up in the static table, never stored or echoed.
    pub(super) reason: String,
}
