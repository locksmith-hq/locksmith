//! What the KMS routes take and answer.

use super::*;

// ---- shapes ----

/// A key: what it does and where its versions stand. Never any key material.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct KmsKey {
    pub id: Uuid,
    pub project_id: Uuid,
    pub name: String,
    pub description: String,
    /// `aes-256-gcm`, `hmac-sha-256`, `x-wing`, `ml-dsa-65`, `ml-dsa-87`, `ed25519+ml-dsa-65`, `ed25519`,
    /// `ecdsa-p256` or `rsa-3072`.
    pub spec: String,
    /// `encrypt_decrypt`, `mac` or `sign_verify`.
    pub usage: String,
    /// The operations this spec supports; a grant gives an agent some of them.
    pub operations: Vec<String>,
    /// `enabled`, `disabled` or `pending_deletion`.
    pub state: String,
    /// The version that encrypts, signs and MACs. Starts at 1.
    pub primary_version: u32,
    /// Versions below this are retired: their tokens are refused.
    pub min_version: u32,
    /// Days between automatic rotations, or none.
    pub rotation_days: Option<u32>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub next_rotation_at: Option<OffsetDateTime>,
    /// When a key pending deletion is gone for good; it can be taken back until then.
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub deletion_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub updated_at: OffsetDateTime,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KmsKeyList {
    pub items: Vec<KmsKey>,
    /// More exist than one answer lists (at most 1000).
    pub truncated: bool,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewKmsKey {
    pub project_id: Uuid,
    /// 1 to 100 of `A-Z a-z 0-9 . _ -`, starting with a letter or digit; unique in the project.
    pub name: String,
    #[serde(default)]
    pub description: String,
    /// One of the specs in [`KmsKey::spec`]. Defaults to `aes-256-gcm`.
    #[serde(default)]
    pub spec: Option<String>,
    /// Rotate automatically every this many days (1 to 3650); `0` for manual rotation only. Leave out for the
    /// workspace's default (`GET /v1/kms/defaults`).
    #[serde(default)]
    pub rotation_days: Option<u32>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KmsKeyUpdate {
    #[serde(default)]
    pub description: Option<String>,
    /// Turn the key off (`false`) or on again. A key pending deletion takes neither.
    #[serde(default)]
    pub enabled: Option<bool>,
    /// Days between automatic rotations; `0` turns automatic rotation off.
    #[serde(default)]
    pub rotation_days: Option<u32>,
    /// Retire every version below this one (1 to the primary version). Retiring only goes up: tokens made with a
    /// retired version stay unreadable.
    #[serde(default)]
    pub min_version: Option<u32>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KmsKeyDeletion {
    /// Days until the key is gone for good, 7 to 30. Leave out for the workspace's default (30 unless changed).
    #[serde(default)]
    pub waiting_days: Option<u32>,
}

/// What a new key and a deletion start with when the request leaves them out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
pub struct KmsDefaults {
    /// Days between a new key's automatic rotations. `null`: new keys rotate by hand only.
    pub rotation_days: Option<u32>,
    /// Days a scheduled deletion waits, 7 to 30.
    pub deletion_days: u32,
}

/// Each field is optional; a field left out keeps its value.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KmsDefaultsUpdate {
    /// 1 to 3650 days; `0`: new keys rotate by hand only.
    #[serde(default)]
    pub rotation_days: Option<u32>,
    /// 7 to 30 days.
    #[serde(default)]
    pub deletion_days: Option<u32>,
}

/// One version of a key. Never the version's material.
#[derive(Debug, Serialize, ToSchema)]
pub struct KmsKeyVersion {
    pub version: u32,
    /// Below the key's `min_version`.
    pub retired: bool,
    /// An asymmetric version has a public key (`GET .../public-key`).
    pub has_public_key: bool,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KmsKeyVersionList {
    pub items: Vec<KmsKeyVersion>,
}

/// The public key of one version of an asymmetric key. Public: share it freely.
#[derive(Debug, Serialize, ToSchema)]
pub struct KmsPublicKey {
    pub key_id: Uuid,
    pub version: u32,
    pub spec: String,
    /// The raw public key (X-Wing 1216 bytes; ML-DSA-65 1952; ML-DSA-87 2592; Ed25519 32; Ed25519+ML-DSA-65 the
    /// Ed25519 key then the ML-DSA-65 key), or a DER SubjectPublicKeyInfo for ECDSA P-256 (91 bytes) and RSA 3072
    /// (422 bytes). Standard base64.
    #[schema(content_encoding = "base64")]
    pub public_key: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KmsVerifyRequest {
    /// The signed message, standard base64 (up to 64 KiB).
    #[schema(content_encoding = "base64")]
    pub message: String,
    /// The signature token the gateway's `sign` returned, standard base64.
    #[schema(content_encoding = "base64")]
    pub signature: String,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KmsVerifyResult {
    pub valid: bool,
    /// The key version the signature names.
    pub key_version: u32,
}

/// An agent's right to use a key.
#[derive(Debug, Clone, Serialize, ToSchema)]
pub struct KmsGrant {
    pub id: Uuid,
    pub key_id: Uuid,
    pub agent_id: Uuid,
    /// Operations from the key's list (`encrypt`, `decrypt`, `generate_data_key`, `re_encrypt`, `sign`, `verify`,
    /// `generate_mac`, `verify_mac`).
    pub operations: Vec<String>,
    #[serde(with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct KmsGrantList {
    pub items: Vec<KmsGrant>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewKmsGrant {
    pub agent_id: Uuid,
    pub operations: Vec<String>,
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct KmsGrantUpdate {
    #[serde(default)]
    pub operations: Option<Vec<String>>,
    /// A new expiry. Leave out to keep it; `clear_expiry` removes it.
    #[serde(default, with = "time::serde::rfc3339::option")]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub expires_at: Option<OffsetDateTime>,
    #[serde(default)]
    pub clear_expiry: bool,
}
