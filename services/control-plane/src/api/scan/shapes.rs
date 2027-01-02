//! What the scan routes take and answer.

use super::*;

/// A repository whose CI job scans it.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScanSource {
    #[schema(value_type = String, example = "scs_4Hq2Lm8Xw1Zt9B")]
    pub id: Uuid,
    /// `owner/name` on GitHub.
    #[schema(example = "acme/api")]
    pub name: String,
    /// What the repository's workflow names this source by. Not a secret.
    pub handle: String,
    /// Findings nobody closed yet.
    pub open_findings: i64,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub created_at: OffsetDateTime,
    /// Absent until its job reports for the first time.
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub last_report_at: Option<OffsetDateTime>,
    /// The commit the last report was for.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_commit: Option<String>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanSourceList {
    pub items: Vec<ScanSource>,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewScanSource {
    /// `owner/name` on GitHub.
    #[schema(example = "acme/api")]
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingState {
    Open,
    /// The key does not work any more.
    Resolved,
    NotASecret,
}

impl FindingState {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Resolved => "resolved",
            Self::NotASecret => "not_a_secret",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingReason {
    /// Of `resolved`: a new key took its place.
    Rotated,
    /// Of `resolved`: it was turned off.
    Revoked,
    /// Of `not_a_secret`: made up for a test.
    TestData,
    /// Of `not_a_secret`: an example in documentation.
    Example,
    /// Of `not_a_secret`: the rule matched something else.
    WrongMatch,
}

impl FindingReason {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::Rotated => "rotated",
            Self::Revoked => "revoked",
            Self::TestData => "test_data",
            Self::Example => "example",
            Self::WrongMatch => "wrong_match",
        }
    }

    pub(super) const fn state(self) -> FindingState {
        match self {
            Self::Rotated | Self::Revoked => FindingState::Resolved,
            Self::TestData | Self::Example | Self::WrongMatch => FindingState::NotASecret,
        }
    }
}

/// How sure `smith scan` is that it found a live secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum FindingConfidence {
    /// A format only that kind of key has.
    High,
    /// It looks like a secret beside a name that says so.
    Medium,
    /// Likely a sample.
    Low,
}

impl FindingConfidence {
    pub(super) const fn as_str(self) -> &'static str {
        match self {
            Self::High => "high",
            Self::Medium => "medium",
            Self::Low => "low",
        }
    }
}

/// Whether a found key is a stored secret.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum StoredMatch {
    /// It is the current value of one.
    Current,
    /// It is only an older value: the secret was changed since.
    Old,
}

/// A stored secret whose value was found. Never the value.
#[derive(Debug, Serialize, Deserialize, ToSchema)]
pub struct FoundSecret {
    #[schema(value_type = String, example = "sec_4Hq2Lm8Xw1Zt9B")]
    pub secret_id: Uuid,
    pub name: String,
    #[schema(value_type = String)]
    pub project_id: Uuid,
    pub project: String,
    #[schema(value_type = String)]
    pub environment_id: Uuid,
    pub environment: String,
    /// The newest version with this value.
    pub version: i32,
    /// Whether that is the secret's current version.
    pub current: bool,
}

/// One key found in one repository. Never the key.
#[derive(Debug, Serialize, ToSchema)]
pub struct ScanFinding {
    #[schema(value_type = String, example = "fnd_4Hq2Lm8Xw1Zt9B")]
    pub id: Uuid,
    #[schema(value_type = String, example = "scs_4Hq2Lm8Xw1Zt9B")]
    pub source_id: Uuid,
    /// The repository.
    pub source: String,
    /// The rule that found it, such as `aws-access-token`.
    pub rule: String,
    /// Where it was first reported.
    pub path: String,
    pub line: i32,
    /// The oldest commit that holds it, when it was found in history.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub commit: Option<String>,
    /// How many places of the repository the last report found it in.
    pub places: i32,
    /// How sure the scan was: `high`, `medium` or `low`.
    pub confidence: String,
    /// Absent when no stored secret has this value, or none was compared yet.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stored: Option<StoredMatch>,
    /// The stored secrets that have it, at most 20, current ones first. Those the caller may not open are left out.
    pub matches: Vec<FoundSecret>,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[schema(value_type = Option<String>)]
    pub decided_by: Option<Uuid>,
    #[serde(
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    #[schema(value_type = Option<String>, format = DateTime)]
    pub decided_at: Option<OffsetDateTime>,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub first_seen_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    #[schema(value_type = String, format = DateTime)]
    pub last_seen_at: OffsetDateTime,
}

/// List query: which findings, newest first.
#[derive(Debug, Deserialize, IntoParams)]
#[serde(deny_unknown_fields)]
#[into_params(parameter_in = Query)]
pub struct FindingFilter {
    /// Only findings in this state.
    #[param(inline)]
    pub(super) state: Option<FindingState>,
    /// Only findings of this source.
    #[param(value_type = Option<String>)]
    pub(super) source_id: Option<Uuid>,
    /// Only findings the scan was this sure of.
    #[param(inline)]
    pub(super) confidence: Option<FindingConfidence>,
    /// Only findings whose file or rule has this text in it, whatever the case.
    #[param(max_length = 200)]
    pub(super) search: Option<String>,
    /// Page size, 1 to 100 (default 50).
    pub(super) limit: Option<u32>,
    /// Opaque cursor: the `next` value of the previous page.
    pub(super) cursor: Option<String>,
}

/// What a user makes of a finding.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct FindingDecision {
    /// `open` opens it again.
    pub state: FindingState,
    /// Why. Required unless `state` is `open`.
    #[serde(default)]
    pub reason: Option<FindingReason>,
}

#[derive(Debug, Serialize, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanSettings {
    /// Ids of the rules that are off, such as `generic-api-key`.
    pub rules_off: Vec<String>,
    /// Path patterns no scan reports, written as in `.gitignore`.
    pub ignore_paths: Vec<String>,
    /// Whether a scan sends what it finds, sealed so that only the gateway opens it, to tell which stored secret it is.
    /// On unless turned off. A `PUT` without it leaves it as it is.
    #[serde(default)]
    pub match_stored: Option<bool>,
}

/// A job's proof of the repository it runs in. No `Debug`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanJobRequest {
    /// The source's handle (`lscan_...`).
    pub source: String,
    /// The OIDC token GitHub Actions signed for this job, with the handle as its audience. Never stored or logged.
    #[schema(value_type = String, format = Password, write_only)]
    pub token: ExternalToken,
}

/// What a job scans with. No `Debug`.
#[derive(Serialize, ToSchema)]
pub struct ScanJob {
    /// The key this repository's fingerprints are made with (HMAC-SHA-256), base64. It opens nothing.
    #[schema(content_encoding = "base64")]
    pub fingerprint_key: String,
    pub rules_off: Vec<String>,
    pub ignore_paths: Vec<String>,
    /// The key to seal what is found to. Absent when found keys are not compared with stored secrets.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seal_key: Option<SealKey>,
}

/// Found keys, sealed to the workspace's seal key and bound to the source (`ls_envelope::seal_found`). This API can
/// open neither blob.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SealedFindings {
    /// A0-7 `secret-payload` blob, base64.
    #[schema(content_encoding = "base64")]
    pub ciphertext: String,
    /// A0-7 `dek-wrap` blob with alg_id 4 (HPKE with X-Wing), base64.
    #[schema(content_encoding = "base64")]
    pub wrapped_dek: String,
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ReportedFinding {
    /// HMAC-SHA-256 of the key found, 64 hex characters.
    pub fingerprint: String,
    pub rule: String,
    pub path: String,
    pub line: i32,
    #[serde(default)]
    pub commit: Option<String>,
    /// How many places it is in.
    pub places: i32,
    pub confidence: FindingConfidence,
}

/// What a scan found. No `Debug`.
#[derive(Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct ScanReport {
    /// The source's handle (`lscan_...`).
    pub source: String,
    /// As in `POST /v1/scan/jobs`.
    #[schema(value_type = String, format = Password, write_only)]
    pub token: ExternalToken,
    /// Up to 250, each key once, in a request of at most 100 KB. Empty when the scan found nothing.
    #[schema(max_items = 250)]
    pub findings: Vec<ReportedFinding>,
    /// The keys themselves, sealed, when the job was given a `seal_key`. What is not 16 bytes to 16 KB long stays out.
    #[serde(default)]
    pub sealed: Option<SealedFindings>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct ScanReported {
    /// How many of them are new.
    pub new: i64,
    /// How many findings of the repository are open now.
    pub open: i64,
    /// Fingerprints of this report that a user closed: they need not fail the job.
    pub closed: Vec<String>,
}
