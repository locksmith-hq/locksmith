//! What the gateway reports of a relayed call.

use super::*;

/// The kind of a relay event.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
pub enum RelayEventKind {
    /// Written before the key unwrap; outcome `pending`.
    #[serde(rename = "relay.attempt")]
    Attempt,
    /// Written after the upstream call; any outcome but `pending`.
    #[serde(rename = "relay.outcome")]
    Outcome,
    /// A refused call; outcome `denied`, `no_grant`, `grants_unavailable` or `denied_address`.
    #[serde(rename = "relay.denied")]
    Denied,
    /// A completed Git clone or fetch through `/git/...` (D1); any outcome but `pending` and the
    /// denials. One event per call, no attempt.
    #[serde(rename = "git.fetch")]
    GitFetch,
    /// A completed Git push through `/git/...` (D1); same outcomes as `git.fetch`.
    #[serde(rename = "git.push")]
    GitPush,
    /// A refused Git call; outcome `denied`, `grants_unavailable`, `no_grant` or `denied_address`.
    #[serde(rename = "git.denied")]
    GitDenied,
    /// Short-lived AWS credentials issued (D2); outcome `ok`, with `region` and `duration_secs`.
    #[serde(rename = "aws.credentials.issued")]
    AwsIssued,
    /// A refused or failed AWS credential request (D2); any outcome but `pending` and `ok`, with
    /// `region`.
    #[serde(rename = "aws.credentials.denied")]
    AwsDenied,
    /// A Google Cloud access token handed to an agent; outcome `ok`, with `duration_secs`.
    #[serde(rename = "gcp.credentials.issued")]
    GcpIssued,
    /// A refused or failed request for one; any outcome but `pending` and `ok`.
    #[serde(rename = "gcp.credentials.denied")]
    GcpDenied,
    /// The gateway signed an agent's login to an SSH server; outcome `ok`, with `host` and `port`. Written before the
    /// signature is answered. The commands run in it are not seen.
    #[serde(rename = "ssh.login.signed")]
    SshSigned,
    /// A login that was not signed; any outcome but `pending` and `ok`.
    #[serde(rename = "ssh.login.denied")]
    SshDenied,
    /// A refused Postgres session on the gateway's pg listener (D3); a denial outcome, or
    /// `upstream_unreachable`, `material_error` or `decrypt_failed` (refused before any upstream
    /// connect).
    #[serde(rename = "db.session.denied")]
    DbSessionDenied,
    /// A relayed Postgres session was established (D3); outcome `ok`.
    #[serde(rename = "db.session.opened")]
    DbSessionOpened,
    /// A relayed Postgres session ended (D3); outcome `ok`, with `reason`, `duration_ms`,
    /// `bytes_in` and `bytes_out` (and `attempt_id`: the `db.session.opened` event's id).
    #[serde(rename = "db.session.closed")]
    DbSessionClosed,
    /// The gateway issued a short-lived credential scoped to the secret (m1-remote-mcp task 3.3,
    /// decision H1-2); outcome `ok`, with `credential_id` and `expires_at`. Written before the
    /// credential is usable, so a failed append means nothing was issued.
    #[serde(rename = "credential.issued")]
    CredentialIssued,
}

impl RelayEventKind {
    fn code(self) -> Code {
        match self {
            Self::Attempt => kind::RELAY_ATTEMPT,
            Self::Outcome => kind::RELAY_OUTCOME,
            Self::Denied => kind::RELAY_DENIED,
            Self::GitFetch => kind::GIT_FETCH,
            Self::GitPush => kind::GIT_PUSH,
            Self::GitDenied => kind::GIT_DENIED,
            Self::AwsIssued => kind::AWS_CREDENTIALS_ISSUED,
            Self::AwsDenied => kind::AWS_CREDENTIALS_DENIED,
            Self::GcpIssued => kind::GCP_CREDENTIALS_ISSUED,
            Self::GcpDenied => kind::GCP_CREDENTIALS_DENIED,
            Self::SshSigned => kind::SSH_LOGIN_SIGNED,
            Self::SshDenied => kind::SSH_LOGIN_DENIED,
            Self::DbSessionDenied => kind::DB_SESSION_DENIED,
            Self::DbSessionOpened => kind::DB_SESSION_OPENED,
            Self::DbSessionClosed => kind::DB_SESSION_CLOSED,
            Self::CredentialIssued => kind::CREDENTIAL_ISSUED,
        }
    }

    fn is_aws(self) -> bool {
        matches!(self, Self::AwsIssued | Self::AwsDenied)
    }

    /// Credentials of a cloud, handed to the agent or refused.
    fn is_cloud(self) -> bool {
        self.is_aws() || matches!(self, Self::GcpIssued | Self::GcpDenied)
    }
}

/// The outcome of a relay event (the gateway's outcome codes, plus `pending` for an attempt).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RelayOutcome {
    Pending,
    Ok,
    NoGrant,
    GrantsUnavailable,
    Denied,
    DeniedAddress,
    MaterialError,
    DecryptFailed,
    CredentialUnavailable,
    InjectFailed,
    UpstreamUnreachable,
    UpstreamTimeout,
    UpstreamError,
    RedactionFailed,
}

impl RelayOutcome {
    fn code(self) -> Code {
        match self {
            Self::Pending => outcome::PENDING,
            Self::Ok => outcome::OK,
            Self::NoGrant => Code::new("no_grant"),
            Self::GrantsUnavailable => Code::new("grants_unavailable"),
            Self::Denied => outcome::DENIED,
            Self::DeniedAddress => Code::new("denied_address"),
            Self::MaterialError => Code::new("material_error"),
            Self::DecryptFailed => Code::new("decrypt_failed"),
            Self::CredentialUnavailable => Code::new("credential_unavailable"),
            Self::InjectFailed => Code::new("inject_failed"),
            Self::UpstreamUnreachable => Code::new("upstream_unreachable"),
            Self::UpstreamTimeout => Code::new("upstream_timeout"),
            Self::UpstreamError => Code::new("upstream_error"),
            Self::RedactionFailed => Code::new("redaction_failed"),
        }
    }

    fn is_denial(self) -> bool {
        matches!(
            self,
            Self::Denied | Self::NoGrant | Self::GrantsUnavailable | Self::DeniedAddress
        )
    }
}

/// Why a relayed Postgres session ended (`db.session.closed`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SessionCloseReason {
    /// The client disconnected.
    ClientClosed,
    /// The upstream database closed the connection.
    UpstreamClosed,
    /// The grant behind the session was revoked or expired.
    Revoked,
    /// The agent token expired.
    Expired,
    /// The relay failed before or during the session.
    Error,
}

impl SessionCloseReason {
    fn code(self) -> Code {
        match self {
            Self::ClientClosed => Code::new("client_closed"),
            Self::UpstreamClosed => Code::new("upstream_closed"),
            Self::Revoked => Code::new("revoked"),
            Self::Expired => Code::new("expired"),
            Self::Error => Code::new("error"),
        }
    }
}

/// The upstream request method.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "UPPERCASE")]
pub enum RelayMethod {
    Get,
    Head,
    Post,
    Put,
    Patch,
    Delete,
    Options,
}

impl RelayMethod {
    fn code(self) -> Code {
        match self {
            Self::Get => Code::new("get"),
            Self::Head => Code::new("head"),
            Self::Post => Code::new("post"),
            Self::Put => Code::new("put"),
            Self::Patch => Code::new("patch"),
            Self::Delete => Code::new("delete"),
            Self::Options => Code::new("options"),
        }
    }
}

/// Which network a relayed call went to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RelayNetwork {
    /// One of the self-hosted install's internal hosts (`LOCKSMITH_GATEWAY_INTERNAL_HOSTS`).
    Internal,
}

impl RelayNetwork {
    fn code(self) -> Code {
        match self {
            Self::Internal => Code::new("internal"),
        }
    }
}

/// What refused a relayed call, when `denied` alone does not say it: the error slug the agent got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum RelayRefusal {
    /// A limit of the grant or the agent does not allow the call.
    LimitDenied,
    /// The limit's rate is used up.
    RateLimited,
    /// The call waits for a person's approval.
    ApprovalRequired,
    /// A person denied the call.
    ApprovalDenied,
    /// Too many approvals are open.
    ApprovalsBusy,
    /// A production secret with no binding yet.
    BindingRequired,
    /// The first-use binding could not be written.
    BindingUnavailable,
    /// The agent reached an SSH server with another key than the saved one, or one that did not prove it has it.
    HostKeyMismatch,
    /// The agent logs in as another user than the saved one.
    UserNotAllowed,
    /// What the agent asked to have signed is not a login on its own connection.
    NotALogin,
}

impl RelayRefusal {
    fn code(self) -> Code {
        match self {
            Self::LimitDenied => Code::new("limit_denied"),
            Self::RateLimited => Code::new("rate_limited"),
            Self::ApprovalRequired => Code::new("approval_required"),
            Self::ApprovalDenied => Code::new("approval_denied"),
            Self::ApprovalsBusy => Code::new("approvals_busy"),
            Self::BindingRequired => Code::new("binding_required"),
            Self::BindingUnavailable => Code::new("binding_unavailable"),
            Self::HostKeyMismatch => Code::new("host_key_mismatch"),
            Self::UserNotAllowed => Code::new("user_not_allowed"),
            Self::NotALogin => Code::new("not_a_login"),
        }
    }
}

/// One relay event from the gateway. Ids, codes, a host and numbers only: there is no field
/// for a URL, path, query string, header, body or value.
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct NewRelayEvent {
    pub kind: RelayEventKind,
    pub outcome: RelayOutcome,
    /// The agent whose verified token made the call (the event's actor).
    pub agent_id: Uuid,
    /// The secret the call used (the event's target).
    pub secret_id: Uuid,
    #[schema(minimum = 1)]
    pub version: Option<u32>,
    pub method: Option<RelayMethod>,
    /// Upstream host name or IP literal only (an IPv6 address in brackets); no port, path or
    /// query.
    pub host: Option<String>,
    /// Upstream port, when the URL names one explicitly.
    pub port: Option<u16>,
    /// Upstream HTTP status, when a response was received.
    #[schema(minimum = 100, maximum = 599)]
    pub status: Option<u16>,
    /// Links the `relay.outcome` event to its `relay.attempt` event (the `id` the attempt's
    /// append returned). Required for `relay.outcome`, and its idempotency key: an outcome
    /// resent for the same attempt returns the stored event instead of appending another.
    pub attempt_id: Option<Uuid>,
    /// Why the session ended; required for `db.session.closed`, refused elsewhere.
    pub reason: Option<SessionCloseReason>,
    /// Session length in milliseconds (`db.session.closed` only).
    pub duration_ms: Option<u64>,
    /// Bytes relayed client to upstream (`db.session.closed` only).
    pub bytes_in: Option<u64>,
    /// Bytes relayed upstream to client (`db.session.closed` only).
    pub bytes_out: Option<u64>,
    /// The id of the short-lived credential (`credential.issued` only; never the credential).
    pub credential_id: Option<Uuid>,
    /// When the short-lived credential expires, Unix seconds (`credential.issued` only).
    pub expires_at: Option<i64>,
    /// AWS region of the binding (`aws.credentials.*` only, required there), e.g. `us-east-1`.
    pub region: Option<String>,
    /// Lifetime of the credentials (`aws.credentials.*` and `gcp.credentials.*` only; required for `issued`).
    #[schema(minimum = 900, maximum = 3600)]
    pub duration_secs: Option<u32>,
    /// The verified agent token's `jti`. This and the two below say which session the event is
    /// tagged with (`session_id`). The ledger gets the session's id only.
    pub token_jti: Option<Uuid>,
    /// The agent's own id of the conversation, when the call said it.
    #[schema(max_length = 200)]
    pub conversation: Option<String>,
    /// The agent's id of the call, when the call said that alone.
    #[schema(max_length = 200)]
    pub call_id: Option<String>,
    /// `internal` when the upstream is one of a self-hosted install's internal hosts. Only with
    /// `host`.
    pub network: Option<RelayNetwork>,
    /// What refused the call (`relay.denied`, `git.denied` and `ssh.login.denied` with outcome `denied` only). Without it the URL's host is not the
    /// secret's.
    pub refused_by: Option<RelayRefusal>,
    /// The approval that let it through (`apv_...`; for `relay.attempt`, `relay.outcome`, `git.push`,
    /// `db.session.opened`, `aws.credentials.issued`, `gcp.credentials.issued` and `ssh.login.signed`): the event then
    /// names it (`request_id`) and who gave it (`approved_by`).
    pub approval_id: Option<String>,
}

impl RelayEventKind {
    /// The session kind the gateway notes this kind of use under.
    fn session_kind(self) -> &'static str {
        match self {
            Self::Attempt | Self::Outcome | Self::Denied => "http",
            Self::GitFetch | Self::GitPush | Self::GitDenied => "git",
            Self::AwsIssued | Self::AwsDenied => "aws",
            Self::GcpIssued | Self::GcpDenied => "gcp",
            Self::SshSigned | Self::SshDenied => "ssh",
            Self::DbSessionDenied | Self::DbSessionOpened | Self::DbSessionClosed => "pg",
            Self::CredentialIssued => "mcp",
        }
    }
}

impl RelayEventKind {
    /// An agent used the secret: the gateway is about to send it, or sent it, upstream. Denials and outcomes are not
    /// a new use.
    fn uses_secret(self) -> bool {
        matches!(
            self,
            Self::Attempt
                | Self::GitFetch
                | Self::GitPush
                | Self::AwsIssued
                | Self::GcpIssued
                | Self::SshSigned
                | Self::DbSessionOpened
        )
    }
}

/// Set the secret's `last_used_at` (migration 0062), at most once a minute so a busy secret costs one write a minute.
/// A row another write holds is skipped rather than waited for.
async fn mark_used(c: &mut sql::PgConnection, secret_id: Uuid) -> sql::Result<()> {
    sql::query(
        "UPDATE secrets SET last_used_at = now() WHERE id = (\
           SELECT id FROM secrets WHERE id = $1 \
           AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute') \
           FOR UPDATE SKIP LOCKED)",
    )
    .bind(secret_id)
    .execute(c)
    .await?;
    Ok(())
}

/// Set the MCP server's `last_used_at` (migration 0165), at most once a minute and never waiting, as [`mark_used`].
pub(super) async fn mark_mcp_server_used(
    c: &mut sql::PgConnection,
    org_id: Uuid,
    slug: &str,
) -> sql::Result<()> {
    sql::query(
        "UPDATE mcp_servers SET last_used_at = now() WHERE id = (\
           SELECT id FROM mcp_servers WHERE org_id = $1 AND slug = $2 \
           AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute') \
           FOR UPDATE SKIP LOCKED)",
    )
    .bind(org_id)
    .bind(slug)
    .execute(c)
    .await?;
    Ok(())
}

impl NewRelayEvent {
    /// The session the event belongs to: the secret's, or the agent MCP endpoint's for a
    /// credential issued by an MCP tool.
    fn session_use(&self) -> SessionUse {
        match self.kind {
            RelayEventKind::CredentialIssued => SessionUse::mcp(),
            k => SessionUse::secret(k.session_kind(), self.secret_id),
        }
    }
}

/// Name the approval that let the call through, and who gave it. Only an approval of this agent that somebody gave is
/// named; the call has been let through by then, so anything else is logged and the event recorded without it.
async fn name_approval(
    c: &mut sql::PgConnection,
    agent_id: Uuid,
    approval: &str,
    event: &mut Event,
) -> sql::Result<()> {
    let given: Option<(Uuid, Option<Uuid>)> = sql::query_as(
        "SELECT id, decided_by FROM agent_approvals \
         WHERE public_id = $1 AND agent_id = $2 AND state = 'approved'",
    )
    .bind(approval)
    .bind(agent_id)
    .fetch_optional(c)
    .await?;
    let Some((id, by)) = given else {
        tracing::warn!("a relayed call names an approval nobody gave");
        return Ok(());
    };
    let mut attrs = std::mem::take(&mut event.attrs).id(attr::REQUEST_ID, id);
    if let Some(by) = by {
        attrs = attrs.id(attr::APPROVED_BY, by);
    }
    event.attrs = attrs;
    Ok(())
}

/// `201` with the event just recorded, or `200` with the one already there for this attempt.
pub(super) fn recorded_once(
    once: crate::audit::Once,
) -> Result<(StatusCode, ls_audit::pg::Appended), ApiError> {
    match once {
        crate::audit::Once::Appended(a) => Ok((StatusCode::CREATED, a)),
        crate::audit::Once::Existing(a) => Ok((StatusCode::OK, a)),
        crate::audit::Once::Conflict => Err(ApiError::new(
            Kind::Conflict,
            "a different outcome is already recorded for this attempt",
        )),
    }
}

/// An AWS region code: lowercase letters, digits and inner hyphens.
fn valid_region(r: &str) -> bool {
    !r.is_empty()
        && r.len() <= 32
        && !r.starts_with('-')
        && !r.ends_with('-')
        && r.contains('-')
        && r.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

impl NewRelayEvent {
    /// The ledger event, or a `400` naming the field that is not allowed.
    fn into_event(self) -> Result<Event, ApiError> {
        let ok = match self.kind {
            RelayEventKind::Attempt => self.outcome == RelayOutcome::Pending,
            RelayEventKind::Outcome => self.outcome != RelayOutcome::Pending,
            RelayEventKind::GitFetch | RelayEventKind::GitPush => {
                self.outcome != RelayOutcome::Pending && !self.outcome.is_denial()
            }
            RelayEventKind::Denied | RelayEventKind::GitDenied => self.outcome.is_denial(),
            RelayEventKind::AwsIssued | RelayEventKind::GcpIssued | RelayEventKind::SshSigned => {
                self.outcome == RelayOutcome::Ok
            }
            RelayEventKind::AwsDenied | RelayEventKind::GcpDenied | RelayEventKind::SshDenied => {
                !matches!(self.outcome, RelayOutcome::Ok | RelayOutcome::Pending)
            }
            RelayEventKind::DbSessionDenied => {
                self.outcome.is_denial()
                    || matches!(
                        self.outcome,
                        RelayOutcome::UpstreamUnreachable
                            | RelayOutcome::MaterialError
                            | RelayOutcome::DecryptFailed
                    )
            }
            RelayEventKind::DbSessionOpened | RelayEventKind::DbSessionClosed => {
                self.outcome == RelayOutcome::Ok
            }
            RelayEventKind::CredentialIssued => self.outcome == RelayOutcome::Ok,
        };
        if !ok {
            return Err(ApiError::validation("`outcome` does not fit `kind`"));
        }
        let closed = self.kind == RelayEventKind::DbSessionClosed;
        if closed != self.reason.is_some() {
            return Err(ApiError::validation(
                "`reason` is required for `db.session.closed` and refused otherwise",
            ));
        }
        if !closed
            && (self.duration_ms.is_some() || self.bytes_in.is_some() || self.bytes_out.is_some())
        {
            return Err(ApiError::validation(
                "`duration_ms`, `bytes_in` and `bytes_out` are for `db.session.closed` only",
            ));
        }
        if self.refused_by.is_some()
            && (!matches!(
                self.kind,
                RelayEventKind::Denied | RelayEventKind::GitDenied | RelayEventKind::SshDenied
            ) || self.outcome != RelayOutcome::Denied)
        {
            return Err(ApiError::validation(
                "`refused_by` is for `relay.denied`, `git.denied` and `ssh.login.denied` with outcome `denied` only",
            ));
        }
        if self.approval_id.is_some()
            && !matches!(
                self.kind,
                RelayEventKind::Attempt
                    | RelayEventKind::Outcome
                    | RelayEventKind::GitPush
                    | RelayEventKind::DbSessionOpened
                    | RelayEventKind::AwsIssued
                    | RelayEventKind::GcpIssued
                    | RelayEventKind::SshSigned
            )
        {
            return Err(ApiError::validation(
                "`approval_id` is for a use of a secret, not for this kind",
            ));
        }
        // An issue names the credential and its expiry and nothing about an upstream call; no
        // other kind carries either field.
        if self.kind == RelayEventKind::CredentialIssued {
            if self.credential_id.is_none() || self.expires_at.is_none() {
                return Err(ApiError::validation(
                    "`credential.issued` needs `credential_id` and `expires_at`",
                ));
            }
            if self.method.is_some()
                || self.host.is_some()
                || self.port.is_some()
                || self.status.is_some()
                || self.attempt_id.is_some()
            {
                return Err(ApiError::validation(
                    "`credential.issued` takes no upstream fields",
                ));
            }
        } else if self.credential_id.is_some() || self.expires_at.is_some() {
            return Err(ApiError::validation(
                "`credential_id` and `expires_at` are for `credential.issued` only",
            ));
        }
        let mut attrs = Attrs::new();
        if self.kind.is_cloud() {
            // Binding, region (AWS), duration and outcome only.
            if self.version.is_some()
                || self.method.is_some()
                || self.network.is_some()
                || self.host.is_some()
                || self.port.is_some()
                || self.status.is_some()
                || self.attempt_id.is_some()
            {
                return Err(ApiError::validation(
                    "`aws.credentials.*` and `gcp.credentials.*` take only `region` and `duration_secs`",
                ));
            }
            if self.kind.is_aws() {
                let region = self
                    .region
                    .as_deref()
                    .filter(|r| valid_region(r))
                    .and_then(|r| Host::parse(r).ok())
                    .ok_or_else(|| ApiError::validation("`region` must be an AWS region code"))?;
                attrs = attrs.host(attr::REGION, region);
            } else if self.region.is_some() {
                return Err(ApiError::validation(
                    "`region` is for `aws.credentials.*` only",
                ));
            }
            // AWS has a shortest session. A Google token lasts as little as its grant says.
            let shortest = if self.kind.is_aws() { 900 } else { 1 };
            match self.duration_secs {
                Some(d) if (shortest..=3600).contains(&d) => {
                    attrs = attrs.int(attr::DURATION_SECS, i64::from(d));
                }
                Some(_) => {
                    return Err(ApiError::validation(
                        "`duration_secs` must be 900 to 3600, or 1 to 3600 for Google Cloud",
                    ));
                }
                None if matches!(
                    self.kind,
                    RelayEventKind::AwsIssued | RelayEventKind::GcpIssued
                ) =>
                {
                    return Err(ApiError::validation(
                        "credentials that were issued need `duration_secs`",
                    ));
                }
                None => {}
            }
            return Ok(Event {
                kind: self.kind.code(),
                actor: Actor::Agent(self.agent_id),
                target: Some(Target::Secret(self.secret_id)),
                outcome: self.outcome.code(),
                attrs,
            });
        }
        if self.region.is_some() || self.duration_secs.is_some() {
            return Err(ApiError::validation(
                "`region` and `duration_secs` are for `aws.credentials.*` and `gcp.credentials.*` only",
            ));
        }
        if matches!(
            self.kind,
            RelayEventKind::SshSigned | RelayEventKind::SshDenied
        ) && (self.host.is_none()
            || self.method.is_some()
            || self.status.is_some()
            || self.attempt_id.is_some())
        {
            return Err(ApiError::validation(
                "`ssh.login.*` needs `host` and takes no `method`, `status` or `attempt_id`",
            ));
        }
        // The outcome is idempotent on its attempt (design decision 5), so it must name one.
        if self.kind == RelayEventKind::Outcome && self.attempt_id.is_none() {
            return Err(ApiError::validation("`relay.outcome` needs `attempt_id`"));
        }
        if let Some(v) = self.version {
            if v == 0 {
                return Err(ApiError::validation("`version` must be at least 1"));
            }
            attrs = attrs.int(attr::VERSION, i64::from(v));
        }
        if let Some(m) = self.method {
            attrs = attrs.code(attr::METHOD, m.code());
        }
        if self.network.is_some() && self.host.is_none() {
            return Err(ApiError::validation("`network` needs `host`"));
        }
        if let Some(n) = self.network {
            attrs = attrs.code(attr::NETWORK, n.code());
        }
        if let Some(h) = self.host {
            // The error never echoes the value.
            let host = Host::parse(&h)
                .map_err(|_| ApiError::validation("`host` must be a bare host name or IP"))?;
            attrs = attrs.host(attr::HOST, host);
        }
        if let Some(p) = self.port {
            attrs = attrs.int(attr::PORT, i64::from(p));
        }
        if let Some(s) = self.status {
            if !(100..=599).contains(&s) {
                return Err(ApiError::validation("`status` must be 100 to 599"));
            }
            attrs = attrs.int(attr::STATUS, i64::from(s));
        }
        if let Some(a) = self.attempt_id {
            attrs = attrs.id(attr::ATTEMPT_ID, a);
        }
        if let Some(r) = self.reason {
            attrs = attrs.code(attr::REASON, r.code());
        }
        if let Some(r) = self.refused_by {
            attrs = attrs.code(attr::REASON, r.code());
        }
        for (key, v) in [
            (attr::DURATION_MS, self.duration_ms),
            (attr::BYTES_IN, self.bytes_in),
            (attr::BYTES_OUT, self.bytes_out),
        ] {
            if let Some(v) = v {
                // Saturate rather than wrap: the ledger integer is signed.
                attrs = attrs.int(key, i64::try_from(v).unwrap_or(i64::MAX));
            }
        }
        if let Some(c) = self.credential_id {
            attrs = attrs.id(attr::CREDENTIAL_ID, c);
        }
        if let Some(t) = self.expires_at {
            attrs = attrs.int(attr::EXPIRES_AT, t);
        }
        Ok(Event {
            kind: self.kind.code(),
            actor: Actor::Agent(self.agent_id),
            target: Some(Target::Secret(self.secret_id)),
            outcome: self.outcome.code(),
            attrs,
        })
    }
}

/// Where an event landed in the org's chain.
#[derive(Debug, Serialize, ToSchema)]
pub struct AppendedEvent {
    pub id: Uuid,
    /// The event's sequence number in the org's chain, starting at 1.
    pub seq: u64,
}

#[utoipa::path(
    post,
    path = "/internal/v1/audit/events",
    operation_id = "append_audit_event",
    tag = "internal",
    summary = "Append a relay event to the org's audit ledger (gateway only)",
    description = "The gateway appends `relay.attempt` before any key unwrap and refuses the call when this fails, `relay.outcome` after the upstream call, `relay.denied` for a refused call, and `credential.issued` (with `credential_id` and `expires_at`, no upstream fields) before a short-lived credential becomes usable. Unknown fields, kinds, outcomes and methods are a `400`; so is a host with a port, path or query. `relay.outcome` needs `attempt_id` and is idempotent on it: resending the same outcome returns the stored event with `200`, and a different outcome for the same attempt is a `409`.",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The org the event belongs to (the agent token's `org`)"),
    ),
    request_body = NewRelayEvent,
    responses(
        (status = 201, description = "Appended", body = AppendedEvent),
        (status = 200, description = "`relay.outcome` already recorded for this `attempt_id` with the same fields; nothing appended", body = AppendedEvent),
        (status = 409, description = "`relay.outcome` already recorded for this `attempt_id` with different fields", body = Problem, content_type = "application/problem+json"),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn append_event(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<NewRelayEvent>,
) -> Result<(StatusCode, Json<AppendedEvent>), ApiError> {
    let attempt_id = match input.kind {
        RelayEventKind::Outcome => input.attempt_id,
        _ => None,
    };
    let (agent_id, said, used) = (
        input.agent_id,
        Said::of(input.token_jti, &input.conversation, &input.call_id),
        input.session_use(),
    );
    let used_secret = input.kind.uses_secret().then_some(input.secret_id);
    let approval = input.approval_id.clone();
    let mut event = input.into_event()?;
    let org_id = org.org_id;
    let appended = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                tag_event(c, org_id, agent_id, said, Some(used), &mut event).await?;
                if let Some(approval) = approval {
                    name_approval(c, agent_id, &approval, &mut event).await?;
                }
                let appended = match attempt_id {
                    Some(a) => crate::audit::append_outcome_once(c, org_id, a, &event).await,
                    None => crate::audit::append(c, org_id, &event)
                        .await
                        .map(crate::audit::Once::Appended),
                }?;
                // Security watch: an agent reached for a decoy. The gateway's material fetch is
                // refused next; this names the agent, in the same transaction as its event.
                if let Some(secret) = used_secret
                    && crate::security::decoy::is_decoy(c, secret).await?
                {
                    crate::security::decoy::trip(
                        c,
                        org_id,
                        event.actor,
                        secret,
                        event.kind,
                        crate::security::decoy::Touch::Direct,
                    )
                    .await?;
                }
                Ok::<_, sql::Error>(appended)
            })
        })
        .await
        .map_err(ApiError::from)?;
    let (status, a) = recorded_once(appended)?;
    if let Some(secret) = used_secret {
        // Best effort, after the event is in the ledger: a failure here never refuses or slows a relay.
        let marked = state
            .db()
            .with_org::<(), sql::Error, _>(org_id, move |c| Box::pin(mark_used(c, secret)))
            .await;
        if let Err(e) = marked {
            tracing::debug!(error = %e, "could not record when the secret was last used");
        }
    }
    Ok((
        status,
        Json(AppendedEvent {
            id: a.id,
            seq: a.seq,
        }),
    ))
}
