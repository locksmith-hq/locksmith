//! Agent tokens: minting one, and the keys that verify it.

use super::*;

#[utoipa::path(
    post,
    path = "/v1/agent-tokens",
    operation_id = "create_agent_token",
    tag = "agents",
    summary = "Exchange an enrollment secret for a short-lived agent token",
    description = "Returns a JWT signed with ML-DSA-44 + Ed25519 (`ML-DSA-44-Ed25519`, post-quantum) valid for 15 minutes with audience `gateway`, verifiable with the keys at `/.well-known/jwks.json`. Any invalid, unknown or replaced enrollment secret is the same `401`.",
    request_body = AgentTokenRequest,
    responses(
        (status = 200, description = "A token", body = AgentToken,
            headers(("Cache-Control" = String, description = "`no-store`"))),
        TokenErrors,
    ),
)]
pub async fn mint_token(
    State(state): State<AppState>,
    from: crate::caller::Caller,
    SecretJson(input): SecretJson<AgentTokenRequest>,
) -> Result<Response, ApiError> {
    let span = tracing::info_span!(
        "mint_token",
        agent_id = tracing::field::Empty,
        org_id = tracing::field::Empty,
        outcome = tracing::field::Empty,
    );
    let minted = mint(&state, input, from.ip)
        .instrument(span.clone())
        .await
        .inspect_err(|outcome| {
            span.record("outcome", outcome.as_str());
            tracing::info!(parent: &span, outcome = outcome.as_str(), "agent token refused");
        })
        .map_err(Outcome::into_error)?;
    span.record("outcome", "ok");
    tracing::info!(parent: &span, aud = AUDIENCE, "agent token minted");
    Ok(no_store(
        Json(AgentToken {
            access_token: minted.token,
            token_type: "Bearer",
            expires_in: minted.ttl.as_secs(),
            expires_at: minted.expires_at,
        })
        .into_response(),
    ))
}

/// Why a token request was refused. Recorded on the span (never returned in the body): every
/// credential failure is the same `401`.
#[derive(Clone, Copy)]
pub(crate) enum Outcome {
    NoSigningKey,
    Malformed,
    UnknownAgent,
    WrongSecret,
    /// A workspace hold stops agents ([`crate::holds`]).
    Held,
    /// The person who connected the agent is no longer a member of the workspace: their agents end with them.
    PersonLeft,
    /// The account of the person who connected the agent is suspended. Its secret stays good for once that is lifted.
    AccountSuspended,
    /// The MCP client's sign-in reached the workspace's sign-in length ([`super::super::agent_sign_in`]).
    SignInEnded,
    /// The agent passed its absolute end (`agents.expires_at`): nothing renews it.
    Expired,
    /// The caller's address is outside the credential's IP allow-list (`agent_credentials.allowed_cidrs`).
    AddressNotAllowed,
    /// The secret is right, but not for the OAuth client that presented it.
    WrongClient,
    Database(Kind),
    Internal,
}

impl Outcome {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Outcome::NoSigningKey => "no_signing_key",
            Outcome::Malformed => "malformed",
            Outcome::UnknownAgent => "unknown_agent",
            Outcome::WrongSecret => "wrong_secret",
            Outcome::Held => "workspace_held",
            Outcome::PersonLeft => "person_not_member",
            Outcome::AccountSuspended => "account_suspended",
            Outcome::SignInEnded => "sign_in_ended",
            Outcome::Expired => "agent_expired",
            Outcome::AddressNotAllowed => "address_not_allowed",
            Outcome::WrongClient => "wrong_client",
            Outcome::Database(_) => "database_error",
            Outcome::Internal => "internal_error",
        }
    }

    /// The secret itself was refused (malformed, unknown agent or replaced), not a failure of
    /// this service.
    pub(crate) fn refused(self) -> bool {
        matches!(
            self,
            Outcome::Malformed
                | Outcome::UnknownAgent
                | Outcome::WrongSecret
                | Outcome::PersonLeft
                | Outcome::SignInEnded
                | Outcome::Expired
                | Outcome::AddressNotAllowed
                | Outcome::WrongClient
        )
    }

    pub(crate) fn into_error(self) -> ApiError {
        match self {
            Outcome::NoSigningKey => {
                ApiError::new(Kind::Unavailable, "agent token signing is not configured")
            }
            Outcome::Malformed
            | Outcome::UnknownAgent
            | Outcome::WrongSecret
            | Outcome::PersonLeft
            | Outcome::SignInEnded
            | Outcome::Expired
            | Outcome::AddressNotAllowed
            | Outcome::WrongClient => ApiError::unauthenticated(),
            Outcome::Held => held_error(),
            Outcome::AccountSuspended => ApiError::account_suspended(),
            Outcome::Database(kind) => ApiError::bare(kind),
            Outcome::Internal => ApiError::bare(Kind::Internal),
        }
    }
}

/// Look the agent up in the org its secret names, verify the secret against the stored hash
/// (an unknown agent costs the same Argon2id work), then sign.
pub(super) async fn mint(
    state: &AppState,
    input: AgentTokenRequest,
    ip: Option<String>,
) -> Result<MintedToken, Outcome> {
    mint_for(state, input.enrollment_secret, None, ip).await
}

/// `423 workspace-held` for a token refused because a workspace hold stops agents.
pub(crate) fn held_error() -> ApiError {
    ApiError::new(
        Kind::WorkspaceHeld,
        "Agents are paused in this workspace, so they cannot sign in until it is resumed.",
    )
}

/// [`mint`] for an enrollment secret presented any other way (the OAuth refresh and client credentials grants).
///
/// `client` is the OAuth client the secret came with: it must be the public id of the secret's own agent, and the
/// secret one an owner made for it, not the refresh token of a user's sign-in.
///
/// `ip` is the caller's address as [`crate::caller::Caller`] resolves it, checked against the credential's IP
/// allow-list when it has one (no address: refused).
pub(crate) async fn mint_for(
    state: &AppState,
    secret: crate::enrollment::EnrollmentInput,
    client: Option<String>,
    ip: Option<String>,
) -> Result<MintedToken, Outcome> {
    let signer = state.agent_signer().ok_or(Outcome::NoSigningKey)?;
    let presented = secret.parse().ok_or(Outcome::Malformed)?;
    drop(secret);
    let (org_id, agent_id) = (presented.org_id, presented.agent_id);
    let span = tracing::Span::current();
    span.record("agent_id", tracing::field::display(agent_id));
    span.record("org_id", tracing::field::display(org_id));

    // The agent's live enrollment secret or sign-in (agent data model v2, `agent_credentials`).
    // Ended: past its end, or an MCP client's sign-in idle past the workspace's limit (`orgs.agent_idle_days`).
    let row: Option<(String, bool, bool, Uuid, bool, bool)> = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                sql::query_as(
                    "SELECT cr.secret_hash, \
                       coalesce(cr.expires_at <= now(), false) \
                         OR (cr.kind = 'oauth' AND o.agent_idle_days IS NOT NULL \
                             AND coalesce(cr.last_used_at, cr.created_at) \
                                 < now() - make_interval(days => o.agent_idle_days)), \
                       coalesce(a.expires_at <= now(), false), cr.id, \
                       coalesce(cardinality(cr.allowed_cidrs), 0) = 0 \
                         OR coalesce($2::text::inet <<= ANY (cr.allowed_cidrs), false), \
                       $3::text IS NULL OR (a.public_id = $3 AND cr.kind = 'secret') \
                     FROM agent_credentials cr JOIN agents a ON a.id = cr.agent_id JOIN orgs o ON o.id = cr.org_id \
                     WHERE cr.agent_id = $1 AND cr.kind IN ('secret', 'oauth') AND cr.revoked_at IS NULL",
                )
                .bind(agent_id)
                .bind(ip)
                .bind(client)
                .fetch_optional(c)
                .await
            })
        })
        .await
        .map_err(|e| Outcome::Database(ApiError::from(e).kind))?;
    let ended = row.as_ref().is_some_and(|(_, ended, _, _, _, _)| *ended);
    let expired = row
        .as_ref()
        .is_some_and(|(_, _, expired, _, _, _)| *expired);
    let address_ok = row.as_ref().is_none_or(|(_, _, _, _, ok, _)| *ok);
    let client_ok = row.as_ref().is_none_or(|(_, _, _, _, _, ok)| *ok);
    let credential = row.as_ref().map(|(_, _, _, id, _, _)| *id);
    let hash = row.map(|(hash, _, _, _, _, _)| hash);
    let found = hash.is_some();
    let verified = tokio::task::spawn_blocking(move || match hash {
        Some(phc) => presented.verify(&phc),
        None => {
            presented.verify_against_dummy();
            false
        }
    })
    .await
    .map_err(|_| Outcome::Internal)?;
    if verified && !client_ok {
        return Err(Outcome::WrongClient);
    }
    if verified && expired {
        // Checked only once the secret is proven, like the sign-in length below.
        return Err(Outcome::Expired);
    }
    if verified && ended {
        // Checked only once the secret is proven, so a guess learns nothing about the agent.
        return Err(Outcome::SignInEnded);
    }
    if verified && !address_ok {
        return Err(Outcome::AddressNotAllowed);
    }
    if verified {
        // No token for an agent of a workspace whose holds stop agents.
        let holds = state
            .hold_gate()
            .holds(state, org_id)
            .await
            .map_err(|e| Outcome::Database(e.kind))?;
        if holds.stopping(crate::holds::stop::AGENTS).is_some() {
            return Err(Outcome::Held);
        }
        // A person's agent works only while that person is a member: removing someone (or their
        // directory deactivating them) ends their agents too, whatever grants they still hold.
        let (left, suspended) = state
            .db()
            .with_org(org_id, move |c| {
                Box::pin(async move {
                    let left = crate::agent_rights::person_left(&mut *c, agent_id).await?;
                    let suspended = crate::account_suspension::of_agent(c, agent_id).await?;
                    Ok::<_, sql::Error>((left, suspended))
                })
            })
            .await
            .map_err(|e| Outcome::Database(ApiError::from(e).kind))?;
        if left {
            return Err(Outcome::PersonLeft);
        }
        if suspended {
            return Err(Outcome::AccountSuspended);
        }
        // The credential's last use, at most once a minute.
        if let Some(credential) = credential {
            state
                .db()
                .with_org(org_id, move |c| {
                    Box::pin(async move {
                        sql::query(
                            "UPDATE agent_credentials SET last_used_at = now() WHERE id = $1 \
                               AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')",
                        )
                        .bind(credential)
                        .execute(c)
                        .await
                    })
                })
                .await
                .map_err(|e| Outcome::Database(ApiError::from(e).kind))?;
        }
    }
    match (found, verified) {
        (_, true) => signer
            .mint(agent_id, org_id, OffsetDateTime::now_utc())
            .map_err(|_| Outcome::Internal),
        (true, false) => Err(Outcome::WrongSecret),
        (false, false) => Err(Outcome::UnknownAgent),
    }
}

#[utoipa::path(
    get,
    path = "/.well-known/jwks.json",
    operation_id = "get_jwks",
    tag = "agents",
    summary = "Public keys that verify agent tokens (JWKS)",
    description = "Ed25519 public keys (RFC 8037). Verifiers select a key by the token's `kid`. Empty when token signing is not configured.",
    responses(
        (status = 200, description = "The JWK set", body = JwkSet,
            headers(("Cache-Control" = String, description = "`public, max-age=60`"))),
    ),
)]
pub async fn jwks(State(state): State<AppState>) -> Response {
    jwk_set(&state)
}

/// The agent-token keys, cacheable for a minute.
pub(crate) fn jwk_set(state: &AppState) -> Response {
    let keys = state
        .agent_signer()
        .map(AgentTokenSigner::jwks)
        .unwrap_or_default();
    let mut response = Json(JwkSet { keys }).into_response();
    response.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=60"),
    );
    response
}
