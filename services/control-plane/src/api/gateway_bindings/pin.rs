//! First use of a secret pins its host.

use super::*;

/// The shared gateway asks to pin a secret with no binding to the origin an agent relayed it to
/// (GW-2).
#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct PinRequest {
    pub agent_id: String,
    pub secret_id: String,
    /// `https://host[:port]`, no path.
    pub origin: String,
    pub header: String,
    /// Holds `{secret}` exactly once.
    pub template: String,
}

/// The secret's relay binding after the pin, as the gateway's document names its fields.
#[derive(Debug, Serialize, ToSchema)]
pub struct PinnedBinding {
    pub secret_id: String,
    pub origin: String,
    pub header: String,
    pub template: String,
}

/// The relay binding among a secret's bindings. A secret bound only for another kind is a `409`:
/// the gateway never adds a relay binding next to it.
async fn relay_of(
    c: &mut PgConnection,
    secret_id: Uuid,
) -> Result<Option<PinnedBinding>, ApiError> {
    let rows = sql::query(
        "SELECT kind, spec::text AS spec FROM gateway_binding_defs \
         WHERE spec ->> 'secret_id' = $1",
    )
    .bind(secret_id.to_string())
    .fetch_all(c)
    .await?;
    if rows.is_empty() {
        return Ok(None);
    }
    for r in &rows {
        if stored_kind(r)? == BindingKind::Http {
            let s: HttpSpec = json_column(r, "spec")?;
            return Ok(Some(PinnedBinding {
                secret_id: s.secret_id,
                origin: s.origin,
                header: s.header,
                template: s.template,
            }));
        }
    }
    Err(ApiError::conflict(
        "the secret is bound for another kind, or the name is taken",
    ))
}

/// A binding name from a host: its lowercase letters and digits, other runs as one hyphen, at
/// most 24 characters, then six characters of the random tail of the secret's id.
pub(super) fn pin_name(host: &str, secret_id: Uuid) -> String {
    let mut slug = String::new();
    for ch in host.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() {
            slug.push(ch);
        } else if !slug.is_empty() && !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug: String = slug.trim_end_matches('-').chars().take(24).collect();
    let slug = if slug.is_empty() { "host" } else { &slug };
    format!("{slug}-{}", name_suffixes(secret_id)[0])
}

/// Six hex characters of a secret's id to end a binding's name with, best first. A UUIDv7 starts
/// with its timestamp, so secrets saved in the same moment share their first characters: the
/// random tail comes first, then other runs of the id, so two secrets never fight for one name.
pub(super) fn name_suffixes(secret_id: Uuid) -> [String; 3] {
    let hex = secret_id.simple().to_string();
    [
        hex[26..32].to_owned(),
        hex[20..26].to_owned(),
        hex[14..20].to_owned(),
    ]
}

/// Whether the secret has a binding of any kind now.
pub(super) async fn is_bound(c: &mut PgConnection, secret_id: Uuid) -> Result<bool, ApiError> {
    let found: Option<i32> = sql::query_scalar(
        "SELECT 1 FROM gateway_binding_defs WHERE spec ->> 'secret_id' = $1 LIMIT 1",
    )
    .bind(secret_id.to_string())
    .fetch_optional(c)
    .await?;
    Ok(found.is_some())
}

/// Whether the secret has a relay (http) binding someone saved or the catalog made, not a
/// first-use pin: the one binding `relay_of` may hand back for a production secret.
async fn has_saved_binding(c: &mut PgConnection, secret_id: Uuid) -> Result<bool, ApiError> {
    let found: Option<i32> = sql::query_scalar(
        "SELECT 1 FROM gateway_binding_defs \
         WHERE spec ->> 'secret_id' = $1 AND kind = 'http' AND source <> 'first_use' LIMIT 1",
    )
    .bind(secret_id.to_string())
    .fetch_optional(c)
    .await?;
    Ok(found.is_some())
}

/// Remove the first-use pins of production secrets (self-host trial 5, High 2): of the newly
/// tagged `environment`, or of every production environment with `None`. Each removal is a
/// `binding.deleted` ledger event by `actor`. The secret then answers `binding_required` until an
/// owner or admin binds it. Answers how many were removed.
pub(crate) async fn drop_production_first_use_pins(
    c: &mut PgConnection,
    actor: ls_audit::Actor,
    org_id: Uuid,
    environment: Option<Uuid>,
) -> Result<usize, ApiError> {
    let rows = sql::query(
        "DELETE FROM gateway_binding_defs b USING secrets s, environments e \
         WHERE b.source = 'first_use' \
           AND s.org_id = b.org_id AND s.id::text = b.spec ->> 'secret_id' \
           AND e.org_id = s.org_id AND e.id = s.environment_id AND e.production \
           AND ($1::uuid IS NULL OR e.id = $1) \
         RETURNING b.id, b.kind, s.id AS secret_id",
    )
    .bind(environment)
    .fetch_all(&mut *c)
    .await?;
    for r in &rows {
        let binding_id: Uuid = r.try_get("id")?;
        let secret_id: Uuid = r.try_get("secret_id")?;
        let event = audit::binding_changed(
            kind::BINDING_DELETED,
            actor,
            org_id,
            binding_id,
            kind_text(stored_kind(r)?)?,
            Some(secret_id),
        );
        audit::append(c, org_id, &event).await?;
    }
    Ok(rows.len())
}

/// Whether the secret is in an environment tagged production.
async fn in_production(c: &mut PgConnection, secret_id: Uuid) -> Result<bool, ApiError> {
    let production: Option<bool> = sql::query_scalar(
        "SELECT e.production FROM secrets s \
         JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
         WHERE s.id = $1",
    )
    .bind(secret_id)
    .fetch_optional(c)
    .await?;
    Ok(production.unwrap_or(false))
}

/// Pins a secret with no binding to the origin an agent relayed it to, and returns the secret's
/// relay binding either way. Create-only: a secret with any binding keeps it (a relay binding is
/// returned as it is; another kind is a `409`), so the gateway can never widen one. Concurrent
/// pins from several gateway instances end with one row: the per-kind unique index decides.
#[utoipa::path(
    post,
    path = "/internal/v1/gateway/org-bindings/pin",
    operation_id = "pin_org_binding",
    tag = "internal",
    summary = "Pin a secret to the first origin an agent relayed it to (gateway only)",
    params(
        ("X-Locksmith-Org" = Uuid, Header, description = "The agent's org (the token's `org`)"),
    ),
    request_body = PinRequest,
    responses(
        (status = 200, description = "The secret's relay binding", body = PinnedBinding),
        InternalWriteErrors,
    ),
    security(("service_token" = []))
)]
pub async fn pin(
    State(state): State<AppState>,
    org: ServiceOrgBinding,
    ApiJson(input): ApiJson<PinRequest>,
) -> Result<Json<PinnedBinding>, ApiError> {
    let agent_id = spec::uuid_text(&input.agent_id)
        .ok_or_else(|| ApiError::validation("`agent_id` must be a UUID"))?;
    let relay = HttpSpec::header(input.secret_id, input.origin, input.header, input.template)
        .checked("")?;
    let host = spec::origin("origin", &relay.origin)?;
    let secret_id =
        spec::uuid_text(&relay.secret_id).ok_or_else(|| ApiError::bare(Kind::Internal))?;
    let org_id = org.org_id;
    // Security watch: a decoy is never bound anywhere, so a tripped decoy leaves no first-use pin
    // behind. The trip commits before the refusal.
    let decoy = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                if !crate::security::decoy::is_decoy(c, secret_id).await? {
                    return Ok::<_, sql::Error>(false);
                }
                crate::security::decoy::trip(
                    c,
                    org_id,
                    ls_audit::Actor::Agent(agent_id),
                    secret_id,
                    ls_audit::Code::new("pin"),
                    crate::security::decoy::Touch::FollowUp { same_actor: true },
                )
                .await?;
                Ok(true)
            })
        })
        .await?;
    if decoy {
        tracing::warn!(secret_id = %secret_id, "decoy pin refused");
        // `409`, which the gateway answers as a plain refusal, like any secret it cannot bind.
        return Err(ApiError::conflict("this secret cannot be bound"));
    }
    let pinned = state
        .db()
        .with_org(org_id, move |c| {
            Box::pin(async move {
                require_secret(c, secret_id, "secret_id").await?;
                let agent: Option<i32> = sql::query_scalar("SELECT 1 FROM agents WHERE id = $1")
                    .bind(agent_id)
                    .fetch_optional(&mut *c)
                    .await?;
                if agent.is_none() {
                    return Err(ApiError::validation(
                        "`agent_id` is not an agent of this org",
                    ));
                }
                // A server's credential is never pinned anywhere, and a cloud role has nothing to send.
                refuse_server_secrets(c, &[secret_id]).await?;
                let cloud_role: Option<i32> = sql::query_scalar(
                    "SELECT 1 FROM secrets WHERE id = $1 AND kind = 'cloud_role'",
                )
                .bind(secret_id)
                .fetch_optional(&mut *c)
                .await?;
                if cloud_role.is_some() {
                    return Err(ApiError::conflict("this secret cannot be bound"));
                }
                // A production secret goes only where an owner or admin bound it: an agent's
                // first call never decides where a production key may be sent, and an older
                // first-use pin of it is not handed back either.
                if in_production(c, secret_id).await? && !has_saved_binding(c, secret_id).await? {
                    return Err(ApiError::new(
                        Kind::PolicyDenied,
                        "a production secret is never bound on first use; an owner or admin binds \
                         it to its service on the Bindings page",
                    ));
                }
                // A secret that has any binding keeps it.
                if let Some(existing) = relay_of(c, secret_id).await? {
                    return Ok(existing);
                }
                let mut made: Option<Uuid> = None;
                for suffix in name_suffixes(secret_id) {
                    let name = pin_name(&host, secret_id);
                    let name = format!("{}{suffix}", &name[..name.len() - suffix.len()]);
                    made = sql::query_scalar(
                        "INSERT INTO gateway_binding_defs \
                         (org_id, kind, name, spec, source, pinned_by) \
                         VALUES ($1, 'http', $2, $3::jsonb, 'first_use', $4) \
                         ON CONFLICT DO NOTHING RETURNING id",
                    )
                    .bind(org_id)
                    .bind(name)
                    .bind(json_param(&relay)?)
                    .bind(agent_id)
                    .fetch_optional(&mut *c)
                    .await?;
                    if made.is_some() || is_bound(c, secret_id).await? {
                        break;
                    }
                }
                let pinned = relay_of(c, secret_id).await?.ok_or_else(|| {
                    ApiError::conflict("the secret is bound for another kind, or the name is taken")
                })?;
                if let Some(binding_id) = made {
                    let host = Text::parse(&host).map_err(|_| ApiError::bare(Kind::Internal))?;
                    let event = audit::binding_pinned(
                        agent_id,
                        org_id,
                        binding_id,
                        kind_text(BindingKind::Http)?,
                        secret_id,
                        host,
                    );
                    audit::append(c, org_id, &event).await?;
                }
                Ok(pinned)
            })
        })
        .await?;
    Ok(Json(pinned))
}
