//! Appending to the audit ledger from request code (S5 design decisions 1, 2 and 5).
//!
//! Every append runs inside the caller's [`crate::db::Database::with_org`] transaction through
//! `ls_audit::pg::append_in_tx`, so an admin change and its audit event commit or roll back
//! together. Events are built only from `ls_audit`'s allow-listed types ([`Code`], [`Actor`],
//! [`Target`], ids, integers, validated hosts): no string from a request reaches the ledger.

use ls_audit::pg::{Appended, append_in_tx};
use ls_audit::{Actor, Attrs, Code, Event, Host, Target, Text, attr, kind, outcome};
use time::OffsetDateTime;
use tracing::Instrument;
use uuid::Uuid;

use crate::db::sql::{self, PgConnection};

/// The actor of admin requests while the org binding is the dev-only header: it names no user.
/// T1 replaces this with `Actor::User` from the verified session.
pub const DEV_AUTH_ACTOR: Actor = Actor::Service(Code::new("dev_auth"));

/// Append `event` to `org_id`'s chain inside the caller's transaction (already bound to
/// `org_id`). Holds the org's head row lock until that transaction ends.
pub async fn append(
    c: &mut PgConnection,
    org_id: Uuid,
    event: &Event,
) -> Result<Appended, sql::Error> {
    let span = tracing::info_span!(
        "audit.append",
        org.id = %org_id,
        audit.kind = event.kind.as_str(),
        audit.outcome = event.outcome.as_str(),
        audit.seq = tracing::field::Empty,
    );
    let appended = append_in_tx(c, org_id, event)
        .instrument(span.clone())
        .await?;
    // u64 seq as i64 for OTel (exported as an int); seqs stay far below i64::MAX.
    span.record("audit.seq", i64::try_from(appended.seq).unwrap_or(i64::MAX));
    Ok(appended)
}

pub use ls_audit::pg::Once;

/// Idempotent outcome append (`relay.outcome`, or `mcp.upstream_outcome`; shared with the core service: `ls_audit::pg`).
pub async fn append_outcome_once(
    c: &mut PgConnection,
    org_id: Uuid,
    attempt_id: Uuid,
    event: &Event,
) -> Result<Once, sql::Error> {
    ls_audit::pg::append_outcome_once(c, org_id, attempt_id, event).await
}

fn admin(kind: Code, actor: Actor, target: Target, attrs: Attrs) -> Event {
    Event {
        kind,
        actor,
        target: Some(target),
        outcome: outcome::OK,
        attrs,
    }
}

/// `agent.created`.
pub fn agent_created(actor: Actor, agent_id: Uuid) -> Event {
    admin(
        kind::AGENT_CREATED,
        actor,
        Target::Agent(agent_id),
        Attrs::new(),
    )
}

/// `agent.rotated`: the enrollment secret was replaced.
pub fn agent_rotated(actor: Actor, agent_id: Uuid) -> Event {
    admin(
        kind::AGENT_ROTATED,
        actor,
        Target::Agent(agent_id),
        Attrs::new(),
    )
}

/// `agent.deleted`, with the number of grants the delete revoked (they cascade).
pub fn agent_deleted(actor: Actor, agent_id: Uuid, grants_revoked: i64) -> Event {
    admin(
        kind::AGENT_DELETED,
        actor,
        Target::Agent(agent_id),
        Attrs::new().int(attr::GRANTS_REVOKED, grants_revoked),
    )
}

/// The attributes every workload-identity event starts with: the mapped agent and the issuer
/// host. Each builder adds its own outcome, reason and claims.
fn workload_attrs(agent_id: Uuid, issuer: &str) -> Attrs {
    let mut attrs = Attrs::new().id(attr::AGENT_ID, agent_id);
    if let Some(h) = issuer_host(issuer) {
        attrs = attrs.host(attr::ISSUER, h);
    }
    attrs
}

/// `workload_identity.created`: the policy, the agent it maps to and the issuer host.
pub fn workload_identity_created(
    actor: Actor,
    policy_id: Uuid,
    agent_id: Uuid,
    issuer: &str,
) -> Event {
    let attrs = workload_attrs(agent_id, issuer);
    admin(
        kind::WORKLOAD_IDENTITY_CREATED,
        actor,
        Target::WorkloadIdentity(policy_id),
        attrs,
    )
}

/// `workload_identity.deleted`.
pub fn workload_identity_deleted(actor: Actor, policy_id: Uuid, agent_id: Uuid) -> Event {
    admin(
        kind::WORKLOAD_IDENTITY_DELETED,
        actor,
        Target::WorkloadIdentity(policy_id),
        Attrs::new().id(attr::AGENT_ID, agent_id),
    )
}

/// `name=value` pairs joined by single spaces, for the ledger's bounded text attribute. A pair is
/// kept only when its name is `[A-Za-z0-9_.:-]+` and its value is non-empty printable ASCII
/// without spaces (so the encoding is unambiguous); pairs that do not fit in
/// [`ls_audit::Text::MAX_LEN`] are dropped whole, never cut. `None` when nothing is left.
fn claims_text(claims: &[(String, String)]) -> Option<ls_audit::Text> {
    let mut out = String::new();
    for (name, value) in claims {
        let name_ok = !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-'));
        let value_ok = !value.is_empty() && value.bytes().all(|b| (0x21..=0x7e).contains(&b));
        if !(name_ok && value_ok) {
            continue;
        }
        let pair = format!("{name}={value}");
        let extra = pair.len() + usize::from(!out.is_empty());
        if out.len() + extra > ls_audit::Text::MAX_LEN {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(&pair);
    }
    ls_audit::Text::parse(&out).ok()
}

/// `workload_identity.exchanged`: an external token matched the policy and an agent token was
/// minted. Actor is the agent the policy maps to; ids, the issuer host and the verified values
/// of the claims the policy names (`claims`, see [`claims_text`]) are recorded.
pub fn workload_identity_exchanged(
    policy_id: Uuid,
    agent_id: Uuid,
    issuer: &str,
    claims: &[(String, String)],
) -> Event {
    let mut attrs = workload_attrs(agent_id, issuer);
    if let Some(t) = claims_text(claims) {
        attrs = attrs.text(attr::CLAIMS, t);
    }
    Event {
        kind: kind::WORKLOAD_IDENTITY_EXCHANGED,
        actor: Actor::Agent(agent_id),
        target: Some(Target::WorkloadIdentity(policy_id)),
        outcome: outcome::OK,
        attrs,
    }
}

/// `workload_identity.denied`: an exchange for this policy was refused. `reason` is a static
/// code (the verifier's refusal label or `claims`). The agent is not authenticated, so the
/// actor is the control plane. `claims` is empty unless the token had already verified.
pub fn workload_identity_denied(
    policy_id: Uuid,
    agent_id: Uuid,
    issuer: &str,
    reason: Code,
    claims: &[(String, String)],
) -> Event {
    let mut attrs = workload_attrs(agent_id, issuer).code(attr::REASON, reason);
    if let Some(t) = claims_text(claims) {
        attrs = attrs.text(attr::CLAIMS, t);
    }
    Event {
        kind: kind::WORKLOAD_IDENTITY_DENIED,
        actor: Actor::Service(Code::new("control_plane")),
        target: Some(Target::WorkloadIdentity(policy_id)),
        outcome: outcome::DENIED,
        attrs,
    }
}

/// `grant.created`: the agent, the secret, the mode and the expiry (Unix seconds), if any.
pub fn grant_created(
    actor: Actor,
    grant_id: Uuid,
    agent_id: Uuid,
    secret_id: Uuid,
    mode: Code,
    expires_at: Option<OffsetDateTime>,
) -> Event {
    let mut attrs = Attrs::new()
        .id(attr::AGENT_ID, agent_id)
        .id(attr::SECRET_ID, secret_id)
        .code(attr::MODE, mode);
    if let Some(t) = expires_at {
        attrs = attrs.int(attr::EXPIRES_AT, t.unix_timestamp());
    }
    admin(kind::GRANT_CREATED, actor, Target::Grant(grant_id), attrs)
}

/// `grant.revoked`.
pub fn grant_revoked(actor: Actor, grant_id: Uuid, agent_id: Uuid) -> Event {
    admin(
        kind::GRANT_REVOKED,
        actor,
        Target::Grant(grant_id),
        Attrs::new().id(attr::AGENT_ID, agent_id),
    )
}

/// The attributes both OAuth grant events carry: the connection, the agent and the provider id.
fn oauth_grant_attrs(connection_id: Uuid, agent_id: Uuid, provider: Text) -> Attrs {
    Attrs::new()
        .id(attr::CONNECTION_ID, connection_id)
        .id(attr::AGENT_ID, agent_id)
        .text(attr::PROVIDER, provider)
}

/// `oauth.grant_created` (decision C1-1): `user` granted `agent_id` use of their OAuth connection
/// `connection_id`. Records the ids, the provider id and the expiry (Unix seconds), if any; never a
/// token, code or secret.
pub fn oauth_grant_created(
    user: Uuid,
    grant_id: Uuid,
    connection_id: Uuid,
    agent_id: Uuid,
    provider: Text,
    expires_at: Option<OffsetDateTime>,
) -> Event {
    let mut attrs = oauth_grant_attrs(connection_id, agent_id, provider);
    if let Some(t) = expires_at {
        attrs = attrs.int(attr::EXPIRES_AT, t.unix_timestamp());
    }
    admin(
        kind::OAUTH_GRANT_CREATED,
        Actor::User(user),
        Target::Grant(grant_id),
        attrs,
    )
}

/// `oauth.grant_revoked` (decision C1-1): `user` revoked the agent's grant on their OAuth
/// connection. Same attributes as [`oauth_grant_created`] without the expiry.
pub fn oauth_grant_revoked(
    user: Uuid,
    grant_id: Uuid,
    connection_id: Uuid,
    agent_id: Uuid,
    provider: Text,
) -> Event {
    admin(
        kind::OAUTH_GRANT_REVOKED,
        Actor::User(user),
        Target::Grant(grant_id),
        oauth_grant_attrs(connection_id, agent_id, provider),
    )
}

/// `mcp.call`: one remote MCP tool call by `user` in `org_id`. Only the layer, the tool name
/// (a registry name, or `unknown`), the outcome and a static `reason` are recorded: never the
/// call's arguments or result.
pub fn mcp_call(
    user: Uuid,
    org_id: Uuid,
    layer: Code,
    tool: Code,
    outcome: Code,
    reason: Option<Code>,
) -> Event {
    let mut attrs = Attrs::new().code(attr::LAYER, layer).code(attr::TOOL, tool);
    if let Some(r) = reason {
        attrs = attrs.code(attr::REASON, r);
    }
    Event {
        kind: kind::MCP_CALL,
        actor: Actor::User(user),
        target: Some(Target::Org(org_id)),
        outcome,
        attrs,
    }
}

/// `mcp.issuer_revoke`: the issuer-side consent revoke that follows a hub MCP client revoke
/// (task 4.2). `outcome` is `ok` or `error`; a failure carries a static `reason` and nothing
/// the issuer said.
pub fn mcp_issuer_revoke(actor: Actor, org_id: Uuid, outcome: Code, reason: Option<Code>) -> Event {
    let mut attrs = Attrs::new().code(attr::LAYER, Code::new("hub"));
    if let Some(r) = reason {
        attrs = attrs.code(attr::REASON, r);
    }
    Event {
        kind: kind::MCP_ISSUER_REVOKE,
        actor,
        target: Some(Target::Org(org_id)),
        outcome,
        attrs,
    }
}

/// Host name of an OIDC issuer URL, if it is one the ledger accepts. The issuer is the only
/// identity attribute recorded besides the user id: no subject, email, token or claim text.
fn issuer_host(issuer: &str) -> Option<Host> {
    // `http::Uri` keeps the brackets of an IPv6 literal (`[::1]`), which `Host::parse` accepts;
    // splitting the authority on ':' by hand dropped such issuers from the ledger.
    let uri: http::Uri = issuer.parse().ok()?;
    Host::parse(uri.authority()?.host()).ok()
}

fn auth(
    kind: Code,
    user: Uuid,
    org_id: Uuid,
    outcome: Code,
    issuer: &str,
    reason: Option<Code>,
) -> Event {
    let mut attrs = Attrs::new();
    if let Some(h) = issuer_host(issuer) {
        attrs = attrs.host(attr::ISSUER, h);
    }
    if let Some(r) = reason {
        attrs = attrs.code(attr::REASON, r);
    }
    Event {
        kind,
        actor: Actor::User(user),
        target: Some(Target::Org(org_id)),
        outcome,
        attrs,
    }
}

/// `auth.sign_in`: a verified human started a session.
pub fn auth_sign_in(user: Uuid, org_id: Uuid, issuer: &str) -> Event {
    auth(kind::AUTH_SIGN_IN, user, org_id, outcome::OK, issuer, None)
}

/// `auth.sign_out`: the human ended the session (the client discards its tokens).
pub fn auth_sign_out(user: Uuid, org_id: Uuid, issuer: &str) -> Event {
    auth(kind::AUTH_SIGN_OUT, user, org_id, outcome::OK, issuer, None)
}

/// `auth.verify_failed`: a known user's identity was refused; `reason` is a static code.
pub fn auth_verify_failed(user: Uuid, org_id: Uuid, issuer: &str, reason: Code) -> Event {
    auth(
        kind::AUTH_VERIFY_FAILED,
        user,
        org_id,
        outcome::DENIED,
        issuer,
        Some(reason),
    )
}

/// `org.personal_created`: a first sign-in created the user's personal org.
pub fn org_personal_created(user: Uuid, org_id: Uuid, issuer: &str) -> Event {
    auth(
        kind::ORG_PERSONAL_CREATED,
        user,
        org_id,
        outcome::OK,
        issuer,
        None,
    )
}

#[cfg(test)]
mod tests {
    use ls_audit::{Text, kind, outcome};
    use serde_json::json;
    use time::OffsetDateTime;
    use uuid::Uuid;

    use super::{issuer_host, oauth_grant_created, oauth_grant_revoked};

    const USER: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000c1);
    const GRANT: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000c3);
    const CONN: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000c2);
    const AGENT: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000a1);

    /// C1-1: the user is the actor, the grant the target; the ids, the provider and the expiry
    /// are the only attributes.
    #[test]
    fn oauth_grant_created_names_user_grant_ids_provider_and_expiry() {
        let expires = OffsetDateTime::from_unix_timestamp(1_900_000_000).unwrap();
        let e = oauth_grant_created(
            USER,
            GRANT,
            CONN,
            AGENT,
            Text::parse("github").unwrap(),
            Some(expires),
        );
        assert_eq!(e.kind, kind::OAUTH_GRANT_CREATED);
        assert_eq!(e.outcome, outcome::OK);
        assert_eq!(e.actor.to_text(), format!("user:{USER}"));
        assert_eq!(
            e.target.as_ref().map(|t| t.to_text()),
            Some(format!("grant:{GRANT}"))
        );
        assert_eq!(
            e.attrs.stored().to_json(),
            json!({
                "connection_id": {"id": CONN},
                "agent_id": {"id": AGENT},
                "provider": {"text": "github"},
                "expires_at": {"int": 1_900_000_000},
            })
        );
        let no_expiry = oauth_grant_created(
            USER,
            GRANT,
            CONN,
            AGENT,
            Text::parse("github").unwrap(),
            None,
        );
        assert!(
            no_expiry
                .attrs
                .stored()
                .to_json()
                .get("expires_at")
                .is_none()
        );
    }

    /// C1-1: same actor, target and attributes as the create, without the expiry.
    #[test]
    fn oauth_grant_revoked_names_user_grant_ids_and_provider() {
        let e = oauth_grant_revoked(USER, GRANT, CONN, AGENT, Text::parse("github").unwrap());
        assert_eq!(e.kind, kind::OAUTH_GRANT_REVOKED);
        assert_eq!(e.outcome, outcome::OK);
        assert_eq!(e.actor.to_text(), format!("user:{USER}"));
        assert_eq!(
            e.target.as_ref().map(|t| t.to_text()),
            Some(format!("grant:{GRANT}"))
        );
        assert_eq!(
            e.attrs.stored().to_json(),
            json!({
                "connection_id": {"id": CONN},
                "agent_id": {"id": AGENT},
                "provider": {"text": "github"},
            })
        );
    }

    #[test]
    fn issuer_host_parses_names_ports_and_ipv6() {
        let host = |s: &str| issuer_host(s).map(|h| h.as_str().to_owned());
        assert_eq!(
            host("https://Issuer.Example.com/realms/x"),
            Some("issuer.example.com".into())
        );
        assert_eq!(
            host("https://token.actions.githubusercontent.com"),
            Some("token.actions.githubusercontent.com".into())
        );
        assert_eq!(
            host("http://localhost:8080/realms/ls"),
            Some("localhost".into())
        );
        assert_eq!(
            host("https://user@idp.example:8443/x?y#z"),
            Some("idp.example".into())
        );
        assert_eq!(host("https://[::1]:8443/realms/ls"), Some("[::1]".into()));
        assert_eq!(host("not a url"), None);
        assert_eq!(host(""), None);
    }
}
