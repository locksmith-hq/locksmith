//! What a notification says of its event.

use super::*;

/// The project a rotation event is about: the one it names, which outlives the secret, or else its secret's.
pub(super) async fn rotation_project(
    c: &mut PgConnection,
    org_id: Uuid,
    ev: &sql::PgRow,
) -> Result<Option<Uuid>, sql::Error> {
    if let Some(project) = id_attr(ev.try_get("attrs")?, "project_id") {
        return Ok(Some(project));
    }
    match secret_target(&parse_ref(ev.try_get("target")?)) {
        Some(secret) => project_of_secret(c, org_id, secret).await,
        None => Ok(None),
    }
}

/// An `int` attribute of a ledger event (`{"<key>": {"int": n}}`), or `None`. Nothing else in
/// `attrs` is read.
pub(super) fn int_attr(attrs: &str, key: &str) -> Option<u64> {
    serde_json::from_str::<serde_json::Value>(attrs)
        .ok()?
        .get(key)?
        .get("int")?
        .as_u64()
}

/// An `id` attribute of a ledger event (`{"<key>": {"id": "<uuid>"}}`), or `None`.
pub(crate) fn id_attr(attrs: &str, key: &str) -> Option<Uuid> {
    let v = serde_json::from_str::<serde_json::Value>(attrs).ok()?;
    Uuid::try_parse(v.get(key)?.get("id")?.as_str()?).ok()
}

/// What a request may ask for, and what may become of it; anything else is dropped.
const REQUEST_KINDS: &[&str] = &["server", "access", "call"];

const REQUEST_DECISIONS: &[&str] = &["approved", "denied", "withdrawn", "expired", "connected"];

/// What may happen to a member's custom role; anything else is dropped.
const ROLE_CHANGES: &[&str] = &["given", "changed", "removed"];

/// The workspace roles a notice may name.
const WORKSPACE_ROLES: &[&str] = &["owner", "admin", "member"];

/// What `security.alert` may name: a key found by a scan, and the detections of a paid build. Any other `rule` is
/// dropped.
const ALERT_RULES: &[&str] = &[
    "denied_burst",
    crate::audit::LEAKED_KEY.as_str(),
    "permission_refusals",
    "sign_in_failures",
    // Not sent any more: reads and refused tries are in the activity log and the recordings. Older ones still show.
    "secret_read",
    "secret_refused",
    SECRET_SENT,
    "recording_changed",
    "recording_cut",
    "recorder_quiet",
];

/// An agent sent a secret from a file of its computer to another site.
pub(crate) const SECRET_SENT: &str = "secret_sent";

/// Whether Locksmith itself did it, and no user or agent.
pub(super) fn by_service(ev: &sql::PgRow) -> Result<bool, sql::Error> {
    Ok(parse_ref(ev.try_get("actor")?).is_some_and(|(k, _)| k == "service"))
}

fn of_access_request(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::AccessRequestOpened | Kind::AccessRequestSent | Kind::AccessRequestDecided
    )
}

/// The rules about a computer that records what agents do on it.
pub(crate) fn of_a_computer(rule: Option<&str>) -> bool {
    matches!(
        rule,
        Some(
            "secret_read"
                | "secret_refused"
                | SECRET_SENT
                | "recording_changed"
                | "recording_cut"
                | "recorder_quiet"
        )
    )
}

/// The recording an alert is about, by its public id: letters and digits only, because it goes into a link.
pub(super) fn recording_attr(attrs: &str) -> Option<String> {
    text_attr(attrs, "recording_id").filter(|id| {
        id.strip_prefix("rcd_").is_some_and(|rest| {
            (1..=40).contains(&rest.len()) && rest.bytes().all(|b| b.is_ascii_alphanumeric())
        })
    })
}

/// A `text` attribute (`{"<key>": {"text": "..."}}`), or `None`.
pub(super) fn text_attr(attrs: &str, key: &str) -> Option<String> {
    let v = serde_json::from_str::<serde_json::Value>(attrs).ok()?;
    Some(v.get(key)?.get("text")?.as_str()?.to_owned())
}

/// A `code` attribute (`{"<key>": {"code": "..."}}`), or `None`.
pub(crate) fn code_attr(attrs: &str, key: &str) -> Option<String> {
    let v = serde_json::from_str::<serde_json::Value>(attrs).ok()?;
    Some(v.get(key)?.get("code")?.as_str()?.to_owned())
}

/// A `host` or `text` attribute (`{"<key>": {"host": "api.example.com"}}`), or `None`, if it reads
/// as a host name: letters, digits, dots, hyphens, colons and brackets only.
fn host_attr(attrs: &str, key: &str) -> Option<String> {
    let v = serde_json::from_str::<serde_json::Value>(attrs).ok()?;
    let inner = v.get(key)?;
    let host = inner.get("host").or_else(|| inner.get("text"))?.as_str()?;
    let plain = (1..=253).contains(&host.len())
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'));
    plain.then(|| host.to_ascii_lowercase())
}

/// A hold's key (`{"hold": {"text": "billing.suspension"}}`), if it is a valid key.
pub(super) fn hold_attr(attrs: &str) -> Option<String> {
    let v = serde_json::from_str::<serde_json::Value>(attrs).ok()?;
    let key = v
        .get(ls_audit::attr::HOLD.as_str())?
        .get("text")?
        .as_str()?;
    crate::holds::valid_key(key).then(|| key.to_owned())
}

/// What a hold stops (`{"stops": {"text": "changes,agents"}}`): the stops the core knows.
fn stops_attr(attrs: &str) -> Option<Vec<String>> {
    let v = serde_json::from_str::<serde_json::Value>(attrs).ok()?;
    let stops = v
        .get(ls_audit::attr::STOPS.as_str())?
        .get("text")?
        .as_str()?;
    Some(
        stops
            .split(',')
            .filter(|s| {
                use crate::holds::stop;
                [stop::CHANGES, stop::AGENTS, stop::RELAY].contains(s)
            })
            .map(str::to_owned)
            .collect(),
    )
}

/// A secret as `environment / NAME`, or `None` when it is gone.
async fn secret_name(
    c: &mut PgConnection,
    org_id: Uuid,
    id: Uuid,
) -> Result<Option<String>, sql::Error> {
    let row: Option<(String, String)> = sql::query_as(
        "SELECT e.name, s.name FROM secrets s \
         JOIN environments e ON e.org_id = s.org_id AND e.id = s.environment_id \
         WHERE s.org_id = $1 AND s.id = $2",
    )
    .bind(org_id)
    .bind(id)
    .fetch_optional(c)
    .await?;
    Ok(row.map(|(env, name)| format!("{env} / {name}")))
}

/// The allow-listed payload: typed columns and names looked up by id. `attrs` is read for one
/// integer (a revoke's count) or one id (the member a sign-in pass was given to) only.
pub(crate) async fn payload(
    c: &mut PgConnection,
    org_id: Uuid,
    kind: Kind,
    ev: &sql::PgRow,
    users: Users,
) -> Result<Payload, sql::Error> {
    let actor = if kind == Kind::AccessRequestSent && by_service(ev)? {
        // Locksmith passed it on: it is still the user who asks.
        id_attr(ev.try_get("attrs")?, "member_id").map(|u| ("user".to_owned(), u.to_string()))
    } else {
        parse_ref(ev.try_get("actor")?)
    };
    let target = parse_ref(ev.try_get("target")?);
    let mut actor = match actor {
        Some((kind, id)) => super::actor(&mut *c, org_id, &kind, id, users).await?,
        None => None,
    };
    // The agent of a recording signs in nowhere, so its name is all there is of it.
    if kind == Kind::SecurityAlert
        && code_attr(ev.try_get("attrs")?, "rule").as_deref() == Some(SECRET_SENT)
        && let Some(name) = text_attr(ev.try_get("attrs")?, "agent").filter(|n| !n.is_empty())
        && let Some(who) = &mut actor
    {
        who.kind = ActorType::Agent;
        who.name = name;
    }
    // Whoever appoints an owner from outside is usually no user here, so their name cannot be read. Say that they are
    // from outside, never "A member".
    if let Some(who) = &mut actor
        && kind == Kind::MemberRoleChanged
        && appointed(ev.try_get("attrs")?)
        && let Ok(id) = Uuid::try_parse(&who.id)
        && user_name(&mut *c, id, users).await?.is_none()
    {
        who.name = "An owner of the main workspace".to_owned();
    }
    let object_name = if kind == Kind::ProductionAccessGiven {
        // The user by email, or the group by name.
        let attrs: &str = ev.try_get("attrs")?;
        match (id_attr(attrs, "member_id"), id_attr(attrs, "group_id")) {
            (Some(member), _) => user_name(&mut *c, member, users).await?,
            (None, Some(group)) => {
                sql::query_scalar("SELECT name FROM groups WHERE org_id = $1 AND id = $2")
                    .bind(org_id)
                    .bind(group)
                    .fetch_optional(&mut *c)
                    .await?
            }
            (None, None) => None,
        }
    } else if matches!(
        kind,
        Kind::SignInPassGiven | Kind::MemberCustomRoleChanged | Kind::MemberRoleChanged
    ) {
        match id_attr(ev.try_get("attrs")?, "member_id") {
            Some(member) => user_name(&mut *c, member, users).await?,
            None => None,
        }
    } else if kind == Kind::SecurityAlert {
        // What the alert is about: an agent by name, a person by email, a scanned repository by name.
        let attrs: &str = ev.try_get("attrs")?;
        match parse_ref(text_attr(attrs, "subject").as_deref()) {
            Some((k, id)) if k == "user" => match Uuid::try_parse(&id) {
                Ok(user) => user_name(&mut *c, user, users).await?,
                Err(_) => None,
            },
            Some((k, id)) => object_name(&mut *c, org_id, &k, &id).await?,
            None => match id_attr(attrs, "scan_source_id") {
                Some(source) => {
                    sql::query_scalar("SELECT name FROM scan_sources WHERE org_id = $1 AND id = $2")
                        .bind(org_id)
                        .bind(source)
                        .fetch_optional(&mut *c)
                        .await?
                }
                None if of_a_computer(code_attr(attrs, "rule").as_deref()) => {
                    text_attr(attrs, "computer")
                }
                None => None,
            },
        }
    } else if kind == Kind::ProjectRestored {
        // The project, by its name.
        match id_attr(ev.try_get("attrs")?, "project_id") {
            Some(project) => {
                sql::query_scalar("SELECT name FROM projects WHERE org_id = $1 AND id = $2")
                    .bind(org_id)
                    .bind(project)
                    .fetch_optional(&mut *c)
                    .await?
            }
            None => None,
        }
    } else if kind == Kind::CertificateExpiring {
        // The certificate by its common name (else its subject), or the authority by name.
        let attrs: &str = ev.try_get("attrs")?;
        match (id_attr(attrs, "certificate_id"), id_attr(attrs, "ca_id")) {
            (Some(cert), _) => {
                sql::query_scalar(
                    "SELECT coalesce(nullif(common_name, ''), subject) FROM certificates \
                     WHERE org_id = $1 AND id = $2",
                )
                .bind(org_id)
                .bind(cert)
                .fetch_optional(&mut *c)
                .await?
            }
            (None, Some(ca)) => {
                sql::query_scalar(
                    "SELECT name FROM certificate_authorities WHERE org_id = $1 AND id = $2",
                )
                .bind(org_id)
                .bind(ca)
                .fetch_optional(&mut *c)
                .await?
            }
            (None, None) => None,
        }
    } else if matches!(
        kind,
        Kind::McpServerNeedsAttention | Kind::McpServerReconnected
    ) {
        // The server, by its name.
        match id_attr(ev.try_get("attrs")?, "server_id") {
            Some(server) => {
                sql::query_scalar(
                    "SELECT display_name FROM mcp_servers WHERE org_id = $1 AND id = $2",
                )
                .bind(org_id)
                .bind(server)
                .fetch_optional(&mut *c)
                .await?
            }
            None => None,
        }
    } else if matches!(kind, Kind::McpRequestOpened | Kind::McpRequestDecided) {
        // The server it is about, by name: a connected one, else the name the requester gave.
        match id_attr(ev.try_get("attrs")?, "request_id") {
            Some(request) => sql::query_scalar::<_, Option<String>>(
                "SELECT coalesce(s.display_name, r.display_name, r.catalog_key) \
                     FROM mcp_requests r \
                     LEFT JOIN mcp_servers s ON s.org_id = r.org_id AND s.id = r.server_id \
                     WHERE r.org_id = $1 AND r.id = $2",
            )
            .bind(org_id)
            .bind(request)
            .fetch_optional(&mut *c)
            .await?
            .flatten(),
            None => None,
        }
    } else if of_access_request(kind) {
        // The agent it is for, by the name it had.
        match id_attr(ev.try_get("attrs")?, "request_id") {
            Some(request) => sql::query_scalar::<_, Option<String>>(
                "SELECT agent_name FROM access_requests WHERE org_id = $1 AND id = $2",
            )
            .bind(org_id)
            .bind(request)
            .fetch_optional(&mut *c)
            .await?
            .flatten(),
            None => None,
        }
    } else if matches!(kind, Kind::ApiKeyShortened | Kind::ApiKeyEnding) {
        match id_attr(ev.try_get("attrs")?, "api_key_id") {
            Some(key) => {
                // A service account's key is named with its account.
                sql::query_scalar(
                    "SELECT coalesce(a.name || ' / ', '') || k.name FROM api_keys k \
                     LEFT JOIN service_accounts a ON a.org_id = k.org_id AND a.id = k.service_account_id \
                     WHERE k.org_id = $1 AND k.id = $2",
                )
                    .bind(org_id)
                    .bind(key)
                    .fetch_optional(&mut *c)
                    .await?
            }
            None => None,
        }
    } else if kind == Kind::SyncFailing {
        // The connection the sync writes through, by name.
        match id_attr(ev.try_get("attrs")?, "connection_id") {
            Some(connection) => {
                sql::query_scalar(
                    "SELECT name FROM integration_connections WHERE org_id = $1 AND id = $2",
                )
                .bind(org_id)
                .bind(connection)
                .fetch_optional(&mut *c)
                .await?
            }
            None => None,
        }
    } else if kind == Kind::NotificationChannelFailing {
        // The app the channel is in: its own name is on the Channels page.
        code_attr(ev.try_get("attrs")?, "channel").and_then(|app| match app.as_str() {
            "slack" => Some("Slack".to_owned()),
            "teams" => Some("Microsoft Teams".to_owned()),
            _ => None,
        })
    } else if kind == Kind::HoneyTriggered {
        // The decoy, by name.
        match &target {
            Some((k, id)) if k == "secret" => match Uuid::try_parse(id) {
                Ok(secret) => secret_name(&mut *c, org_id, secret).await?,
                Err(_) => None,
            },
            _ => None,
        }
    } else {
        match &target {
            Some((kind, id)) => object_name(&mut *c, org_id, kind, id).await?,
            None => None,
        }
    };
    let count = match kind {
        Kind::SessionRevoked => int_attr(ev.try_get("attrs")?, "sessions_revoked"),
        Kind::SecurityAlert => int_attr(ev.try_get("attrs")?, "count"),
        Kind::AgentQuarantined => int_attr(ev.try_get("attrs")?, "sessions_revoked"),
        Kind::CertificateExpiring => {
            let attrs: &str = ev.try_get("attrs")?;
            int_attr(attrs, "days_left").or_else(|| int_attr(attrs, "days_before"))
        }
        Kind::AgentSignInEnding | Kind::ApiKeyShortened | Kind::ApiKeyEnding => {
            int_attr(ev.try_get("attrs")?, "days_left")
        }
        Kind::ProjectRestored => int_attr(ev.try_get("attrs")?, "changes"),
        Kind::ScimNeedsAttention => int_attr(ev.try_get("attrs")?, "count"),
        Kind::SsoNeedsAttention => {
            let attrs: &str = ev.try_get("attrs")?;
            int_attr(attrs, "days_left").or_else(|| int_attr(attrs, "count"))
        }
        _ => None,
    };
    // Gateway events: which secret (by name), the host the gateway recorded, and why it refused.
    let gateway = matches!(
        kind,
        Kind::RelayDenied | Kind::GitDenied | Kind::BindingPinned
    );
    let (secret, host, reason) = if gateway {
        let attrs: &str = ev.try_get("attrs")?;
        let secret_id = id_attr(attrs, "secret_id").or_else(|| secret_target(&target));
        let secret = match secret_id {
            Some(id) => secret_name(&mut *c, org_id, id).await?,
            None => None,
        };
        let reason = (kind != Kind::BindingPinned)
            .then(|| code_attr(attrs, "reason").or_else(|| ev.try_get("outcome").ok()))
            .flatten();
        (secret, host_attr(attrs, "host"), reason)
    } else if kind == Kind::CertificateExpiring {
        // Which it is, as a code the words switch on: an authority when only `ca_id` is named.
        let attrs: &str = ev.try_get("attrs")?;
        let which =
            if id_attr(attrs, "certificate_id").is_none() && id_attr(attrs, "ca_id").is_some() {
                "authority"
            } else {
                "certificate"
            };
        (None, None, Some(which.to_owned()))
    } else if kind == Kind::McpServerNeedsAttention {
        // Why, as a code the words switch on.
        let why = text_attr(ev.try_get("attrs")?, "reason").filter(|r| {
            matches!(
                r.as_str(),
                "secret_deleted" | "disconnected" | "credential_refused" | "skill_withheld"
            )
        });
        (None, None, why)
    } else if kind == Kind::McpRequestOpened {
        // What was asked, read from the request itself.
        let what: Option<String> = match id_attr(ev.try_get("attrs")?, "request_id") {
            Some(request) => {
                sql::query_scalar("SELECT kind FROM mcp_requests WHERE org_id = $1 AND id = $2")
                    .bind(org_id)
                    .bind(request)
                    .fetch_optional(&mut *c)
                    .await?
            }
            None => None,
        };
        (
            None,
            None,
            what.filter(|k| REQUEST_KINDS.contains(&k.as_str())),
        )
    } else if kind == Kind::McpRequestDecided {
        // What became of it, as the event says (the row may have moved on since).
        let decision = code_attr(ev.try_get("attrs")?, "decision")
            .filter(|d| REQUEST_DECISIONS.contains(&d.as_str()));
        (None, None, decision)
    } else if kind == Kind::AgentApprovalRequested {
        // The key the call would use, by name.
        let secret = match id_attr(ev.try_get("attrs")?, "secret_id") {
            Some(id) => secret_name(&mut *c, org_id, id).await?,
            None => None,
        };
        (secret, None, None)
    } else if kind == Kind::AgentApprovalDecided {
        let decision = code_attr(ev.try_get("attrs")?, "decision")
            .filter(|d| ["approved", "denied", "expired"].contains(&d.as_str()));
        (None, None, decision)
    } else if matches!(
        kind,
        Kind::SecretChangeRequested
            | Kind::SecretChangeDecided
            | Kind::SecretChangeApprovalGiven
            | Kind::SecretChangeBypassed
    ) {
        // The secret by the name it had when the change was asked for (an approved delete has removed it by now), and
        // the change or what became of it, as a code the words switch on.
        let attrs: &str = ev.try_get("attrs")?;
        let secret: Option<String> = match id_attr(attrs, "request_id") {
            Some(change) => {
                sql::query_scalar(
                    "SELECT e.name || ' / ' || x.secret_name FROM secret_changes x \
                     JOIN environments e ON e.org_id = x.org_id AND e.id = x.environment_id \
                     WHERE x.org_id = $1 AND x.id = $2",
                )
                .bind(org_id)
                .bind(change)
                .fetch_optional(&mut *c)
                .await?
            }
            None => None,
        };
        let key = match kind {
            Kind::SecretChangeRequested | Kind::SecretChangeBypassed => "change",
            _ => "decision",
        };
        (secret, None, code_attr(attrs, key))
    } else if of_access_request(kind) {
        // What was asked for, by the names of then.
        let attrs: &str = ev.try_get("attrs")?;
        let what: Option<String> = match id_attr(attrs, "request_id") {
            Some(request) => {
                sql::query_scalar(
                    "SELECT CASE WHEN r.server_name IS NOT NULL THEN r.server_name || CASE r.risk_max \
                         WHEN 'read' THEN ' (queries)' WHEN 'write' THEN ' (queries and mutations)' \
                         ELSE ' (every tool)' END \
                       WHEN count(i.*) = 0 THEN 'all of ' || e.name \
                       WHEN count(i.*) = 1 THEN e.name || ' / ' || min(i.secret_name) \
                       ELSE count(i.*) || ' secrets in ' || e.name END \
                     FROM access_requests r \
                     LEFT JOIN environments e ON e.org_id = r.org_id AND e.id = r.environment_id \
                     LEFT JOIN access_request_items i ON i.org_id = r.org_id AND i.request_id = r.id \
                     WHERE r.org_id = $1 AND r.id = $2 GROUP BY e.name, r.server_name, r.risk_max",
                )
                .bind(org_id)
                .bind(request)
                .fetch_optional(&mut *c)
                .await?
            }
            None => None,
        };
        (what, None, code_attr(attrs, "decision"))
    } else if kind == Kind::ApiKeyEnding {
        // Whose it is, as a code the words switch on.
        let attrs: &str = ev.try_get("attrs")?;
        let account = id_attr(attrs, "member_id").is_none();
        (None, None, account.then(|| "service_account".to_owned()))
    } else if kind == Kind::MemberCustomRoleChanged {
        let change = code_attr(ev.try_get("attrs")?, "change")
            .filter(|c| ROLE_CHANGES.contains(&c.as_str()));
        (None, None, change)
    } else if kind == Kind::MemberRoleChanged {
        let attrs: &str = ev.try_get("attrs")?;
        let role = if appointed(attrs) {
            Some("appointed".to_owned())
        } else {
            text_attr(attrs, "role").filter(|r| WORKSPACE_ROLES.contains(&r.as_str()))
        };
        (None, None, role)
    } else if kind == Kind::SignInRulesChanged {
        // What changed, as a code the words switch on.
        let change = code_attr(ev.try_get("attrs")?, "change")
            .filter(|c| crate::audit::RULE_CHANGES.contains(&c.as_str()));
        (None, None, change)
    } else if matches!(kind, Kind::SyncFailing | Kind::NotificationChannelFailing) {
        // Why, as a code the words switch on.
        (None, None, code_attr(ev.try_get("attrs")?, "reason"))
    } else if matches!(
        kind,
        Kind::LeaseCleanupFailed
            | Kind::RotationFailed
            | Kind::RotationOldValueKept
            | Kind::RotationDue
    ) {
        // The secret by name, and why, as a code the words switch on.
        let secret = match secret_target(&target) {
            Some(id) => secret_name(&mut *c, org_id, id).await?,
            None => None,
        };
        (secret, None, code_attr(ev.try_get("attrs")?, "reason"))
    } else if matches!(
        kind,
        Kind::AuditStreamFailing
            | Kind::SsoConnectionAdded
            | Kind::SsoConnectionChanged
            | Kind::SsoConnectionRemoved
    ) {
        // The destination or the sign-in provider, by host only.
        (None, host_attr(ev.try_get("attrs")?, "host"), None)
    } else if kind == Kind::SsoNeedsAttention {
        // Why, as a code the words switch on, and for a certificate the provider it belongs to.
        let attrs: &str = ev.try_get("attrs")?;
        let why = code_attr(attrs, "reason")
            .filter(|r| ["refused", "certificate", "expired"].contains(&r.as_str()));
        (None, host_attr(attrs, "host"), why)
    } else if matches!(kind, Kind::SecurityAlert | Kind::AgentQuarantined) {
        // The rule, as a code the words switch on.
        let rule =
            code_attr(ev.try_get("attrs")?, "rule").filter(|r| ALERT_RULES.contains(&r.as_str()));
        if rule.as_deref() == Some(SECRET_SENT) {
            // The file the secret came from and the site it went to.
            let attrs: &str = ev.try_get("attrs")?;
            (text_attr(attrs, "file"), host_attr(attrs, "host"), rule)
        } else {
            (None, None, rule)
        }
    } else {
        (None, None, None)
    };
    let (hold, stops) = if matches!(kind, Kind::WorkspaceHeld | Kind::WorkspaceReleased) {
        let attrs: &str = ev.try_get("attrs")?;
        (hold_attr(attrs), stops_attr(attrs))
    } else {
        (None, None)
    };
    let link =
        match kind {
            // A missing secret opens the server's settings, where its secret is picked; anything else opens the
            // server's page, which says what the last check found.
            Kind::McpServerNeedsAttention | Kind::McpServerReconnected => {
                match id_attr(ev.try_get("attrs")?, "server_id") {
                    Some(server)
                        if matches!(
                            reason.as_deref(),
                            Some("secret_deleted" | "credential_refused")
                        ) =>
                    {
                        format!("{}/{server}/settings", kind.link())
                    }
                    Some(server) => format!("{}/{server}", kind.link()),
                    None => kind.link().to_owned(),
                }
            }
            // The project's History, where the restore is listed (and can be undone).
            Kind::ProjectRestored => match id_attr(ev.try_get("attrs")?, "project_id") {
                Some(project) => format!("{}/{project}/history", kind.link()),
                None => kind.link().to_owned(),
            },
            Kind::ApiKeyEnding => kind.link_for(reason.as_deref()).to_owned(),
            // The approval itself, by its public id: the link is a web address.
            Kind::AgentApprovalRequested | Kind::AgentApprovalDecided => {
                let approval: Option<String> =
                    match id_attr(ev.try_get("attrs")?, "request_id") {
                        Some(id) => sql::query_scalar(
                            "SELECT public_id FROM agent_approvals WHERE org_id = $1 AND id = $2",
                        )
                        .bind(org_id)
                        .bind(id)
                        .fetch_optional(&mut *c)
                        .await?,
                        None => None,
                    };
                match approval {
                    Some(id) => format!("{}/{id}", kind.link()),
                    None => kind.link().to_owned(),
                }
            }
            // The project's Approvals page, where the change is.
            Kind::SecretChangeRequested
            | Kind::SecretChangeDecided
            | Kind::SecretChangeApprovalGiven
            | Kind::SecretChangeBypassed => {
                let project: Option<Uuid> =
                    match id_attr(ev.try_get("attrs")?, "request_id") {
                        Some(change) => sql::query_scalar(
                            "SELECT project_id FROM secret_changes WHERE org_id = $1 AND id = $2",
                        )
                        .bind(org_id)
                        .bind(change)
                        .fetch_optional(&mut *c)
                        .await?,
                        None => None,
                    };
                match project {
                    Some(project) => format!("{}/{project}/approvals", kind.link()),
                    None => kind.link().to_owned(),
                }
            }
            // The request itself, on the Approvals page.
            k if of_access_request(k) => match id_attr(ev.try_get("attrs")?, "request_id") {
                Some(request) => format!("{}/{request}", kind.link()),
                None => kind.link().to_owned(),
            },
            // The project's Syncs page, where the sync and its last run are.
            Kind::SyncFailing => match id_attr(ev.try_get("attrs")?, "project_id") {
                Some(project) => format!("{}/{project}/syncs", kind.link()),
                None => kind.link().to_owned(),
            },
            // The project's Rotation page, where the schedule and its last runs are.
            Kind::RotationFailed | Kind::RotationOldValueKept | Kind::RotationDue => {
                match rotation_project(c, org_id, ev).await? {
                    Some(project) => format!("{}/{project}/rotation", kind.link()),
                    None => kind.link().to_owned(),
                }
            }
            // The project's Dynamic secrets page, where the login and the next try are.
            Kind::LeaseCleanupFailed => {
                let project = match secret_target(&target) {
                    Some(id) => project_of_secret(c, org_id, id).await?,
                    None => None,
                };
                match project {
                    Some(project) => format!("{}/{project}/dynamic", kind.link()),
                    None => kind.link().to_owned(),
                }
            }
            // The recording itself, where what the agent did before and after is.
            Kind::SecurityAlert if of_a_computer(reason.as_deref()) => {
                match recording_attr(ev.try_get("attrs")?) {
                    Some(recording) => format!("/access/recordings/{recording}"),
                    None => payload_link(kind, reason.as_deref()),
                }
            }
            _ => payload_link(kind, reason.as_deref()),
        };
    let link = with_public_id(&mut *c, link, kind.link()).await?;
    Ok(Payload {
        kind,
        actor,
        object_name,
        count,
        secret_name: secret,
        host,
        reason,
        hold,
        stops,
        occurred_at: iso_millis(ev.try_get::<OffsetDateTime, _>("at")?),
        link,
    })
}

/// `link` with the row it names (`/secrets/<uuid>/rotation`) by its public id, the only id the console knows: the edge
/// layer swaps uuids in API answers, but not in an email. A row that has none leaves the kind's own page.
async fn with_public_id(
    c: &mut PgConnection,
    link: String,
    page: &str,
) -> Result<String, sql::Error> {
    let Some((segment, id)) = link
        .split('/')
        .find_map(|s| Uuid::try_parse(s).ok().map(|id| (s.to_owned(), id)))
    else {
        return Ok(link);
    };
    let public: Option<String> =
        sql::query_scalar("SELECT public_id FROM public_ids WHERE id = $1")
            .bind(id)
            .fetch_optional(c)
            .await?;
    Ok(public.map_or_else(|| page.to_owned(), |p| link.replacen(&segment, &p, 1)))
}

/// The console page a notification opens: the kind's own page, except an expiring authority,
/// which is replaced on the Authorities tab.
pub(crate) fn payload_link(kind: Kind, reason: Option<&str>) -> String {
    if kind == Kind::CertificateExpiring && reason == Some("authority") {
        "/app/certs/authorities".to_owned()
    } else if kind == Kind::SecurityAlert && reason == Some(crate::audit::LEAKED_KEY.as_str()) {
        "/app/scan/findings".to_owned()
    } else if kind == Kind::SecurityAlert && of_a_computer(reason) {
        "/access/computers".to_owned()
    } else {
        kind.link_for(reason).to_owned()
    }
}

pub(super) async fn actor(
    c: &mut PgConnection,
    org_id: Uuid,
    kind: &str,
    id: String,
    users: Users,
) -> Result<Option<PayloadActor>, sql::Error> {
    if kind == "service" {
        return Ok(Some(PayloadActor {
            kind: ActorType::Service,
            id,
            name: "Locksmith".to_owned(),
        }));
    }
    let Ok(uuid) = Uuid::try_parse(&id) else {
        return Ok(None);
    };
    Ok(match kind {
        "agent" => Some(PayloadActor {
            kind: ActorType::Agent,
            id,
            name: agent_name(c, org_id, uuid)
                .await?
                .unwrap_or_else(|| "An agent".to_owned()),
        }),
        "serviceaccount" => {
            let name: Option<String> = sql::query_scalar(
                "SELECT name FROM service_accounts WHERE org_id = $1 AND id = $2",
            )
            .bind(org_id)
            .bind(uuid)
            .fetch_optional(c)
            .await?;
            Some(PayloadActor {
                kind: ActorType::Service,
                id,
                name: name.unwrap_or_else(|| "A service account".to_owned()),
            })
        }
        "user" => Some(PayloadActor {
            kind: ActorType::User,
            id,
            name: user_name(c, uuid, users)
                .await?
                .unwrap_or_else(|| match users {
                    Users::ByEmail => "A member".to_owned(),
                    Users::ByDisplayName => "A user".to_owned(),
                }),
        }),
        _ => None,
    })
}

async fn object_name(
    c: &mut PgConnection,
    org_id: Uuid,
    kind: &str,
    id: &str,
) -> Result<Option<String>, sql::Error> {
    let Ok(id) = Uuid::try_parse(id) else {
        return Ok(None);
    };
    match kind {
        "agent" => agent_name(c, org_id, id).await,
        "grant" => {
            sql::query_scalar(
                "SELECT a.name FROM agent_grants g \
                 JOIN agents a ON a.org_id = g.org_id AND a.id = g.agent_id \
                 WHERE g.org_id = $1 AND g.id = $2",
            )
            .bind(org_id)
            .bind(id)
            .fetch_optional(c)
            .await
        }
        _ => Ok(None),
    }
}

async fn agent_name(
    c: &mut PgConnection,
    org_id: Uuid,
    id: Uuid,
) -> Result<Option<String>, sql::Error> {
    sql::query_scalar("SELECT name FROM agents WHERE org_id = $1 AND id = $2")
        .bind(org_id)
        .bind(id)
        .fetch_optional(c)
        .await
}
