//! The SQL behind `agent_profiles` (migration 0040): what the gateway learns about an agent.
//!
//! Two writers here, both on the gateway's internal API: the MCP `initialize` of an agent
//! ([`record_mcp_client`]) and the session heartbeat ([`record_use`]). The console's Allow page
//! (NestJS) writes the connect and registration columns. Each function takes the connection of a
//! `Database::with_org` closure, so the caller keeps its own transaction.
//!
//! Every text is client-supplied: [`clean`] strips control characters and caps it, and an
//! address is kept only when it parses as an IP address. Never a token or call content.

use std::net::IpAddr;

use uuid::Uuid;

use crate::db::sql::{self, PgConnection};

/// Longest User-Agent kept, in characters.
pub const USER_AGENT_MAX: usize = 512;
/// Most capability names kept from one `initialize`.
pub const MAX_CAPABILITIES: usize = 16;

/// `s` without control characters, with runs of whitespace collapsed, trimmed and cut to `max`
/// characters; `None` when nothing is left.
pub fn clean(s: &str, max: usize) -> Option<String> {
    let mut out = String::with_capacity(s.len().min(max));
    let mut space = false;
    for ch in s.chars() {
        if ch.is_whitespace() {
            space = !out.is_empty();
            continue;
        }
        if ch.is_control() || invisible(ch) {
            continue;
        }
        if space {
            out.push(' ');
            space = false;
        }
        out.push(ch);
    }
    let out: String = out.chars().take(max).collect();
    let out = out.trim_end().to_owned();
    (!out.is_empty()).then_some(out)
}

/// Zero-width and bidirectional-control characters, which could make a name look like another.
fn invisible(ch: char) -> bool {
    matches!(ch, '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
}

/// The address in its canonical form, or `None` when `s` is not an IP address.
pub fn ip(s: &str) -> Option<String> {
    s.trim().parse::<IpAddr>().ok().map(|a| a.to_string())
}

/// What a client said about itself on MCP `initialize`, already cleaned.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct McpClientSeen {
    pub name: Option<String>,
    pub title: Option<String>,
    pub version: Option<String>,
    pub website: Option<String>,
    pub protocol_version: Option<String>,
    pub capabilities: Vec<String>,
    pub user_agent: Option<String>,
    pub ip: Option<String>,
}

/// Record the client of an agent's MCP session. The latest `initialize` wins; a field the client
/// did not send this time is cleared, so the row always describes one client.
pub async fn record_mcp_client(
    c: &mut PgConnection,
    org_id: Uuid,
    agent_id: Uuid,
    m: &McpClientSeen,
) -> sql::Result<()> {
    sql::query(
        "INSERT INTO agent_profiles (org_id, agent_id, mcp_client_name, mcp_client_title, \
           mcp_client_version, mcp_client_website, mcp_protocol_version, mcp_capabilities, \
           mcp_user_agent, mcp_ip, mcp_initialized_at, first_seen_at, last_seen_at) \
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now(), now(), now()) \
         ON CONFLICT (org_id, agent_id) DO UPDATE SET \
           mcp_client_name = EXCLUDED.mcp_client_name, \
           mcp_client_title = EXCLUDED.mcp_client_title, \
           mcp_client_version = EXCLUDED.mcp_client_version, \
           mcp_client_website = EXCLUDED.mcp_client_website, \
           mcp_protocol_version = EXCLUDED.mcp_protocol_version, \
           mcp_capabilities = EXCLUDED.mcp_capabilities, \
           mcp_user_agent = EXCLUDED.mcp_user_agent, \
           mcp_ip = EXCLUDED.mcp_ip, \
           mcp_initialized_at = now(), \
           first_seen_at = coalesce(agent_profiles.first_seen_at, now()), \
           last_seen_at = now(), \
           updated_at = now()",
    )
    .bind(org_id)
    .bind(agent_id)
    .bind(&m.name)
    .bind(&m.title)
    .bind(&m.version)
    .bind(&m.website)
    .bind(&m.protocol_version)
    .bind(&m.capabilities)
    .bind(&m.user_agent)
    .bind(&m.ip)
    .execute(c)
    .await?;
    Ok(())
}

/// Count `calls` more for the agent and note the address and User-Agent it was last seen with
/// (a value the gateway did not see keeps the previous one).
pub async fn record_use(
    c: &mut PgConnection,
    org_id: Uuid,
    agent_id: Uuid,
    calls: i64,
    ip: Option<&str>,
    user_agent: Option<&str>,
) -> sql::Result<()> {
    // Only for an agent of this org (row-level security scopes the select): a deleted agent's
    // use is skipped, not an error.
    sql::query(
        "INSERT INTO agent_profiles (org_id, agent_id, first_seen_at, last_seen_at, calls, last_ip, \
           last_user_agent) \
         SELECT $1, a.id, now(), now(), $3, $4, $5 FROM agents a WHERE a.id = $2 \
         ON CONFLICT (org_id, agent_id) DO UPDATE SET \
           first_seen_at = coalesce(agent_profiles.first_seen_at, now()), \
           last_seen_at = now(), \
           calls = agent_profiles.calls + EXCLUDED.calls, \
           last_ip = coalesce(EXCLUDED.last_ip, agent_profiles.last_ip), \
           last_user_agent = coalesce(EXCLUDED.last_user_agent, agent_profiles.last_user_agent), \
           updated_at = now()",
    )
    .bind(org_id)
    .bind(agent_id)
    .bind(calls)
    .bind(ip)
    .bind(user_agent)
    .execute(&mut *c)
    .await?;
    // The agent's own last use (agent data model v2), written at most once a minute.
    sql::query(
        "UPDATE agents SET last_used_at = now() WHERE id = $1 \
           AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')",
    )
    .bind(agent_id)
    .execute(c)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_strips_controls_and_caps() {
        assert_eq!(
            clean("  claude-code\u{0}\n 2.1 ", 64).as_deref(),
            Some("claude-code 2.1")
        );
        assert_eq!(clean("\u{7}\t ", 64), None);
        assert_eq!(clean("abcdef", 3).as_deref(), Some("abc"));
        assert_eq!(clean("ab  cd", 3).as_deref(), Some("ab"));
        assert_eq!(clean("\u{202e}x\u{200b}y", 8).as_deref(), Some("xy"));
    }

    #[test]
    fn ip_keeps_only_addresses() {
        assert_eq!(ip("203.0.113.7").as_deref(), Some("203.0.113.7"));
        assert_eq!(ip(" 2001:DB8::1 ").as_deref(), Some("2001:db8::1"));
        assert_eq!(ip("203.0.113.7:443"), None);
        assert_eq!(ip("example.com"), None);
    }
}
