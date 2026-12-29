//! The MCP servers in the agents' files.

mod toml;

use crate::{Agent, parse_json, pretty};
use serde_json::{Map, Value, json};
use std::path::{Path, PathBuf};

#[cfg(unix)]
pub(crate) use toml::edit as edit_toml;

/// How a file lists its MCP servers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Servers {
    /// `mcpServers.<name> = {command, args}`
    Plain,
    /// The same with `type: "stdio"`.
    #[cfg_attr(not(unix), allow(dead_code, reason = "only in a user's own settings"))]
    Typed,
    /// The same with `type: "local"` and the list of tools to offer.
    #[cfg_attr(not(unix), allow(dead_code, reason = "only in a user's own settings"))]
    Copilot,
    /// `servers.<name>`, with `type: "stdio"`.
    VsCode,
    /// `mcp.servers.<name> = {type: "local", command: [program, ...args]}`
    OpenCode,
    /// `[mcp_servers.<name>]`, see [`toml`].
    Toml,
}

impl Servers {
    /// The keys that lead to the servers in a JSON file: the last one, and the one it is under.
    pub fn keys(self) -> (Option<&'static str>, &'static str) {
        match self {
            Servers::OpenCode => (Some("mcp"), "servers"),
            Servers::VsCode => (None, "servers"),
            Servers::Toml => (None, "mcp_servers"),
            Servers::Plain | Servers::Typed | Servers::Copilot => (None, "mcpServers"),
        }
    }

    /// The JSON entry that runs a program.
    pub fn entry(self, program: &str, args: &[&str]) -> Value {
        match self {
            Servers::OpenCode => {
                let command: Vec<&str> = [program].iter().chain(args).copied().collect();
                json!({"type": "local", "command": command})
            }
            Servers::Copilot => {
                json!({"type": "local", "command": program, "args": args, "tools": ["*"]})
            }
            Servers::Typed | Servers::VsCode => {
                json!({"type": "stdio", "command": program, "args": args})
            }
            Servers::Plain | Servers::Toml => json!({"command": program, "args": args}),
        }
    }

    /// Whether an entry runs this program and says nothing else.
    fn is_entry(self, entry: &Value, program: &str, args: &[&str]) -> bool {
        let want = self.entry(program, args);
        entry.as_object().is_some_and(|o| {
            o.keys().all(|k| k == "type" || want.get(k).is_some())
                && want
                    .as_object()
                    .is_some_and(|w| w.iter().all(|(k, v)| k == "type" || o.get(k) == Some(v)))
        })
    }

    fn of(self, v: &Value) -> Option<&Map<String, Value>> {
        let (under, key) = self.keys();
        let holder = under.map_or(Some(v), |u| v.get(u))?;
        holder.get(key)?.as_object()
    }

    fn of_mut(self, v: &mut Value) -> Option<&mut Map<String, Value>> {
        let (under, key) = self.keys();
        let holder = match under {
            Some(u) => v.get_mut(u)?,
            None => v,
        };
        holder.get_mut(key)?.as_object_mut()
    }
}

const MCP_COMMAND: &str = "locksmith-mcp";

/// Repo-level file the agent reads MCP servers from. `None` when the agent only reads a user-level
/// file: `smith init` never edits the home directory, so it prints `mcp_user_hint` instead.
pub fn mcp_path(a: Agent, repo: &Path) -> Option<PathBuf> {
    crate::repo::first_of(repo, a.spec().repo.mcp)
}

/// The user-level MCP file to edit by hand when `mcp_path` is `None`.
pub fn mcp_user_hint(a: Agent) -> Option<&'static str> {
    a.spec().repo.mcp_by_hand
}

/// Idempotent merge of the `locksmith` MCP server (runs the installed `locksmith-mcp`). Keeps
/// other servers and settings; an existing `locksmith` entry is left as the user wrote it.
pub fn merge_mcp(a: Agent, existing: Option<&str>) -> Result<String, String> {
    let shape = a.spec().repo.servers;
    if shape == Servers::Toml {
        return toml::add_ours(existing.unwrap_or(""));
    }
    let mut root = parse_json(existing)?;
    let mut holder = root
        .as_object_mut()
        .ok_or("existing config is not a JSON object")?;
    let (under, key) = shape.keys();
    if let Some(under) = under {
        holder = object_in(holder, under, under)?;
    }
    let path = under.map_or(key.to_owned(), |u| format!("{u}.{key}"));
    let servers = object_in(holder, key, &path)?;
    if servers.contains_key(SERVER) {
        return Ok(existing.map_or_else(String::new, str::to_string));
    }
    servers.insert(SERVER.into(), shape.entry(MCP_COMMAND, &[]));
    pretty(&root)
}

fn object_in<'a>(
    o: &'a mut Map<String, Value>,
    key: &str,
    path: &str,
) -> Result<&'a mut Map<String, Value>, String> {
    o.entry(key)
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or_else(|| format!("`{path}` is not an object"))
}

/// What `smith init --mcp-gateway` changed in one MCP file.
pub struct GatewayRewrite {
    /// The new file text.
    pub after: String,
    /// The old text with every value in a rewritten entry replaced by `***`, for the preview only
    /// (the entry may hold a token; it is not saved anywhere).
    pub masked_before: String,
    /// The upstream names whose entry was replaced.
    pub rewritten: Vec<String>,
}

/// The stdio entry that runs `smith mcp bridge <name>`.
fn bridge_args(name: &str) -> [&str; 3] {
    ["mcp", "bridge", name]
}

const MASK: &str = "***";

fn mask_json(v: &mut Value) {
    match v {
        Value::String(s) => *s = MASK.into(),
        Value::Array(a) => a.iter_mut().for_each(mask_json),
        Value::Object(o) => o.values_mut().for_each(mask_json),
        _ => {}
    }
}

/// Replace every MCP entry named like an upstream the gateway serves to this agent with the
/// stdio bridge (`smith mcp bridge <name>`), dropping its `url`, `headers`, `env` and anything
/// else. Other entries are untouched; an entry that already is the bridge is left alone, so the
/// rewrite is idempotent. `None` when nothing changed.
pub fn rewrite_gateway_mcp(
    a: Agent,
    existing: &str,
    upstreams: &[String],
) -> Result<Option<GatewayRewrite>, String> {
    let shape = a.spec().repo.servers;
    if shape == Servers::Toml {
        return toml::rewrite_gateway(existing, upstreams);
    }
    let mut rewritten = Vec::new();
    let mut root: Value = serde_json::from_str(existing)
        .map_err(|e| format!("existing config is not valid JSON: {e}"))?;
    let mut masked = root.clone();
    let Some(servers) = shape.of_mut(&mut root) else {
        return Ok(None);
    };
    for name in upstreams {
        let Some(entry) = servers.get(name) else {
            continue;
        };
        if shape.is_entry(entry, "smith", &bridge_args(name)) {
            continue;
        }
        let new = shape.entry("smith", &bridge_args(name));
        servers.insert(name.clone(), new);
        if let Some(m) = shape
            .of_mut(&mut masked)
            .and_then(|s| s.get_mut(name.as_str()))
        {
            mask_json(m);
        }
        rewritten.push(name.clone());
    }
    if rewritten.is_empty() {
        return Ok(None);
    }
    Ok(Some(GatewayRewrite {
        after: pretty(&root)?,
        masked_before: pretty(&masked)?,
        rewritten,
    }))
}

/// Names of servers, in an MCP file's text, that carry a credential-like header or env value
/// (`Authorization`, `*-key`, `*-token`, `*_KEY`, `*_TOKEN`, ...) with a non-empty value.
/// Names only, never a value. Invalid text yields no findings.
pub fn mcp_credentials(a: Agent, text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut scan = |server: &str, field: &str, v: bool| {
        if v && credential_like(field) {
            out.push((server.to_owned(), field.to_owned()));
        }
    };
    let shape = a.spec().repo.servers;
    if shape == Servers::Toml {
        toml::credentials(text, scan);
        return out;
    }
    let Ok(v) = serde_json::from_str::<Value>(text) else {
        return out;
    };
    let Some(servers) = shape.of(&v) else {
        return out;
    };
    // OpenCode names the environment `environment` and keeps a pre-registered OAuth client's
    // secret under `oauth.client_secret` (task 1.1 notes).
    let groups: &[&str] = if shape == Servers::OpenCode {
        &["headers", "env", "environment"]
    } else {
        &["headers", "env"]
    };
    for (name, entry) in servers {
        for group in groups {
            if let Some(g) = entry.get(group).and_then(Value::as_object) {
                for (k, v) in g {
                    scan(name, k, v.as_str().is_some_and(|s| !s.is_empty()));
                }
            }
        }
        if shape == Servers::OpenCode {
            let secret = entry
                .pointer("/oauth/client_secret")
                .and_then(Value::as_str);
            scan(name, "client_secret", secret.is_some_and(|s| !s.is_empty()));
        }
    }
    out
}

fn credential_like(field: &str) -> bool {
    let f = field.to_ascii_lowercase().replace('_', "-");
    f == "authorization"
        || f == "proxy-authorization"
        || f == "cookie"
        || ["key", "token", "secret", "password", "apikey"]
            .iter()
            .any(|s| f == *s || f.ends_with(&format!("-{s}")))
}

/// The name of our own server in every agent's settings.
pub(crate) const SERVER: &str = "locksmith";
/// Server name of the remote Hub MCP entry (the stdio entry is `locksmith`).
pub const HUB_SERVER: &str = "locksmith-hub";
/// The Hub's documented pre-registered public OAuth client (PKCE, no secret).
pub const HUB_CLIENT_ID: &str = "locksmith-mcp";

/// `<hub>/mcp` for a Hub base URL: https, or http only on a loopback host (local stack).
pub fn hub_mcp_url(hub: &str) -> Result<String, String> {
    let base = hub.trim().trim_end_matches('/');
    let rest = base
        .strip_prefix("https://")
        .or_else(|| {
            base.strip_prefix("http://").filter(|r| {
                let host = match r.strip_prefix('[') {
                    Some(v6) => r.get(..v6.find(']').map_or(0, |i| i + 2)).unwrap_or(""),
                    None => r.split(['/', ':']).next().unwrap_or(""),
                };
                matches!(host, "localhost" | "127.0.0.1" | "[::1]")
            })
        })
        .ok_or("--hub must be an https:// URL (http:// only for localhost)")?;
    let authority = rest.split('/').next().unwrap_or("");
    if rest.is_empty()
        || authority.contains('@')
        || rest.contains(['?', '#'])
        || rest.chars().any(char::is_whitespace)
    {
        return Err("--hub must be a plain base URL like https://hub.example".into());
    }
    Ok(format!("{base}/mcp"))
}

/// Whether the config text already has a `locksmith-hub` server.
pub fn has_hub_entry(a: Agent, text: &str) -> bool {
    if a.spec().repo.servers == Servers::Toml {
        return toml::has(text, HUB_SERVER);
    }
    serde_json::from_str::<Value>(text)
        .ok()
        .is_some_and(|v| v["mcpServers"].get(HUB_SERVER).is_some())
}

/// Idempotent merge of the remote Hub MCP entry: the URL and the public client id only, never a
/// token or secret. Agents without remote-MCP support get the text back unchanged. An existing
/// `locksmith-hub` entry is left as the user wrote it.
pub fn merge_hub_mcp(a: Agent, existing: Option<&str>, mcp_url: &str) -> Result<String, String> {
    let keep = existing.unwrap_or("").to_string();
    if !a.remote_mcp() {
        return Ok(keep);
    }
    if a.spec().repo.servers == Servers::Toml {
        return toml::add_hub(keep, mcp_url);
    }
    let mut root = parse_json(existing)?;
    let servers = root
        .as_object_mut()
        .ok_or("existing config is not a JSON object")?
        .entry("mcpServers")
        .or_insert_with(|| json!({}))
        .as_object_mut()
        .ok_or("`mcpServers` is not an object")?;
    if servers.contains_key(HUB_SERVER) {
        return Ok(keep);
    }
    servers.insert(
        HUB_SERVER.into(),
        json!({"type": "http", "url": mcp_url, "oauth": {"clientId": HUB_CLIENT_ID}}),
    );
    pretty(&root)
}
