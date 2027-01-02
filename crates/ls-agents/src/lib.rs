//! Single source of truth for wiring Locksmith into coding agents.
//!
//! - [`agents`]: what is particular to each agent, one file per agent. Start there to add one.
//! - [`repo`]: the hooks in one repository. Used by `smith init`, doctor and the `integrations/` files (a test keeps
//!   those in sync).
//! - [`servers`]: the MCP servers in the agents' files.
//! - [`find`]: which agents this computer has, and which run now.
//! - [`computer`]: the hooks and the MCP server in each agent's own settings, for every project, and the agents' own
//!   sandbox.
//! - [`leave`]: takes all of it out once the desktop app was removed.

mod agents;
#[cfg(unix)]
pub mod at_work;
pub mod computer;
pub mod find;
#[cfg(unix)]
pub mod leave;
mod repo;
mod servers;

pub use repo::{
    config_path, detect, installed, merge_hooks, switched_off, user_level_hint, wrapper,
};
pub use servers::{
    GatewayRewrite, HUB_CLIENT_ID, HUB_SERVER, has_hub_entry, hub_mcp_url, mcp_credentials,
    mcp_path, mcp_user_hint, merge_hub_mcp, merge_mcp, rewrite_gateway_mcp,
};

use repo::marker;
use serde_json::{Value, json};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Agent {
    ClaudeCode,
    Cursor,
    Codex,
    GeminiCli,
    Copilot,
    Windsurf,
    Cline,
    OpenCode,
    Kiro,
    Antigravity,
}

pub const ALL: [Agent; 10] = [
    Agent::ClaudeCode,
    Agent::Cursor,
    Agent::Codex,
    Agent::GeminiCli,
    Agent::Copilot,
    Agent::Windsurf,
    Agent::Cline,
    Agent::OpenCode,
    Agent::Kiro,
    Agent::Antigravity,
];

/// What the integration really does about a secret read (never claim more than this).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Protection {
    /// A blocking pre-tool or pre-prompt hook can stop the action.
    Prevention,
    /// A hook is installed but its payload schema is not recorded from a running agent, or the
    /// agent lets a repo switch it off: Locksmith does not claim prevention (decision P3-1).
    Unknown,
    /// No hook: MCP configuration and instructions only.
    None,
}

impl Protection {
    pub fn label(self) -> &'static str {
        match self {
            Protection::Prevention => "prevention (blocking hook)",
            Protection::Unknown => {
                "unknown, not protected by a preventing hook (hook schema not confirmed)"
            }
            Protection::None => "none (no preventing hook; MCP and instructions only)",
        }
    }
}

const MISSING: &str = "Locksmith hook unavailable: run smith doctor";

impl Agent {
    /// The agent's name as its users know it.
    pub fn name(self) -> &'static str {
        self.spec().name
    }

    /// The `<agent>` argument of `smith hook`.
    pub fn id(self) -> &'static str {
        self.spec().id
    }

    pub fn events(self) -> &'static [&'static str] {
        self.spec().hooks.events
    }

    pub fn protection(self) -> Protection {
        self.spec().hooks.protection
    }

    /// Whether the agent supports a remote MCP server with OAuth and a pre-registered client id.
    pub fn remote_mcp(self) -> bool {
        self.spec().remote_mcp
    }
}

/// The settings in `text`, empty when there are none yet.
fn parse_json(text: Option<&str>) -> Result<Value, String> {
    match text.filter(|t| !t.trim().is_empty()) {
        None => Ok(json!({})),
        Some(t) => {
            serde_json::from_str(t).map_err(|e| format!("existing config is not valid JSON: {e}"))
        }
    }
}

fn pretty(v: &Value) -> Result<String, String> {
    serde_json::to_string_pretty(v)
        .map(|t| t + "\n")
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests;
