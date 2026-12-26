//! The MCP servers of a TOML file, `[mcp_servers.<name>]`.

use super::{GatewayRewrite, HUB_CLIENT_ID, HUB_SERVER, MASK, MCP_COMMAND, bridge_args};
#[cfg(unix)]
use crate::Agent;
#[cfg(unix)]
use crate::computer::{Programs, SERVER, is_ours};

pub(super) fn has(text: &str, server: &str) -> bool {
    let table = toml::from_str::<toml::Table>(text).ok();
    table
        .and_then(|t| t.get("mcp_servers")?.get(server).cloned())
        .is_some()
}

pub(super) fn add_ours(text: &str) -> Result<String, String> {
    let entry = format!("[mcp_servers.locksmith]\ncommand = \"{MCP_COMMAND}\"\n");
    add(text, "locksmith", &entry, "the MCP server")
}

pub(super) fn add_hub(text: String, url: &str) -> Result<String, String> {
    let url = toml::Value::String(url.into());
    let entry = format!(
        "[mcp_servers.{HUB_SERVER}]\nurl = {url}\noauth_resource = {url}\n\n[mcp_servers.{HUB_SERVER}.oauth]\nclient_id = \"{HUB_CLIENT_ID}\"\n"
    );
    add(&text, HUB_SERVER, &entry, "the Hub MCP server")
}

/// Adds an entry at the end, so that comments stay, unless the server is there.
fn add(text: &str, server: &str, entry: &str, what: &str) -> Result<String, String> {
    toml::from_str::<toml::Table>(text)
        .map_err(|e| format!("existing config is not valid TOML: {e}"))?;
    if has(text, server) {
        return Ok(text.to_owned());
    }
    let gap = if text.is_empty() || text.ends_with("\n\n") {
        ""
    } else if text.ends_with('\n') {
        "\n"
    } else {
        "\n\n"
    };
    let out = format!("{text}{gap}{entry}");
    toml::from_str::<toml::Table>(&out)
        .map_err(|e| format!("cannot add {what} to this config: {e}"))?;
    Ok(out)
}

fn mask_toml(item: &mut toml_edit::Item) {
    use toml_edit::{Item, Value as V};
    match item {
        Item::Value(V::String(s)) => *s = toml_edit::Formatted::new(MASK.into()),
        Item::Value(V::Array(a)) => {
            for v in a.iter_mut() {
                *v = V::from(MASK);
            }
        }
        Item::Value(V::InlineTable(t)) => {
            for (_, v) in t.iter_mut() {
                *v = V::from(MASK);
            }
        }
        Item::Table(t) => {
            for (_, v) in t.iter_mut() {
                mask_toml(v);
            }
        }
        _ => {}
    }
}

pub(super) fn rewrite_gateway(
    existing: &str,
    upstreams: &[String],
) -> Result<Option<GatewayRewrite>, String> {
    let mut rewritten = Vec::new();
    let mut doc: toml_edit::DocumentMut = existing
        .parse()
        .map_err(|e| format!("existing config is not valid TOML: {e}"))?;
    let mut masked = doc.clone();
    for name in upstreams {
        let Some(item) = doc
            .get_mut("mcp_servers")
            .and_then(|s| s.as_table_like_mut())
            .and_then(|t| t.get_mut(name))
        else {
            continue;
        };
        let is_bridge = item.as_table_like().is_some_and(|t| {
            t.len() == 2
                && t.get("command").and_then(|c| c.as_str()) == Some("smith")
                && t.get("args").and_then(|a| a.as_array()).is_some_and(|a| {
                    a.iter()
                        .map(|v| v.as_str().unwrap_or(""))
                        .eq(bridge_args(name))
                })
        });
        if is_bridge {
            continue;
        }
        let mut t = toml_edit::Table::new();
        t["command"] = toml_edit::value("smith");
        let mut args = toml_edit::Array::new();
        bridge_args(name).iter().for_each(|x| args.push(*x));
        t["args"] = toml_edit::value(args);
        *item = toml_edit::Item::Table(t);
        if let Some(m) = masked
            .get_mut("mcp_servers")
            .and_then(|s| s.as_table_like_mut())
            .and_then(|t| t.get_mut(name))
        {
            mask_toml(m);
        }
        rewritten.push(name.clone());
    }
    if rewritten.is_empty() {
        return Ok(None);
    }
    Ok(Some(GatewayRewrite {
        after: doc.to_string(),
        masked_before: masked.to_string(),
        rewritten,
    }))
}

/// Tells `scan` the server and the name of each field that can hold a credential, and whether it has a value.
pub(super) fn credentials(text: &str, mut scan: impl FnMut(&str, &str, bool)) {
    let Ok(t) = text.parse::<toml_edit::DocumentMut>() else {
        return;
    };
    let Some(servers) = t.get("mcp_servers").and_then(|s| s.as_table_like()) else {
        return;
    };
    for (name, entry) in servers.iter() {
        for group in ["env", "http_headers", "headers"] {
            if let Some(g) = entry.get(group).and_then(|g| g.as_table_like()) {
                for (k, v) in g.iter() {
                    scan(name, k, v.as_str().is_some_and(|s| !s.is_empty()));
                }
            }
        }
        // A token-valued option is a credential by name, whatever it is called.
        if entry
            .get("bearer_token")
            .and_then(|v| v.as_str())
            .is_some_and(|s| !s.is_empty())
        {
            scan(name, "bearer_token", true);
        }
    }
}

#[cfg(unix)]
pub(crate) fn edit(
    a: Agent,
    old: &str,
    programs: Option<&Programs>,
) -> Result<(String, bool), String> {
    let mut doc: toml_edit::DocumentMut = old.parse().map_err(|_| "is not valid TOML")?;
    let not_a_table = "`mcp_servers` is not a table";
    let program = match doc.get("mcp_servers") {
        None => None,
        Some(s) => s
            .as_table_like()
            .ok_or(not_a_table)?
            .get(SERVER)
            .map(|e| e.get("command").and_then(|c| c.as_str()).unwrap_or("")),
    };
    if program.is_some_and(|p| !is_ours(p)) {
        return Ok((old.to_owned(), true));
    }
    let have = program.is_some();
    if !have && programs.is_none() {
        return Ok((old.to_owned(), false));
    }
    let servers = doc
        .entry("mcp_servers")
        .or_insert_with(|| {
            let mut t = toml_edit::Table::new();
            t.set_implicit(true);
            toml_edit::Item::Table(t)
        })
        .as_table_like_mut()
        .ok_or(not_a_table)?;
    let Some(p) = programs else {
        servers.remove(SERVER);
        if servers.is_empty() {
            doc.remove("mcp_servers");
        }
        return Ok((doc.to_string(), false));
    };
    if !have {
        servers.insert(SERVER, toml_edit::table());
    }
    let entry = servers
        .get_mut(SERVER)
        .and_then(|e| e.as_table_like_mut())
        .ok_or("the locksmith server is not a table")?;
    if entry.get("command").and_then(|c| c.as_str()) != Some(&p.mcp) {
        entry.insert("command", toml_edit::value(p.mcp.as_str()));
    }
    let args = Programs::args(a);
    let same = entry
        .get("args")
        .and_then(|v| v.as_array())
        .is_some_and(|v| v.iter().map(|x| x.as_str().unwrap_or("")).eq(args));
    if !same {
        entry.insert("args", toml_edit::value(toml_edit::Array::from_iter(args)));
    }
    Ok((doc.to_string(), false))
}
