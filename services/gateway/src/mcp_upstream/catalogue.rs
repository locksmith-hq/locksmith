//! Task 3.2 of m2-mcp-gateway: the upstream's tool catalogue (design decision 7).
//!
//! The catalogue is the upstream's `tools/list` (every page, already redacted by the hop), with
//! tools whose name breaks the MCP name rule dropped and a repeated name kept once. The handler
//! caches it per upstream in a `TtlCell` of at most `MAX_CACHE_TTL`; a failed fetch is never
//! cached and an expired entry is never served, so the agent gets the hop's fixed error instead
//! of a stale list.

use std::collections::HashSet;

use ls_mcp_server::upstream::{CatalogueEntry, MAX_DESCRIPTION, valid_tool_name};
use rmcp::model::{PaginatedRequestParams, Tool};
use serde_json::{Map, Value};

use super::hop::{self, HopDeps, HopError};
use crate::auth::AgentIdentity;
use crate::config::McpUpstream;

/// Longest title passed to a policy, in characters (the control plane's limit).
const MAX_TITLE: usize = 200;

/// A description fit to store: control characters (newlines and tabs kept as spaces) dropped,
/// trimmed, capped at [`MAX_DESCRIPTION`] characters; `None` when nothing is left.
fn clean_description(text: &str) -> Option<String> {
    let kept: String = text
        .chars()
        .map(|c| match c {
            // Line breaks and tabs, the Unicode line and paragraph separators too, become spaces.
            '\n' | '\t' | '\r' | '\u{2028}' | '\u{2029}' => ' ',
            c => c,
        })
        .filter(|c| !c.is_control())
        .take(MAX_DESCRIPTION)
        .collect();
    let kept = kept.trim();
    (!kept.is_empty()).then(|| kept.to_owned())
}

/// Lowercase hex SHA-256 of `text`.
fn sha256_hex(text: &str) -> String {
    ls_proxy::aws::sigv4::hex_sha256(text.as_bytes())
}

/// Largest schema sent as it is, in bytes; a larger one goes as its digest, so any change to it counts.
const MAX_SCHEMA: usize = 16 * 1024;
/// Deepest schema sent as it is, in levels.
const MAX_SCHEMA_DEPTH: usize = 48;

/// A tool's input schema as the control plane compares it: what a call must look like, without the texts for people
/// and models. A schema that is too large or too deep, or that holds a character the store cannot keep, is sent as
/// `{"$sha256": ...}` of the same reduced form.
fn compact_schema(schema: &Map<String, Value>) -> Value {
    let kept = shape(schema);
    let text = kept.to_string();
    if text.len() <= MAX_SCHEMA
        && !text.contains("\\u0000")
        && !deeper_than(&kept, MAX_SCHEMA_DEPTH)
    {
        return kept;
    }
    serde_json::json!({ "$sha256": sha256_hex(&text) })
}

fn deeper_than(v: &Value, levels: usize) -> bool {
    let Some(rest) = levels.checked_sub(1) else {
        return true;
    };
    match v {
        Value::Array(items) => items.iter().any(|i| deeper_than(i, rest)),
        Value::Object(o) => o.values().any(|i| deeper_than(i, rest)),
        _ => false,
    }
}

/// One schema object without its texts. The keywords that hold schemas are followed; anything else (`enum`, `const`,
/// `required`) is data and kept as it is, so a parameter that is itself called `title` stays.
fn shape(schema: &Map<String, Value>) -> Value {
    let one = |v: &Value| match v {
        Value::Object(o) => shape(o),
        v => v.clone(),
    };
    let kept = schema
        .iter()
        .filter(|(key, _)| {
            !matches!(
                key.as_str(),
                "title"
                    | "description"
                    | "examples"
                    | "$comment"
                    | "deprecated"
                    | "readOnly"
                    | "writeOnly"
                    | "$schema"
                    | "$id"
            )
        })
        .map(|(key, v)| {
            let v = match (key.as_str(), v) {
                (
                    "properties" | "patternProperties" | "$defs" | "definitions"
                    | "dependentSchemas",
                    Value::Object(named),
                ) => Value::Object(named.iter().map(|(n, s)| (n.clone(), one(s))).collect()),
                (
                    "items"
                    | "additionalProperties"
                    | "additionalItems"
                    | "not"
                    | "if"
                    | "then"
                    | "else"
                    | "contains"
                    | "propertyNames"
                    | "unevaluatedItems"
                    | "unevaluatedProperties",
                    Value::Object(s),
                ) => shape(s),
                ("anyOf" | "oneOf" | "allOf" | "prefixItems" | "items", Value::Array(schemas)) => {
                    Value::Array(schemas.iter().map(one).collect())
                }
                (_, v) => v.clone(),
            };
            (key.clone(), v)
        })
        .collect();
    Value::Object(kept)
}

/// Most pages read for one catalogue; more is treated as an upstream fault (fail closed).
const MAX_PAGES: usize = 16;

/// The tools an upstream offers, with valid unique names.
#[derive(Debug, Default)]
pub struct Catalogue {
    tools: Vec<Tool>,
}

impl Catalogue {
    /// Keep the tools with a valid, first-seen name.
    pub fn from_tools(tools: Vec<Tool>) -> Self {
        let mut seen = HashSet::new();
        let tools = tools
            .into_iter()
            .filter(|t| valid_tool_name(&t.name) && seen.insert(t.name.to_string()))
            .collect();
        Self { tools }
    }

    pub fn tools(&self) -> &[Tool] {
        &self.tools
    }

    /// Whether `name` (exactly) is in the catalogue.
    pub fn contains(&self, name: &str) -> bool {
        self.tools.iter().any(|t| t.name == name)
    }

    /// What a policy may look at, for the whole catalogue.
    pub fn entries(&self) -> Vec<CatalogueEntry> {
        self.tools
            .iter()
            .map(|t| CatalogueEntry {
                name: t.name.to_string(),
                title: t
                    .title
                    .clone()
                    .or_else(|| t.annotations.as_ref().and_then(|a| a.title.clone()))
                    .map(|s| s.chars().take(MAX_TITLE).collect()),
                // The digest decides whether the tool changed; the capped text is for an admin's review.
                description_sha256: t.description.as_deref().map(sha256_hex),
                description: t.description.as_deref().and_then(clean_description),
                read_only_hint: t.annotations.as_ref().and_then(|a| a.read_only_hint),
                destructive_hint: t.annotations.as_ref().and_then(|a| a.destructive_hint),
                input_schema: Some(compact_schema(&t.input_schema)),
            })
            .collect()
    }
}

/// Read every page of the upstream's `tools/list`.
pub async fn fetch(
    deps: &HopDeps<'_>,
    upstream: &McpUpstream,
    agent: AgentIdentity,
) -> Result<Catalogue, HopError> {
    let mut tools = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let params = cursor
            .take()
            .map(|c| PaginatedRequestParams::default().with_cursor(Some(c)));
        let page = hop::list_tools(deps, upstream, agent, params).await?;
        tools.extend(page.tools);
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => return Ok(Catalogue::from_tools(tools)),
        }
    }
    Err(HopError::Upstream)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn compact(v: Value) -> Value {
        compact_schema(v.as_object().unwrap())
    }

    #[test]
    fn a_schema_is_sent_without_its_texts_and_a_parameter_named_like_one_stays() {
        assert_eq!(
            compact(serde_json::json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema", "type": "object", "title": "Args",
                "properties": {
                    "title": { "type": "string", "description": "The title", "examples": ["a"] },
                    "tags": { "type": "array", "items": { "type": "string", "description": "A tag" } },
                    "who": { "anyOf": [{ "type": "null", "title": "Nobody" }, true] },
                    "mode": { "enum": ["title", { "description": "kept: data" }], "default": "title" }
                },
                "required": ["title"], "additionalProperties": false
            })),
            serde_json::json!({
                "type": "object",
                "properties": {
                    "title": { "type": "string" },
                    "tags": { "type": "array", "items": { "type": "string" } },
                    "who": { "anyOf": [{ "type": "null" }, true] },
                    "mode": { "enum": ["title", { "description": "kept: data" }], "default": "title" }
                },
                "required": ["title"], "additionalProperties": false
            })
        );
    }

    #[test]
    fn a_schema_that_cannot_be_kept_is_sent_as_its_digest() {
        let mut deep = serde_json::json!({});
        for _ in 0..60 {
            deep = serde_json::json!({ "not": deep });
        }
        let large = serde_json::json!({ "enum": ["x".repeat(MAX_SCHEMA)] });
        for schema in [large, deep, serde_json::json!({ "const": "a\u{0}b" })] {
            let sent = compact(schema.clone());
            assert_eq!(sent.as_object().unwrap().len(), 1);
            assert_eq!(sent["$sha256"].as_str().unwrap().len(), 64);
            assert_eq!(sent, compact(schema));
        }
    }

    #[test]
    fn a_description_is_kept_as_one_capped_line_of_plain_text() {
        assert_eq!(
            clean_description("Reads an issue.\n\tReturns\u{7}its body. ").as_deref(),
            Some("Reads an issue.  Returnsits body.")
        );
        assert_eq!(clean_description(" \n\u{1b}"), None);
        assert_eq!(
            clean_description("One.\u{2028}Two.\u{2029}").as_deref(),
            Some("One. Two.")
        );
        let long = "x".repeat(MAX_DESCRIPTION + 50);
        assert_eq!(
            clean_description(&long).map(|d| d.chars().count()),
            Some(MAX_DESCRIPTION)
        );
    }
}
