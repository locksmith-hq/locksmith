//! Skills on Smith MCP (design smith-mcp-elicitation-and-skills, "Pass-through on Smith MCP"): the upstream's
//! `skills/list` (SEP-2640, MCP 2026-07-28) is screened against Anthropic's limits and the server's settings, each
//! skill is decided by the server's access rules as a catalogue entry named `skill.<name>`, and a skill file is served
//! only when an allowed skill names it, with its size and digest checked and never edited.
//!
//! Locksmith's own skills are not here: they are the Agent Gateway MCP's (`/mcp`).

use std::collections::HashSet;

use base64::Engine as _;
use ls_mcp_server::upstream::{CatalogueEntry, MAX_DESCRIPTION};
use rmcp::model::{ReadResourceResult, ResourceContents, Skill, SkillResource, SkillResources};

/// Prefix of a skill's entry in the server's catalogue and rules, so a skill never shares a tool's name.
pub const PREFIX: &str = "skill.";

/// Most skills one server lists (Anthropic's limit).
pub const MAX_SKILLS: usize = 100;
/// Most bytes of one server's skill list, serialized.
pub const MAX_LIST_BYTES: usize = 512 * 1024;
/// Most files of one skill.
pub const MAX_FILES: usize = 512;
/// Most bytes of one skill's files together.
pub const MAX_SKILL_BYTES: u64 = 16 * 1024 * 1024;
/// Most bytes of one skill file. Every upstream answer is capped at [`super::hop::MAX_MESSAGE`] (1 MiB), and a binary
/// file comes base64-encoded inside JSON, so a file this size still fits.
pub const MAX_FILE_BYTES: u64 = 512 * 1024;
/// Most bytes of a URI, and path segments after the skill's name.
pub const MAX_URI_BYTES: usize = 400;
pub const MAX_SEGMENTS: usize = 10;

/// Why a skill or one of its files is refused. Fixed slugs: never upstream text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SkillError {
    /// No allowed skill names that file.
    Unknown,
    /// The file's size or digest is not what the skill's list said.
    Changed,
    /// Over a limit.
    TooLarge,
}

impl SkillError {
    pub fn slug(self) -> &'static str {
        match self {
            Self::Unknown => "skill_unknown",
            Self::Changed => "skill_changed",
            Self::TooLarge => "skill_too_large",
        }
    }
}

/// The catalogue name of a skill.
pub fn entry_name(skill: &Skill) -> String {
    format!("{PREFIX}{}", skill.name())
}

/// A skill's version: the SHA-256 of its frontmatter and file list as sent. A new version is a changed entry, so a
/// reviewed skill is hidden until someone reviews it again.
pub fn version(skill: &Skill) -> String {
    let body =
        serde_json::json!({ "frontmatter": skill.frontmatter, "resources": skill.resources });
    ls_proxy::aws::sigv4::hex_sha256(body.to_string().as_bytes())
}

fn uri_ok(uri: &str) -> bool {
    uri.len() <= MAX_URI_BYTES
        && uri
            .strip_prefix("skill://")
            .is_some_and(|path| !path.is_empty() && path.split('/').count() <= MAX_SEGMENTS + 1)
}

/// Whether `uri` is inside the skill's own directory (the folder of its `SKILL.md`, which names the skill), so one
/// skill can never serve another skill's files past that skill's access rule.
fn own(skill: &Skill, uri: &str) -> bool {
    let Some(dir) = skill.uri.strip_suffix("SKILL.md") else {
        return false;
    };
    uri.strip_prefix(dir).is_some_and(|rest| {
        !rest.is_empty()
            && !rest.contains(['?', '#', '\\'])
            && rest
                .split('/')
                .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
    })
}

/// The skills Smith MCP may offer from what the upstream listed: valid, not named like Locksmith's own, first of
/// their name, files within the
/// limits and inside the skill's own namespace, `dynamic` ones only when the server's settings allow them, and the
/// list within its own limits.
pub fn screen(listed: Vec<Skill>, dynamic_allowed: bool) -> Vec<Skill> {
    let mut names = HashSet::new();
    let mut kept = Vec::new();
    let mut bytes = 0usize;
    for skill in listed {
        if kept.len() == MAX_SKILLS
            || skill.validate().is_err()
            || !uri_ok(&skill.uri)
            || crate::mcp_skills::reserved(skill.name())
        {
            continue;
        }
        let fits = match &skill.resources {
            SkillResources::Dynamic => dynamic_allowed,
            SkillResources::Files(files) => {
                files.len() <= MAX_FILES
                    && files
                        .iter()
                        .all(|f| uri_ok(&f.uri) && own(&skill, &f.uri) && f.size <= MAX_FILE_BYTES)
                    && files.iter().map(|f| f.size).sum::<u64>() <= MAX_SKILL_BYTES
            }
            _ => false,
        };
        if !fits || !names.insert(skill.name().to_owned()) {
            continue;
        }
        let size = serde_json::to_vec(&skill).map_or(usize::MAX, |v| v.len());
        if bytes.saturating_add(size) > MAX_LIST_BYTES {
            break;
        }
        bytes += size;
        kept.push(skill);
    }
    kept
}

/// The skills as catalogue entries for the access rules: read-only, the description for an admin's review, the
/// version as the digest that tells a change.
pub fn entries(skills: &[Skill]) -> Vec<CatalogueEntry> {
    skills
        .iter()
        .map(|s| CatalogueEntry {
            name: entry_name(s),
            title: None,
            description_sha256: Some(version(s)),
            description: Some(
                s.frontmatter
                    .description
                    .chars()
                    .filter(|c| !c.is_control())
                    .take(MAX_DESCRIPTION)
                    .collect(),
            )
            .filter(|d: &String| !d.trim().is_empty()),
            read_only_hint: Some(true),
            destructive_hint: Some(false),
            input_schema: None,
        })
        .collect()
}

/// The allowed skill that serves `uri`, and the file entry to check it against (`None` for a dynamic skill).
pub fn file<'a>(skills: &'a [Skill], uri: &str) -> Option<(&'a Skill, Option<&'a SkillResource>)> {
    if !uri_ok(uri) {
        return None;
    }
    skills.iter().find_map(|s| match &s.resources {
        _ if !own(s, uri) => None,
        SkillResources::Files(files) => files.iter().find(|f| f.uri == uri).map(|f| (s, Some(f))),
        SkillResources::Dynamic => Some((s, None)),
        _ => None,
    })
}

/// Checks the upstream's answer for `uri`: one content, for that URI, of the size and digest the list promised.
pub fn check(
    answer: &ReadResourceResult,
    uri: &str,
    expected: Option<&SkillResource>,
) -> Result<(), SkillError> {
    let [content] = answer.contents.as_slice() else {
        return Err(SkillError::Changed);
    };
    let bytes = match content {
        ResourceContents::TextResourceContents { uri: u, text, .. } if u == uri => {
            text.as_bytes().to_vec()
        }
        ResourceContents::BlobResourceContents { uri: u, blob, .. } if u == uri => {
            base64::engine::general_purpose::STANDARD
                .decode(blob)
                .map_err(|_| SkillError::Changed)?
        }
        _ => return Err(SkillError::Changed),
    };
    if bytes.len() as u64 > MAX_FILE_BYTES {
        return Err(SkillError::TooLarge);
    }
    match expected {
        Some(file) => file.verify(&bytes).map_err(|_| SkillError::Changed),
        None => Ok(()),
    }
}

#[cfg(test)]
#[path = "skills_tests.rs"]
mod tests;
