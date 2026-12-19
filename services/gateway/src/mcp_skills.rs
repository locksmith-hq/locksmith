//! Locksmith's own skills on the Agent Gateway MCP (`/mcp`): how to use a secret through the relay, how to ask for
//! access, and how to handle a held or refused call.
//!
//! These are Locksmith-made, so they live here and not on Smith MCP (`/mcp/upstream/{name}`, [`crate::mcp_upstream`]),
//! which only passes on the skills of a company's own servers. Each skill is one static `SKILL.md` built into the
//! binary (`services/gateway/skills/<name>/SKILL.md`), so it is the same on every install, self-hosted or cloud, and
//! its digest is that of the bytes in the binary. They hold no workspace data and are served to every signed-in agent
//! the same way, so a client may keep them for everyone (`CacheScope::Public`).

use std::sync::LazyLock;

use rmcp::model::{
    ReadResourceResult, ResourceContents, Skill, SkillFrontmatter, SkillResource, SkillResources,
};

/// Every built-in skill's name starts with this, and Smith MCP drops an upstream skill whose name does, so a company's
/// server can never offer a skill that passes for Locksmith's own guidance.
pub const RESERVED_PREFIX: &str = "locksmith-";

/// Whether a skill name is reserved for Locksmith's own skills.
pub fn reserved(name: &str) -> bool {
    let name = name.to_lowercase();
    name == "locksmith" || name.starts_with(RESERVED_PREFIX)
}

/// Each built-in skill: its name (the folder) and its `SKILL.md`.
const FILES: &[(&str, &str)] = &[
    (
        "locksmith-relay",
        include_str!("../skills/locksmith-relay/SKILL.md"),
    ),
    (
        "locksmith-access",
        include_str!("../skills/locksmith-access/SKILL.md"),
    ),
    (
        "locksmith-held-calls",
        include_str!("../skills/locksmith-held-calls/SKILL.md"),
    ),
];

/// The address of a built-in skill's `SKILL.md`.
pub fn uri(name: &str) -> String {
    format!("skill://{name}/SKILL.md")
}

/// A `SKILL.md`'s `name` and `description` from its frontmatter (one line each), or `None` when either is missing.
fn frontmatter(text: &str) -> Option<SkillFrontmatter> {
    let rest = text.strip_prefix("---\n")?;
    let (head, _) = rest.split_once("\n---\n")?;
    let field = |key: &str| {
        head.lines()
            .find_map(|l| l.strip_prefix(key)?.strip_prefix(':'))
            .map(|v| v.trim().to_owned())
            .filter(|v| !v.is_empty())
    };
    Some(SkillFrontmatter::new(field("name")?, field("description")?))
}

static SKILLS: LazyLock<Vec<Skill>> = LazyLock::new(|| {
    FILES
        .iter()
        .filter_map(|(name, text)| {
            let uri = uri(name);
            let file = SkillResource::from_bytes(uri.clone(), text.as_bytes());
            Some(Skill::new(
                uri,
                frontmatter(text)?,
                SkillResources::Files(vec![file]),
            ))
        })
        .collect()
});

/// Every built-in skill, in a fixed order.
pub fn all() -> &'static [Skill] {
    &SKILLS
}

/// The built-in skill whose `SKILL.md` is at `uri`.
pub fn get(uri: &str) -> Option<&'static Skill> {
    SKILLS.iter().find(|s| s.uri == uri)
}

/// The bytes of a built-in skill's file, or `None` for any other address.
pub fn read(uri: &str) -> Option<ReadResourceResult> {
    let text = FILES
        .iter()
        .find_map(|(name, text)| (self::uri(name) == uri).then_some(*text))?;
    Some(ReadResourceResult::new(vec![
        ResourceContents::text(text, uri).with_mime_type("text/markdown"),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_built_in_skill_is_valid_and_named_after_its_folder() {
        assert_eq!(all().len(), FILES.len(), "a SKILL.md lacks its frontmatter");
        for skill in all() {
            skill.validate().expect("a valid skill");
            assert_eq!(skill.uri, uri(skill.name()));
            assert!(
                reserved(skill.name()),
                "a built-in skill's name is reserved"
            );
            assert!(skill.frontmatter.description.len() <= 1024);
        }
    }

    #[test]
    fn a_read_file_matches_the_digest_it_is_listed_with() {
        for skill in all() {
            let SkillResources::Files(files) = &skill.resources else {
                panic!("files listed");
            };
            let read = read(&skill.uri).expect("readable");
            let ResourceContents::TextResourceContents { text, .. } = &read.contents[0] else {
                panic!("text");
            };
            files[0].verify(text.as_bytes()).expect("same bytes");
        }
        assert!(read("skill://other/SKILL.md").is_none());
        assert!(get("file:///etc/passwd").is_none());
    }
}
