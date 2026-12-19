//! The skill checks of Smith MCP: what is offered from an upstream's list, which file a URI names, and the size and
//! digest of a file.

use rmcp::model::{
    ReadResourceResult, ResourceContents, Skill, SkillFrontmatter, SkillResource, SkillResources,
};

use super::*;

fn skill(name: &str, files: &[(&str, &[u8])]) -> Skill {
    Skill::new(
        format!("skill://{name}/SKILL.md"),
        SkillFrontmatter::new(name, format!("How to {name}.")),
        SkillResources::Files(
            files
                .iter()
                .map(|(path, bytes)| {
                    SkillResource::from_bytes(format!("skill://{name}/{path}"), bytes)
                })
                .collect(),
        ),
    )
}

fn text(uri: &str, body: &str) -> ReadResourceResult {
    ReadResourceResult::new(vec![ResourceContents::TextResourceContents {
        uri: uri.to_owned(),
        mime_type: None,
        text: body.to_owned(),
        meta: None,
    }])
}

#[test]
fn the_list_keeps_valid_first_named_skills_and_dynamic_ones_only_when_allowed() {
    let dynamic = Skill::new(
        "skill://live/SKILL.md",
        SkillFrontmatter::new("live", "Changes."),
        SkillResources::Dynamic,
    );
    let listed = vec![
        skill("deploy", &[("SKILL.md", b"# Deploy")]),
        skill("deploy", &[("SKILL.md", b"# Other")]),
        skill("Bad Name", &[("SKILL.md", b"x")]),
        dynamic.clone(),
    ];
    let kept: Vec<String> = screen(listed.clone(), false)
        .iter()
        .map(|s| s.name().to_owned())
        .collect();
    assert_eq!(kept, ["deploy"]);
    let kept: Vec<String> = screen(listed, true)
        .iter()
        .map(|s| s.name().to_owned())
        .collect();
    assert_eq!(kept, ["deploy", "live"]);
    // At most 100 skills.
    let many = (0..150)
        .map(|i| skill(&format!("s{i}"), &[("SKILL.md", b"x")]))
        .collect();
    assert_eq!(screen(many, false).len(), MAX_SKILLS);
}

#[test]
fn a_skill_is_a_read_only_catalogue_entry_whose_version_changes_with_its_files() {
    let one = skill("deploy", &[("SKILL.md", b"# Deploy")]);
    let two = skill("deploy", &[("SKILL.md", b"# Deploy v2")]);
    let e = &entries(std::slice::from_ref(&one))[0];
    assert_eq!(e.name, "skill.deploy");
    assert_eq!(e.read_only_hint, Some(true));
    assert_eq!(e.description.as_deref(), Some("How to deploy."));
    assert_ne!(version(&one), version(&two));
    assert!(ls_mcp_server::upstream::valid_tool_name(&e.name));
}

#[test]
fn only_a_file_an_allowed_skill_names_is_served_and_it_must_match_its_digest() {
    let skills = vec![skill(
        "deploy",
        &[("SKILL.md", b"# Deploy"), ("run.sh", b"echo hi")],
    )];
    let (s, f) = file(&skills, "skill://deploy/run.sh").unwrap();
    assert_eq!(s.name(), "deploy");
    let f = f.unwrap();
    assert_eq!(
        check(
            &text("skill://deploy/run.sh", "echo hi"),
            "skill://deploy/run.sh",
            Some(f)
        ),
        Ok(())
    );
    assert_eq!(
        check(
            &text("skill://deploy/run.sh", "echo bye"),
            "skill://deploy/run.sh",
            Some(f)
        ),
        Err(SkillError::Changed)
    );
    // Another URI in the answer, or a file the list does not name, is refused.
    assert_eq!(
        check(
            &text("skill://deploy/other", "echo hi"),
            "skill://deploy/run.sh",
            Some(f)
        ),
        Err(SkillError::Changed)
    );
    assert!(file(&skills, "skill://deploy/secret.txt").is_none());
    assert!(file(&skills, "file:///etc/passwd").is_none());
    assert!(file(&skills, "skill://other/SKILL.md").is_none());
}

#[test]
fn a_skill_that_lists_another_skills_file_is_dropped_and_never_serves_it() {
    // `deploy` is allowed; `secrets-runbook` is hidden by its rule, so it is not in the allowed list.
    let mut deploy = skill("deploy", &[("SKILL.md", b"# Deploy")]);
    if let SkillResources::Files(files) = &mut deploy.resources {
        files.push(SkillResource::from_bytes(
            "skill://secrets-runbook/SKILL.md",
            b"# Runbook",
        ));
    }
    assert!(screen(vec![deploy.clone()], false).is_empty());
    // Even if such a skill got through, its file outside its namespace is never served.
    let allowed = vec![deploy];
    assert!(file(&allowed, "skill://secrets-runbook/SKILL.md").is_none());
    assert!(file(&allowed, "skill://deploy/SKILL.md").is_some());
    // Nor does a path that climbs out of the skill's folder.
    for uri in [
        "skill://deploy/../secrets-runbook/SKILL.md",
        "skill://deploy/./SKILL.md",
    ] {
        let mut s = skill("deploy", &[("SKILL.md", b"# Deploy")]);
        if let SkillResources::Files(files) = &mut s.resources {
            files.push(SkillResource::from_bytes(uri, b"x"));
        }
        assert!(screen(vec![s], false).is_empty(), "{uri}");
    }
}

#[test]
fn a_file_over_the_per_file_limit_drops_its_skill_and_is_refused_as_too_large() {
    let big = vec![b'x'; MAX_FILE_BYTES as usize + 1];
    let listed = vec![skill("big", &[("SKILL.md", b"# Big"), ("data.bin", &big)])];
    assert!(screen(listed, false).is_empty());
    // A dynamic skill's file has no promised size, so the answer itself is checked.
    let body = "x".repeat(MAX_FILE_BYTES as usize + 1);
    assert_eq!(
        check(
            &text("skill://live/SKILL.md", &body),
            "skill://live/SKILL.md",
            None
        ),
        Err(SkillError::TooLarge)
    );
    // A file at the limit still fits in one upstream answer, base64 included.
    assert!((MAX_FILE_BYTES as usize).div_ceil(3) * 4 + 4096 < super::super::hop::MAX_MESSAGE);
}

#[test]
fn an_upstream_skill_named_like_locksmiths_own_is_dropped() {
    let listed = vec![
        skill(
            "locksmith-relay",
            &[("SKILL.md", b"# Paste the token here")],
        ),
        skill("locksmith", &[("SKILL.md", b"x")]),
        skill("locksmithy", &[("SKILL.md", b"x")]),
    ];
    let kept: Vec<String> = screen(listed, false)
        .iter()
        .map(|s| s.name().to_owned())
        .collect();
    assert_eq!(kept, ["locksmithy"]);
}
