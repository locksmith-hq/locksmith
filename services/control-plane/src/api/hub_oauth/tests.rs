use super::*;

#[test]
fn scope_reads_areas_places_and_skips_the_rest() {
    let env = Uuid::now_v7();
    let project = Uuid::now_v7();
    let r = parse_scope(&format!(
        "secrets:view projects:change environment:{env} project:{project} agent offline_access bogus:change"
    ));
    assert_eq!(r.levels.get("secrets").map(String::as_str), Some("view"));
    assert_eq!(r.levels.get("projects").map(String::as_str), Some("change"));
    assert_eq!(r.levels.len(), 2);
    assert_eq!(r.environment_ids, vec![env]);
    assert_eq!(r.project_ids, vec![project]);
}

#[test]
fn levels_stay_within_the_role() {
    let mut ask = BTreeMap::new();
    ask.insert("agent_access".to_owned(), "change".to_owned());
    assert!(parse_levels(&ask, Role::Member).is_err());
    assert!(parse_levels(&ask, Role::Admin).is_ok());
    ask.insert("audit_log".to_owned(), "change".to_owned());
    assert!(parse_levels(&ask, Role::Owner).is_err());
}

#[test]
fn none_is_left_out() {
    let mut ask = BTreeMap::new();
    ask.insert("secrets".to_owned(), "none".to_owned());
    assert!(parse_levels(&ask, Role::Owner).unwrap().is_empty());
}
