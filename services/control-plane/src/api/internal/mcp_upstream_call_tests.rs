use super::*;

fn call(rule_id: Option<Uuid>) -> NewMcpUpstreamCall {
    let mut body = serde_json::json!({
        "phase": "call",
        "agent_id": Uuid::from_u128(1),
        "upstream": "docs",
        "tool": "read",
        "decision": "allow",
        "outcome": "pending",
    });
    if let Some(r) = rule_id {
        body["rule_id"] = r.to_string().into();
    }
    serde_json::from_value(body).unwrap()
}

#[test]
fn the_deciding_rule_is_recorded_when_sent() {
    let rule = Uuid::from_u128(7);
    let (event, _) = call(Some(rule)).into_event(Uuid::from_u128(2)).unwrap();
    let attrs = event.attrs.stored().to_json();
    assert_eq!(attrs["rule_id"]["id"], rule.to_string(), "{attrs}");
    let (event, _) = call(None).into_event(Uuid::from_u128(2)).unwrap();
    assert!(event.attrs.stored().to_json().get("rule_id").is_none());
}

fn input(
    phase: &str,
    outcome: &str,
    reason: Option<&str>,
    detail: serde_json::Value,
) -> NewMcpUpstreamCall {
    let mut body = serde_json::json!({
        "phase": phase,
        "agent_id": Uuid::from_u128(1),
        "upstream": "docs",
        "tool": "read",
        "decision": "allow",
        "outcome": outcome,
        "input": detail,
    });
    if let Some(r) = reason {
        body["reason"] = r.into();
    }
    serde_json::from_value(body).unwrap()
}

#[test]
fn a_relayed_question_records_counts_and_the_link_host_only() {
    let detail = serde_json::json!({"round": 2, "forms": 1, "links": 1, "fields": 3, "link_host": "auth.vendor.io"});
    let (event, once) = input("input_required", "ok", None, detail)
        .into_event(Uuid::from_u128(2))
        .unwrap();
    assert_eq!(event.kind, kind::MCP_INPUT_REQUIRED);
    assert!(once.is_none());
    let attrs = event.attrs.stored().to_json().to_string();
    for want in ["round", "forms", "links", "fields", "auth.vendor.io"] {
        assert!(attrs.contains(want), "{want}: {attrs}");
    }
    let answered =
        serde_json::json!({"round": 1, "forms": 1, "links": 0, "fields": 1, "action": "decline"});
    let (event, _) = input("input_answered", "ok", None, answered)
        .into_event(Uuid::from_u128(2))
        .unwrap();
    assert_eq!(event.kind, kind::MCP_INPUT_ANSWERED);
    assert!(
        event
            .attrs
            .stored()
            .to_json()
            .to_string()
            .contains("decline")
    );
}

#[test]
fn skill_events_take_rule_and_skill_refusals() {
    let org = Uuid::from_u128(2);
    let skill = |phase: &str, decision: &str, outcome: &str, reason: Option<&str>| {
        let mut body = serde_json::json!({
            "phase": phase, "agent_id": Uuid::from_u128(1), "upstream": "docs",
            "tool": "skill.deploy", "decision": decision, "outcome": outcome,
        });
        if let Some(r) = reason {
            body["reason"] = r.into();
        }
        serde_json::from_value::<NewMcpUpstreamCall>(body)
            .unwrap()
            .into_event(org)
    };
    let (event, _) = skill("skill_load", "allow", "ok", None).unwrap();
    assert_eq!(event.kind, kind::MCP_SKILL_LOAD);
    assert!(
        event
            .attrs
            .stored()
            .to_json()
            .to_string()
            .contains("skill.deploy")
    );
    let (event, _) = skill(
        "skill_file_read",
        "allow",
        "denied",
        Some("skill_contains_secret"),
    )
    .unwrap();
    assert_eq!(event.kind, kind::MCP_SKILL_FILE_READ);
    assert!(skill("skill_load", "hide", "denied", Some("hide")).is_ok());
    assert!(
        skill(
            "skill_file_read",
            "allow",
            "error",
            Some("upstream_timeout")
        )
        .is_ok()
    );
    assert!(skill("skill_load", "allow", "denied", Some("input_too_large")).is_err());
    assert!(skill("skill_load", "allow", "ok", Some("skill_changed")).is_err());
    assert!(skill("skill_file_read", "allow", "error", Some("skill_changed")).is_err());
}

#[test]
fn input_events_that_do_not_fit_are_refused() {
    let ok = serde_json::json!({"round": 1, "forms": 1, "links": 0, "fields": 1});
    let org = Uuid::from_u128(2);
    // A refusal needs an input reason, and an input reason fits only an input phase.
    assert!(
        input("input_required", "denied", Some("deny"), ok.clone())
            .into_event(org)
            .is_err()
    );
    assert!(
        input(
            "input_required",
            "denied",
            Some("input_asks_for_secret"),
            ok.clone()
        )
        .into_event(org)
        .is_ok()
    );
    assert!(
        input("input_required", "ok", Some("input_too_large"), ok.clone())
            .into_event(org)
            .is_err()
    );
    assert!(
        input(
            "input_answered",
            "error",
            Some("input_answer_invalid"),
            ok.clone()
        )
        .into_event(org)
        .is_err()
    );
    // An action only on answers; round from 1; a host that is a host.
    let acted =
        serde_json::json!({"round": 1, "forms": 1, "links": 0, "fields": 1, "action": "accept"});
    assert!(
        input("input_required", "ok", None, acted)
            .into_event(org)
            .is_err()
    );
    let zero = serde_json::json!({"round": 0, "forms": 1, "links": 0, "fields": 1});
    assert!(
        input("input_required", "ok", None, zero)
            .into_event(org)
            .is_err()
    );
    let path = serde_json::json!({"round": 1, "forms": 0, "links": 1, "fields": 0, "link_host": "a.io/x?y"});
    assert!(
        input("input_required", "ok", None, path)
            .into_event(org)
            .is_err()
    );
    // The input detail belongs to the input phases only, and they need it.
    let mut plain = call(None);
    plain.input = serde_json::from_value(ok).ok();
    assert!(plain.into_event(org).is_err());
    let mut bare = input("input_required", "ok", None, serde_json::json!(null));
    bare.input = None;
    assert!(bare.into_event(org).is_err());
}
