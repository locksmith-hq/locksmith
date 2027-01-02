use super::*;

#[test]
fn an_expiring_authority_opens_the_authorities_tab() {
    assert_eq!(
        payload_link(Kind::CertificateExpiring, Some("authority")),
        "/app/certs/authorities"
    );
    assert_eq!(
        payload_link(Kind::CertificateExpiring, Some("certificate")),
        "/app/certs/certificates"
    );
    assert_eq!(
        payload_link(Kind::SecurityAlert, Some("authority")),
        Kind::SecurityAlert.link()
    );
    assert_eq!(
        payload_link(Kind::SecurityAlert, Some("leaked_key")),
        "/app/scan/findings"
    );
    assert_eq!(
        payload_link(Kind::SecurityAlert, Some("recorder_quiet")),
        "/access/computers"
    );
}

#[test]
fn only_the_id_of_a_recording_goes_into_a_link() {
    let attrs = |id: &str| serde_json::json!({ "recording_id": { "text": id } }).to_string();
    assert_eq!(
        recording_attr(&attrs("rcd_12ab")).as_deref(),
        Some("rcd_12ab")
    );
    for bad in ["rcd_", "rcd_a/../b", "rcd_a?x", "usr_12ab", ""] {
        assert_eq!(recording_attr(&attrs(bad)), None, "{bad}");
    }
    assert_eq!(recording_attr("{}"), None);
}

#[test]
fn reads_ledger_references_and_nothing_else() {
    let id = "0198c0de-0000-7000-8000-000000000001";
    assert_eq!(
        parse_ref(Some(&format!("User:{}", id.to_uppercase()))),
        Some(("user".to_owned(), id.to_owned()))
    );
    assert_eq!(
        parse_ref(Some("service:control_plane")),
        Some(("service".to_owned(), "control_plane".to_owned()))
    );
    for bad in ["", "user", "user:", "robot:1", "user:a b", "user:a:b"] {
        assert_eq!(parse_ref(Some(bad)), None, "{bad}");
    }
    assert_eq!(parse_ref(Some(&format!("user:{}", "a".repeat(65)))), None);
    assert_eq!(parse_ref(None), None);
}

#[test]
fn reads_one_integer_from_the_attributes() {
    let attrs = r#"{"sessions_revoked":{"int":3},"note":{"text":"x"},"neg":{"int":-1}}"#;
    assert_eq!(int_attr(attrs, "sessions_revoked"), Some(3));
    assert_eq!(int_attr(attrs, "note"), None);
    assert_eq!(int_attr(attrs, "neg"), None);
    assert_eq!(int_attr(attrs, "missing"), None);
    assert_eq!(int_attr("not json", "sessions_revoked"), None);
}

#[test]
fn reads_one_id_from_the_attributes() {
    let attrs = r#"{"member_id":{"id":"0197c1f0-0000-7000-8000-0000000000b2"},"other":{"int":1}}"#;
    assert_eq!(
        id_attr(attrs, "member_id"),
        Uuid::try_parse("0197c1f0-0000-7000-8000-0000000000b2").ok()
    );
    assert_eq!(id_attr(attrs, "other"), None);
    assert_eq!(id_attr(r#"{"member_id":{"id":"x"}}"#, "member_id"), None);
}
