use super::*;
use crate::notify::PayloadActor;

#[derive(Deserialize)]
struct Input {
    #[serde(flatten)]
    content: Content,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    failed: bool,
    #[serde(default)]
    steps: bool,
}

#[derive(Deserialize)]
struct Sample {
    input: Input,
    html: String,
}

#[test]
fn the_template_fills_to_what_react_email_renders() {
    let samples: Vec<Sample> = serde_json::from_str(include_str!("../email_samples.json")).unwrap();
    assert!(samples.len() >= 4);
    for s in samples {
        let button = s.input.action.as_deref().unwrap_or(OPEN);
        let ours = html_with(
            &s.input.content,
            button,
            s.input.code.as_deref(),
            Extra {
                failed: s.input.failed,
                steps: s.input.steps,
            },
        );
        assert!(
            ours == s.html,
            "the filled template differs from react-email's render of {:?}",
            s.input.content.title
        );
    }
}

#[test]
fn the_logo_travels_with_the_email() {
    let ids: Vec<&str> = inline_images()
        .iter()
        .map(|i| i.content_id.as_str())
        .collect();
    assert_eq!(ids, ["locksmith-logo"]);
    for image in inline_images() {
        assert_eq!(image.content_type, "image/png");
        assert!(image.content.starts_with("iVBOR"));
    }
}

#[test]
fn the_icon_beside_the_product_travels_with_the_email() {
    let mail = render(&paused(), "Acme", None, None);
    let ids: Vec<&str> = mail.inline.iter().map(|i| i.content_id.as_str()).collect();
    assert_eq!(ids, ["locksmith-logo", "locksmith-relay-urgent"]);
    assert!(mail.inline[1].content.starts_with("iVBOR"));
    assert!(mail.html.contains("cid:locksmith-relay-urgent"));
    assert!(!mail.html.contains("@@LS_"));
}

#[test]
fn a_failure_shows_a_red_sign_and_what_locksmith_did_names_nobody() {
    let failing = Payload {
        kind: Kind::SyncFailing,
        actor: Some(PayloadActor {
            kind: ActorType::Service,
            id: "s1".into(),
            name: "Locksmith".into(),
        }),
        object_name: Some("Vercel".into()),
        ..paused()
    };
    let mail = message(&failing, "Acme", None, None);
    assert_eq!(mail.content.tone, Tone::Urgent);
    assert!(mail.content.rows.iter().all(|(label, _)| label != "By"));
    // Red, but not a call to act at once: the subject stays as it is.
    assert_eq!(mail.subject, "A sync to Vercel is failing");
    let mail = mail.rendered();
    let ids: Vec<&str> = mail.inline.iter().map(|i| i.content_id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "locksmith-logo",
            "locksmith-key-urgent",
            "locksmith-alert-urgent"
        ]
    );
    assert_eq!(mail.html.matches("cid:locksmith-alert-urgent").count(), 1);

    let paused = message(&paused(), "Acme", None, None);
    assert!(
        paused
            .content
            .rows
            .contains(&("By".into(), "dana@acme.test".into()))
    );
    assert!(!paused.rendered().html.contains("locksmith-alert"));

    // A service account is a service here too, but not Locksmith: it is named.
    let by_ci = Payload {
        actor: Some(PayloadActor {
            kind: ActorType::Service,
            id: "0b8e4c5a-7f1d-4a7e-9d8b-3f6f0f1c2d3e".into(),
            name: "deploy-ci".into(),
        }),
        ..failing
    };
    let rows = message(&by_ci, "Acme", None, None).content.rows;
    assert!(
        rows.contains(&("By".into(), "deploy-ci".into())),
        "{rows:?}"
    );
}

#[test]
fn a_product_with_no_icon_names_no_picture() {
    assert_eq!(icon_for("Something new"), None);
    let mail = Message::account("Something new", "Title", "Body", "Footer").content;
    assert_eq!(inline_images_for(&mail).len(), 1);
    assert_eq!(
        html(&mail).matches("cid:").count(),
        2,
        "only the logo and its preload"
    );
    // Nor does an icon this build does not have.
    let odd = Content {
        icon: Some("nope".to_owned()),
        ..mail
    };
    assert_eq!(inline_images_for(&odd).len(), 1);
    assert_eq!(html(&odd).matches("cid:").count(), 2);
}

fn paused() -> Payload {
    Payload {
        kind: Kind::AgentsPaused,
        actor: Some(PayloadActor {
            kind: ActorType::User,
            id: "u1".into(),
            name: "dana@acme.test".into(),
        }),
        object_name: None,
        count: None,
        secret_name: None,
        host: None,
        reason: None,
        hold: None,
        stops: None,
        occurred_at: "2026-12-03T10:00:00.000Z".into(),
        link: "/access/agents".into(),
    }
}

#[test]
fn a_sign_in_alert_counts_the_codes_and_speaks_to_the_person() {
    let alert = Payload {
        kind: Kind::SecurityAlert,
        actor: None,
        object_name: Some("dana@acme.test".into()),
        count: Some(3),
        secret_name: None,
        host: None,
        reason: Some("sign_in_failures".into()),
        occurred_at: "2026-12-03T10:00:00.000Z".into(),
        link: "/app/scan/detections".into(),
        hold: None,
        stops: None,
    };
    let mail = render(&alert, "Dana", None, None);
    assert_eq!(
        mail.subject,
        "Action needed: Repeated failed sign-ins for dana@acme.test"
    );
    assert!(mail.html.contains("Codes used up"), "{}", mail.html);
    assert!(mail.text.contains(SIGN_IN_FOOTER));
    assert!(!mail.text.contains("you own this workspace"));

    let burst = Payload {
        reason: Some("denied_burst".into()),
        object_name: Some("deploy-bot".into()),
        count: Some(12),
        ..alert
    };
    let mail = render(&burst, "Acme", None, None);
    assert!(mail.html.contains("Requests refused"), "{}", mail.html);
    assert!(mail.text.contains("you own this workspace"));
}

#[test]
fn writes_the_subject_the_text_and_the_link() {
    let mail = render(
        &paused(),
        "Acme",
        None,
        Some("https://console.example.test/"),
    );
    assert_eq!(mail.subject, "Action needed: All agents are paused");
    assert_eq!(
        mail.text,
        "Acme · Agent Gateway\n\nAll agents are paused\n\ndana@acme.test paused every agent in this workspace. Locksmith refuses all of their requests until someone resumes them.\n\nWorkspace: Acme\nBy: dana@acme.test\nWhen: Thu, 03 Dec 2026 10:00:00 GMT\n\nOpen in Locksmith: https://console.example.test/#/access/agents\n\n--\nYou get this email because you own this workspace in Locksmith. An owner can turn email alerts off in Notifications, in the console.\n"
    );
    assert!(mail.html.contains("Open in Locksmith"));
    assert!(
        mail.html
            .contains("href=\"https://console.example.test/#/access/agents\"")
    );
    assert!(mail.html.contains(">By<") && mail.html.contains("dana@acme.test"));
    assert!(!mail.html.contains("@@LS_"));
}

#[test]
fn times_are_shown_in_the_readers_saved_zone_and_gmt_without_one() {
    let jerusalem = render(&paused(), "Acme", Some("Asia/Jerusalem"), None);
    assert!(
        jerusalem.text.contains("Thu, 03 Dec 2026 12:00:00 IST"),
        "{}",
        jerusalem.text
    );
    assert!(jerusalem.html.contains("12:00:00 IST"));
    let ny = render(&paused(), "Acme", Some("America/New_York"), None);
    assert!(
        ny.text.contains("Thu, 03 Dec 2026 05:00:00 EST"),
        "{}",
        ny.text
    );
    for none in [None, Some("Mars/Olympus"), Some("")] {
        let mail = render(&paused(), "Acme", none, None);
        assert!(mail.text.contains("Thu, 03 Dec 2026 10:00:00 GMT"));
    }
}

#[test]
fn without_a_console_address_there_is_no_button() {
    let mail = render(&paused(), "Acme", None, None);
    assert!(!mail.html.contains("Open in Locksmith"));
    assert!(!mail.text.contains("Open in Locksmith"));
}

#[test]
fn names_cannot_inject_markup_or_a_second_subject_line() {
    let mut p = paused();
    p.kind = Kind::SessionRevoked;
    p.object_name = Some("<img src=x>\r\nBcc: evil@example.test".into());
    let mail = render(&p, "A & B", None, None);
    assert!(!mail.subject.contains('\n') && !mail.subject.contains('\r'));
    assert!(mail.html.contains("&lt;img src=x&gt;"));
    assert!(!mail.html.contains("<img src=x>"));
    assert!(mail.html.contains("A &amp; B"));
    p.object_name = Some("n".repeat(500));
    assert_eq!(render(&p, "Acme", None, None).subject.chars().count(), 200);
}

#[test]
fn a_time_that_does_not_parse_is_shown_as_stored() {
    assert_eq!(
        when("2026-12-06T23:59:59.999Z", None),
        "Sun, 06 Dec 2026 23:59:59 GMT"
    );
    assert_eq!(
        when("2026-12-03T12:00:00+02:00", None),
        "Thu, 03 Dec 2026 10:00:00 GMT"
    );
    assert_eq!(when("soon", None), "soon");
}
