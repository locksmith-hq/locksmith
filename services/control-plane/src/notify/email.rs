//! The email of one notification.
//!
//! The design is the react-email template in `packages/emails` (`src/notification.ts`). Its
//! build renders that template once per tone with placeholders (`npm run templates -w
//! @locksmith/emails` writes `email_template.json`), and this module fills the placeholders in,
//! so the API sends the same HTML without running Node. `email_samples.json` holds emails that
//! react-email itself rendered: the tests here check that filling the template gives exactly
//! those, and a test in `packages/emails` fails when either file is out of date.
//!
//! Every value is HTML-escaped the way React escapes text, and the template is filled in one
//! pass, so a value that looks like a placeholder stays text.

use std::sync::OnceLock;

use serde::Deserialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::mailer::{InlineImage, OutboundMail};
use super::{ActorType, Described, Kind, Level, Payload, describe};

const TEMPLATE: &str = include_str!("email_template.json");
const FOOTER: &str = "You get this email because you own this workspace in Locksmith. An owner can turn email alerts off in Notifications, in the console.";
/// A sign-in alert goes to the person whose codes were guessed, owner or not.
const SIGN_IN_FOOTER: &str = "You get this email because it is about your own Locksmith account. If you were not signing in, nothing is needed from Locksmith: keep your email account safe.";
/// The longest subject, in characters.
const SUBJECT_MAX: usize = 200;

#[derive(Deserialize)]
struct Template {
    preview: Preview,
    tones: Tones,
    inline: Vec<InlineImage>,
}

/// react-email cuts the preview line at `max` characters and pads a shorter one up to it with
/// invisible characters, so a mail client shows nothing of the body after it.
#[derive(Deserialize)]
struct Preview {
    max: usize,
    pad_open: String,
    pad_unit: String,
    pad_close: String,
}

#[derive(Deserialize)]
struct Tones {
    brand: Parts,
    warning: Parts,
    urgent: Parts,
}

#[derive(Deserialize)]
struct Parts {
    head: String,
    row: String,
    middle: String,
    action: String,
    tail: String,
    icons: Icons,
}

/// Per icon, what fills the icon slots in one tone, and the picture they name.
#[derive(Deserialize)]
struct Icons {
    shield: IconParts,
}

#[derive(Deserialize)]
struct IconParts {
    preload: String,
    html: String,
    image: InlineImage,
}

/// A small picture before the product, above the title.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Icon {
    /// Beside "Security".
    Shield,
}

fn template() -> &'static Template {
    static T: OnceLock<Template> = OnceLock::new();
    // The file is generated and compiled in; `the_template_fills_to_what_react_email_renders`
    // parses it, so a file that does not parse fails the tests, never a request.
    #[allow(clippy::expect_used)]
    T.get_or_init(|| serde_json::from_str(TEMPLATE).expect("email_template.json is generated"))
}

/// The logo, sent inline with every email (the HTML names it as `cid:`).
pub fn inline_images() -> &'static [InlineImage] {
    &template().inline
}

/// The pictures one email names: the logo, and its icon in its tone when it has one.
pub fn inline_images_for(c: &Content) -> &'static [InlineImage] {
    static WITH_SHIELD: OnceLock<[Vec<InlineImage>; 3]> = OnceLock::new();
    let Some(Icon::Shield) = c.icon else {
        return inline_images();
    };
    let with = WITH_SHIELD.get_or_init(|| {
        let t = template();
        [&t.tones.brand, &t.tones.warning, &t.tones.urgent].map(|parts| {
            let mut v = t.inline.clone();
            v.push(parts.icons.shield.image.clone());
            v
        })
    });
    match c.tone {
        Tone::Brand => &with[0],
        Tone::Warning => &with[1],
        Tone::Urgent => &with[2],
    }
}

/// How loud the line above the title is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tone {
    Brand,
    Warning,
    Urgent,
}

impl From<Level> for Tone {
    fn from(level: Level) -> Self {
        match level {
            Level::Urgent => Self::Urgent,
            Level::Action => Self::Warning,
            Level::Info => Self::Brand,
        }
    }
}

/// What the template shows. The same fields as `NotificationEmailProps` in `packages/emails`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Content {
    pub workspace: String,
    pub product: String,
    #[serde(default)]
    pub icon: Option<Icon>,
    pub tone: Tone,
    pub title: String,
    pub body: String,
    pub rows: Vec<(String, String)>,
    pub href: Option<String>,
    pub footer: String,
}

/// Text as React writes it into HTML.
fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

/// `part` with each `@@LS_NAME@@` placeholder replaced by its value, in one pass: a value is
/// never scanned again. A placeholder with no value is a bug in the generated file and is left
/// as it is, which the sample test catches.
fn fill(out: &mut String, part: &str, values: &[(&str, &str)]) {
    let mut rest = part;
    while let Some(at) = rest.find("@@LS_") {
        out.push_str(&rest[..at]);
        let token = &rest[at..];
        match values.iter().find(|(name, _)| token.starts_with(name)) {
            Some((name, value)) => {
                out.push_str(value);
                rest = &token[name.len()..];
            }
            None => {
                out.push_str("@@LS_");
                rest = &token[5..];
            }
        }
    }
    out.push_str(rest);
}

/// The preview line and its padding, as react-email's `Preview` writes them. JavaScript counts
/// UTF-16 units, so this does too.
fn preview(body: &str, p: &Preview) -> (String, String) {
    let mut units = 0;
    let mut end = body.len();
    for (at, ch) in body.char_indices() {
        if units + ch.len_utf16() > p.max {
            end = at;
            break;
        }
        units += ch.len_utf16();
    }
    let pad = if units < p.max {
        format!(
            "{}{}{}",
            p.pad_open,
            p.pad_unit.repeat(p.max - units),
            p.pad_close
        )
    } else {
        String::new()
    };
    (escape(&body[..end]), pad)
}

/// The HTML of one email.
pub fn html(c: &Content) -> String {
    let t = template();
    let parts = match c.tone {
        Tone::Brand => &t.tones.brand,
        Tone::Warning => &t.tones.warning,
        Tone::Urgent => &t.tones.urgent,
    };
    let (line, pad) = preview(&c.body, &t.preview);
    let (icon_preload, icon) = match c.icon {
        Some(Icon::Shield) => (
            parts.icons.shield.preload.as_str(),
            parts.icons.shield.html.as_str(),
        ),
        None => ("", ""),
    };
    let mut out = String::with_capacity(parts.head.len() + parts.tail.len() + 4096);
    fill(
        &mut out,
        &parts.head,
        &[
            ("@@LS_PREVIEW_PAD@@", &pad),
            ("@@LS_PREVIEW@@", &line),
            ("@@LS_ICON_PRELOAD@@", icon_preload),
            ("@@LS_WORKSPACE@@", &escape(&c.workspace)),
            ("@@LS_ICON@@", icon),
            ("@@LS_PRODUCT@@", &escape(&c.product)),
            ("@@LS_TITLE@@", &escape(&c.title)),
            ("@@LS_BODY@@", &escape(&c.body)),
        ],
    );
    for (label, value) in &c.rows {
        fill(
            &mut out,
            &parts.row,
            &[
                ("@@LS_LABEL@@", &escape(label)),
                ("@@LS_VALUE@@", &escape(value)),
            ],
        );
    }
    out.push_str(&parts.middle);
    if let Some(href) = &c.href {
        fill(&mut out, &parts.action, &[("@@LS_HREF@@", &escape(href))]);
    }
    fill(
        &mut out,
        &parts.tail,
        &[("@@LS_FOOTER@@", &escape(&c.footer))],
    );
    out
}

/// One email, ready for a mailer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rendered {
    pub subject: String,
    pub html: String,
    pub text: String,
    /// The pictures the HTML names, sent inline with it.
    pub inline: &'static [InlineImage],
}

/// An email to one user about their own account, with the plain text its HTML says. `sort` starts its idempotency key.
pub(crate) fn to_account(to: &str, c: Content, sort: &str) -> OutboundMail {
    let mut text = format!("Locksmith · {}\n\n{}\n\n{}\n\n", c.product, c.title, c.body);
    for (name, v) in &c.rows {
        text.push_str(&format!("{name}: {v}\n"));
    }
    if let Some(href) = &c.href {
        text.push_str(&format!("\nOpen in Locksmith: {href}\n"));
    }
    text.push_str(&format!("\n--\n{}\n", c.footer));
    OutboundMail {
        to: to.to_owned(),
        html: html(&c),
        subject: c.title,
        text,
        idempotency_key: format!("{sort}-{}", uuid::Uuid::now_v7()),
        inline: inline_images(),
    }
}

/// A console address for a payload's route, or `None` when the deployment did not say where its
/// console is.
pub(crate) fn console_link(console_url: Option<&str>, route: &str) -> Option<String> {
    let base = console_url?.trim_end_matches('/');
    let slash = if route.starts_with('/') { "" } else { "/" };
    Some(format!("{base}/#{slash}{route}"))
}

/// A time as an email shows it: in the reader's saved time zone (`Thu, 03 Dec 2026 12:00:00 IST`)
/// when they have one Locksmith knows, else `Thu, 03 Dec 2026 10:00:00 GMT`.
pub(crate) fn when(occurred_at: &str, time_zone: Option<&str>) -> String {
    let Ok(at) = OffsetDateTime::parse(occurred_at, &Rfc3339) else {
        return occurred_at.to_owned();
    };
    if let Some(local) = time_zone.and_then(|tz| in_zone(at, tz)) {
        return local;
    }
    let at = at.to_offset(time::UtcOffset::UTC);
    let weekday = &at.weekday().to_string()[..3];
    let month = &at.month().to_string()[..3];
    format!(
        "{weekday}, {:02} {month} {} {:02}:{:02}:{:02} GMT",
        at.day(),
        at.year(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

/// `at` in the named IANA zone, with the zone's abbreviation (or its UTC offset where it has none).
fn in_zone(at: OffsetDateTime, tz: &str) -> Option<String> {
    let zone = jiff::tz::TimeZone::get(tz).ok()?;
    let ts = jiff::Timestamp::from_second(at.unix_timestamp()).ok()?;
    Some(
        ts.to_zoned_datetime(zone)
            .strftime("%a, %d %b %Y %H:%M:%S %Z")
            .to_string(),
    )
}

/// The email for one notification, written from the allow-listed payload only (the same words
/// as the inbox). `workspace` is the org's name, shown so a person in several workspaces knows
/// which one. `time_zone` is the reader's saved IANA zone, which times are shown in (GMT without
/// one).
pub fn render(
    p: &Payload,
    workspace: &str,
    time_zone: Option<&str>,
    console_url: Option<&str>,
) -> Rendered {
    render_for(p, workspace, Some(workspace), time_zone, console_url)
}

/// An email about the user's own account, in no workspace (decision WA-2): the header says "Your account" and there
/// is no Workspace row.
pub fn render_account(p: &Payload, time_zone: Option<&str>, console_url: Option<&str>) -> Rendered {
    render_for(p, ACCOUNT_HEADER, None, time_zone, console_url)
}

/// What an account email names in place of a workspace.
const ACCOUNT_HEADER: &str = "Your account";

fn render_for(
    p: &Payload,
    workspace: &str,
    workspace_row: Option<&str>,
    time_zone: Option<&str>,
    console_url: Option<&str>,
) -> Rendered {
    let Described {
        title,
        body,
        level,
        product,
    } = describe(p);
    let href = console_link(console_url, &p.link);
    let when = when(&p.occurred_at, time_zone);
    let by = p.actor.as_ref().map(|a| match a.kind {
        ActorType::Service => "Locksmith",
        _ => a.name.as_str(),
    });
    let mut rows: Vec<(String, String)> = workspace_row
        .map(|w| ("Workspace".to_owned(), w.to_owned()))
        .into_iter()
        .collect();
    if let Some(by) = by {
        rows.push(("By".to_owned(), by.to_owned()));
    }
    if let Some(name) = &p.object_name {
        let label = match p.kind {
            Kind::HoneyTriggered => "Secret",
            Kind::SignInPassGiven => "User",
            Kind::SecurityAlert
                if matches!(
                    p.reason.as_deref(),
                    Some("sign_in_failures" | "permission_refusals")
                ) =>
            {
                "User"
            }
            _ => "Agent",
        };
        rows.push((label.to_owned(), name.clone()));
    }
    if p.kind == Kind::SecurityAlert
        && let Some(count) = p.count
    {
        let label = match p.reason.as_deref() {
            Some("sign_in_failures") => "Codes used up",
            Some("denied_burst") => "Requests refused",
            Some("permission_refusals") => "Changes refused",
            _ => "Events",
        };
        rows.push((label.to_owned(), count.to_string()));
    }
    if let Some(secret) = &p.secret_name {
        rows.push(("Secret".to_owned(), secret.clone()));
    }
    if let Some(host) = &p.host {
        rows.push(("Host".to_owned(), host.clone()));
    }
    rows.push(("When".to_owned(), when.clone()));

    let prefix = if level == Level::Urgent {
        "Action needed: "
    } else {
        ""
    };
    // One line: a name with a line break in it must not start a second header.
    let subject: String = format!("{prefix}{title}")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .take(SUBJECT_MAX)
        .collect();

    let mut text = format!("{workspace} · {product}\n\n{title}\n\n{body}\n\n{when}\n");
    if let Some(href) = &href {
        text.push_str(&format!("\nOpen in Locksmith: {href}\n"));
    }
    let footer = if p.kind == Kind::SecurityAlert && p.reason.as_deref() == Some("sign_in_failures")
    {
        SIGN_IN_FOOTER
    } else {
        FOOTER
    };
    text.push_str(&format!("\n--\n{footer}\n"));

    let content = Content {
        workspace: workspace.to_owned(),
        product: product.to_owned(),
        icon: (product == "Security").then_some(Icon::Shield),
        tone: level.into(),
        title,
        body,
        rows,
        href,
        footer: footer.to_owned(),
    };
    Rendered {
        subject,
        html: html(&content),
        text,
        inline: inline_images_for(&content),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notify::PayloadActor;

    #[derive(Deserialize)]
    struct Sample {
        input: Content,
        html: String,
    }

    #[test]
    fn the_template_fills_to_what_react_email_renders() {
        let samples: Vec<Sample> =
            serde_json::from_str(include_str!("email_samples.json")).unwrap();
        assert!(samples.len() >= 4);
        for s in samples {
            let ours = html(&s.input);
            assert!(
                ours == s.html,
                "the filled template differs from react-email's render of {:?}",
                s.input.title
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
    fn a_security_email_shows_the_shield_and_sends_it_and_others_do_not() {
        let alert = Payload {
            kind: Kind::SecurityAlert,
            actor: None,
            object_name: Some("deploy-bot".into()),
            count: Some(12),
            secret_name: None,
            host: None,
            reason: Some("denied_burst".into()),
            occurred_at: "2026-12-03T10:00:00.000Z".into(),
            link: "/app/scan/detections".into(),
            hold: None,
            stops: None,
        };
        let mail = render(&alert, "Acme", None, None);
        let shield = mail
            .inline
            .iter()
            .find(|i| i.content_id.starts_with("locksmith-shield-"))
            .expect("the shield travels with a security email");
        assert!(shield.content.starts_with("iVBOR"));
        assert!(mail.html.contains(&format!("cid:{}", shield.content_id)));
        assert!(!mail.html.contains("@@LS_"));

        let other = render(&paused(), "Acme", None, None);
        let ids: Vec<&str> = other.inline.iter().map(|i| i.content_id.as_str()).collect();
        assert_eq!(ids, ["locksmith-logo"]);
        assert!(!other.html.contains("locksmith-shield"));
        assert!(!other.html.contains("@@LS_"));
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
        assert!(mail.text.contains(FOOTER));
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
            "Acme · Agent Gateway\n\nAll agents are paused\n\ndana@acme.test paused every agent in this workspace. Locksmith refuses all of their requests until someone resumes them.\n\nThu, 03 Dec 2026 10:00:00 GMT\n\nOpen in Locksmith: https://console.example.test/#/access/agents\n\n--\nYou get this email because you own this workspace in Locksmith. An owner can turn email alerts off in Notifications, in the console.\n"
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
}
