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

use std::collections::BTreeMap;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use super::mailer::{InlineImage, OutboundMail};
use super::{ActorType, Described, Kind, Level, Payload, describe};

const TEMPLATE: &str = include_str!("email_template.json");
/// What the button says when nothing more exact fits.
pub const OPEN: &str = "Open in Locksmith";
/// A sign-in alert goes to the person whose codes were guessed, owner or not.
const SIGN_IN_FOOTER: &str = "You get this email because it is about your own Locksmith account. If you were not signing in, nothing is needed from Locksmith: keep your email account safe.";
/// The longest subject, in characters.
const SUBJECT_MAX: usize = 200;

#[derive(Deserialize)]
struct Template {
    preview: Preview,
    /// The warning sign before the title of an email about something broken.
    failed: String,
    /// The icon of each product.
    sections: BTreeMap<String, String>,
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
    code: String,
    row: String,
    /// A numbered step, in place of a row.
    step: String,
    middle: String,
    action: String,
    tail: String,
    /// The picture before the product.
    icon: String,
    /// Per icon, its PNG in this tone.
    icons: BTreeMap<String, String>,
}

/// The icon before a product's name, above the title: a card beside "Billing". None for a product with no icon.
pub fn icon_for(product: &str) -> Option<String> {
    template().sections.get(product).cloned()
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
    images(c, false)
}

/// The same, with the warning sign of an email about something broken.
fn images(c: &Content, failed: bool) -> &'static [InlineImage] {
    static WITH_ICON: OnceLock<BTreeMap<(String, bool), Vec<InlineImage>>> = OnceLock::new();
    let Some(icon) = &c.icon else {
        return inline_images();
    };
    let image = |icon: &str, tone: Tone| {
        tone.parts().icons.get(icon).map(|png| InlineImage {
            filename: format!("{icon}-{}.png", tone.name()),
            content_type: "image/png".to_owned(),
            content: png.clone(),
            content_id: icon_id(icon, tone),
        })
    };
    WITH_ICON
        .get_or_init(|| {
            let mut all = BTreeMap::new();
            for tone in [Tone::Brand, Tone::Warning, Tone::Urgent] {
                for icon in tone.parts().icons.keys() {
                    for failed in [false, true] {
                        let mut v = inline_images().to_vec();
                        v.extend(image(icon, tone));
                        v.extend(failed.then(|| image("alert", Tone::Urgent)).flatten());
                        all.insert((icon_id(icon, tone), failed), v);
                    }
                }
            }
            all
        })
        .get(&(icon_id(icon, c.tone), failed))
        .map_or(inline_images(), Vec::as_slice)
}

/// What the HTML names an icon's picture as.
fn icon_id(icon: &str, tone: Tone) -> String {
    format!("locksmith-{icon}-{}", tone.name())
}

/// How loud the line above the title is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tone {
    Brand,
    Warning,
    Urgent,
}

impl Tone {
    fn name(self) -> &'static str {
        match self {
            Self::Brand => "brand",
            Self::Warning => "warning",
            Self::Urgent => "urgent",
        }
    }

    fn parts(self) -> &'static Parts {
        let tones = &template().tones;
        match self {
            Self::Brand => &tones.brand,
            Self::Warning => &tones.warning,
            Self::Urgent => &tones.urgent,
        }
    }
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Content {
    /// Only the plain-text form starts with it; the HTML names a workspace in a row.
    pub workspace: String,
    pub product: String,
    /// The small picture before the product, by name: `icon_for(product)`.
    #[serde(default)]
    pub icon: Option<String>,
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

/// The HTML of one email, with the button "Open in Locksmith".
pub fn html(c: &Content) -> String {
    html_with(c, OPEN, None, Extra::default())
}

/// The HTML of one email whose button says `button`, for a private build's own emails.
pub fn html_saying(c: &Content, button: &str) -> String {
    html_with(c, button, None, Extra::default())
}

/// What an email may have beside its words.
#[derive(Debug, Clone, Copy, Default)]
struct Extra {
    failed: bool,
    steps: bool,
}

/// The HTML of one email whose button says `button`, with a one-time code shown large when it has one.
fn html_with(c: &Content, button: &str, code: Option<&str>, extra: Extra) -> String {
    let t = template();
    let parts = c.tone.parts();
    let mut code_block = String::new();
    let (line, pad) = match code {
        Some(code) => {
            fill(
                &mut code_block,
                &parts.code,
                &[("@@LS_CODE_VALUE@@", &escape(code))],
            );
            preview(&format!("{code} is your code. {}", c.body), &t.preview)
        }
        None => preview(&c.body, &t.preview),
    };
    let mut icon = String::new();
    // Only a picture that travels with the email is named in it.
    if let Some(name) = c.icon.as_ref().filter(|i| parts.icons.contains_key(*i)) {
        fill(
            &mut icon,
            &parts.icon,
            &[("@@LS_ICON_ID@@", &icon_id(name, c.tone))],
        );
    }
    let mut out = String::with_capacity(parts.head.len() + parts.tail.len() + 4096);
    fill(
        &mut out,
        &parts.head,
        &[
            ("@@LS_PREVIEW_PAD@@", &pad),
            ("@@LS_PREVIEW@@", &line),
            ("@@LS_ICON@@", &icon),
            ("@@LS_PRODUCT@@", &escape(&c.product)),
            ("@@LS_FAILED@@", if extra.failed { &t.failed } else { "" }),
            ("@@LS_TITLE@@", &escape(&c.title)),
            ("@@LS_BODY@@", &escape(&c.body)),
            ("@@LS_CODE@@", &code_block),
        ],
    );
    for (label, value) in &c.rows {
        fill(
            &mut out,
            if extra.steps { &parts.step } else { &parts.row },
            &[
                ("@@LS_LABEL@@", &escape(label)),
                ("@@LS_VALUE@@", &escape(value)),
            ],
        );
    }
    out.push_str(&parts.middle);
    if let Some(href) = &c.href {
        fill(
            &mut out,
            &parts.action,
            &[
                ("@@LS_HREF@@", &escape(href)),
                ("@@LS_ACTION@@", &escape(button)),
            ],
        );
    }
    fill(
        &mut out,
        &parts.tail,
        &[("@@LS_FOOTER@@", &escape(&c.footer))],
    );
    out
}

/// One email before it has a reader: what the template shows, the subject and what the button says. Every email this
/// API sends is one of these, so each has the same HTML and plain-text form, and the catalog (`notify::catalog`) can
/// show them all. It may hold a one-time link or code, so it has no `Debug`.
pub struct Message {
    pub subject: String,
    pub content: Content,
    pub button: &'static str,
    /// A one-time code, shown large under the body.
    pub code: Option<String>,
    /// Something is broken and stays so until someone acts: a red warning sign before the title.
    pub failed: bool,
    /// The rows are steps to take: a number and what to do.
    pub steps: bool,
}

impl Message {
    /// An email whose subject is its title.
    pub fn new(content: Content, button: &'static str) -> Self {
        Self {
            subject: one_line(&content.title).chars().take(SUBJECT_MAX).collect(),
            content,
            button,
            code: None,
            failed: false,
            steps: false,
        }
    }

    /// An email about the user's own account rather than a workspace, with no button.
    pub fn account(product: &str, title: &str, body: &str, footer: &str) -> Self {
        Self::new(
            Content {
                workspace: ACCOUNT_HEADER.to_owned(),
                product: product.to_owned(),
                icon: icon_for(product),
                tone: Tone::Brand,
                title: title.to_owned(),
                body: body.to_owned(),
                rows: Vec::new(),
                href: None,
                footer: footer.to_owned(),
            },
            OPEN,
        )
    }

    /// The same email with a one-time code under its body. The body calls it "this code"; the plain-text form, which
    /// has nothing under it, says the code itself there.
    pub fn with_code(mut self, code: &str) -> Self {
        self.code = Some(code.to_owned());
        self
    }

    pub fn with_rows(mut self, rows: Vec<(String, String)>) -> Self {
        self.content.rows = rows;
        self
    }

    /// The same email with numbered steps under its body.
    pub fn with_steps(mut self, steps: &[&str]) -> Self {
        self.content.rows = (1..)
            .zip(steps)
            .map(|(n, step)| (n.to_string(), (*step).to_owned()))
            .collect();
        self.steps = true;
        self
    }

    /// The same email about something in `workspace`, which its text names first.
    pub fn in_workspace(mut self, workspace: &str) -> Self {
        self.content.workspace = workspace.to_owned();
        self
    }

    pub fn with_tone(mut self, tone: Tone) -> Self {
        self.content.tone = tone;
        self
    }

    /// The same email with a button that says `button` and goes to `href`; no button without an address.
    pub fn with_button(mut self, button: &'static str, href: Option<String>) -> Self {
        self.button = button;
        self.content.href = href;
        self
    }

    /// The plain-text form: everything the HTML says, the details included.
    pub(super) fn text(&self) -> String {
        let c = &self.content;
        let body = match &self.code {
            Some(code) => c.body.replacen("this code", code, 1),
            None => c.body.clone(),
        };
        let mut text = format!(
            "{} · {}\n\n{}\n\n{}\n",
            c.workspace, c.product, c.title, body
        );
        if !c.rows.is_empty() {
            text.push('\n');
        }
        for (label, value) in &c.rows {
            // One line each: a name with a line break in it must not read as another detail.
            let mark = if self.steps { "." } else { ":" };
            text.push_str(&format!("{label}{mark} {}\n", one_line(value)));
        }
        if let Some(href) = &c.href {
            text.push_str(&format!("\n{}: {href}\n", self.button));
        }
        text.push_str(&format!("\n--\n{}\n", c.footer));
        text
    }

    pub fn rendered(self) -> Rendered {
        Rendered {
            html: html_with(
                &self.content,
                self.button,
                self.code.as_deref(),
                Extra {
                    failed: self.failed,
                    steps: self.steps,
                },
            ),
            text: self.text(),
            inline: images(&self.content, self.failed),
            subject: self.subject,
        }
    }

    /// The email to `to`. `key` is its idempotency key: the same key twice sends one email.
    pub fn to(self, to: &str, key: String) -> OutboundMail {
        let mail = self.rendered();
        OutboundMail {
            to: to.to_owned(),
            subject: mail.subject,
            html: mail.html,
            text: mail.text,
            idempotency_key: key,
            inline: mail.inline,
        }
    }
}

fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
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
    message(p, workspace, time_zone, console_url).rendered()
}

/// The email of [`render`], before it is rendered.
pub(super) fn message(
    p: &Payload,
    workspace: &str,
    time_zone: Option<&str>,
    console_url: Option<&str>,
) -> Message {
    message_for(p, workspace, Some(workspace), time_zone, console_url)
}

/// An email about the user's own account, in no workspace (decision WA-2): its text starts with "Your account" and
/// there is no Workspace row.
pub fn render_account(p: &Payload, time_zone: Option<&str>, console_url: Option<&str>) -> Rendered {
    account_message(p, time_zone, console_url).rendered()
}

/// The email of [`render_account`], before it is rendered.
pub(super) fn account_message(
    p: &Payload,
    time_zone: Option<&str>,
    console_url: Option<&str>,
) -> Message {
    message_for(p, ACCOUNT_HEADER, None, time_zone, console_url)
}

/// What an account email names in place of a workspace.
const ACCOUNT_HEADER: &str = "Your account";

/// What a notification's `object_name` is, as its row in the details is labelled.
pub(super) fn object_label(p: &Payload) -> &'static str {
    match p.kind {
        Kind::HoneyTriggered => "Secret",
        Kind::SignInPassGiven | Kind::MemberCustomRoleChanged | Kind::MemberRoleChanged => "User",
        // A user or a group.
        Kind::ProductionAccessGiven => "Given to",
        Kind::ApiKeyShortened | Kind::ApiKeyEnding => "API key",
        Kind::SecurityAlert => match p.reason.as_deref() {
            Some("sign_in_failures" | "permission_refusals") => "User",
            Some("leaked_key") => "Repository",
            rule if super::fanout::of_a_computer(rule) => "Computer",
            _ => "Agent",
        },
        Kind::CertificateExpiring if p.reason.as_deref() == Some("authority") => {
            "Certificate authority"
        }
        Kind::CertificateExpiring => "Certificate",
        Kind::McpServerNeedsAttention
        | Kind::McpServerReconnected
        | Kind::McpRequestOpened
        | Kind::McpRequestDecided => "MCP server",
        Kind::ProjectRestored => "Project",
        Kind::SyncFailing => "Connection",
        Kind::RoleCreated | Kind::RoleChanged | Kind::RoleDeleted => "Role",
        Kind::AuditStreamFailing => "Destination",
        Kind::NotificationChannelFailing => "App",
        Kind::SecretChangeRequested
        | Kind::SecretChangeDecided
        | Kind::SecretChangeApprovalGiven
        | Kind::SecretChangeBypassed
        | Kind::LeaseCleanupFailed
        | Kind::RotationFailed
        | Kind::RotationOldValueKept
        | Kind::RotationDue => "Secret",
        Kind::RelayDenied
        | Kind::GitDenied
        | Kind::GrantRevoked
        | Kind::AgentDeleted
        | Kind::AgentsPaused
        | Kind::AgentsResumed
        | Kind::SessionRevoked
        | Kind::BindingPinned
        | Kind::WorkspaceHeld
        | Kind::WorkspaceReleased
        | Kind::AgentQuarantined
        | Kind::AgentSignInEnding
        | Kind::AgentApprovalRequested
        | Kind::AgentApprovalDecided
        | Kind::AccessRequestOpened
        | Kind::AccessRequestSent
        | Kind::AccessRequestDecided
        | Kind::SignInRulesChanged
        | Kind::SignInRulesReset
        | Kind::SsoConnectionAdded
        | Kind::SsoConnectionChanged
        | Kind::SsoConnectionRemoved
        | Kind::SsoSettingsChanged
        | Kind::ScimNeedsAttention
        | Kind::SsoNeedsAttention
        | Kind::Test => "Agent",
    }
}

fn of_a_sent_secret(p: &Payload) -> bool {
    p.reason.as_deref() == Some(super::fanout::SECRET_SENT)
}

/// How the row of `secret_name` is labelled. An alert about a sent secret names the file it was in, never the secret.
pub(super) fn secret_label(p: &Payload) -> &'static str {
    if of_a_sent_secret(p) {
        "File"
    } else {
        "Secret"
    }
}

/// How the row of `host` is labelled.
pub(super) fn host_label(p: &Payload) -> &'static str {
    if of_a_sent_secret(p) {
        "Sent to"
    } else {
        "Host"
    }
}

/// What the button of a notification's email says.
pub(super) fn button(p: &Payload) -> &'static str {
    match p.kind {
        Kind::SecurityAlert if of_a_sent_secret(p) => "Open the recording",
        Kind::SignInRulesChanged | Kind::SignInRulesReset | Kind::SsoSettingsChanged => {
            "Review the rules"
        }
        Kind::SsoConnectionAdded | Kind::SsoConnectionChanged | Kind::SsoConnectionRemoved => {
            "Review the connection"
        }
        Kind::McpRequestOpened
        | Kind::AgentApprovalRequested
        | Kind::AccessRequestOpened
        | Kind::AccessRequestSent => "Review the request",
        Kind::SecretChangeRequested
        | Kind::SecretChangeApprovalGiven
        | Kind::SecretChangeBypassed => "Review the change",
        _ => OPEN,
    }
}

/// Why the reader gets a notification's email, and whether it can be turned off. It follows who the fan-out tells
/// (`fanout::scoped_audience` and [`Kind::always_told`]).
fn footer(p: &Payload) -> String {
    let why = match p.kind {
        Kind::SecurityAlert if p.reason.as_deref() == Some("sign_in_failures") => {
            return SIGN_IN_FOOTER.to_owned();
        }
        Kind::Test => {
            return "You get this email because you asked Locksmith to send a test.".to_owned();
        }
        Kind::SignInRulesChanged
        | Kind::SignInRulesReset
        | Kind::SsoConnectionAdded
        | Kind::SsoConnectionChanged
        | Kind::SsoConnectionRemoved
        | Kind::SsoSettingsChanged => {
            return "You get this email because you own this workspace in Locksmith. Every owner is told when the \
                    way users sign in changes, and this cannot be turned off."
                .to_owned();
        }
        Kind::ApiKeyEnding if p.reason.as_deref() == Some("service_account") => {
            return "You get this email because you are an owner or admin of this workspace in Locksmith, and it cannot \
                    be turned off."
                .to_owned();
        }
        Kind::ApiKeyShortened | Kind::ApiKeyEnding => {
            return "You get this email because this API key is yours, and it cannot be turned off.".to_owned();
        }
        Kind::MemberRoleChanged if p.reason.as_deref() == Some("appointed") => {
            return "You get this email because you are an owner or admin of this workspace in Locksmith, and it cannot \
                    be turned off."
                .to_owned();
        }
        k if k.always_told() => {
            return "You get this email because you own this workspace in Locksmith. Every owner is told when \
                    someone's access changes, and this cannot be turned off."
                .to_owned();
        }
        Kind::McpServerNeedsAttention
        | Kind::McpServerReconnected
        | Kind::SyncFailing
        | Kind::NotificationChannelFailing
        | Kind::ScimNeedsAttention
        | Kind::SsoNeedsAttention
        | Kind::LeaseCleanupFailed => "you are an owner or admin of this workspace in Locksmith",
        Kind::McpRequestOpened => "you can approve this request",
        // The agent's own user may only refuse when an admin set the limit that asks.
        Kind::AgentApprovalRequested => "you can answer this request",
        Kind::SecretChangeRequested | Kind::SecretChangeApprovalGiven => {
            "you can approve this change"
        }
        Kind::SecretChangeBypassed => "you can approve changes there",
        Kind::AccessRequestOpened => "this agent works for you",
        Kind::AccessRequestSent => "you can answer this request",
        Kind::AccessRequestDecided => "you or your agent asked for this",
        Kind::McpRequestDecided => "you asked for this",
        Kind::SecretChangeDecided => "you asked for this change",
        Kind::AgentApprovalDecided => "this agent works for you",
        Kind::AgentSignInEnding => "you connected this agent",
        Kind::RotationFailed | Kind::RotationOldValueKept | Kind::RotationDue => {
            "you are an admin of this secret's project or workspace"
        }
        _ => "you own this workspace in Locksmith",
    };
    format!(
        "You get this email because {why}. An owner can turn email alerts off in Notifications, in the console."
    )
}

/// Whether an email says that something stopped working and stays so until someone acts.
fn is_failure(kind: Kind) -> bool {
    matches!(
        kind,
        Kind::SyncFailing
            | Kind::RotationFailed
            | Kind::LeaseCleanupFailed
            | Kind::AuditStreamFailing
            | Kind::ScimNeedsAttention
            | Kind::McpServerNeedsAttention
    )
}

fn message_for(
    p: &Payload,
    workspace: &str,
    workspace_row: Option<&str>,
    time_zone: Option<&str>,
    console_url: Option<&str>,
) -> Message {
    let Described {
        title,
        body,
        level,
        product,
    } = describe(p);
    let href = console_link(console_url, &p.link);
    let when = when(&p.occurred_at, time_zone);
    // What Locksmith did itself needs no "By": the email comes from Locksmith. A service account, which is a service
    // here too, is named: its id is a UUID and never a service's code.
    let by = p
        .actor
        .as_ref()
        .filter(|a| a.kind != ActorType::Service || uuid::Uuid::try_parse(&a.id).is_ok())
        .map(|a| a.name.as_str());
    let mut rows: Vec<(String, String)> = workspace_row
        .map(|w| ("Workspace".to_owned(), w.to_owned()))
        .into_iter()
        .collect();
    if let Some(by) = by {
        let label = if of_a_sent_secret(p) { "Agent" } else { "By" };
        rows.push((label.to_owned(), by.to_owned()));
    }
    if let Some(name) = &p.object_name {
        rows.push((object_label(p).to_owned(), name.clone()));
    }
    if p.kind == Kind::SecurityAlert
        && p.reason.as_deref() != Some("leaked_key")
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
        rows.push((secret_label(p).to_owned(), secret.clone()));
    }
    if let Some(host) = &p.host {
        rows.push((host_label(p).to_owned(), host.clone()));
    }
    rows.push(("When".to_owned(), when));

    let prefix = if level == Level::Urgent {
        "Action needed: "
    } else {
        ""
    };
    // One line: a name with a line break in it must not start a second header.
    let subject: String = one_line(&format!("{prefix}{title}"))
        .chars()
        .take(SUBJECT_MAX)
        .collect();

    let failed = is_failure(p.kind);
    let content = Content {
        workspace: workspace.to_owned(),
        product: product.to_owned(),
        icon: icon_for(product),
        tone: if failed { Tone::Urgent } else { level.into() },
        title,
        body,
        rows,
        href,
        footer: footer(p),
    };
    Message {
        subject,
        content,
        button: button(p),
        code: None,
        failed,
        steps: false,
    }
}

#[cfg(test)]
mod tests {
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
        let samples: Vec<Sample> =
            serde_json::from_str(include_str!("email_samples.json")).unwrap();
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
}
