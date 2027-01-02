//! Every email this API can send, with sample facts: the list the tests check and the owner reviews.
//!
//! [`all`] has each notification kind (a new [`Kind`] does not compile until [`sample`] has it), each wording a kind
//! can take, and the emails about a user's own account. `email_catalog.json` is what they say today. A change to any
//! word, label, button or footer shows up in its diff, and `tests/playwright/ui/emails` opens each one in a browser.
//! After a change you mean to make, write it again:
//!   UPDATE_EMAILS=1 scripts/test-rust.sh -p ls-control-plane email_catalog

use serde::Serialize;

use super::email::{self, Content, Message};
use super::{ActorType, Kind, Payload, PayloadActor, told};
use crate::api::authenticator::Told;
use crate::api::members::{InviteFrom, invite_mail, reminder_mail};
use crate::api::password_reset::{changed_mail, reset_mail};
use crate::api_keys::{News, key_mail};
use crate::auth::OrgRole;
use crate::auth::human::LoginProvider;
use crate::caller::Caller;
use crate::devices::{Facts, new_device_mail};
use crate::second_step::{code_mail, pass_mail};
use crate::sign_in_policy::linked_mail;

mod samples;

use samples::*;

const FILE: &str = "src/notify/email_catalog.json";
const CONSOLE: &str = "https://console.acme.test";
const AT: &str = "2026-12-03T15:30:00.000Z";
const LATER: &str = "2027-01-02T15:30:00.000Z";
const ZONE: &str = "America/New_York";
/// Gmail cuts an email off past 102 KB.
const GMAIL_CLIP: usize = 102 * 1024;

/// Whether a workspace gets the email before anyone changes its notification settings.
#[derive(Serialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "lowercase")]
enum Sent {
    On,
    /// Inbox only, until an owner turns the email on.
    Off,
    /// Cannot be turned off.
    Always,
}

#[derive(Serialize)]
struct Entry {
    id: String,
    group: &'static str,
    name: &'static str,
    /// Who gets it.
    to: &'static str,
    sent: Sent,
    variants: Vec<Variant>,
}

#[derive(Serialize)]
struct Variant {
    /// What tells this wording from the others.
    when: &'static str,
    subject: String,
    action: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    failed: bool,
    /// The rows are numbered steps.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    steps: bool,
    #[serde(flatten)]
    content: Content,
}

/// One wording of a notification: when it is used, and what its payload says beside the defaults of [`payload`].
struct Case {
    when: &'static str,
    object: Option<&'static str>,
    secret: Option<&'static str>,
    host: Option<&'static str>,
    reason: Option<&'static str>,
    count: Option<u64>,
    by: By,
    hold: Option<(&'static str, &'static [&'static str])>,
}

#[derive(Clone, Copy)]
enum By {
    User,
    Agent,
    Locksmith,
    Nobody,
}

fn case(when: &'static str) -> Case {
    Case {
        when,
        object: None,
        secret: None,
        host: None,
        reason: None,
        count: None,
        by: By::Locksmith,
        hold: None,
    }
}

impl Case {
    fn object(mut self, v: &'static str) -> Self {
        self.object = Some(v);
        self
    }
    fn secret(mut self, v: &'static str) -> Self {
        self.secret = Some(v);
        self
    }
    fn host(mut self, v: &'static str) -> Self {
        self.host = Some(v);
        self
    }
    fn reason(mut self, v: &'static str) -> Self {
        self.reason = Some(v);
        self
    }
    fn count(mut self, v: u64) -> Self {
        self.count = Some(v);
        self
    }
    fn by(mut self, v: By) -> Self {
        self.by = v;
        self
    }
    fn hold(mut self, key: &'static str, stops: &'static [&'static str]) -> Self {
        self.hold = Some((key, stops));
        self
    }

    fn payload(&self, kind: Kind) -> Payload {
        let actor = |kind, name: &str| {
            Some(PayloadActor {
                kind,
                id: "sample".to_owned(),
                name: name.to_owned(),
            })
        };
        let owned = |v: Option<&str>| v.map(str::to_owned);
        Payload {
            kind,
            actor: match self.by {
                By::User => actor(ActorType::User, "dana@acme.test"),
                By::Agent => actor(ActorType::Agent, "deploy-bot"),
                By::Locksmith => actor(ActorType::Service, "Locksmith"),
                By::Nobody => None,
            },
            object_name: owned(self.object),
            count: self.count,
            secret_name: owned(self.secret),
            host: owned(self.host),
            reason: owned(self.reason),
            hold: owned(self.hold.map(|(key, _)| key)),
            stops: self
                .hold
                .map(|(_, stops)| stops.iter().map(|s| (*s).to_owned()).collect()),
            occurred_at: AT.to_owned(),
            link: super::fanout::payload_link(kind, self.reason),
        }
    }
}

/// Each wording of one email, named by when it is used.
type Wordings = Vec<(&'static str, Message)>;

fn variant(when: &'static str, m: Message) -> Variant {
    Variant {
        when,
        subject: m.subject,
        action: m.button,
        code: m.code,
        failed: m.failed,
        steps: m.steps,
        content: m.content,
    }
}

/// The emails about a user's own account, which no notification rule governs.
fn account() -> Vec<(&'static str, &'static str, Wordings)> {
    let from = |inviter: Option<&str>, workspace: Option<&str>| InviteFrom {
        workspace: workspace.map(str::to_owned),
        inviter: inviter.map(str::to_owned),
    };
    let caller = Caller {
        ip: Some("203.0.113.7".to_owned()),
        location: Some("Lisbon, PT".to_owned()),
        ..Caller::default()
    };
    let laptop = Facts {
        user_agent: Some(
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) \
             Chrome/143.0.0.0 Safari/537.36"
                .to_owned(),
        ),
        ..Facts::default()
    };
    let guessed = Payload {
        link: "/account".to_owned(),
        ..case("")
            .by(By::Nobody)
            .reason("sign_in_failures")
            .object("mia@acme.test")
            .count(3)
            .payload(Kind::SecurityAlert)
    };
    let at = email::when(AT, Some(ZONE));
    let change = told::Change {
        workspace: "Acme".to_owned(),
        by: "olivia@acme.test".to_owned(),
        readers: Vec::new(),
    };
    let mia = told::Reader {
        email: "mia@acme.test".to_owned(),
        time_zone: Some(ZONE.to_owned()),
    };
    let erased = time::OffsetDateTime::parse(LATER, &time::format_description::well_known::Rfc3339)
        .unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let role = |role| told::role_mail(&change, role, &at, Some(CONSOLE));
    vec![
        (
            "account.welcome",
            "Welcome",
            vec![("After sign-up", told::welcome_mail(Some(CONSOLE)))],
        ),
        (
            "account.access",
            "Your access changed",
            vec![
                ("Now an owner", role(OrgRole::Owner)),
                ("Now an admin", role(OrgRole::Admin)),
                ("Now a member", role(OrgRole::Member)),
                ("Removed", told::removed_mail(&change, &at)),
            ],
        ),
        (
            "account.workspace_deleted",
            "Workspace deleted",
            vec![(
                "Deleted",
                told::deleted_mail(&change, &at, &email::when(LATER, Some(ZONE)), Some(CONSOLE)),
            )],
        ),
        (
            "account.deletion",
            "Account deleted",
            vec![
                (
                    "Deleted",
                    told::account_deleted_mail(&mia, erased, Some(CONSOLE)),
                ),
                (
                    "A week left",
                    told::account_reminder_mail(&mia, erased, Some(CONSOLE)),
                ),
                ("Erased", told::account_erased_mail()),
            ],
        ),
        (
            "account.invite_reminder",
            "Invite about to end",
            vec![
                (
                    "Named",
                    reminder_mail(CONSOLE, "sample", &from(Some("Olivia Owner"), Some("Acme"))),
                ),
                (
                    "Inviter gone",
                    reminder_mail(CONSOLE, "sample", &from(None, Some("Acme"))),
                ),
            ],
        ),
        (
            "account.invite",
            "Invite to a workspace",
            vec![
                (
                    "Named",
                    invite_mail(CONSOLE, "sample", &from(Some("Olivia Owner"), Some("Acme"))),
                ),
                (
                    "Nobody named",
                    invite_mail(CONSOLE, "sample", &from(None, None)),
                ),
            ],
        ),
        (
            "account.code",
            "Sign-in code",
            vec![("Code", code_mail("042917"))],
        ),
        (
            "account.password_reset",
            "Password reset",
            vec![("Link", reset_mail(CONSOLE, "sample"))],
        ),
        (
            "account.password_changed",
            "Password changed",
            vec![("Changed", changed_mail())],
        ),
        (
            "account.new_device",
            "New device",
            vec![(
                "New browser",
                new_device_mail(
                    &laptop,
                    &caller,
                    &email::when(AT, Some(ZONE)),
                    email::console_link(Some(CONSOLE), "account"),
                ),
            )],
        ),
        (
            "account.api_key",
            "API key made or found",
            [
                ("Made", News::Made),
                ("Found", News::Found),
                ("Made for a service account", News::ServiceMade),
                ("Service account's found", News::ServiceFound),
            ]
            .map(|(when, news)| {
                let mail = key_mail(
                    news,
                    ("Backup script", "x7Qa"),
                    &email::when(AT, Some(ZONE)),
                    &caller,
                    email::console_link(Some(CONSOLE), "account"),
                );
                (when, mail)
            })
            .into(),
        ),
        (
            "account.sign_in_method",
            "Sign-in method added",
            vec![
                (
                    "Google",
                    linked_mail(&LoginProvider::Federated("google".to_owned())),
                ),
                ("Password", linked_mail(&LoginProvider::Password)),
            ],
        ),
        (
            "account.sign_in_pass",
            "Sign-in pass received",
            vec![("Pass", pass_mail())],
        ),
        (
            "account.authenticator_added",
            "Authenticator app added",
            vec![("Added", Told::Added.mail())],
        ),
        (
            "account.authenticator_removed",
            "Authenticator app removed",
            vec![("Removed", Told::Removed.mail())],
        ),
        (
            "account.recovery_code",
            "Recovery code used",
            vec![("Used", Told::RecoveryCodeUsed { left: 7 }.mail())],
        ),
        (
            "account.wrong_codes",
            "Wrong codes entered",
            vec![("Five wrong codes", Told::WrongCodes.mail())],
        ),
        (
            "account.codes_guessed",
            "Sign-in codes guessed",
            vec![(
                "Codes used up",
                email::account_message(&guessed, Some(ZONE), Some(CONSOLE)),
            )],
        ),
    ]
}

fn all() -> Vec<(Entry, Vec<Message>)> {
    // A message is taken apart for the file, so each is made twice: one to show and one to check.
    let entry = |id: String, group, name, to, sent, make: &dyn Fn() -> Wordings| {
        let variants = make().into_iter().map(|(w, m)| variant(w, m)).collect();
        let entry = Entry {
            id,
            group,
            name,
            to,
            sent,
            variants,
        };
        (entry, make().into_iter().map(|(_, m)| m).collect())
    };
    let mut out: Vec<(Entry, Vec<Message>)> = (0..account().len())
        .map(|i| {
            let (id, name, _) = account().swap_remove(i);
            entry(
                id.to_owned(),
                ACCOUNT,
                name,
                "The user",
                Sent::Always,
                &|| account().swap_remove(i).2,
            )
        })
        .collect();
    out.extend(Kind::ALL.into_iter().map(|kind| {
        let (group, name, to, sent, _) = sample(kind);
        entry(kind.as_str().to_owned(), group, name, to, sent, &|| {
            sample(kind)
                .4
                .iter()
                .map(|c| {
                    let p = c.payload(kind);
                    (
                        c.when,
                        email::message(&p, "Acme", Some(ZONE), Some(CONSOLE)),
                    )
                })
                .collect()
        })
    }));
    out
}

#[test]
fn email_catalog_is_what_the_emails_say() {
    let entries: Vec<Entry> = all().into_iter().map(|(e, _)| e).collect();
    let now = format!("{}\n", serde_json::to_string_pretty(&entries).unwrap());
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(FILE);
    if std::env::var_os("UPDATE_EMAILS").is_some() {
        std::fs::write(&path, now).unwrap();
        return;
    }
    assert!(
        std::fs::read_to_string(&path).unwrap_or_default() == now,
        "an email changed: run UPDATE_EMAILS=1 scripts/test-rust.sh -p ls-control-plane email_catalog, and check the \
         diff of {FILE}"
    );
}

/// The facts `fanout::payload` never fills for a kind: a sample with one would show an email nobody gets.
#[test]
fn email_catalog_samples_hold_only_what_the_fan_out_fills() {
    for kind in Kind::ALL {
        let secret = matches!(
            kind,
            Kind::RelayDenied
                | Kind::GitDenied
                | Kind::BindingPinned
                | Kind::AgentApprovalRequested
                | Kind::SecretChangeRequested
                | Kind::SecretChangeDecided
                | Kind::SecretChangeApprovalGiven
                | Kind::SecretChangeBypassed
                | Kind::AccessRequestOpened
                | Kind::AccessRequestSent
                | Kind::AccessRequestDecided
                | Kind::LeaseCleanupFailed
                | Kind::RotationFailed
                | Kind::RotationOldValueKept
                | Kind::RotationDue
        );
        let host = matches!(
            kind,
            Kind::RelayDenied
                | Kind::GitDenied
                | Kind::BindingPinned
                | Kind::AuditStreamFailing
                | Kind::SsoConnectionAdded
                | Kind::SsoConnectionChanged
                | Kind::SsoConnectionRemoved
                | Kind::SsoNeedsAttention
        );
        let count = matches!(
            kind,
            Kind::SessionRevoked
                | Kind::SecurityAlert
                | Kind::AgentQuarantined
                | Kind::CertificateExpiring
                | Kind::AgentSignInEnding
                | Kind::ApiKeyShortened
                | Kind::ApiKeyEnding
                | Kind::ProjectRestored
                | Kind::ScimNeedsAttention
                | Kind::SsoNeedsAttention
        );
        for c in sample(kind).4 {
            let at = format!("{kind:?}, {}", c.when);
            // Of the security alerts, only this one names a file and a site.
            let sent = c.reason == Some("secret_sent");
            assert!(secret || sent || c.secret.is_none(), "{at}: a secret");
            assert!(host || sent || c.host.is_none(), "{at}: a host");
            assert!(count || c.count.is_none(), "{at}: a count");
        }
    }
}

#[test]
fn email_catalog_emails_are_whole() {
    for (entry, messages) in all() {
        assert!(!messages.is_empty(), "{}", entry.id);
        assert_eq!(entry.sent == Sent::Always, {
            Kind::parse(&entry.id).is_none_or(Kind::always_told)
        });
        for m in messages {
            let (title, footer) = (m.content.title.clone(), m.content.footer.clone());
            let (href, button) = (m.content.href.clone(), m.button);
            let (rows, code, failed) = (m.content.rows.clone(), m.code.clone(), m.failed);
            let mark = if m.steps { "." } else { ":" };
            let mail = m.rendered();
            let at = format!("{}: {title}", entry.id);
            // The logo, and the icon beside the section's name.
            assert_eq!(
                mail.inline.len(),
                2 + usize::from(failed),
                "{at}: no icon for its section (SECTION_ICONS in packages/emails)"
            );
            assert!(
                mail.html
                    .contains(&format!("cid:{}", mail.inline[1].content_id)),
                "{at}"
            );
            assert!(!mail.html.contains("@@LS_"), "{at}: a placeholder is left");
            assert!(mail.html.len() < GMAIL_CLIP, "{at}: Gmail would cut it off");
            assert!(mail.subject.contains(&title), "{at}: {}", mail.subject);
            assert!(mail.subject.chars().count() <= 100, "{at}: a long subject");
            // Whoever reads the plain text learns the same, and can act on it.
            for part in [&title, &footer] {
                assert!(mail.text.contains(part.as_str()), "{at}: {}", mail.text);
            }
            for (label, value) in rows {
                assert!(
                    mail.text.contains(&format!("{label}{mark} {value}\n")),
                    "{at}"
                );
            }
            if let Some(code) = code {
                assert!(mail.text.contains(&format!("Enter {code} in ")), "{at}");
                assert!(mail.html.contains(&format!(">{code}</p>")), "{at}");
                assert!(!mail.subject.contains(&code), "{at}: a code in the subject");
            }
            if let Some(href) = href {
                assert!(href.starts_with("https://"), "{at}: {href}");
                assert!(mail.text.contains(&format!("{button}: {href}\n")), "{at}");
            }
            for image in mail.inline {
                assert!(mail.html.contains(&format!("cid:{}", image.content_id)));
            }
        }
    }
}

#[test]
fn email_catalog_footers_say_who_is_told() {
    let footer = |kind: Kind| {
        let (_, _, _, _, cases) = sample(kind);
        email::message(&cases[0].payload(kind), "Acme", None, None)
            .content
            .footer
    };
    for kind in Kind::ALL {
        let f = footer(kind);
        // An email nobody can turn off must not say that an owner can.
        assert_eq!(
            f.contains("cannot be turned off"),
            kind.always_told(),
            "{kind:?}: {f}"
        );
    }
    for kind in [
        Kind::McpRequestDecided,
        Kind::SecretChangeDecided,
        Kind::AccessRequestOpened,
        Kind::AccessRequestDecided,
        Kind::AgentSignInEnding,
        Kind::ApiKeyShortened,
        Kind::ApiKeyEnding,
    ] {
        assert!(!footer(kind).contains("you own"), "{kind:?}");
    }
}
