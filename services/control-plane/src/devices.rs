//! The devices a user signs in to the console from (design `signed-in-devices`, locksmith-roadmap; migration 0170).
//!
//! Three things are kept apart. A **device** is one browser on one machine, remembered in Postgres for months. A
//! **sign-in** is one time the user signed in on it, also in Postgres. A **session** is live, and only the session store
//! ([`crate::console_sessions`]) knows it: nothing here ever says that a device is signed in. A session's payload names
//! its sign-in, which ties the two together.
//!
//! A browser is recognized by [`DEVICE_COOKIE`], which opens nothing: it only answers "was this browser here before?",
//! so a known device still needs the password and the 2FA code. No fingerprint is taken.
//!
//! Signing a device out from another one also marks its sign-ins revoked: the issuer keeps a session of its own on that
//! browser, and [`record`] refuses the sign-in it would hand out with no password ([`Recorded::Refused`]).
//!
//! The browser's text, the address and the place are the user's own data: shown to the user only, never logged.

use std::time::Duration;

use axum::http::{HeaderMap, HeaderValue};
use sha2::{Digest as _, Sha256};
use time::OffsetDateTime;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::agent_profile::clean;
use crate::app::AppState;
use crate::caller::Caller;
use crate::console_sessions::web::{SignInRef, cookie_named, random_token};
use crate::db::Database;
use crate::db::sql::{self, PgConnection};
use crate::notify::email::{self, Content, Tone};
use crate::notify::mailer::OutboundMail;
use crate::problem::{ApiError, Kind};
use crate::second_step::SignInKey;

/// The cookie a browser is recognized by. `__Host-`: only this origin can set it.
pub const DEVICE_COOKIE: &str = "__Host-ls_device";
/// The longest life browsers give a cookie; every sign-in starts it again.
const COOKIE_DAYS: u32 = 400;
/// How long a device that is not used stays on the list.
pub const LISTED_DAYS: i32 = 90;
/// Longest wait for the mail service: the browser is waiting to be let in.
const MAIL_TIMEOUT: Duration = Duration::from_secs(5);

/// The device cookie's value. No `Debug`.
pub struct Token(Zeroizing<String>);

impl Token {
    /// The browser's own, or a new one when it has none (or something else under that name).
    pub fn of(headers: &HeaderMap) -> Result<Self, ApiError> {
        if let Some(known) = Self::sent(headers) {
            return Ok(known);
        }
        let new = random_token().ok_or_else(|| ApiError::bare(Kind::Unavailable))?;
        Ok(Self(Zeroizing::new(new)))
    }

    /// The one the browser sent, if it has the shape of ours.
    pub fn sent(headers: &HeaderMap) -> Option<Self> {
        let v = cookie_named(headers, DEVICE_COOKIE)?;
        let ours = v.len() == 43
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
        ours.then(|| Self(Zeroizing::new(v.to_owned())))
    }

    /// `Set-Cookie`, with its life started again.
    pub fn set_cookie(&self) -> Option<HeaderValue> {
        let age = u64::from(COOKIE_DAYS) * 24 * 60 * 60;
        HeaderValue::from_str(&format!(
            "{DEVICE_COOKIE}={}; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age={age}",
            self.0.as_str()
        ))
        .ok()
    }

    /// What is stored: different for each user of the same browser.
    fn hash(&self, user_id: Uuid) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(user_id.as_bytes());
        h.update(self.0.as_bytes());
        h.finalize().into()
    }
}

/// What a browser says about itself, as it said it.
#[derive(Default, Clone, PartialEq, Eq)]
pub struct Facts {
    pub user_agent: Option<String>,
    /// `Sec-CH-UA`: its brands (Chromium browsers only).
    pub brands: Option<String>,
    /// `Sec-CH-UA-Platform`.
    pub platform: Option<String>,
    /// `Sec-CH-UA-Mobile`.
    pub mobile: Option<bool>,
    /// The console said so: an iPad presents itself as a Mac.
    pub tablet: bool,
}

impl Facts {
    pub fn of(headers: &HeaderMap, caller: &Caller, tablet: bool) -> Self {
        let text = |name: &str, max| clean(headers.get(name)?.to_str().ok()?, max);
        Self {
            user_agent: caller.user_agent.clone(),
            brands: text("sec-ch-ua", 512),
            platform: text("sec-ch-ua-platform", 64),
            mobile: text("sec-ch-ua-mobile", 8).map(|v| v == "?1"),
            tablet,
        }
    }

    /// What to call the device. A better reading here renames devices recorded long ago too.
    pub fn read(&self) -> Reading {
        let ua = self.user_agent.as_deref().unwrap_or("");
        let has = |s: &str| ua.contains(s);
        let brand = |s: &str| {
            self.brands
                .as_deref()
                .is_some_and(|b| b.contains(&format!("\"{s}\"")))
        };
        // Most browsers also claim to be Chrome or Safari, so the particular names come first.
        let browser = if brand("Microsoft Edge") || has("Edg/") || has("EdgA/") || has("EdgiOS/") {
            Some("Edge")
        } else if brand("Opera") || has("OPR/") {
            Some("Opera")
        } else if brand("Brave") {
            Some("Brave")
        } else if brand("Vivaldi") || has("Vivaldi/") {
            Some("Vivaldi")
        } else if brand("Samsung Internet") || has("SamsungBrowser/") {
            Some("Samsung Internet")
        } else if has("Firefox/") || has("FxiOS/") {
            Some("Firefox")
        } else if brand("Google Chrome") || has("Chrome/") || has("CriOS/") {
            Some("Chrome")
        } else if brand("Chromium") {
            Some("Chromium")
        } else if has("Safari/") {
            Some("Safari")
        } else {
            None
        };
        let platform = self.platform.as_deref().map(|p| p.trim_matches('"'));
        let mac = platform == Some("macOS") || has("Macintosh");
        let os = if has("iPhone") {
            Some("iOS")
        } else if has("iPad") || (mac && self.tablet) {
            Some("iPadOS")
        } else if platform == Some("Android") || has("Android") {
            Some("Android")
        } else if mac {
            Some("macOS")
        } else if platform == Some("Windows") || has("Windows") {
            Some("Windows")
        } else if matches!(platform, Some("Chrome OS" | "ChromeOS")) || has("CrOS") {
            Some("ChromeOS")
        } else if platform == Some("Linux") || has("Linux") {
            Some("Linux")
        } else {
            None
        };
        let kind = match os {
            _ if self.tablet => "tablet",
            Some("iOS") => "phone",
            Some("iPadOS") => "tablet",
            Some("Android") if self.mobile.unwrap_or(has("Mobile")) => "phone",
            Some("Android") => "tablet",
            Some(_) => "computer",
            None => "unknown",
        };
        Reading { kind, browser, os }
    }
}

/// A device in words. Each is an open list: later versions may say more.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reading {
    /// `computer`, `phone`, `tablet` or `unknown`.
    pub kind: &'static str,
    pub browser: Option<&'static str>,
    pub os: Option<&'static str>,
}

impl Reading {
    /// `Chrome on macOS`.
    fn name(self) -> String {
        match (self.browser, self.os) {
            (Some(b), Some(os)) => format!("{b} on {os}"),
            (Some(one), None) | (None, Some(one)) => one.to_owned(),
            (None, None) => "An unknown browser".to_owned(),
        }
    }
}

/// What became of a sign-in handed to [`record`].
pub(crate) enum Recorded {
    /// The user signed this sign-in out from another device, and has not entered their password at the issuer since.
    Refused,
    Known(SignInRef),
    /// The first sign-in from this browser. `first`: the user had no device before, so there is nothing to compare with
    /// and no email about it.
    New {
        sign_in: SignInRef,
        first: bool,
    },
}

impl Recorded {
    pub(crate) fn sign_in(&self) -> Option<SignInRef> {
        match self {
            Self::Refused => None,
            Self::Known(s) | Self::New { sign_in: s, .. } => Some(*s),
        }
    }
}

/// Note that `user_id` signed in from the browser holding `token`. `key` is the sign-in at the issuer and `auth_time`
/// when the user last proved themselves there, if it says.
pub(crate) async fn record(
    db: &Database,
    user_id: Uuid,
    key: SignInKey,
    auth_time: Option<i64>,
    token: &Token,
    facts: Facts,
    caller: &Caller,
) -> Result<Recorded, ApiError> {
    // A key without the issuer's mark is the same for all of the user's sign-ins, so it can refuse none of them; without
    // `auth_time` nothing would tell a password entered since, and the user could never get back in.
    let signed_in_at = auth_time
        .filter(|_| key.is_marked())
        .and_then(|t| OffsetDateTime::from_unix_timestamp(t).ok());
    let hash = token.hash(user_id);
    let (ip, location) = (caller.ip.clone(), caller.location.clone());
    db.with_account(user_id, move |c| {
        Box::pin(async move {
            if let Some(at) = signed_in_at {
                let revoked: bool = sql::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM user_sign_ins \
                      WHERE user_id = $1 AND sign_in = $2 AND revoked_at >= $3)",
                )
                .bind(user_id)
                .bind(key.bytes())
                .bind(at)
                .fetch_one(&mut *c)
                .await?;
                if revoked {
                    return Ok(Recorded::Refused);
                }
            }
            let had_one: bool =
                sql::query_scalar("SELECT EXISTS (SELECT 1 FROM user_devices WHERE user_id = $1)")
                    .bind(user_id)
                    .fetch_one(&mut *c)
                    .await?;
            let (device, new): (Uuid, bool) = sql::query_as(
                "INSERT INTO user_devices (user_id, token_hash, user_agent, ua_brands, ua_platform, ua_mobile, \
                                           ua_tablet, last_ip, last_location) \
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) \
                 ON CONFLICT (user_id, token_hash) WHERE forgotten_at IS NULL DO UPDATE \
                    SET user_agent = EXCLUDED.user_agent, ua_brands = EXCLUDED.ua_brands, \
                        ua_platform = EXCLUDED.ua_platform, ua_mobile = EXCLUDED.ua_mobile, \
                        ua_tablet = EXCLUDED.ua_tablet, last_ip = EXCLUDED.last_ip, \
                        last_location = EXCLUDED.last_location, last_seen_at = now() \
                 RETURNING id, xmax = 0",
            )
            .bind(user_id)
            .bind(hash.as_slice())
            .bind(facts.user_agent)
            .bind(facts.brands)
            .bind(facts.platform)
            .bind(facts.mobile)
            .bind(facts.tablet)
            .bind(ip)
            .bind(location)
            .fetch_one(&mut *c)
            .await?;
            let id: Uuid = sql::query_scalar(
                "INSERT INTO user_sign_ins (user_id, device_id, sign_in) VALUES ($1, $2, $3) RETURNING id",
            )
            .bind(user_id)
            .bind(device)
            .bind(key.bytes())
            .fetch_one(&mut *c)
            .await?;
            let sign_in = SignInRef { user_id, id };
            if !new {
                return Ok(Recorded::Known(sign_in));
            }
            crate::audit::append_account(c, user_id, &crate::audit::auth_device_added(user_id))
                .await?;
            Ok(Recorded::New {
                sign_in,
                first: !had_one,
            })
        })
    })
    .await
}

/// The device of `sign_in` is in use now. `false` when that sign-in was signed out from another device.
pub(crate) async fn seen(
    db: &Database,
    sign_in: SignInRef,
    caller: &Caller,
) -> Result<bool, ApiError> {
    let SignInRef { user_id, id } = sign_in;
    let (ip, location) = (caller.ip.clone(), caller.location.clone());
    db.with_account(user_id, move |c| {
        Box::pin(async move {
            let live = sql::query(
                "UPDATE user_devices d SET last_seen_at = now(), last_ip = $3, last_location = $4 \
                   FROM user_sign_ins s \
                  WHERE s.user_id = $1 AND s.id = $2 AND s.revoked_at IS NULL \
                    AND d.user_id = s.user_id AND d.id = s.device_id",
            )
            .bind(user_id)
            .bind(id)
            .bind(ip)
            .bind(location)
            .execute(c)
            .await?
            .rows_affected();
            Ok(live == 1)
        })
    })
    .await
}

/// Mark sign-ins as signed out from elsewhere, on `device` or on every one, except the sign-in `own` the user is asking
/// from: their issuer sessions no longer let a browser in without the password, and their 2FA codes stop counting.
pub(crate) async fn revoke(
    c: &mut PgConnection,
    user_id: Uuid,
    device: Option<Uuid>,
    own: Option<&[u8]>,
) -> sql::Result<()> {
    sql::query(
        "WITH ended AS ( \
             UPDATE user_sign_ins SET revoked_at = now() \
              WHERE user_id = $1 AND ($2::uuid IS NULL OR device_id = $2) AND revoked_at IS NULL \
                AND ($3::bytea IS NULL OR sign_in <> $3) \
             RETURNING sign_in) \
         UPDATE proven_sign_ins p SET expires_at = now() FROM ended \
          WHERE p.user_id = $1 AND p.sign_in = ended.sign_in AND p.expires_at > now()",
    )
    .bind(user_id)
    .bind(device)
    .bind(own)
    .execute(c)
    .await?;
    Ok(())
}

const FOOTER: &str = "Locksmith sends this for every sign-in from a browser it has not seen before, and it cannot be \
                      turned off. A private window, or a browser whose cookies were cleared, counts as new.";

/// Email the user that a new device signed in. A mail that cannot be sent never stops the sign-in.
pub(crate) async fn tell(
    state: &AppState,
    user_id: Uuid,
    to: &str,
    facts: &Facts,
    caller: &Caller,
) {
    let Some(mailer) = state.mailer() else {
        return;
    };
    let time_zone: Result<Option<String>, sql::Error> = state
        .db()
        .with_account(user_id, move |c| {
            Box::pin(async move {
                sql::query_scalar("SELECT time_zone FROM users WHERE id = $1")
                    .bind(user_id)
                    .fetch_one(c)
                    .await
            })
        })
        .await;
    // Without it the mail gives the time in UTC.
    let time_zone = time_zone.unwrap_or(None);
    let now = OffsetDateTime::now_utc();
    let mail = new_device_mail(
        to,
        facts,
        caller,
        &email::when(&crate::notify::iso_millis(now), time_zone.as_deref()),
        email::console_link(state.emailed_console_url(), "account"),
    );
    if !matches!(
        tokio::time::timeout(MAIL_TIMEOUT, mailer.send(&mail)).await,
        Ok(Ok(()))
    ) {
        tracing::warn!(user_id = %user_id, "new device email not sent");
    }
}

fn new_device_mail(
    to: &str,
    facts: &Facts,
    caller: &Caller,
    when: &str,
    href: Option<String>,
) -> OutboundMail {
    let device = facts.read().name();
    let title = "New sign-in to your Locksmith account".to_owned();
    let product = "New device".to_owned();
    let body = "Your account was signed in to from a browser we have not seen before. If it was you, there is nothing \
                to do. If it was not, sign that device out under Devices in your user settings, then change the \
                password of your sign-in service."
        .to_owned();
    let mut rows = vec![
        ("Device".to_owned(), device),
        ("When".to_owned(), when.to_owned()),
    ];
    if let Some(ip) = &caller.ip {
        rows.push(("IP address".to_owned(), ip.clone()));
    }
    if let Some(place) = &caller.location {
        rows.push(("Location".to_owned(), place.clone()));
    }
    let mut text = format!("Locksmith · {product}\n\n{title}\n\n{body}\n\n");
    for (name, v) in &rows {
        text.push_str(&format!("{name}: {v}\n"));
    }
    if let Some(href) = &href {
        text.push_str(&format!("\nOpen in Locksmith: {href}\n"));
    }
    text.push_str(&format!("\n--\n{FOOTER}\n"));
    let html = email::html(&Content {
        workspace: "Locksmith".to_owned(),
        product,
        icon: None,
        tone: Tone::Brand,
        title: title.clone(),
        body,
        rows,
        href,
        footer: FOOTER.to_owned(),
    });
    OutboundMail {
        to: to.to_owned(),
        subject: title,
        html,
        text,
        idempotency_key: format!("new-device-{}", Uuid::now_v7()),
        inline: email::inline_images(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(ua: &str) -> (&'static str, String) {
        let r = Facts {
            user_agent: Some(ua.to_owned()),
            ..Facts::default()
        }
        .read();
        (r.kind, r.name())
    }

    #[test]
    fn a_device_is_named_from_what_the_browser_says() {
        const KHTML: &str = "AppleWebKit/537.36 (KHTML, like Gecko)";
        for (ua, kind, name) in [
            (
                format!("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) {KHTML} Chrome/143.0.0.0 Safari/537.36"),
                "computer",
                "Chrome on macOS",
            ),
            (
                format!("Mozilla/5.0 (Windows NT 10.0; Win64; x64) {KHTML} Chrome/143.0.0.0 Safari/537.36 Edg/143.0.0.0"),
                "computer",
                "Edge on Windows",
            ),
            (
                "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Gecko/20100101 Firefox/145.0".to_owned(),
                "computer",
                "Firefox on Linux",
            ),
            (
                format!("Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) {KHTML} Chrome/143.0.0.0 Safari/537.36"),
                "computer",
                "Chrome on ChromeOS",
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1".to_owned(),
                "phone",
                "Safari on iOS",
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/143.0 Mobile/15E148 Safari/604.1".to_owned(),
                "phone",
                "Chrome on iOS",
            ),
            (
                format!("Mozilla/5.0 (Linux; Android 10; K) {KHTML} Chrome/143.0.0.0 Mobile Safari/537.36"),
                "phone",
                "Chrome on Android",
            ),
            (
                format!("Mozilla/5.0 (Linux; Android 10; K) {KHTML} SamsungBrowser/28.0 Chrome/130.0.0.0 Safari/537.36"),
                "tablet",
                "Samsung Internet on Android",
            ),
            ("curl/8.0".to_owned(), "unknown", "An unknown browser"),
        ] {
            assert_eq!(read(&ua), (kind, name.to_owned()), "{ua}");
        }
    }

    #[test]
    fn hints_say_what_the_user_agent_hides() {
        let mac = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15";
        let mut f = Facts {
            user_agent: Some(mac.to_owned()),
            tablet: true,
            ..Facts::default()
        };
        assert_eq!((f.read().kind, f.read().os), ("tablet", Some("iPadOS")));
        f.tablet = false;
        assert_eq!((f.read().kind, f.read().os), ("computer", Some("macOS")));

        let mut h = HeaderMap::new();
        for (name, v) in [
            (
                "sec-ch-ua",
                "\"Chromium\";v=\"143\", \"Brave\";v=\"143\", \"Not A(Brand\";v=\"24\"",
            ),
            ("sec-ch-ua-platform", "\"Windows\""),
            ("sec-ch-ua-mobile", "?0"),
        ] {
            h.insert(name, HeaderValue::from_static(v));
        }
        let f = Facts::of(&h, &Caller::default(), false);
        assert_eq!(f.mobile, Some(false));
        assert_eq!(f.read().name(), "Brave on Windows");
    }

    #[test]
    fn the_cookie_is_kept_when_it_is_ours_and_replaced_when_it_is_not() {
        let with = |v: &str| {
            let mut h = HeaderMap::new();
            h.insert(
                "cookie",
                HeaderValue::from_str(&format!("{DEVICE_COOKIE}={v}")).unwrap(),
            );
            h
        };
        let own = "d".repeat(43);
        let t = Token::of(&with(&own)).unwrap();
        assert_eq!(t.0.as_str(), own);
        assert!(Token::sent(&with("short")).is_none());
        assert!(Token::sent(&HeaderMap::new()).is_none());
        let new = Token::of(&with("short")).unwrap();
        let set = new.set_cookie().unwrap();
        let set = set.to_str().unwrap();
        for part in [
            "__Host-ls_device=",
            "HttpOnly",
            "Secure",
            "SameSite=Lax",
            "Path=/",
            "Max-Age=34560000",
        ] {
            assert!(set.contains(part), "{part}");
        }
        let (a, b) = (Uuid::from_u128(1), Uuid::from_u128(2));
        assert_eq!(t.hash(a), t.hash(a));
        assert_ne!(
            t.hash(a),
            t.hash(b),
            "two users of one browser are not linked"
        );
    }

    #[test]
    fn the_email_says_which_device_when_and_where() {
        let caller = Caller {
            ip: Some("203.0.113.7".to_owned()),
            location: Some("Haifa, IL".to_owned()),
            ..Caller::default()
        };
        let link = email::console_link(Some("https://console.example.test"), "account");
        let m = new_device_mail("a@acme.test", &Facts::default(), &caller, "today", link);
        for part in [
            "Device: An unknown browser",
            "When: today",
            "IP address: 203.0.113.7",
            "Location: Haifa, IL",
            "https://console.example.test/#/account",
        ] {
            assert!(m.text.contains(part), "{part}: {}", m.text);
        }
        assert!(m.html.contains("203.0.113.7"));
    }
}
