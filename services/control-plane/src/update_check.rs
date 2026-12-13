//! The update check of a self-hosted install (self-host-docker.md, decision SH-8).
//!
//! Once a day the server reads the public list of Locksmith releases from GitHub and keeps the newest one that is newer
//! than itself. Owners and admins see it in the console (`GET /v1/install/update`), and the server logs it once. The
//! request is a plain anonymous `GET` of a public page: it carries no install id, no version, no counts and no
//! secrets, so GitHub learns only that some address asked. `LOCKSMITH_UPDATE_CHECK=0` turns it off; the hosted
//! service never checks.

use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::Deserialize;
use time::OffsetDateTime;

/// The public release list. Releases that are drafts are not listed to anonymous callers.
pub const RELEASES_URL: &str =
    "https://api.github.com/repos/locksmith-hq/locksmith/releases?per_page=30";
/// Where a release's notes are, for the console's link.
const RELEASE_PAGE: &str = "https://github.com/locksmith-hq/locksmith/releases/tag/";
/// How often the server reads the list.
pub const EVERY: Duration = Duration::from_secs(24 * 60 * 60);
/// The first read waits this long after start, so a restart loop does not ask GitHub on every start.
const FIRST_AFTER: Duration = Duration::from_secs(5 * 60);
/// The list is small; anything bigger is not GitHub's answer.
const MAX_BODY: usize = 2 * 1024 * 1024;

/// A newer release than the running server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Newer {
    /// Without the leading `v`, for example `0.2.0`.
    pub version: String,
    /// The release's page, with its notes and upgrade steps.
    pub url: String,
}

#[derive(Debug, Default)]
struct Seen {
    newer: Option<Newer>,
    checked_at: Option<OffsetDateTime>,
    /// When the last read failed (no way out, an error from GitHub, a body that is not the list); `None` once a
    /// read works again.
    failed_at: Option<OffsetDateTime>,
}

/// What the check knows. Cheap to clone.
#[derive(Debug, Clone)]
pub struct UpdateCheck {
    current: semver::Version,
    seen: Arc<RwLock<Seen>>,
}

/// One entry of GitHub's release list; only what the check reads.
#[derive(Debug, Deserialize)]
struct Release {
    tag_name: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
}

impl UpdateCheck {
    /// The check for a server of version `current` (its `CARGO_PKG_VERSION`).
    pub fn new(current: &str) -> Option<Self> {
        Some(Self {
            current: semver::Version::parse(current).ok()?,
            seen: Arc::default(),
        })
    }

    /// The running version.
    pub fn current(&self) -> String {
        self.current.to_string()
    }

    /// The newest release newer than this server, and when the list was last read successfully.
    pub fn latest(&self) -> (Option<Newer>, Option<OffsetDateTime>) {
        let s = self.seen.read().unwrap_or_else(|p| p.into_inner());
        (s.newer.clone(), s.checked_at)
    }

    /// When the last read of the list failed; `None` when it worked or before the first read.
    pub fn failed_at(&self) -> Option<OffsetDateTime> {
        self.seen
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .failed_at
    }

    /// Note that reading the list at `at` failed. What was known before is kept.
    pub fn failed(&self, at: OffsetDateTime) {
        self.seen
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .failed_at = Some(at);
    }

    /// Take a release list (GitHub's JSON) read at `at`. Returns the newer release when it was not known before.
    pub fn record(
        &self,
        body: &[u8],
        at: OffsetDateTime,
    ) -> Result<Option<Newer>, serde_json::Error> {
        let releases: Vec<Release> = match serde_json::from_slice(body) {
            Ok(r) => r,
            Err(e) => {
                self.failed(at);
                return Err(e);
            }
        };
        let newer = newest(&self.current, &releases);
        let mut s = self.seen.write().unwrap_or_else(|p| p.into_inner());
        let fresh = newer.is_some() && s.newer != newer;
        s.newer = newer.clone();
        s.checked_at = Some(at);
        s.failed_at = None;
        Ok(newer.filter(|_| fresh))
    }

    /// Read the list now and then every [`EVERY`], for the life of the process. A failed read keeps what was known
    /// and is logged at debug: an install with no way out to the internet is normal.
    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let client = ls_http::builder().ok().and_then(|b| {
                // Other clients ignore the environment's proxy on purpose; this one request goes to one fixed public
                // address, and many installs reach the internet only through an egress proxy.
                let b = match egress_proxy(|k| std::env::var(k).ok()) {
                    Some(p) => b.proxy(p),
                    None => b,
                };
                b.connect_timeout(Duration::from_secs(5))
                    .timeout(Duration::from_secs(20))
                    .user_agent("locksmith-update-check")
                    .redirect(reqwest::redirect::Policy::none())
                    .build()
                    .ok()
            });
            let Some(client) = client else {
                tracing::warn!("update check: no HTTP client, so no update check");
                return;
            };
            let first = tokio::time::Instant::now() + FIRST_AFTER;
            let mut tick = tokio::time::interval_at(first, EVERY);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                match fetch(&client).await {
                    Ok(body) => match self.record(&body, OffsetDateTime::now_utc()) {
                        Ok(Some(n)) => tracing::info!(
                            current = %self.current,
                            latest = %n.version,
                            "Locksmith {} is out (this server runs {}): {}",
                            n.version,
                            self.current,
                            n.url
                        ),
                        Ok(None) => {}
                        Err(_) => tracing::debug!("update check: the release list did not parse"),
                    },
                    Err(reason) => {
                        self.failed(OffsetDateTime::now_utc());
                        tracing::debug!(reason, "update check: could not read the release list")
                    }
                }
            }
        })
    }
}

/// The proxy named by `HTTPS_PROXY` (or `https_proxy`), minus the hosts in `NO_PROXY`. `None` when unset or invalid.
fn egress_proxy(get: impl Fn(&str) -> Option<String>) -> Option<reqwest::Proxy> {
    let url = get("HTTPS_PROXY")
        .or_else(|| get("https_proxy"))
        .filter(|v| !v.trim().is_empty())?;
    let no_proxy = get("NO_PROXY")
        .or_else(|| get("no_proxy"))
        .unwrap_or_default();
    Some(
        reqwest::Proxy::https(url.trim())
            .ok()?
            .no_proxy(reqwest::NoProxy::from_string(&no_proxy)),
    )
}

async fn fetch(client: &reqwest::Client) -> Result<Vec<u8>, &'static str> {
    let resp = client
        .get(RELEASES_URL)
        .header("Accept", "application/vnd.github+json")
        .send()
        .await
        .map_err(|_| "request failed")?;
    if !resp.status().is_success() {
        return Err("not 200");
    }
    let body = resp.bytes().await.map_err(|_| "body failed")?;
    if body.len() > MAX_BODY {
        return Err("too big");
    }
    Ok(body.to_vec())
}

/// The newest release in `releases` that is newer than `current`. A pre-release counts only while the running
/// server is itself a pre-release or below 1.0 (every 0.x release is a pre-release on GitHub). A release candidate
/// (`0.2.0-rc.1`, for a staging soak) is offered only to a server that runs a pre-release itself.
fn newest(current: &semver::Version, releases: &[Release]) -> Option<Newer> {
    let betas = !current.pre.is_empty() || current.major == 0;
    releases
        .iter()
        .filter(|r| !r.draft && (betas || !r.prerelease))
        .filter_map(|r| {
            let v = semver::Version::parse(r.tag_name.strip_prefix('v')?).ok()?;
            Some((v, r))
        })
        .filter(|(v, _)| !v.pre.as_str().starts_with("rc") || !current.pre.is_empty())
        .filter(|(v, _)| v > current)
        .max_by(|(a, _), (b, _)| a.cmp(b))
        .map(|(v, r)| Newer {
            version: v.to_string(),
            url: format!("{RELEASE_PAGE}{}", r.tag_name),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(tags: &[(&str, bool)]) -> Vec<u8> {
        let items: Vec<_> = tags
            .iter()
            .map(|(t, pre)| serde_json::json!({"tag_name": t, "draft": false, "prerelease": pre, "body": "notes"}))
            .collect();
        serde_json::to_vec(&items).unwrap()
    }

    #[test]
    fn takes_the_proxy_from_https_proxy() {
        let env = |pairs: &'static [(&'static str, &'static str)]| {
            move |k: &str| {
                pairs
                    .iter()
                    .find(|(n, _)| *n == k)
                    .map(|(_, v)| (*v).to_owned())
            }
        };
        assert!(egress_proxy(env(&[])).is_none());
        assert!(egress_proxy(env(&[("HTTPS_PROXY", " ")])).is_none());
        assert!(egress_proxy(env(&[("HTTPS_PROXY", "http://proxy.corp:3128")])).is_some());
        assert!(
            egress_proxy(env(&[
                ("https_proxy", "http://proxy.corp:3128"),
                ("NO_PROXY", ".corp")
            ]))
            .is_some()
        );
    }

    #[test]
    fn finds_the_newest_newer_release() {
        let c = UpdateCheck::new("0.1.0-beta.7").unwrap();
        let body = list(&[
            ("v0.1.0-beta.6", true),
            ("v0.2.0", true),
            ("v0.1.0", true),
            ("not-a-version", false),
        ]);
        let n = c
            .record(&body, OffsetDateTime::UNIX_EPOCH)
            .unwrap()
            .unwrap();
        assert_eq!(n.version, "0.2.0");
        assert_eq!(
            n.url,
            "https://github.com/locksmith-hq/locksmith/releases/tag/v0.2.0"
        );
        assert_eq!(c.latest().0, Some(n));
        assert_eq!(c.latest().1, Some(OffsetDateTime::UNIX_EPOCH));
    }

    #[test]
    fn reports_a_release_once() {
        let c = UpdateCheck::new("0.1.0").unwrap();
        let body = list(&[("v0.2.0", true)]);
        assert!(
            c.record(&body, OffsetDateTime::UNIX_EPOCH)
                .unwrap()
                .is_some()
        );
        assert!(
            c.record(&body, OffsetDateTime::UNIX_EPOCH)
                .unwrap()
                .is_none()
        );
        assert!(c.latest().0.is_some(), "still shown in the console");
    }

    #[test]
    fn up_to_date_and_older_releases_show_nothing() {
        let c = UpdateCheck::new("0.2.0").unwrap();
        assert!(
            c.record(
                &list(&[("v0.2.0", true), ("v0.1.0", true)]),
                OffsetDateTime::UNIX_EPOCH
            )
            .unwrap()
            .is_none()
        );
        assert_eq!(c.latest().0, None);
        assert!(c.latest().1.is_some());
    }

    #[test]
    fn a_stable_server_skips_pre_releases_and_drafts() {
        let c = UpdateCheck::new("1.2.0").unwrap();
        let mut items: Vec<serde_json::Value> =
            serde_json::from_slice(&list(&[("v1.3.0-beta.1", true)])).unwrap();
        items.push(serde_json::json!({"tag_name": "v1.4.0", "draft": true, "prerelease": false}));
        assert!(
            c.record(
                &serde_json::to_vec(&items).unwrap(),
                OffsetDateTime::UNIX_EPOCH
            )
            .unwrap()
            .is_none()
        );
        let n = c
            .record(&list(&[("v1.2.1", false)]), OffsetDateTime::UNIX_EPOCH)
            .unwrap();
        assert_eq!(n.map(|n| n.version).as_deref(), Some("1.2.1"));
    }

    #[test]
    fn a_release_candidate_is_offered_only_to_a_pre_release_server() {
        let releases = list(&[("v0.2.0-rc.1", true), ("v0.1.1", true)]);
        let stable = UpdateCheck::new("0.1.0").unwrap();
        let n = stable
            .record(&releases, OffsetDateTime::UNIX_EPOCH)
            .unwrap();
        assert_eq!(n.map(|n| n.version).as_deref(), Some("0.1.1"));
        let rc = UpdateCheck::new("0.2.0-rc.0").unwrap();
        let n = rc.record(&releases, OffsetDateTime::UNIX_EPOCH).unwrap();
        assert_eq!(n.map(|n| n.version).as_deref(), Some("0.2.0-rc.1"));
    }

    #[test]
    fn a_body_that_is_not_a_list_keeps_what_was_known() {
        let c = UpdateCheck::new("0.1.0").unwrap();
        c.record(&list(&[("v0.2.0", true)]), OffsetDateTime::UNIX_EPOCH)
            .unwrap();
        assert!(
            c.record(
                b"{\"message\":\"rate limited\"}",
                OffsetDateTime::UNIX_EPOCH
            )
            .is_err()
        );
        assert_eq!(c.latest().0.map(|n| n.version).as_deref(), Some("0.2.0"));
        assert_eq!(c.failed_at(), Some(OffsetDateTime::UNIX_EPOCH));
    }

    #[test]
    fn a_failed_read_is_kept_until_a_read_works() {
        let c = UpdateCheck::new("0.1.0").unwrap();
        assert_eq!(c.failed_at(), None);
        let later = OffsetDateTime::UNIX_EPOCH + time::Duration::days(1);
        c.failed(OffsetDateTime::UNIX_EPOCH);
        assert_eq!(c.failed_at(), Some(OffsetDateTime::UNIX_EPOCH));
        assert_eq!(c.latest(), (None, None), "nothing was read yet");
        c.record(&list(&[("v0.1.0", true)]), later).unwrap();
        assert_eq!(c.failed_at(), None);
        assert_eq!(c.latest().1, Some(later));
    }
}
