//! The calling agent's grants (S4 task 2.1, design decision 4).
//!
//! [`GrantSource`] reads an agent's unexpired grants; [`ControlPlane`] serves them from the
//! internal grants endpoint with the gateway service token. A call is checked against the grants on
//! the secrets it uses ([`GrantSource::grants_on`]), never the agent's whole list, so the check costs the same
//! however many secrets the agent may use. `GET /v1/grants` and `list_my_keys` read the list in pages
//! ([`GrantSource::page`]) and return it to the
//! agent with the origin each secret may be sent to through this gateway: ids, names, modes,
//! expiry and origins only, never a value.
//!
//! [`GrantCache`] keeps an agent's grants on each secret for at most [`MAX_CACHE_TTL`] (design decision 4), so
//! a revoked grant stops working within that time; `/v1/relay` checks [`allows_relay`] before any
//! material fetch or unwrap (S4 task 2.2).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ls_agent_token::limits::{Effect, GitAccess, Limits, McpAccess};
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tracing::Instrument;
use uuid::Uuid;

use crate::config::PgBinding;
use crate::decrypt::{BoxFuture, ControlPlane, Internal};
use crate::relay::{Relay, error};
use crate::ttl::MAX_CACHE_TTL;

/// Largest grants response read: one of [`KEYS_PER_READ`] secrets, or one page.
const MAX_GRANTS_RESPONSE: usize = 4 * 1024 * 1024;
/// Most secrets one read names; more are read in several.
const KEYS_PER_READ: usize = 50;
/// Grants per page when the whole list is read.
const LIST_PAGE: usize = 1000;
/// Most pages of one list, so a control plane that never ends it is not read for ever.
const MAX_LIST_PAGES: usize = 1000;

/// Characters after `sec_` in a public id. The control plane refuses a read that names anything else.
const PUBLIC_ID_CHARS: usize = 14;

/// A secret as a caller names it: its id, or its public id (`sec_...`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum KeyName {
    Id(Uuid),
    Public(String),
}

impl KeyName {
    /// `None` for text that names no secret.
    pub fn parse(s: &str) -> Option<Self> {
        if let Ok(id) = Uuid::parse_str(s) {
            return Some(Self::Id(id));
        }
        let tail = s.strip_prefix("sec_")?;
        (tail.len() == PUBLIC_ID_CHARS && tail.bytes().all(|b| b.is_ascii_alphanumeric()))
            .then(|| Self::Public(s.to_owned()))
    }

    /// Whether `g` is on this secret.
    pub fn names(&self, g: &Grant) -> bool {
        match self {
            Self::Id(id) => g.secret_id == *id,
            Self::Public(p) => g.secret_public_id.as_ref() == Some(p),
        }
    }
}

impl From<Uuid> for KeyName {
    fn from(id: Uuid) -> Self {
        Self::Id(id)
    }
}

impl std::fmt::Display for KeyName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Id(id) => id.fmt(f),
            Self::Public(p) => f.write_str(p),
        }
    }
}

/// `ids` as names, each once.
pub fn key_names(ids: impl IntoIterator<Item = Uuid>) -> Vec<KeyName> {
    let ids: std::collections::BTreeSet<Uuid> = ids.into_iter().collect();
    ids.into_iter().map(KeyName::Id).collect()
}

/// One unexpired grant as the control plane reports it. Ids, a name and a mode.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Grant {
    pub grant_id: Uuid,
    pub secret_id: Uuid,
    /// The secret's public id (`sec_...`); `None` from a control plane that does not report it.
    #[serde(default)]
    pub secret_public_id: Option<String>,
    pub secret_name: String,
    /// The secret's project and environment, by name; `None` from a control plane that does not report them.
    #[serde(default)]
    pub project_name: Option<String>,
    #[serde(default)]
    pub environment_name: Option<String>,
    pub mode: String,
    /// The allow-list of a `delegate` grant (D2); `None` for `relay`.
    #[serde(default)]
    pub scope: Option<crate::aws_policy::AwsGrantScope>,
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    /// The secret's newest version (c1-connect-agent), so an agent can relay without knowing
    /// version numbers; `None` from a control plane that does not report it, or with no version.
    #[serde(default)]
    pub current_version: Option<u32>,
    /// Limits every call through this grant must pass (agent data model v2, V5): the agent's own, then the
    /// grant's. Empty from a control plane that does not report them, or when none are set.
    #[serde(default)]
    pub limits: Vec<ls_agent_token::limits::Limits>,
    /// How many of `limits`, from the front, are the agent's own (0 or 1), so its rates count by agent and not
    /// by grant.
    #[serde(default)]
    pub agent_docs: usize,
    /// The grant each of the other `limits` is on, in the same order: this one, or one on the whole environment or
    /// project whose limits hold here too. Empty from a control plane that does not report them: this grant's.
    #[serde(default)]
    pub limit_grants: Vec<Uuid>,
}

impl Grant {
    /// Unexpired at `now` (the control plane filters too; a cached copy must re-check).
    pub fn active_at(&self, now: OffsetDateTime) -> bool {
        self.expires_at.is_none_or(|e| e > now)
    }
}

/// The only mode `/v1/relay` serves.
pub const MODE_RELAY: &str = "relay";
/// The only mode `/v1/aws/credentials` serves (D2).
pub const MODE_DELEGATE: &str = "delegate";

/// The unexpired `delegate` grant for `secret_id` at `now`, if any (the first, in the control
/// plane's order).
pub fn delegate_grant(grants: &[Grant], secret_id: Uuid, now: OffsetDateTime) -> Option<&Grant> {
    grants
        .iter()
        .find(|g| g.secret_id == secret_id && g.mode == MODE_DELEGATE && g.active_at(now))
}

/// The seconds left of access that ends at `expires_at`; `None` when it has no end.
pub fn seconds_left(expires_at: Option<OffsetDateTime>, now: OffsetDateTime) -> Option<u32> {
    expires_at.map(|e| u32::try_from((e - now).whole_seconds().max(0)).unwrap_or(u32::MAX))
}

/// Why the limits on a grant refused a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LimitRefusal {
    /// A rule denies it, or no rule allows it.
    Denied,
    /// A rule wants a person's approval first: the SHA-256 (lowercase hex) of that rule as read, so an approval of
    /// the rule lets through the calls it holds, and no other.
    ApprovalRequired { rule_sha256: String },
    /// An allowing rule's rate is used up for this window.
    RateLimited,
}

impl LimitRefusal {
    /// The error slug the agent sees.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Denied => "limit_denied",
            Self::ApprovalRequired { .. } => "approval_required",
            Self::RateLimited => "rate_limited",
        }
    }
}

/// Calls counted against the rates of allowing rules, in fixed windows. An agent's own document is counted by agent
/// (whichever key it reaches), a grant's by agent and grant. Each gateway counts on its own, so with several
/// gateways an agent may make up to that many times the rate.
#[derive(Default)]
pub struct LimitCounter {
    windows: std::sync::Mutex<std::collections::HashMap<LimitKey, Window>>,
}

/// Agent, grant (nil for the agent's own document), document and rule.
pub type LimitKey = (Uuid, Uuid, usize, usize);

#[derive(Clone, Copy)]
struct Window {
    /// When this window ends, in Unix seconds.
    ends: u64,
    calls: u32,
}

/// Most windows kept; past it the ended ones are dropped, then the ones that end soonest.
const MAX_WINDOWS: usize = 100_000;

impl LimitCounter {
    /// Count one call against every rate, or against none: `false` when any of them is used up for its window.
    pub fn take_all(
        &self,
        rates: &[(LimitKey, ls_agent_token::limits::Rate)],
        now_secs: u64,
    ) -> bool {
        let mut w = self
            .windows
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let fresh = |rate: ls_agent_token::limits::Rate| {
            let per = rate.per.seconds();
            (now_secs / per + 1) * per
        };
        let room = rates.iter().all(|(key, rate)| match w.get(key) {
            Some(win) if win.ends == fresh(*rate) => win.calls < rate.max,
            _ => true,
        });
        if !room {
            return false;
        }
        if w.len() + rates.len() > MAX_WINDOWS {
            w.retain(|_, win| win.ends > now_secs);
            if w.len() + rates.len() > MAX_WINDOWS {
                // Every window is live: drop the half that ends soonest, so the map stays bounded.
                let mut ends: Vec<u64> = w.values().map(|win| win.ends).collect();
                let mid = ends.len() / 2;
                let (_, cut, _) = ends.select_nth_unstable(mid);
                let cut = *cut;
                w.retain(|_, win| win.ends > cut);
            }
        }
        for (key, rate) in rates {
            let ends = fresh(*rate);
            let win = w.entry(*key).or_insert(Window { ends, calls: 0 });
            if win.ends != ends {
                *win = Window { ends, calls: 0 };
            }
            win.calls += 1;
        }
        true
    }
}

/// The counter every relay of this process shares.
pub fn limit_counter() -> &'static LimitCounter {
    static COUNTER: std::sync::OnceLock<LimitCounter> = std::sync::OnceLock::new();
    COUNTER.get_or_init(LimitCounter::default)
}

/// Check the limits on the agent's relay grants for every secret one call uses (the agent's own and each grant's).
/// `None` lets it through, and counts it once against every rate that allowed it; a refused call counts nothing.
pub fn limit_refusal(
    counter: &LimitCounter,
    agent_id: Uuid,
    grants: &[Grant],
    secret_ids: &[Uuid],
    now: OffsetDateTime,
    call: ls_agent_token::limits::Call<'_>,
) -> Option<LimitRefusal> {
    use ls_agent_token::limits::{Combined, decide_all};
    let mut rates: Vec<(LimitKey, ls_agent_token::limits::Rate)> = Vec::new();
    // The first rule that holds the call for approval, by its SHA-256 as read (lowercase hex), so an approval of
    // that rule lets through the calls it holds, and no other.
    let mut approve: Option<String> = None;
    for &secret_id in secret_ids {
        let Some(grant) = grants
            .iter()
            .find(|g| g.secret_id == secret_id && g.mode == MODE_RELAY && g.active_at(now))
        else {
            continue;
        };
        match decide_all(&grant.limits, call) {
            Combined::Deny => return Some(LimitRefusal::Denied),
            Combined::Approve { doc, rule } => {
                if approve.is_none() {
                    use sha2::Digest as _;
                    let json = grant
                        .limits
                        .get(doc)
                        .and_then(|d| d.rules.get(rule))
                        .and_then(|r| serde_json::to_vec(r).ok())
                        .unwrap_or_default();
                    let digest = sha2::Sha256::digest(&json);
                    approve = Some(digest.iter().map(|b| format!("{b:02x}")).collect());
                }
            }
            Combined::Allow { rates: allowed } => {
                for (doc, rule, rate) in allowed {
                    // A grant's rate is one budget across every key it holds for, so its place in this key's list
                    // is no part of the counter's name.
                    let (owner, doc) = match doc.checked_sub(grant.agent_docs) {
                        None => (Uuid::nil(), doc),
                        Some(i) => match grant.limit_grants.get(i) {
                            Some(on) => (*on, 0),
                            None => (grant.grant_id, i),
                        },
                    };
                    let key = (agent_id, owner, doc, rule);
                    if !rates.iter().any(|(k, _)| *k == key) {
                        rates.push((key, rate));
                    }
                }
            }
        }
    }
    if let Some(rule_sha256) = approve {
        return Some(LimitRefusal::ApprovalRequired { rule_sha256 });
    }
    if rates.is_empty() {
        return None;
    }
    let secs = u64::try_from(now.unix_timestamp()).unwrap_or(0);
    (!counter.take_all(&rates, secs)).then_some(LimitRefusal::RateLimited)
}

/// Whether the agent's grant for `secret_id` carries rules on its HTTP calls (its own or its agent's).
pub fn limited(grants: &[Grant], secret_id: Uuid, mode: &str, now: OffsetDateTime) -> bool {
    grants.iter().any(|g| {
        g.secret_id == secret_id
            && g.mode == mode
            && g.active_at(now)
            && g.limits.iter().any(|l| !l.rules.is_empty())
    })
}

/// The strictest thing the limits on the agent's grants for `secret_id` (each grant's own and the agent's) say of a
/// kind of access; `open` when none limits it, and nothing without an unexpired grant.
fn strictest<T: Ord + Copy>(
    grants: &[Grant],
    secret_id: Uuid,
    mode: &str,
    now: OffsetDateTime,
    open: T,
    says: impl Fn(&ls_agent_token::limits::Limits) -> T,
) -> Option<T> {
    grants
        .iter()
        .filter(|g| g.secret_id == secret_id && g.mode == mode && g.active_at(now))
        .map(|g| g.limits.iter().map(&says).max().unwrap_or(open))
        .max()
}

/// What the agent may do over Git with `secret_id`; nothing without a grant.
pub fn git_access(grants: &[Grant], secret_id: Uuid, now: OffsetDateTime) -> Option<GitAccess> {
    strictest(
        grants,
        secret_id,
        MODE_RELAY,
        now,
        GitAccess::Allow,
        Limits::git,
    )
}

/// Whether the agent may connect to a database with `secret_id`; nothing without a grant.
pub fn database_access(grants: &[Grant], secret_id: Uuid, now: OffsetDateTime) -> Option<Effect> {
    strictest(
        grants,
        secret_id,
        MODE_RELAY,
        now,
        Effect::Allow,
        Limits::databases,
    )
}

/// Whether the agent may get cloud credentials from `secret_id`; nothing without a delegate grant.
pub fn cloud_access(grants: &[Grant], secret_id: Uuid, now: OffsetDateTime) -> Option<Effect> {
    strictest(
        grants,
        secret_id,
        MODE_DELEGATE,
        now,
        Effect::Allow,
        Limits::cloud,
    )
}

/// Whether the agent may use an MCP server that takes `secret_id`; the server's own rules decide the rest.
pub fn allows_mcp(grants: &[Grant], secret_id: Uuid, now: OffsetDateTime) -> bool {
    strictest(
        grants,
        secret_id,
        MODE_RELAY,
        now,
        McpAccess::Rules,
        Limits::mcp,
    ) == Some(McpAccess::Rules)
}

/// Whether `grants` hold an unexpired relay grant for `secret_id` at `now`.
pub fn allows_relay(grants: &[Grant], secret_id: Uuid, now: OffsetDateTime) -> bool {
    grants
        .iter()
        .any(|g| g.secret_id == secret_id && g.mode == MODE_RELAY && g.active_at(now))
}

/// Why grants could not be read. Carries no response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantError {
    /// The control plane refused the service token.
    Denied,
    /// Unreachable, timed out or an unexpected status.
    Unavailable,
    /// The answer did not parse or names another agent.
    BadResponse,
}

impl GrantError {
    /// Stable, secret-free label for logs.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Denied => "denied",
            Self::Unavailable => "unavailable",
            Self::BadResponse => "bad_response",
        }
    }
}

/// One key of the agent's list, to show it. It has no scope or limits, so no call can be checked against it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ListedGrant {
    pub secret_id: Uuid,
    #[serde(default)]
    pub secret_public_id: Option<String>,
    pub secret_name: String,
    #[serde(default)]
    pub project_name: Option<String>,
    #[serde(default)]
    pub environment_name: Option<String>,
    pub mode: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    #[serde(default)]
    pub current_version: Option<u32>,
}

/// One page of the agent's list; `next` is the `after` of the following one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrantPage {
    pub items: Vec<ListedGrant>,
    pub next: Option<String>,
}

/// Whether `s` has the shape of a page's cursor (base64url of a secret's id and one byte), so an agent that made one
/// up is told so, and nothing else goes in a URL.
pub fn valid_cursor(s: &str) -> bool {
    URL_SAFE_NO_PAD.decode(s).is_ok_and(|b| b.len() == 17)
}

/// Reads an agent's unexpired grants.
pub trait GrantSource: Send + Sync {
    /// The agent's grants on `keys`, and on no other secret. A key it holds no grant on is left out.
    fn grants_on(
        &self,
        agent_id: Uuid,
        keys: Vec<KeyName>,
    ) -> BoxFuture<'_, Result<Vec<Grant>, GrantError>>;

    /// The same read, never served from a cache. Long-lived sessions use it to re-check a grant,
    /// so a revocation is seen on the next check and not one cache TTL later.
    fn grants_on_uncached(
        &self,
        agent_id: Uuid,
        keys: Vec<KeyName>,
    ) -> BoxFuture<'_, Result<Vec<Grant>, GrantError>> {
        self.grants_on(agent_id, keys)
    }

    /// At most `limit` of the agent's grants, after the cursor `after`. Never cached.
    fn page(
        &self,
        agent_id: Uuid,
        limit: usize,
        after: Option<String>,
    ) -> BoxFuture<'_, Result<GrantPage, GrantError>>;
}

#[derive(Deserialize)]
struct GrantSetJson<T> {
    agent_id: Uuid,
    items: Vec<T>,
    /// Only on a page, and absent on the last one.
    #[serde(default)]
    next: Option<String>,
}

/// Parse the internal endpoint's answer and check it is for `agent_id`.
fn parse_grants<T: serde::de::DeserializeOwned>(
    body: &[u8],
    agent_id: Uuid,
) -> Result<GrantSetJson<T>, GrantError> {
    let set: GrantSetJson<T> = serde_json::from_slice(body).map_err(|_| GrantError::BadResponse)?;
    if set.agent_id != agent_id || set.next.as_deref().is_some_and(|n| !valid_cursor(n)) {
        return Err(GrantError::BadResponse);
    }
    Ok(set)
}

impl ControlPlane {
    async fn read_grants<T: serde::de::DeserializeOwned>(
        &self,
        agent_id: Uuid,
        query: &str,
    ) -> Result<GrantSetJson<T>, GrantError> {
        let path = format!("internal/v1/agents/{agent_id}/grants?{query}");
        match self.internal_get(&path, MAX_GRANTS_RESPONSE).await {
            Ok(body) => parse_grants(&body, agent_id),
            // The agent was deleted (or never existed in this org): it holds no grants.
            Err(Internal::NotFound) => Ok(GrantSetJson {
                agent_id,
                items: Vec::new(),
                next: None,
            }),
            Err(Internal::Denied) => Err(GrantError::Denied),
            Err(Internal::Unavailable) => Err(GrantError::Unavailable),
            Err(Internal::BadResponse) => Err(GrantError::BadResponse),
        }
    }

    async fn agent_grants_on(
        &self,
        agent_id: Uuid,
        keys: &[KeyName],
    ) -> Result<Vec<Grant>, GrantError> {
        let mut out = Vec::new();
        for some in keys.chunks(KEYS_PER_READ) {
            let names: Vec<String> = some.iter().map(KeyName::to_string).collect();
            let set = self
                .read_grants::<Grant>(agent_id, &format!("secrets={}", names.join(",")))
                .await?;
            // A control plane older than `secrets` answers with every grant.
            out.extend(
                set.items
                    .into_iter()
                    .filter(|g| some.iter().any(|k| k.names(g))),
            );
        }
        Ok(out)
    }

    async fn agent_grant_page(
        &self,
        agent_id: Uuid,
        limit: usize,
        after: Option<String>,
    ) -> Result<GrantPage, GrantError> {
        let mut query = format!("limit={limit}");
        if let Some(after) = after {
            query = format!("{query}&after={after}");
        }
        // A control plane older than pages answers with every grant and no `next`.
        let set = self.read_grants(agent_id, &query).await?;
        Ok(GrantPage {
            items: set.items,
            next: set.next,
        })
    }
}

impl GrantSource for ControlPlane {
    fn grants_on(
        &self,
        agent_id: Uuid,
        keys: Vec<KeyName>,
    ) -> BoxFuture<'_, Result<Vec<Grant>, GrantError>> {
        Box::pin(async move { self.agent_grants_on(agent_id, &keys).await })
    }

    fn page(
        &self,
        agent_id: Uuid,
        limit: usize,
        after: Option<String>,
    ) -> BoxFuture<'_, Result<GrantPage, GrantError>> {
        Box::pin(self.agent_grant_page(agent_id, limit, after))
    }
}

/// Every grant of the agent, read in pages.
async fn whole_list(
    source: &dyn GrantSource,
    agent_id: Uuid,
) -> Result<Vec<ListedGrant>, GrantError> {
    let mut all = Vec::new();
    let mut after = None;
    for _ in 0..MAX_LIST_PAGES {
        let page = source.page(agent_id, LIST_PAGE, after).await?;
        all.extend(page.items);
        after = page.next;
        if after.is_none() {
            return Ok(all);
        }
    }
    Err(GrantError::BadResponse)
}

/// Grant cache bounds.
#[derive(Debug, Clone, Copy)]
pub struct GrantCacheSettings {
    /// Clamped to [`MAX_CACHE_TTL`]; zero disables caching.
    pub ttl: Duration,
    pub max_entries: usize,
}

impl Default for GrantCacheSettings {
    fn default() -> Self {
        Self {
            ttl: MAX_CACHE_TTL,
            max_entries: 50_000,
        }
    }
}

struct CachedSet {
    grants: Vec<Grant>,
    fetched: Instant,
}

/// An agent and a secret, as the caller named it.
type CacheKey = (Uuid, KeyName);

/// A [`GrantSource`] that serves an agent's grants on a secret from memory for at most the TTL (that it
/// holds none too, so a new grant may also take up to the TTL to be usable). Errors are never cached.
/// Expiry inside a cached set is re-checked by the caller ([`Grant::active_at`]).
pub struct GrantCache {
    source: Arc<dyn GrantSource>,
    settings: GrantCacheSettings,
    entries: Mutex<HashMap<CacheKey, CachedSet>>,
}

impl GrantCache {
    pub fn new(source: Arc<dyn GrantSource>, settings: GrantCacheSettings) -> Self {
        Self {
            source,
            settings: GrantCacheSettings {
                ttl: settings.ttl.min(MAX_CACHE_TTL),
                ..settings
            },
            entries: Mutex::new(HashMap::new()),
        }
    }

    pub fn ttl(&self) -> Duration {
        self.settings.ttl
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<CacheKey, CachedSet>> {
        // A panic while holding the lock cannot leave a half-written entry; keep serving.
        self.entries.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn fresh(&self, e: &CachedSet, now: Instant) -> bool {
        now.saturating_duration_since(e.fetched) < self.settings.ttl
    }

    fn get_at(&self, key: &CacheKey, now: Instant) -> Option<Vec<Grant>> {
        let mut map = self.lock();
        match map.get(key) {
            Some(e) if self.fresh(e, now) => Some(e.grants.clone()),
            Some(_) => {
                map.remove(key);
                None
            }
            None => None,
        }
    }

    fn insert_at(&self, key: CacheKey, grants: Vec<Grant>, now: Instant) {
        let max = self.settings.max_entries;
        if max == 0 || self.settings.ttl.is_zero() {
            return;
        }
        let mut map = self.lock();
        // Expiry sweep only when the map is full and would otherwise evict (not on every
        // miss): below the bound an insert stays O(1) under the mutex. Stale entries below the
        // bound are never served ([`Self::get_at`] checks freshness) and are dropped on their next
        // read or the next sweep. Refreshing a key already in the map replaces it and evicts nothing.
        if map.len() >= max && !map.contains_key(&key) {
            map.retain(|_, e| self.fresh(e, now));
            if map.len() >= max {
                // Every entry is live: drop the oldest tenth at once, so a full map is not scanned for
                // every insert.
                let mut fetched: Vec<Instant> = map.values().map(|e| e.fetched).collect();
                let (_, cut, _) = fetched.select_nth_unstable(max / 10);
                let cut = *cut;
                map.retain(|_, e| e.fetched > cut);
            }
        }
        map.insert(
            key,
            CachedSet {
                grants,
                fetched: now,
            },
        );
    }

    /// Read `keys` from the source and keep the answer, so one revoked grant is not served to other callers either.
    async fn fetch(&self, agent_id: Uuid, keys: Vec<KeyName>) -> Result<Vec<Grant>, GrantError> {
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        // Stamp the entries with the time the fetch started, so they never outlive the TTL
        // measured from when the control plane was asked.
        let started = Instant::now();
        let grants = self.source.grants_on(agent_id, keys.clone()).await?;
        for key in keys {
            let on: Vec<Grant> = grants.iter().filter(|g| key.names(g)).cloned().collect();
            // A key asked for by its public id is used by its id next.
            if let (KeyName::Public(_), Some(g)) = (&key, on.first()) {
                self.insert_at((agent_id, KeyName::Id(g.secret_id)), on.clone(), started);
            }
            self.insert_at((agent_id, key), on, started);
        }
        Ok(grants)
    }

    async fn read(&self, agent_id: Uuid, keys: Vec<KeyName>) -> Result<Vec<Grant>, GrantError> {
        let now = Instant::now();
        let (mut held, mut missing) = (Vec::new(), Vec::new());
        for key in keys {
            let key = (agent_id, key);
            match self.get_at(&key, now) {
                Some(grants) => held.extend(grants),
                None => missing.push(key.1),
            }
        }
        held.extend(self.fetch(agent_id, missing).await?);
        Ok(held)
    }
}

impl GrantSource for GrantCache {
    fn grants_on(
        &self,
        agent_id: Uuid,
        keys: Vec<KeyName>,
    ) -> BoxFuture<'_, Result<Vec<Grant>, GrantError>> {
        Box::pin(self.read(agent_id, keys))
    }

    fn grants_on_uncached(
        &self,
        agent_id: Uuid,
        keys: Vec<KeyName>,
    ) -> BoxFuture<'_, Result<Vec<Grant>, GrantError>> {
        Box::pin(self.fetch(agent_id, keys))
    }

    fn page(
        &self,
        agent_id: Uuid,
        limit: usize,
        after: Option<String>,
    ) -> BoxFuture<'_, Result<GrantPage, GrantError>> {
        self.source.page(agent_id, limit, after)
    }
}

/// `GET /v1/grants` response: what the calling agent may use.
#[derive(Debug, Serialize, Deserialize)]
pub struct GrantList {
    pub agent_id: Uuid,
    pub grants: Vec<GrantView>,
}

/// One grant as the agent sees it. No value, ever.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct GrantView {
    pub secret_id: Uuid,
    /// The secret's public id (`sec_...`), as the console shows it; `smith relay --secret-id` takes it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_id: Option<String>,
    pub secret_name: String,
    /// The secret's project and environment, so two keys with one name can be told apart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub environment: Option<String>,
    pub mode: String,
    #[serde(with = "time::serde::rfc3339::option")]
    pub expires_at: Option<OffsetDateTime>,
    /// The origin this gateway sends the secret to ([`AWS_ORIGIN`] for calls it signs for AWS,
    /// [`crate::gcp_calls::ORIGIN`] for Google Cloud, `ssh://user@host:port` for an SSH key, which signs in there
    /// and is sent nowhere); `null` when this gateway has no binding for
    /// it (the grant cannot be used here).
    pub allowed_origin: Option<String>,
    /// For the login of a database: the name `query_database` and the Postgres listener know it by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database: Option<String>,
    /// The secret's newest version, when the control plane reports it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_version: Option<u32>,
}

/// Where the gateway signs calls for an AWS key or role: any AWS service address.
const AWS_ORIGIN: &str = "https://*.amazonaws.com";

/// The agent's unexpired grants as it sees them (shared by `/v1/grants` and the MCP
/// `list_my_keys` tool). No value, ever.
pub(crate) fn grant_views(relay: &Relay, grants: Vec<ListedGrant>) -> Vec<GrantView> {
    let now = OffsetDateTime::now_utc();
    grants
        .into_iter()
        .filter(|g| g.expires_at.is_none_or(|e| e > now))
        .map(|g| {
            let to = relay.bindings().relay_for(g.secret_id);
            // Where it signs in for the agent, and the version it uses.
            let cloud = match to {
                None if g.mode == MODE_RELAY => {
                    let bindings = relay.bindings();
                    bindings
                        .aws_for_secret(g.secret_id)
                        .map(|b| (AWS_ORIGIN, b.version))
                        .or_else(|| {
                            bindings
                                .gcp_for_secret(g.secret_id)
                                .map(|_| (crate::gcp_calls::ORIGIN, 1))
                        })
                }
                _ => None,
            };
            let server = match (to, cloud) {
                (None, None) if g.mode == MODE_RELAY => {
                    relay.bindings().ssh_for_secret(g.secret_id)
                }
                _ => None,
            };
            let database = match (to, cloud, server) {
                (None, None, None) if g.mode == MODE_RELAY => {
                    relay.bindings().pg_for_secret(g.secret_id)
                }
                _ => None,
            };
            GrantView {
                database: database.map(|b| b.name.clone()),
                allowed_origin: to
                    .map(|b| b.origin.clone())
                    .or_else(|| cloud.map(|(origin, _)| origin.to_owned()))
                    .or_else(|| server.map(crate::ssh_sign::SshBinding::origin))
                    .or_else(|| database.map(PgBinding::origin)),
                secret_id: g.secret_id,
                public_id: g.secret_public_id,
                secret_name: g.secret_name,
                project: g.project_name,
                environment: g.environment_name,
                mode: g.mode,
                expires_at: g.expires_at,
                // A cloud role has no version, and clients take a key with none for one with no value yet.
                current_version: g.current_version.or(cloud.map(|(_, version)| version)),
            }
        })
        .collect()
}

async fn list(relay: &Relay, headers: &HeaderMap, request_id: &str) -> Response {
    let agent = match relay.auth().authenticate(headers).await {
        Ok(a) => a,
        Err(e) => {
            tracing::info!(reason = e.as_str(), "agent token refused");
            return crate::relay::auth_refused(e, request_id);
        }
    };
    let span = tracing::info_span!(
        "list_grants",
        request_id = %request_id,
        agent_id = %agent.agent_id
    );
    let read = whole_list(relay.grants(), agent.agent_id)
        .instrument(span.clone())
        .await;
    let _entered = span.enter();
    let grants = match read {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(reason = e.as_str(), "agent grants could not be read");
            return error(StatusCode::BAD_GATEWAY, "grants_unavailable", request_id);
        }
    };
    let grants = grant_views(relay, grants);
    tracing::info!(grants = grants.len(), "agent grants listed");
    let mut r = (
        StatusCode::OK,
        Json(GrantList {
            agent_id: agent.agent_id,
            grants,
        }),
    )
        .into_response();
    if let Ok(v) = request_id.parse() {
        r.headers_mut().insert("x-request-id", v);
    }
    r
}

/// Axum entry point: `503` until the gateway is configured.
pub async fn route(State(state): State<crate::app::AppState>, headers: HeaderMap) -> Response {
    let request_id = Uuid::new_v4().to_string();
    match state.relay() {
        Some(relay) => list(&relay, &headers, &request_id).await,
        None => error(StatusCode::SERVICE_UNAVAILABLE, "unavailable", &request_id),
    }
}

#[cfg(test)]
pub mod testkit {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// Grants by agent; `fail` makes every read fail, `fail_next` that many of the next ones.
    #[derive(Default)]
    pub struct StubGrants {
        pub by_agent: Mutex<HashMap<Uuid, Vec<Grant>>>,
        pub fail: bool,
        pub fail_next: AtomicUsize,
        pub calls: AtomicUsize,
    }

    impl StubGrants {
        pub fn set(&self, agent: Uuid, grants: Vec<Grant>) {
            self.by_agent.lock().unwrap().insert(agent, grants);
        }

        pub fn calls(&self) -> usize {
            self.calls.load(Ordering::SeqCst)
        }
    }

    impl StubGrants {
        fn all(&self, agent_id: Uuid) -> Result<Vec<Grant>, GrantError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let next = self
                .fail_next
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1));
            if self.fail || next.is_ok() {
                return Err(GrantError::Unavailable);
            }
            let by_agent = self.by_agent.lock().unwrap();
            Ok(by_agent.get(&agent_id).cloned().unwrap_or_default())
        }
    }

    impl GrantSource for StubGrants {
        fn grants_on(
            &self,
            agent_id: Uuid,
            keys: Vec<KeyName>,
        ) -> BoxFuture<'_, Result<Vec<Grant>, GrantError>> {
            let r = self.all(agent_id).map(|mut all| {
                all.retain(|g| keys.iter().any(|k| k.names(g)));
                all
            });
            Box::pin(async move { r })
        }

        /// Pages in the order set; the cursor holds the place of the next one.
        fn page(
            &self,
            agent_id: Uuid,
            limit: usize,
            after: Option<String>,
        ) -> BoxFuture<'_, Result<GrantPage, GrantError>> {
            let from = after.map_or(0, |a| usize::from(URL_SAFE_NO_PAD.decode(a).unwrap()[0]));
            let cursor = |at: usize| {
                let mut bytes = [0; 17];
                bytes[0] = u8::try_from(at).unwrap();
                URL_SAFE_NO_PAD.encode(bytes)
            };
            let r = self.all(agent_id).map(|all| GrantPage {
                next: (from + limit < all.len()).then(|| cursor(from + limit)),
                items: all
                    .into_iter()
                    .skip(from)
                    .take(limit)
                    .map(|g| ListedGrant {
                        secret_id: g.secret_id,
                        secret_public_id: g.secret_public_id,
                        secret_name: g.secret_name,
                        project_name: g.project_name,
                        environment_name: g.environment_name,
                        mode: g.mode,
                        expires_at: g.expires_at,
                        current_version: g.current_version,
                    })
                    .collect(),
            });
            Box::pin(async move { r })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use secrecy::SecretString;
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    const ORG: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000b1);
    const AGENT: Uuid = Uuid::from_u128(0x0197c1f0_0000_7000_8000_0000000000b2);

    #[tokio::test]
    async fn control_plane_grants_are_read_with_the_service_token() {
        let cp = MockServer::start().await;
        let secret = Uuid::now_v7();
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/agents/{AGENT}/grants")))
            .and(header(
                "authorization",
                format!("Bearer {}", "s".repeat(32)).as_str(),
            ))
            .and(header("x-locksmith-org", ORG.to_string().as_str()))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "agent_id": AGENT,
                "items": [{
                    "grant_id": Uuid::now_v7(), "secret_id": secret, "secret_name": "STRIPE_KEY",
                    "mode": "relay", "expires_at": "2099-01-01T00:00:00Z"
                }]
            })))
            .mount(&cp)
            .await;
        let other = Uuid::now_v7();
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/agents/{other}/grants")))
            .respond_with(ResponseTemplate::new(404))
            .mount(&cp)
            .await;
        let client = ControlPlane::new(
            cp.uri().parse().unwrap(),
            ORG,
            SecretString::from("s".repeat(32)),
        )
        .unwrap();
        let g = client.grants_on(AGENT, key_names([secret])).await.unwrap();
        assert_eq!(g.len(), 1);
        assert_eq!(
            (
                g[0].secret_id,
                g[0].secret_name.as_str(),
                g[0].mode.as_str()
            ),
            (secret, "STRIPE_KEY", "relay")
        );
        assert!(g[0].expires_at.is_some());
        assert_eq!(
            client.grants_on(other, key_names([secret])).await,
            Ok(Vec::new()),
            "deleted agent"
        );
    }

    fn grant(secret_id: Uuid, mode: &str, expires_at: Option<OffsetDateTime>) -> Grant {
        Grant {
            grant_id: Uuid::now_v7(),
            secret_id,
            secret_public_id: None,
            secret_name: "S".to_owned(),
            project_name: None,
            environment_name: None,
            mode: mode.to_owned(),
            scope: None,
            expires_at,
            current_version: None,
            limits: Vec::new(),
            agent_docs: 0,
            limit_grants: Vec::new(),
        }
    }

    fn limited_grant(secret_id: Uuid, docs: serde_json::Value, agent_docs: usize) -> Grant {
        Grant {
            limits: serde_json::from_value(docs).unwrap(),
            agent_docs,
            ..grant(secret_id, MODE_RELAY, None)
        }
    }

    fn get(path: &str) -> ls_agent_token::limits::Call<'_> {
        ls_agent_token::limits::Call {
            method: "GET",
            host: "api.example.com",
            path,
        }
    }

    /// Review of V5: the agent's own rate is one budget across every key it reaches, a refused call counts
    /// nothing, and a call that uses two keys is counted once.
    #[test]
    fn an_agents_own_rate_counts_by_agent_and_a_refusal_counts_nothing() {
        let counter = LimitCounter::default();
        let agent = Uuid::now_v7();
        let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
        let mine = serde_json::json!({"v": 1, "rules": [{"effect": "allow", "rate": {"max": 2, "per": "hour"}}]});
        let tight = serde_json::json!({"v": 1, "rules": [{"effect": "allow", "rate": {"max": 1, "per": "hour"}}]});
        let grants = vec![
            limited_grant(a, serde_json::json!([mine.clone()]), 1),
            limited_grant(b, serde_json::json!([mine, tight]), 1),
        ];
        let now = OffsetDateTime::now_utc();
        let take = |ids: &[Uuid]| limit_refusal(&counter, agent, &grants, ids, now, get("/x"));
        // One call using both keys counts once against the agent's rate and once against b's own.
        assert_eq!(take(&[a, b]), None);
        // b's own rate is used up: refused, and the agent's rate isn't counted for it.
        assert_eq!(take(&[b]), Some(LimitRefusal::RateLimited));
        assert_eq!(take(&[a]), None, "the agent had one call left");
        assert_eq!(
            take(&[a]),
            Some(LimitRefusal::RateLimited),
            "shared across keys"
        );
    }

    /// A project's rate, set by an admin, holds for a key with a grant of its own out of the same budget.
    #[test]
    fn a_scope_grants_rate_is_shared_with_a_key_granted_on_its_own() {
        let counter = LimitCounter::default();
        let agent = Uuid::now_v7();
        let (a, b, project) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let own = serde_json::json!({"v": 1, "rules": [{"effect": "allow"}]});
        let rate = serde_json::json!({"v": 1, "rules": [{"effect": "allow", "rate": {"max": 1, "per": "hour"}}]});
        let mut through_project = limited_grant(a, serde_json::json!([rate.clone()]), 0);
        through_project.limit_grants = vec![project];
        let mut on_its_own = limited_grant(b, serde_json::json!([own, rate]), 0);
        on_its_own.limit_grants = vec![on_its_own.grant_id, project];
        let grants = vec![through_project, on_its_own];
        let now = OffsetDateTime::now_utc();
        let take = |id: Uuid| limit_refusal(&counter, agent, &grants, &[id], now, get("/x"));
        assert_eq!(take(a), None);
        assert_eq!(take(b), Some(LimitRefusal::RateLimited));
    }

    #[test]
    fn windows_are_evicted_by_their_own_length() {
        use ls_agent_token::limits::{Per, Rate};
        let counter = LimitCounter::default();
        let hour = Rate {
            max: 1,
            per: Per::Hour,
        };
        let second = Rate {
            max: 1,
            per: Per::Second,
        };
        let key = |n: u128| (Uuid::from_u128(n), Uuid::nil(), 0, 0);
        let now = 1_000_000;
        assert!(counter.take_all(&[(key(0), hour)], now));
        // Fill the map with per-second windows that end at once.
        for n in 1..MAX_WINDOWS as u128 {
            assert!(counter.take_all(&[(key(n), second)], now));
        }
        // A second later the map is full; the ended per-second windows go, the live hour window stays.
        assert!(counter.take_all(&[(key(u128::MAX), second)], now + 1));
        assert!(
            !counter.take_all(&[(key(0), hour)], now + 1),
            "the hour's call is still counted"
        );
        assert!(counter.windows.lock().unwrap().len() < 10);
    }

    #[test]
    fn limits_answer_for_each_kind_of_access_and_the_strictest_holds() {
        let secret = Uuid::now_v7();
        let now = OffsetDateTime::now_utc();
        let relay = |docs| vec![limited_grant(secret, docs, 1)];
        let none = vec![grant(secret, MODE_RELAY, None)];
        let empty = vec![limited_grant(
            secret,
            serde_json::json!([{"v": 1, "rules": []}]),
            0,
        )];
        let some = vec![limited_grant(
            secret,
            serde_json::json!([{"v": 1, "rules": [{"effect": "allow"}]}]),
            1,
        )];
        for open in [&none, &empty] {
            assert_eq!(git_access(open, secret, now), Some(GitAccess::Allow));
            assert_eq!(database_access(open, secret, now), Some(Effect::Allow));
            assert!(allows_mcp(open, secret, now));
        }
        // Rules alone speak of HTTP calls: every other way of using the key is refused.
        assert!(allows_relay(&some, secret, now));
        assert_eq!(git_access(&some, secret, now), Some(GitAccess::Deny));
        assert_eq!(database_access(&some, secret, now), Some(Effect::Deny));
        assert!(!allows_mcp(&some, secret, now));

        let v2 = |git: &str, databases: &str, mcp: &str| {
            serde_json::json!({"v": 2, "rules": [{"effect": "deny"}], "git": git,
                "databases": databases, "cloud": "approve", "mcp": mcp})
        };
        let agent = v2("approve_delete", "allow", "rules");
        let one = relay(serde_json::json!([agent.clone()]));
        assert_eq!(
            git_access(&one, secret, now),
            Some(GitAccess::ApproveDelete)
        );
        assert_eq!(database_access(&one, secret, now), Some(Effect::Allow));
        assert!(allows_mcp(&one, secret, now));
        let both = relay(serde_json::json!([
            agent,
            v2("approve_push", "approve", "deny")
        ]));
        assert_eq!(git_access(&both, secret, now), Some(GitAccess::ApprovePush));
        assert_eq!(database_access(&both, secret, now), Some(Effect::Approve));
        assert!(!allows_mcp(&both, secret, now));

        // Cloud credentials are of a grant to delegate, and no grant is no access.
        assert_eq!(cloud_access(&both, secret, now), None);
        assert_eq!(git_access(&both, Uuid::now_v7(), now), None);
        let mut delegate = both;
        delegate[0].mode = MODE_DELEGATE.into();
        assert_eq!(cloud_access(&delegate, secret, now), Some(Effect::Approve));
        delegate[0].expires_at = Some(now - time::Duration::seconds(1));
        assert_eq!(cloud_access(&delegate, secret, now), None);
    }

    #[test]
    fn allows_relay_needs_an_unexpired_relay_grant_for_the_secret() {
        let secret = Uuid::now_v7();
        let now = OffsetDateTime::now_utc();
        let past = Some(now - time::Duration::seconds(1));
        let future = Some(now + time::Duration::seconds(60));
        assert!(allows_relay(&[grant(secret, "relay", None)], secret, now));
        assert!(allows_relay(&[grant(secret, "relay", future)], secret, now));
        assert!(!allows_relay(&[], secret, now));
        assert!(!allows_relay(&[grant(secret, "relay", past)], secret, now));
        assert!(
            !allows_relay(&[grant(secret, "relay", Some(now))], secret, now),
            "expiry is exclusive"
        );
        assert!(!allows_relay(&[grant(secret, "inject", None)], secret, now));
        assert!(!allows_relay(
            &[grant(Uuid::now_v7(), "relay", None)],
            secret,
            now
        ));
    }

    #[test]
    fn cache_ttl_is_at_most_ten_seconds() {
        let src = Arc::new(testkit::StubGrants::default());
        let c = GrantCache::new(
            src.clone(),
            GrantCacheSettings {
                ttl: Duration::from_secs(3600),
                max_entries: 10,
            },
        );
        assert_eq!(c.ttl(), MAX_CACHE_TTL);
        assert_eq!(MAX_CACHE_TTL, Duration::from_secs(10));
        assert_eq!(
            GrantCache::new(src, GrantCacheSettings::default()).ttl(),
            MAX_CACHE_TTL
        );
    }

    fn cache(src: Arc<testkit::StubGrants>, max_entries: usize) -> GrantCache {
        GrantCache::new(
            src,
            GrantCacheSettings {
                ttl: MAX_CACHE_TTL,
                max_entries,
            },
        )
    }

    /// The cache's name for the agent's grants on `secret`.
    fn held(secret: Uuid) -> CacheKey {
        (AGENT, KeyName::Id(secret))
    }

    #[test]
    fn cached_set_expires_at_the_ttl() {
        let c = cache(Arc::default(), 10);
        let t0 = Instant::now();
        let secret = Uuid::now_v7();
        let set = vec![grant(secret, "relay", None)];
        c.insert_at(held(secret), set.clone(), t0);
        assert_eq!(
            c.get_at(&held(secret), t0 + Duration::from_millis(9_999)),
            Some(set)
        );
        assert_eq!(
            c.get_at(&held(secret), t0 + MAX_CACHE_TTL),
            None,
            "gone at the TTL"
        );
        assert_eq!(c.get_at(&held(secret), t0), None, "and removed");
    }

    #[test]
    fn cache_is_bounded() {
        let c = cache(Arc::default(), 2);
        let t0 = Instant::now();
        let [a, b, d] = [(); 3].map(|()| held(Uuid::now_v7()));
        c.insert_at(a.clone(), Vec::new(), t0);
        c.insert_at(b.clone(), Vec::new(), t0 + Duration::from_millis(1));
        c.insert_at(d.clone(), Vec::new(), t0 + Duration::from_millis(2));
        let now = t0 + Duration::from_millis(3);
        assert_eq!(c.get_at(&a, now), None, "oldest evicted");
        assert!(c.get_at(&b, now).is_some() && c.get_at(&d, now).is_some());
    }

    #[test]
    fn cache_sweeps_expired_entries_only_when_full() {
        let c = cache(Arc::default(), 3);
        let t0 = Instant::now();
        let [a, b, d, e] = [(); 4].map(|()| held(Uuid::now_v7()));
        c.insert_at(a.clone(), Vec::new(), t0);
        c.insert_at(b.clone(), Vec::new(), t0 + Duration::from_secs(5));
        // `a` is stale but the map is below the bound: no sweep, and it is never served.
        let later = t0 + MAX_CACHE_TTL + Duration::from_secs(1);
        c.insert_at(d.clone(), Vec::new(), later);
        assert_eq!(c.lock().len(), 3, "no sweep below the bound");
        // Full: the sweep drops only the stale `a`; the fresh `b` and `d` survive.
        c.insert_at(e.clone(), Vec::new(), later);
        assert_eq!(c.lock().len(), 3);
        assert!(!c.lock().contains_key(&a), "stale entry swept");
        for k in [&b, &d, &e] {
            assert!(c.get_at(k, later).is_some());
        }
        // Refreshing a key already in a full map evicts nothing.
        c.insert_at(e, Vec::new(), later);
        assert_eq!(c.lock().len(), 3);
    }

    #[tokio::test]
    async fn uncached_read_sees_a_revocation_the_cache_still_hides() {
        let src = Arc::new(testkit::StubGrants::default());
        let secret = Uuid::now_v7();
        let key = || key_names([secret]);
        src.set(AGENT, vec![grant(secret, "relay", None)]);
        let c = cache(src.clone(), 10);
        assert_eq!(c.grants_on(AGENT, key()).await.unwrap().len(), 1);
        src.set(AGENT, Vec::new());
        let stale = c.grants_on(AGENT, key()).await.unwrap();
        assert_eq!(stale.len(), 1, "cache is stale");
        assert!(c.grants_on_uncached(AGENT, key()).await.unwrap().is_empty());
        let after = c.grants_on(AGENT, key()).await.unwrap();
        assert!(after.is_empty(), "cache refreshed");
    }

    #[tokio::test]
    async fn cache_serves_within_the_ttl_and_never_caches_errors() {
        let src = Arc::new(testkit::StubGrants::default());
        let secret = Uuid::now_v7();
        let key = || key_names([secret]);
        src.set(AGENT, vec![grant(secret, "relay", None)]);
        let c = cache(src.clone(), 10);
        assert_eq!(c.grants_on(AGENT, key()).await.unwrap().len(), 1);
        src.set(AGENT, Vec::new());
        assert_eq!(c.grants_on(AGENT, key()).await.unwrap().len(), 1, "cached");
        assert_eq!(src.calls(), 1);

        let failing = Arc::new(testkit::StubGrants {
            fail: true,
            ..testkit::StubGrants::default()
        });
        let c = cache(failing.clone(), 10);
        for _ in 0..2 {
            assert_eq!(
                c.grants_on(AGENT, key()).await,
                Err(GrantError::Unavailable)
            );
        }
        assert_eq!(failing.calls(), 2, "errors are not cached");

        let off = GrantCache::new(
            src.clone(),
            GrantCacheSettings {
                ttl: Duration::ZERO,
                max_entries: 10,
            },
        );
        off.grants_on(AGENT, key()).await.unwrap();
        off.grants_on(AGENT, key()).await.unwrap();
        assert_eq!(src.calls(), 3, "zero TTL disables caching");
    }

    /// Only the keys the cache does not hold are read, that an agent holds no grant on one is kept too, and a key
    /// named by its public id is then known by its id.
    #[tokio::test]
    async fn cache_reads_only_the_keys_it_does_not_hold() {
        let src = Arc::new(testkit::StubGrants::default());
        let (a, b, none) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
        let public = |id: &str| KeyName::parse(id).unwrap();
        src.set(
            AGENT,
            vec![
                Grant {
                    secret_public_id: Some("sec_83nuRe423j3Xn4".to_owned()),
                    ..grant(a, "relay", None)
                },
                grant(b, "relay", None),
            ],
        );
        let c = cache(src.clone(), 10);
        let got = c
            .grants_on(AGENT, vec![public("sec_83nuRe423j3Xn4")])
            .await
            .unwrap();
        assert_eq!(got[0].secret_id, a);
        assert_eq!(c.grants_on(AGENT, key_names([a])).await.unwrap(), got);
        assert_eq!(src.calls(), 1, "known by its id");
        assert_eq!(
            c.grants_on(AGENT, key_names([a, b])).await.unwrap().len(),
            2
        );
        assert_eq!(src.calls(), 2, "one read, for the other key");
        for _ in 0..2 {
            assert!(
                c.grants_on(AGENT, key_names([none]))
                    .await
                    .unwrap()
                    .is_empty()
            );
        }
        assert_eq!(src.calls(), 3, "no grant is kept too");
        assert!(c.grants_on(AGENT, Vec::new()).await.unwrap().is_empty());
        assert_eq!(src.calls(), 3, "no key, no read");
    }

    fn client(cp: &MockServer) -> ControlPlane {
        ControlPlane::new(
            cp.uri().parse().unwrap(),
            ORG,
            SecretString::from("s".repeat(32)),
        )
        .unwrap()
    }

    /// A public id for a made-up secret: `sec_` and 14 characters of its own.
    fn public_of(secret: Uuid) -> String {
        format!("sec_{}", &secret.simple().to_string()[18..])
    }

    fn item(secret: Uuid) -> serde_json::Value {
        serde_json::json!({"grant_id": Uuid::now_v7(), "secret_id": secret,
            "secret_public_id": public_of(secret), "secret_name": "PAYMENTS_PROVIDER_API_KEY",
            "project_name": "storefront", "environment_name": "production", "mode": "relay", "scope": null,
            "expires_at": null, "current_version": 3, "limits": [], "agent_docs": 0, "limit_grants": []})
    }

    /// An agent that may use 5,000 secrets: the check of a call names its keys, so the answer is as small as for an
    /// agent with one. Many keys are read in several calls, and grants on other secrets, which a control plane that
    /// does not know `secrets` sends, are left out.
    #[tokio::test]
    async fn a_check_reads_only_the_keys_it_names() {
        let cp = MockServer::start().await;
        let all: Vec<Uuid> = (0..5_000).map(|_| Uuid::now_v7()).collect();
        let asked = all.clone();
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/agents/{AGENT}/grants")))
            .respond_with(move |r: &wiremock::Request| {
                let (_, names) = r.url.query_pairs().find(|(k, _)| k == "secrets").unwrap();
                let names: Vec<&str> = names.split(',').collect();
                assert!(names.len() <= KEYS_PER_READ);
                let stray = Uuid::from_u128(7);
                let items: Vec<_> = asked
                    .iter()
                    .filter(|s| {
                        names.contains(&s.to_string().as_str())
                            || names.contains(&public_of(**s).as_str())
                    })
                    .chain([&stray])
                    .map(|s| item(*s))
                    .collect();
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({"agent_id": AGENT, "items": items}))
            })
            .mount(&cp)
            .await;
        let client = client(&cp);
        let public = KeyName::parse(&public_of(all[4_000])).unwrap();
        let got = client.grants_on(AGENT, vec![public]).await.unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].secret_id, all[4_000]);
        let many = client
            .grants_on(AGENT, key_names(all[..120].iter().copied()))
            .await
            .unwrap();
        assert_eq!(many.len(), 120);
        assert_eq!(cp.received_requests().await.unwrap().len(), 1 + 3);
    }

    /// The whole list is read page by page, and one that never ends is refused.
    #[tokio::test]
    async fn the_whole_list_is_read_in_pages() {
        let cp = MockServer::start().await;
        let all: Vec<Uuid> = (0..2_500).map(|_| Uuid::now_v7()).collect();
        let secrets = all.clone();
        let cursor = |n: u8| URL_SAFE_NO_PAD.encode([n; 17]);
        Mock::given(method("GET"))
            .and(path(format!("/internal/v1/agents/{AGENT}/grants")))
            .respond_with(move |r: &wiremock::Request| {
                let q: HashMap<_, _> = r.url.query_pairs().into_owned().collect();
                assert_eq!(q["limit"], LIST_PAGE.to_string());
                let at = q
                    .get("after")
                    .map_or(0, |a| URL_SAFE_NO_PAD.decode(a).unwrap()[0]);
                let mut pages = secrets.chunks(LIST_PAGE).skip(usize::from(at));
                let items: Vec<_> = pages.next().unwrap().iter().map(|s| item(*s)).collect();
                let mut body = serde_json::json!({"agent_id": AGENT, "items": items});
                if pages.next().is_some() {
                    body["next"] = cursor(at + 1).into();
                }
                ResponseTemplate::new(200).set_body_json(body)
            })
            .mount(&cp)
            .await;
        let list = whole_list(&client(&cp), AGENT).await.unwrap();
        let ids: Vec<Uuid> = list.iter().map(|g| g.secret_id).collect();
        assert_eq!(ids, all);
        assert_eq!(cp.received_requests().await.unwrap().len(), 3);

        struct Endless;
        impl GrantSource for Endless {
            fn grants_on(
                &self,
                _: Uuid,
                _: Vec<KeyName>,
            ) -> BoxFuture<'_, Result<Vec<Grant>, GrantError>> {
                Box::pin(async { Ok(Vec::new()) })
            }
            fn page(
                &self,
                _: Uuid,
                _: usize,
                _: Option<String>,
            ) -> BoxFuture<'_, Result<GrantPage, GrantError>> {
                Box::pin(async {
                    Ok(GrantPage {
                        items: Vec::new(),
                        next: Some("again".to_owned()),
                    })
                })
            }
        }
        assert_eq!(
            whole_list(&Endless, AGENT).await,
            Err(GrantError::BadResponse)
        );
    }

    #[test]
    fn only_ids_of_secrets_and_cursors_go_in_a_url() {
        for bad in [
            "",
            "sec_",
            "sec_abc",
            "sec_83nuRe423j3Xn4x",
            "sec_a,sec_b",
            "sec_a&limit=1",
            "prj_a",
            "STRIPE_KEY",
        ] {
            assert_eq!(KeyName::parse(bad), None, "{bad}");
        }
        assert!(valid_cursor(&URL_SAFE_NO_PAD.encode([1; 17])));
        for bad in ["", "50", "nope", "a&limit=1"] {
            assert!(!valid_cursor(bad), "{bad}");
        }
    }

    #[test]
    fn grants_for_another_agent_are_refused() {
        let body = serde_json::json!({ "agent_id": Uuid::now_v7(), "items": [] }).to_string();
        assert_eq!(
            parse_grants::<Grant>(body.as_bytes(), AGENT).err(),
            Some(GrantError::BadResponse)
        );
    }
}
