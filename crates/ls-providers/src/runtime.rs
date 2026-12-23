//! The shared runtime: everything an integration does besides the four provider calls, written once.
//!
//! - [`plan_sync`] / [`apply_sync`]: push an environment to a provider. Locksmith only changes keys it manages
//!   (created before, or taken over by the user); a key the provider already had is left alone unless the policy
//!   says otherwise, and so is anything outside the naming rule.
//! - [`plan_import`]: bring a provider's keys into an environment, with a filter, a prefix strip and an overwrite
//!   policy. Writing the result is the caller's job (seal to the environment key, post ciphertext).
//!
//! A plan holds names and actions only, so it can be shown and logged. Comparing values to find "unchanged" happens
//! here, in memory, where the values are already open (the CLI or the gateway).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use regex::Regex;
use zeroize::Zeroizing;

use crate::Provider;
use crate::error::ProviderError;
use crate::manifest::{Granularity, Manifest};
use crate::model::{Item, RemoteKey, Scope, SecretBytes};

/// What to do with a key the provider already has but Locksmith does not manage.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Existing {
    /// Leave it, and report it in the plan (default, IN-7).
    #[default]
    Skip,
    /// Overwrite it and manage it from now on.
    TakeOver,
    /// Refuse to apply while any exists.
    Fail,
}

/// What to do with a managed key that was removed in Locksmith.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Deletion {
    /// Delete it on the provider (default, IN-8), when the provider can delete.
    #[default]
    DeleteManaged,
    /// Leave it there, unmanaged.
    Keep,
}

/// How keys are named on the provider's side and how values map to entries.
#[derive(Debug, Clone)]
pub struct SyncOptions {
    /// Put before / after every key. `{env}` and `{project}` are replaced by the names in [`SyncNames`].
    pub prefix: String,
    pub suffix: String,
    pub granularity: Granularity,
    /// The entry name when `granularity` is `JsonBlob`.
    pub blob_name: Option<String>,
    pub existing: Existing,
    pub deletion: Deletion,
    /// Remote names the user chose to take over one by one.
    pub take_over: BTreeSet<String>,
}

impl Default for SyncOptions {
    fn default() -> Self {
        Self {
            prefix: String::new(),
            suffix: String::new(),
            granularity: Granularity::PerKey,
            blob_name: None,
            existing: Existing::Skip,
            deletion: Deletion::DeleteManaged,
            take_over: BTreeSet::new(),
        }
    }
}

/// Names the naming rule may use.
#[derive(Debug, Clone, Default)]
pub struct SyncNames {
    pub env: String,
    pub project: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Create,
    Update,
    Unchanged,
    Delete,
    /// The provider has the key and Locksmith does not manage it (policy `Fail`).
    Conflict,
    /// The provider has the key and Locksmith does not manage it: left alone.
    SkipUnmanaged,
    /// The name breaks the provider's naming rule.
    SkipInvalidName,
    /// Removed in Locksmith, kept on the provider (policy `Keep`, or the provider cannot delete).
    KeepRemoved,
    /// Another key already maps to the same name (case folding, a prefix, an expanded JSON member): this one is not
    /// written, so no write silently replaces another.
    SkipDuplicate,
}

impl Action {
    pub fn slug(self) -> &'static str {
        match self {
            Self::Create => "create",
            Self::Update => "update",
            Self::Unchanged => "unchanged",
            Self::Delete => "delete",
            Self::Conflict => "conflict",
            Self::SkipUnmanaged => "skip_unmanaged",
            Self::SkipInvalidName => "skip_invalid_name",
            Self::KeepRemoved => "keep_removed",
            Self::SkipDuplicate => "skip_duplicate",
        }
    }

    fn writes(self) -> bool {
        matches!(self, Self::Create | Self::Update)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// The name on the provider's side.
    pub remote: String,
    /// The Locksmith key it comes from (none for a deletion or a JSON blob).
    pub local: Option<String>,
    pub action: Action,
    pub remote_id: Option<String>,
}

/// A plan: names and actions, no values.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Plan {
    pub steps: Vec<Step>,
}

impl Plan {
    pub fn count(&self, a: Action) -> usize {
        self.steps.iter().filter(|s| s.action == a).count()
    }

    pub fn has_conflicts(&self) -> bool {
        self.count(Action::Conflict) > 0
    }
}

/// The remote name for a Locksmith key, or `None` when it breaks the provider's naming rule.
pub fn remote_name(
    m: &Manifest,
    opts: &SyncOptions,
    names: &SyncNames,
    key: &str,
) -> Option<String> {
    let fill = |s: &str| {
        s.replace("{env}", &names.env)
            .replace("{project}", &names.project)
    };
    let n = m.naming.spell(&format!(
        "{}{}{}",
        fill(&opts.prefix),
        key,
        fill(&opts.suffix)
    ));
    if n.is_empty() || m.naming.max_len.is_some_and(|l| n.chars().count() > l) {
        return None;
    }
    if let Some(rule) = &m.naming.allowed
        && !Regex::new(rule).ok()?.is_match(&n)
    {
        return None;
    }
    Some(n)
}

/// The JSON object of an environment, for `JsonBlob` granularity. Zeroized on drop.
pub fn blob_value(desired: &[(String, SecretBytes)]) -> Result<Zeroizing<String>, ProviderError> {
    let mut map = serde_json::Map::new();
    for (k, v) in desired {
        let s = std::str::from_utf8(v.expose()).map_err(|_| ProviderError::Invalid)?;
        map.insert(k.clone(), serde_json::Value::String(s.to_owned()));
    }
    Ok(Zeroizing::new(serde_json::Value::Object(map).to_string()))
}

/// Plan a sync. `remote` is the provider's listing; `remote_values` its values when it can return them (for
/// "unchanged"); `managed` the remote names Locksmith manages for this sync.
pub fn plan_sync(
    m: &Manifest,
    opts: &SyncOptions,
    names: &SyncNames,
    desired: &[(String, SecretBytes)],
    remote: &[RemoteKey],
    remote_values: Option<&BTreeMap<String, SecretBytes>>,
    managed: &BTreeSet<String>,
) -> Result<Plan, ProviderError> {
    // Names are looked up as the provider compares them, so a key it holds in another case is found, not overwritten.
    let canonical = |n: &str| m.naming.canonical(n);
    let by_name: BTreeMap<String, &RemoteKey> =
        remote.iter().map(|k| (canonical(&k.name), k)).collect();
    let managed_names: BTreeSet<String> = managed.iter().map(|n| canonical(n)).collect();
    let mut steps = Vec::new();
    let mut wanted = BTreeSet::new();
    let mut invalid = Vec::new();

    let mut decide = |remote_name: String, local: Option<String>, value: &[u8]| {
        let name = canonical(&remote_name);
        if !wanted.insert(name.clone()) {
            // Two local keys, one remote name: the first wins and the plan shows the second.
            steps.push(Step {
                remote: remote_name,
                local,
                action: Action::SkipDuplicate,
                remote_id: None,
            });
            return;
        }
        let step = match by_name.get(&name) {
            None => Step {
                remote: remote_name,
                local,
                action: Action::Create,
                remote_id: None,
            },
            Some(rk) => {
                // The provider's own spelling of the name, which its values and later listings carry too.
                let remote_name = rk.name.clone();
                let ours = managed_names.contains(&name)
                    || opts.existing == Existing::TakeOver
                    || opts.take_over.contains(&remote_name);
                let action = if !ours {
                    if opts.existing == Existing::Fail {
                        Action::Conflict
                    } else {
                        Action::SkipUnmanaged
                    }
                } else if remote_values
                    .and_then(|v| v.get(&remote_name))
                    .is_some_and(|v| same(v.expose(), value))
                {
                    Action::Unchanged
                } else {
                    Action::Update
                };
                Step {
                    remote: remote_name,
                    local,
                    action,
                    remote_id: rk.remote_id.clone(),
                }
            }
        };
        steps.push(step);
    };

    match opts.granularity {
        Granularity::PerKey => {
            for (k, v) in desired {
                match remote_name(m, opts, names, k) {
                    Some(n) => decide(n, Some(k.clone()), v.expose()),
                    None => invalid.push(Step {
                        remote: k.clone(),
                        local: Some(k.clone()),
                        action: Action::SkipInvalidName,
                        remote_id: None,
                    }),
                }
            }
        }
        Granularity::JsonBlob => {
            let name = m
                .naming
                .spell(opts.blob_name.as_deref().ok_or(ProviderError::Invalid)?);
            let value = blob_value(desired)?;
            decide(name, None, value.as_bytes());
        }
    }

    steps.append(&mut invalid);
    for name in managed {
        let key = canonical(name);
        let Some(held) = by_name.get(&key).filter(|_| !wanted.contains(&key)) else {
            continue;
        };
        let action = if opts.deletion == Deletion::DeleteManaged && m.capabilities.delete {
            Action::Delete
        } else {
            Action::KeepRemoved
        };
        steps.push(Step {
            remote: name.clone(),
            local: None,
            action,
            remote_id: held.remote_id.clone(),
        });
    }
    Ok(Plan { steps })
}

fn same(a: &[u8], b: &[u8]) -> bool {
    // Length and content compared without an early exit on content.
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// What an apply did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    pub created: usize,
    pub updated: usize,
    pub deleted: usize,
    pub unchanged: usize,
    pub skipped: usize,
    /// Remote names that failed, with the error kind.
    pub failed: Vec<(String, ProviderError)>,
    /// The managed set after this run (store it with the sync).
    pub managed: BTreeSet<String>,
    /// Remote ids the provider returned, by remote name (store them with the sync).
    pub remote_ids: BTreeMap<String, String>,
    /// Every entry written, in plan order: the audit trail of what left Locksmith (names, never values).
    pub written: Vec<Written>,
}

/// One entry an apply wrote to the provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Written {
    /// The provider's name for it.
    pub remote: String,
    /// The local key it holds, or `None` for the JSON blob, which holds every local key.
    pub local: Option<String>,
    /// Made new (`true`) or replaced (`false`).
    pub created: bool,
}

/// How hard to retry one call.
#[derive(Debug, Clone, Copy)]
pub struct Retry {
    pub attempts: u32,
    pub base: Duration,
    pub max_wait: Duration,
    /// When set, no call starts and no retry waits past it: the keys left are reported as failed (`transient`), so a
    /// caller with its own time limit always gets a report of what was written.
    pub deadline: Option<tokio::time::Instant>,
}

impl Default for Retry {
    fn default() -> Self {
        Self {
            attempts: 4,
            base: Duration::from_millis(500),
            max_wait: Duration::from_secs(30),
            deadline: None,
        }
    }
}

impl Retry {
    /// Whether waiting `d` from now would pass the deadline.
    fn past(&self, d: Duration) -> bool {
        self.deadline
            .is_some_and(|end| tokio::time::Instant::now() + d >= end)
    }
}

async fn with_retry<T, F, Fut>(retry: Retry, mut f: F) -> Result<T, ProviderError>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, ProviderError>>,
{
    let mut n = 0;
    loop {
        match f().await {
            Err(e) if e.is_retryable() && n + 1 < retry.attempts => {
                let backoff = retry.base.saturating_mul(1 << n.min(10));
                let wait = match e {
                    ProviderError::RateLimited {
                        retry_after: Some(d),
                    } => d,
                    _ => backoff,
                };
                let wait = wait.min(retry.max_wait);
                if retry.past(wait) {
                    return Err(e);
                }
                tokio::time::sleep(wait).await;
                n += 1;
            }
            r => return r,
        }
    }
}

/// Carry out a sync plan. Refuses a plan with conflicts. One failed key does not stop the others.
pub async fn apply_sync(
    p: &dyn Provider,
    scope: &Scope,
    plan: &Plan,
    desired: &[(String, SecretBytes)],
    managed: &BTreeSet<String>,
    retry: Retry,
) -> Result<Report, ProviderError> {
    if plan.has_conflicts() {
        return Err(ProviderError::Conflict);
    }
    let values: BTreeMap<&str, &SecretBytes> =
        desired.iter().map(|(k, v)| (k.as_str(), v)).collect();
    let mut blob: Option<Zeroizing<String>> = None;
    let mut r = Report {
        managed: managed.clone(),
        ..Report::default()
    };
    for s in &plan.steps {
        if (s.action.writes() || s.action == Action::Delete) && retry.past(Duration::ZERO) {
            // Out of time: this key is not touched, and the next run picks it up.
            r.failed.push((s.remote.clone(), ProviderError::Transient));
            continue;
        }
        match s.action {
            a if a.writes() => {
                // An update needs the entry's id where the provider updates by id; without it a create would make
                // a second entry.
                let split = p.manifest().ops.as_ref().is_some_and(|o| o.put.is_none());
                if a == Action::Update && split && s.remote_id.is_none() {
                    r.failed.push((s.remote.clone(), ProviderError::Invalid));
                    continue;
                }
                let bytes: Vec<u8> = match &s.local {
                    Some(k) => values
                        .get(k.as_str())
                        .ok_or(ProviderError::Invalid)?
                        .expose()
                        .to_vec(),
                    None => {
                        if blob.is_none() {
                            blob = Some(blob_value(desired)?);
                        }
                        blob.as_ref()
                            .map(|b| b.as_bytes().to_vec())
                            .unwrap_or_default()
                    }
                };
                let bytes = Zeroizing::new(bytes);
                let mut key = RemoteKey::named(&s.remote);
                key.remote_id = s.remote_id.clone();
                let claimed = AtomicBool::new(false);
                // A new entry never replaces one this sync does not manage. Once a try may have gone through, the
                // entry can be this run's own, so the tries after it write to it.
                let only_new = AtomicBool::new(a == Action::Create && !managed.contains(&s.remote));
                let res = with_retry(retry, || {
                    let item = Item::new(key.clone(), SecretBytes::new(bytes.to_vec()));
                    let put = if only_new.load(Ordering::Relaxed) {
                        p.put_new(scope, vec![item])
                    } else {
                        p.put(scope, vec![item])
                    };
                    let (claimed, only_new) = (&claimed, &only_new);
                    async move {
                        let r = put.await;
                        if matches!(r, Err(ProviderError::Unfinished)) {
                            claimed.store(true, Ordering::Relaxed);
                        }
                        if matches!(r, Err(ProviderError::Unfinished | ProviderError::Transient)) {
                            only_new.store(false, Ordering::Relaxed);
                        }
                        r
                    }
                })
                .await;
                match res {
                    Ok(out) => {
                        if a == Action::Create {
                            r.created += 1
                        } else {
                            r.updated += 1
                        }
                        r.managed.insert(s.remote.clone());
                        r.written.push(Written {
                            remote: s.remote.clone(),
                            local: s.local.clone(),
                            created: a == Action::Create,
                        });
                        if let Some(id) = out.into_iter().next().and_then(|o| o.remote_id) {
                            r.remote_ids.insert(s.remote.clone(), id);
                        }
                    }
                    Err(e) => {
                        // Made or recovered by this run: ours, so the next run writes its value.
                        if claimed.load(Ordering::Relaxed) {
                            r.managed.insert(s.remote.clone());
                        }
                        r.failed.push((s.remote.clone(), e));
                    }
                }
            }
            Action::Delete => {
                let mut key = RemoteKey::named(&s.remote);
                key.remote_id = s.remote_id.clone();
                match with_retry(retry, || p.delete(scope, std::slice::from_ref(&key))).await {
                    Ok(()) => {
                        r.deleted += 1;
                        r.managed.remove(&s.remote);
                    }
                    Err(e) => r.failed.push((s.remote.clone(), e)),
                }
            }
            Action::Unchanged => {
                r.unchanged += 1;
                r.managed.insert(s.remote.clone());
            }
            Action::KeepRemoved => {
                r.skipped += 1;
                r.managed.remove(&s.remote);
            }
            _ => r.skipped += 1,
        }
    }
    Ok(r)
}

/// What to do when the environment already has a key being imported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum OnExisting {
    /// Keep Locksmith's value (default).
    #[default]
    Skip,
    Overwrite,
}

#[derive(Debug, Clone, Default)]
pub struct ImportOptions {
    /// Only remote names matching this are imported.
    pub filter: Option<Regex>,
    /// Removed from the start of each remote name.
    pub strip_prefix: Option<String>,
    /// Expand a value that is a JSON object into one key per member (for providers that keep JSON documents).
    pub expand_json: bool,
    pub on_existing: OnExisting,
    /// Locksmith's rule for key names; names that break it are reported, not changed.
    pub local_rule: Option<Regex>,
}

/// One imported key: plan entry plus its value. No Debug, Display or Clone.
pub struct Imported {
    pub step: Step,
    pub value: Option<SecretBytes>,
}

/// Plan an import from the provider's items. `existing` holds the environment's current values (for "unchanged").
pub fn plan_import(
    items: Vec<Item>,
    opts: &ImportOptions,
    existing: &BTreeMap<String, SecretBytes>,
) -> Result<Vec<Imported>, ProviderError> {
    let mut flat: Vec<(String, Option<String>, SecretBytes)> = Vec::new();
    for item in items {
        let name = item.key.name.clone();
        if opts.filter.as_ref().is_some_and(|f| !f.is_match(&name)) {
            continue;
        }
        let local = match &opts.strip_prefix {
            Some(p) => name.strip_prefix(p.as_str()).unwrap_or(&name).to_owned(),
            None => name.clone(),
        };
        let parsed = if opts.expand_json {
            serde_json::from_slice::<serde_json::Value>(item.value.expose()).ok()
        } else {
            None
        };
        match parsed {
            // Expanded members keep their own names: `strip_prefix` applies to the item's name only.
            Some(serde_json::Value::Object(map)) => {
                for (k, v) in map {
                    let s = match v {
                        serde_json::Value::String(s) => s,
                        other => other.to_string(),
                    };
                    flat.push((
                        k,
                        item.key.remote_id.clone(),
                        SecretBytes::new(s.into_bytes()),
                    ));
                }
            }
            _ => flat.push((local, item.key.remote_id.clone(), item.value)),
        }
    }
    let mut out = Vec::with_capacity(flat.len());
    let mut seen = BTreeSet::new();
    for (local, remote_id, value) in flat {
        let valid =
            !local.is_empty() && opts.local_rule.as_ref().is_none_or(|r| r.is_match(&local));
        let action = if !valid {
            Action::SkipInvalidName
        } else if !seen.insert(local.clone()) {
            // Two items give the same key: the first wins, the plan shows the second.
            Action::SkipDuplicate
        } else {
            match existing.get(&local) {
                None => Action::Create,
                Some(v) if same(v.expose(), value.expose()) => Action::Unchanged,
                Some(_) if opts.on_existing == OnExisting::Overwrite => Action::Update,
                Some(_) => Action::SkipUnmanaged,
            }
        };
        let keep = action.writes();
        out.push(Imported {
            step: Step {
                remote: local.clone(),
                local: Some(local),
                action,
                remote_id,
            },
            value: keep.then_some(value),
        });
    }
    Ok(out)
}
