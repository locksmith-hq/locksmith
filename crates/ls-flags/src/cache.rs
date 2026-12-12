//! The in-memory copy every lookup reads, and its refresh.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::eval::{Evaluation, FlagType, Reason, evaluate};
use crate::flag::FlagSet;
use crate::source::{CodeDefaults, FlagSource, SourceError};

/// How often [`Flags::refresh_if_due`] asks the source for its version.
pub const DEFAULT_REFRESH: Duration = Duration::from_secs(60);
/// How long one refresh may take before it counts as a failure.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Default)]
struct State {
    set: Option<Arc<FlagSet>>,
    checked_at: Option<Instant>,
    /// The last refresh failed and `set` is the last good copy.
    stale: bool,
}

struct Running<'a>(&'a AtomicBool);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Flags from one source, cached in memory.
///
/// Lookups ([`Flags::get`] and friends) are synchronous and read only memory. Call
/// [`Flags::refresh_if_due`] at the start of each request (or from a timer): at most once per refresh
/// interval it asks the source for its version and reloads only when the version changed. If the source
/// fails or takes longer than its timeout, the last good copy keeps answering (reason [`Reason::Stale`]);
/// with no copy at all, every lookup returns the caller's default. A refresh on the request path costs one
/// small read per interval; a source that stops answering costs a request at most the timeout.
pub struct Flags<S> {
    source: S,
    refresh_every: Duration,
    timeout: Duration,
    state: Mutex<State>,
    refreshing: AtomicBool,
}

impl Flags<CodeDefaults> {
    /// No store: every lookup returns the caller's default. Ready without a refresh.
    pub fn code_defaults() -> Self {
        let flags = Flags::new(CodeDefaults);
        flags.lock().set = Some(Arc::new(FlagSet {
            defaults_only: true,
            ..FlagSet::default()
        }));
        flags
    }
}

impl<S: FlagSource> Flags<S> {
    pub fn new(source: S) -> Self {
        Flags {
            source,
            refresh_every: DEFAULT_REFRESH,
            timeout: DEFAULT_TIMEOUT,
            state: Mutex::default(),
            refreshing: AtomicBool::new(false),
        }
    }

    /// Changes the refresh interval (default [`DEFAULT_REFRESH`]).
    pub fn with_refresh(mut self, every: Duration) -> Self {
        self.refresh_every = every;
        self
    }

    /// Changes how long one refresh may take (default [`DEFAULT_TIMEOUT`]). Needs a Tokio runtime with
    /// its timer, as every async caller of this crate has.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // A panic while holding the lock leaves plain data behind; keep serving it.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Refreshes when the interval has passed since the last check (or nothing was ever loaded).
    /// Errors are absorbed: the last good copy keeps answering.
    pub async fn refresh_if_due(&self) {
        self.refresh_if_due_at(Instant::now()).await;
    }

    /// [`Flags::refresh_if_due`] with an explicit clock, for tests.
    pub async fn refresh_if_due_at(&self, now: Instant) {
        let due = {
            let state = self.lock();
            match state.checked_at {
                None => true,
                Some(at) => now.saturating_duration_since(at) >= self.refresh_every,
            }
        };
        if due {
            let _ = self.refresh_at(now).await;
        }
    }

    /// Asks the source now. Returns whether a new set was loaded. Only one refresh runs at a time; a call
    /// made while another is running returns `Ok(false)` at once.
    pub async fn refresh(&self) -> Result<bool, SourceError> {
        self.refresh_at(Instant::now()).await
    }

    async fn refresh_at(&self, now: Instant) -> Result<bool, SourceError> {
        if self.refreshing.swap(true, Ordering::AcqRel) {
            return Ok(false);
        }
        // Cleared on drop, so a refresh whose future is cancelled does not block later ones.
        let _guard = Running(&self.refreshing);
        self.reload(now).await
    }

    async fn reload(&self, now: Instant) -> Result<bool, SourceError> {
        let current = self.lock().set.as_ref().map(|set| set.version);
        let fetch = async {
            match self.source.version().await {
                Ok(version) if Some(version) == current => Ok(None),
                Ok(_) => self.source.load().await.map(Some),
                Err(err) => Err(err),
            }
        };
        let fetched = match tokio::time::timeout(self.timeout, fetch).await {
            Ok(result) => result,
            Err(_) => Err(SourceError("timed out".to_owned())),
        };
        let mut state = self.lock();
        state.checked_at = Some(now);
        match fetched {
            Ok(None) => {
                state.stale = false;
                Ok(false)
            }
            Ok(Some(set)) => {
                state.set = Some(Arc::new(set));
                state.stale = false;
                Ok(true)
            }
            Err(err) => {
                state.stale = state.set.is_some();
                Err(err)
            }
        }
    }

    /// The set lookups read now, if any was loaded.
    pub fn snapshot(&self) -> Option<Arc<FlagSet>> {
        self.lock().set.clone()
    }

    /// Looks up `key`, returning `default` whenever the flag cannot answer.
    pub fn get<T: FlagType>(&self, key: &str, default: T) -> Evaluation<T> {
        let (set, stale) = {
            let state = self.lock();
            (state.set.clone(), state.stale)
        };
        let mut eval = evaluate(set.as_deref(), key, default);
        if stale && eval.reason == Reason::Static {
            eval.reason = Reason::Stale;
        }
        eval
    }

    /// Shorthand for a release toggle: true when the flag serves `true`.
    pub fn is_on(&self, key: &str, default: bool) -> bool {
        self.get(key, default).value
    }
}

/// [`Flags`] behind a trait object, for state that cannot be generic over the source (an API's shared
/// state, say). Implemented for every [`Flags`].
pub trait FlagReader: Send + Sync {
    /// See [`Flags::refresh_if_due`].
    fn refresh_if_due(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
    /// Looks up `key` as JSON; see [`Flags::get`].
    fn get_value(&self, key: &str, default: Value) -> Evaluation<Value>;
    /// Every flag in the current set, evaluated with `null` as the default: a `null` value means "use the
    /// default written in your code". Empty when there is no store or nothing was loaded.
    fn all(&self) -> Vec<(String, Evaluation<Value>)>;
}

impl<S: FlagSource + 'static> FlagReader for Flags<S> {
    fn refresh_if_due(&self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(Flags::refresh_if_due(self))
    }

    fn get_value(&self, key: &str, default: Value) -> Evaluation<Value> {
        self.get(key, default)
    }

    /// Every key is evaluated against one snapshot, so a refresh that lands meanwhile never mixes two
    /// versions in one answer.
    fn all(&self) -> Vec<(String, Evaluation<Value>)> {
        let (set, stale) = {
            let state = self.lock();
            (state.set.clone(), state.stale)
        };
        let Some(set) = set.filter(|s| !s.defaults_only) else {
            return Vec::new();
        };
        set.flags
            .keys()
            .map(|key| {
                let mut eval = evaluate(Some(&set), key, Value::Null);
                if stale && eval.reason == Reason::Static {
                    eval.reason = Reason::Stale;
                }
                (key.clone(), eval)
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eval::ErrorCode;
    use crate::flag::{Flag, FlagState};
    use crate::source::StaticSource;
    use std::sync::atomic::AtomicU64;

    /// A source whose contents and failures the test controls, counting calls.
    #[derive(Default)]
    struct Scripted {
        set: Mutex<FlagSet>,
        fail: AtomicBool,
        version_calls: AtomicU64,
        load_calls: AtomicU64,
    }

    impl Scripted {
        fn put(&self, version: u64, flags: impl IntoIterator<Item = Flag>) {
            *self.set.lock().unwrap() = FlagSet::from_flags(version, flags).0;
        }
    }

    impl FlagSource for &Scripted {
        async fn version(&self) -> Result<u64, SourceError> {
            self.version_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                return Err(SourceError("down".into()));
            }
            Ok(self.set.lock().unwrap().version)
        }

        async fn load(&self) -> Result<FlagSet, SourceError> {
            self.load_calls.fetch_add(1, Ordering::SeqCst);
            if self.fail.load(Ordering::SeqCst) {
                return Err(SourceError("down".into()));
            }
            Ok(self.set.lock().unwrap().clone())
        }
    }

    #[tokio::test]
    async fn code_defaults_answer_without_refresh() {
        let flags = Flags::code_defaults();
        let eval = flags.get("anything", true);
        assert!(eval.value);
        assert_eq!(eval.reason, Reason::Default);
        assert_eq!(eval.error, None);
        flags.refresh().await.unwrap();
        assert_eq!(flags.get("anything", false).reason, Reason::Default);
    }

    #[tokio::test]
    async fn not_ready_until_first_refresh() {
        let flags = Flags::new(StaticSource(
            FlagSet::from_flags(1, [Flag::release("x", true)]).0,
        ));
        let before = flags.get("x", false);
        assert!(!before.value);
        assert_eq!(before.error, Some(ErrorCode::ProviderNotReady));
        assert!(flags.refresh().await.unwrap());
        assert!(flags.is_on("x", false));
    }

    #[tokio::test]
    async fn reloads_only_when_version_changes() {
        let source = Scripted::default();
        source.put(1, [Flag::release("x", false)]);
        let flags = Flags::new(&source);
        assert!(flags.refresh().await.unwrap());
        assert!(!flags.refresh().await.unwrap());
        assert_eq!(source.load_calls.load(Ordering::SeqCst), 1);
        assert_eq!(source.version_calls.load(Ordering::SeqCst), 2);

        source.put(2, [Flag::release("x", true)]);
        assert!(flags.refresh().await.unwrap());
        assert!(flags.is_on("x", false));
        assert_eq!(source.load_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn refresh_waits_for_the_interval() {
        let source = Scripted::default();
        source.put(1, [Flag::release("x", true)]);
        let flags = Flags::new(&source).with_refresh(Duration::from_secs(60));
        let t0 = Instant::now();
        flags.refresh_if_due_at(t0).await;
        flags.refresh_if_due_at(t0 + Duration::from_secs(59)).await;
        assert_eq!(source.version_calls.load(Ordering::SeqCst), 1);
        flags.refresh_if_due_at(t0 + Duration::from_secs(60)).await;
        assert_eq!(source.version_calls.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn keeps_last_good_copy_when_source_fails() {
        let source = Scripted::default();
        source.put(1, [Flag::release("x", true)]);
        let flags = Flags::new(&source);
        flags.refresh().await.unwrap();

        source.fail.store(true, Ordering::SeqCst);
        assert!(flags.refresh().await.is_err());
        let eval = flags.get("x", false);
        assert!(eval.value);
        assert_eq!(eval.reason, Reason::Stale);

        source.fail.store(false, Ordering::SeqCst);
        flags.refresh().await.unwrap();
        assert_eq!(flags.get("x", false).reason, Reason::Static);
    }

    #[tokio::test]
    async fn failure_with_nothing_loaded_returns_default() {
        let source = Scripted::default();
        source.fail.store(true, Ordering::SeqCst);
        let flags = Flags::new(&source);
        flags.refresh_if_due().await;
        let eval = flags.get("x", true);
        assert!(eval.value);
        assert_eq!(eval.error, Some(ErrorCode::ProviderNotReady));
        // The failed check still counts, so a down store is not asked on every request.
        flags.refresh_if_due().await;
        assert_eq!(source.version_calls.load(Ordering::SeqCst), 1);
    }

    /// A source that never answers, so a refresh can be cancelled midway.
    struct Hangs;

    impl FlagSource for Hangs {
        async fn version(&self) -> Result<u64, SourceError> {
            std::future::pending().await
        }

        async fn load(&self) -> Result<FlagSet, SourceError> {
            std::future::pending().await
        }
    }

    #[tokio::test]
    async fn cancelled_refresh_does_not_block_the_next() {
        let flags = Flags::new(Hangs);
        let cancelled = tokio::time::timeout(Duration::from_millis(5), flags.refresh()).await;
        assert!(cancelled.is_err());
        assert!(!flags.refreshing.load(Ordering::SeqCst));
    }

    #[tokio::test]
    async fn a_hung_source_times_out_and_is_asked_again_when_due() {
        let source = Scripted::default();
        source.put(1, [Flag::release("x", true)]);
        let flags = Flags::new(&source).with_timeout(Duration::from_millis(20));
        flags.refresh().await.unwrap();

        let hung = Flags::new(Hangs).with_timeout(Duration::from_millis(20));
        let start = Instant::now();
        hung.refresh_if_due_at(start).await;
        assert!(
            hung.lock().checked_at.is_some(),
            "a timeout still counts as a check"
        );
        assert!(!hung.refreshing.load(Ordering::SeqCst));
        // Not due yet: no second wait.
        let quick = Instant::now();
        hung.refresh_if_due_at(start).await;
        assert!(quick.elapsed() < Duration::from_millis(15));
        // Due again: asks (and times out) again.
        let later = Instant::now();
        hung.refresh_if_due_at(start + DEFAULT_REFRESH).await;
        assert!(later.elapsed() >= Duration::from_millis(20));
        assert!(!hung.get("x", false).value);
    }

    #[tokio::test]
    async fn reader_lists_every_flag() {
        let mut off = Flag::release("off", true);
        off.state = FlagState::Disabled;
        let set = FlagSet::from_flags(1, [Flag::release("on", true), off]).0;
        let reader: Arc<dyn FlagReader> = Arc::new(Flags::new(StaticSource(set)));
        assert!(reader.all().is_empty());
        reader.refresh_if_due().await;
        let all = reader.all();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].0, "off");
        assert_eq!(all[0].1.value, Value::Null);
        assert_eq!(all[0].1.reason, Reason::Disabled);
        assert_eq!(all[1].1.value, Value::Bool(true));
        assert_eq!(
            reader.get_value("on", Value::Bool(false)).value,
            Value::Bool(true)
        );

        let defaults: Arc<dyn FlagReader> = Arc::new(Flags::code_defaults());
        assert!(defaults.all().is_empty());
    }

    #[tokio::test]
    async fn turning_a_flag_off() {
        let source = Scripted::default();
        source.put(1, [Flag::release("x", true)]);
        let flags = Flags::new(&source);
        flags.refresh().await.unwrap();
        assert!(flags.is_on("x", false));

        let mut off = Flag::release("x", true);
        off.state = FlagState::Disabled;
        off.version = 2;
        source.put(2, [off]);
        flags.refresh().await.unwrap();
        let eval = flags.get("x", false);
        assert!(!eval.value);
        assert_eq!(eval.reason, Reason::Disabled);
        assert_eq!(eval.flag_version, Some(2));
        assert_eq!(flags.snapshot().unwrap().version, 2);
    }
}
