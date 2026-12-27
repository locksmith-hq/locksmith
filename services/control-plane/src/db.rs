//! The tenant transaction helper (design decision 5, A0-5): the only way request code reaches
//! Postgres.
//!
//! The app-role pool is private to this module. Callers hand [`Database::with_org`] a closure;
//! it runs `BEGIN`, `set_config('app.org_id', $1, true)`, the closure, then `COMMIT` (or
//! `ROLLBACK` on error), inside one `db.transaction` tracing span that is a child of the
//! caller's span. The setting is transaction-local, so it resets at the end of the transaction
//! and cannot leak to the next checkout of a pooled connection. The `ls-tenant-lint` lint keeps
//! session-level settings out of `services/`.

use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use secrecy::{ExposeSecret, SecretString};
use sqlx_core::connection::Connection as _;
use sqlx_postgres::{PgConnectOptions, PgConnection, PgPool, PgPoolOptions};
use tokio::sync::Semaphore;
use tracing::Instrument;
use uuid::Uuid;

use crate::live::{self, Live, LiveBus, Publisher};
use crate::readiness::Readiness;

/// The query API request code uses inside a transaction (from `sqlx-core` and `sqlx-postgres`;
/// the `sqlx` facade is not used, see Cargo.toml). Deliberately no pool or connect types.
pub mod sql {
    pub use sqlx_core::error::{Error, Result};
    pub use sqlx_core::from_row::FromRow;
    pub use sqlx_core::query::query;
    pub use sqlx_core::query_as::query_as;
    pub use sqlx_core::query_scalar::{QueryScalar, query_scalar};
    pub use sqlx_core::row::Row;
    pub use sqlx_postgres::{PgArguments, PgConnectOptions, PgConnection, PgRow, Postgres};
}

/// The future a transaction closure returns. It borrows the connection for `'c`.
pub type TxFuture<'c, T, E> = Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'c>>;

/// A database URL that does not parse. Never carries the URL (it holds a password).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidDatabaseUrl;

impl fmt::Display for InvalidDatabaseUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid database URL")
    }
}

impl std::error::Error for InvalidDatabaseUrl {}

/// Parse a secret database URL into connect options without echoing it on failure.
pub fn connect_options(url: &SecretString) -> Result<PgConnectOptions, InvalidDatabaseUrl> {
    url.expose_secret().parse().map_err(|_| InvalidDatabaseUrl)
}

/// A connection taken from the pool within this long of its last use is used without a check. An older one is pinged
/// first: a paused database or a frozen process may have dropped it.
const TRUST_IDLE_FOR: Duration = Duration::from_secs(1);

/// How many connections background jobs may hold at once. After a pause every job is due at the same moment, and
/// without a limit they take the whole pool ahead of the request that woke the process.
pub(crate) const BACKGROUND_TRANSACTIONS: usize = 3;

tokio::task_local! {
    /// Set while a background transaction runs, so one opened inside it does not wait for the slot it already has.
    static IN_BACKGROUND: ();
}

/// App-pool sizing.
#[derive(Debug, Clone, Copy)]
pub struct PoolSettings {
    pub max_connections: u32,
    pub acquire_timeout: Duration,
}

impl Default for PoolSettings {
    fn default() -> Self {
        Self {
            max_connections: 10,
            acquire_timeout: Duration::from_secs(3),
        }
    }
}

/// How long a request waits for an on-demand database. A paused Aurora takes about 15 s to resume, and 30 s or more
/// after a day unused. Below the 60 s after which a CDN in front of the API gives up.
const WAKE_TIMEOUT: Duration = Duration::from_secs(40);

impl PoolSettings {
    /// For a database that pauses when idle (`LOCKSMITH_DB_ON_DEMAND=1`): the request that wakes it waits for it
    /// instead of failing.
    pub fn on_demand() -> Self {
        Self {
            acquire_timeout: WAKE_TIMEOUT,
            ..Self::default()
        }
    }
}

/// The app-role (`locksmith_app`) connection pool, reachable only through tenant transactions.
/// No `Debug`: the pool's connect options hold the password.
#[derive(Clone)]
pub struct Database {
    pool: PgPool,
    /// When a request last used the database; shared by every clone.
    used: Arc<LastUse>,
    /// A background job's handle ([`Database::for_background`]): its transactions are not a use.
    background: bool,
    /// The slots of [`BACKGROUND_TRANSACTIONS`], shared by every clone.
    background_slots: Arc<Semaphore>,
    /// How long a transaction waits for a connection.
    wait: Duration,
    /// Told what each committed transaction changed; `None` where the server offers no live updates.
    live: Option<Live>,
}

/// When request code last opened a transaction, as milliseconds since the pool was built (0: never).
struct LastUse {
    start: Instant,
    at_ms: AtomicU64,
}

impl LastUse {
    fn new() -> Self {
        Self {
            start: Instant::now(),
            at_ms: AtomicU64::new(0),
        }
    }

    fn mark(&self) {
        // At least 1, so a use in the first millisecond is not taken for "never".
        let ms = u64::try_from(self.start.elapsed().as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        self.at_ms.store(ms, Ordering::Release);
    }

    fn within(&self, window: Duration) -> bool {
        let at = self.at_ms.load(Ordering::Acquire);
        if at == 0 {
            return false;
        }
        let now = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        now.saturating_sub(at) <= u64::try_from(window.as_millis()).unwrap_or(u64::MAX)
    }
}

impl Database {
    /// Build the pool without connecting; connections open on first use, so the service can
    /// start (and report not ready) while Postgres is still down.
    pub fn connect_lazy(options: PgConnectOptions, settings: PoolSettings) -> Self {
        let pool = PgPoolOptions::new()
            .max_connections(settings.max_connections)
            .acquire_timeout(settings.acquire_timeout)
            // sqlx pings a connection each time it goes back to the pool, and by default again each time it is taken:
            // a round trip before every transaction. Only a connection that sat idle can have died in between.
            .test_before_acquire(false)
            .before_acquire(|conn, meta| {
                Box::pin(async move {
                    if meta.idle_for < TRUST_IDLE_FOR {
                        return Ok(true);
                    }
                    Ok(conn.ping().await.is_ok())
                })
            })
            .connect_lazy_with(options);
        Self {
            pool,
            used: Arc::new(LastUse::new()),
            background: false,
            background_slots: Arc::new(Semaphore::new(BACKGROUND_TRANSACTIONS)),
            wait: settings.acquire_timeout,
            live: None,
        }
    }

    /// The same pool for a background job (the notification pass, automatic syncs): its transactions do not count
    /// as a use in [`Database::used_within`], so a job that runs because the database was used cannot keep it in use.
    pub fn for_background(&self) -> Self {
        Self {
            background: true,
            ..self.clone()
        }
    }

    /// How long a transaction waits for a connection, so for a paused database to wake.
    pub fn wait(&self) -> Duration {
        self.wait
    }

    /// Whether request code opened a transaction in the last `window`. With an on-demand database
    /// (`LOCKSMITH_DB_ON_DEMAND=1`) background jobs run only then, so nothing but a request wakes a paused database.
    pub fn used_within(&self, window: Duration) -> bool {
        self.used.within(window)
    }

    /// Run `f` in one transaction bound to `org_id`. Row-level security then limits every
    /// statement to that org's rows. Commits when `f` returns `Ok`, rolls back otherwise.
    ///
    /// ```ignore
    /// let names: Vec<String> = db
    ///     .with_org(org, |c| Box::pin(async move {
    ///         sql::query_scalar("SELECT name FROM projects ORDER BY id").fetch_all(c).await
    ///     }))
    ///     .await?;
    /// ```
    ///
    /// `scope` is the org id, or a request's `OrgBinding`. For a person who chose the org with
    /// `X-Locksmith-Org`, the binding carries them as [`Scope::member`], and their membership is
    /// read again here, in this transaction, before the org is bound: without it the transaction
    /// fails with [`NotAMember`] (a `404`) and `f` never runs.
    pub async fn with_org<T, E, F>(&self, scope: impl Into<Scope>, f: F) -> Result<T, E>
    where
        T: Send,
        E: From<sql::Error> + Send,
        F: for<'c> FnOnce(&'c mut PgConnection) -> TxFuture<'c, T, E> + Send,
    {
        let scope = scope.into();
        let span = tracing::info_span!(
            "db.transaction",
            otel.kind = "client",
            db.system.name = "postgresql",
            org_id = %scope.org_id,
            error = tracing::field::Empty,
        );
        self.transaction(Some(scope), f).instrument(span).await
    }

    /// Run `f` in a transaction with no org bound. Under `FORCE ROW LEVEL SECURITY` every
    /// tenant table then reads as empty and rejects writes, so this cannot reach tenant data.
    /// It exists for probes and for tests that check exactly that.
    pub async fn without_org<T, E, F>(&self, f: F) -> Result<T, E>
    where
        T: Send,
        E: From<sql::Error> + Send,
        F: for<'c> FnOnce(&'c mut PgConnection) -> TxFuture<'c, T, E> + Send,
    {
        let span = tracing::info_span!(
            "db.transaction",
            otel.kind = "client",
            db.system.name = "postgresql",
            error = tracing::field::Empty,
        );
        self.transaction(None, f).instrument(span).await
    }

    /// Run `f` in one transaction for a sign-in (T1 design decision 6): no org is bound yet, but
    /// the verified identity is, so the `users` policy shows the rows for exactly that
    /// `(issuer, subject)` and, when `verified_email` is given, rows with that same verified
    /// email (identity linking). `f` binds an org itself with [`bind_org`] once it knows which.
    /// Everything is transaction-local, like [`Self::with_org`].
    pub async fn with_login<T, E, F>(
        &self,
        issuer: &str,
        subject: &str,
        verified_email: Option<&str>,
        f: F,
    ) -> Result<T, E>
    where
        T: Send,
        E: From<sql::Error> + Send,
        F: for<'c> FnOnce(&'c mut PgConnection) -> TxFuture<'c, T, E> + Send,
    {
        let span = tracing::info_span!(
            "db.transaction",
            otel.kind = "client",
            db.system.name = "postgresql",
            error = tracing::field::Empty,
        );
        let login = Login {
            issuer: issuer.to_owned(),
            subject: subject.to_owned(),
            email: verified_email.map(str::to_lowercase),
        };
        self.run(None, Some(login), None, f).instrument(span).await
    }

    /// Run `f` in one transaction for a verified user's own account (decision WA-2, migration 0122): no workspace is
    /// bound, and `app.account_user` opens exactly that user's account rows (their `users` row and identities, email
    /// codes, proven sign-ins and account log). Call it only with the user of a verified sign-in, or from server work
    /// that acts for that one user and was handed their id by the database itself (the paid build's security watch,
    /// which emails a user their own sign-in alert), never with an id read from a request.
    pub async fn with_account<T, E, F>(&self, user_id: Uuid, f: F) -> Result<T, E>
    where
        T: Send,
        E: From<sql::Error> + Send,
        F: for<'c> FnOnce(&'c mut PgConnection) -> TxFuture<'c, T, E> + Send,
    {
        let span = tracing::info_span!(
            "db.transaction",
            otel.kind = "client",
            db.system.name = "postgresql",
            error = tracing::field::Empty,
        );
        self.run(None, None, Some(user_id), f)
            .instrument(span)
            .await
    }

    /// Tell `bus` what each transaction changed, once it has committed ([`crate::live`]). Set it before the handle is
    /// cloned.
    pub fn with_live(mut self, bus: LiveBus) -> Self {
        self.live = Some(Live::Bus(bus));
        self
    }

    /// As [`Self::with_live`], for a build that sends changes its own way.
    pub fn with_publisher(mut self, publisher: Arc<dyn Publisher>) -> Self {
        self.live = Some(Live::Embedded(publisher));
        self
    }

    /// How this server sends changes, if it does.
    pub fn live(&self) -> Option<&Live> {
        self.live.as_ref()
    }

    async fn transaction<T, E, F>(&self, scope: Option<Scope>, f: F) -> Result<T, E>
    where
        E: From<sql::Error>,
        F: for<'c> FnOnce(&'c mut PgConnection) -> TxFuture<'c, T, E>,
    {
        self.run(scope, None, None, f).await
    }

    async fn run<T, E, F>(
        &self,
        scope: Option<Scope>,
        login: Option<Login>,
        account: Option<Uuid>,
        f: F,
    ) -> Result<T, E>
    where
        E: From<sql::Error>,
        F: for<'c> FnOnce(&'c mut PgConnection) -> TxFuture<'c, T, E>,
    {
        if !self.background {
            self.used.mark();
            return self.run_now(scope, login, account, f).await;
        }
        if IN_BACKGROUND.try_with(|()| ()).is_ok() {
            return self.run_now(scope, login, account, f).await;
        }
        // Never closed, so this only fails if that changes; the transaction then runs unlimited.
        let _slot = self.background_slots.acquire().await.ok();
        IN_BACKGROUND
            .scope((), self.run_now(scope, login, account, f))
            .await
    }

    /// A transaction on a connection that answers. Right after Postgres restarts the pool still holds connections it
    /// closed: `BEGIN` fails on each of those, before anything of the request ran, so another one is taken.
    async fn begin(
        &self,
    ) -> sql::Result<sqlx_core::transaction::Transaction<'static, sql::Postgres>> {
        let tries = self.pool.size().saturating_add(1);
        let mut last = self.pool.begin().await;
        for _ in 1..tries {
            match &last {
                Err(e) if crate::problem::unreachable(e) => last = self.pool.begin().await,
                _ => break,
            }
        }
        last
    }

    async fn run_now<T, E, F>(
        &self,
        scope: Option<Scope>,
        login: Option<Login>,
        account: Option<Uuid>,
        f: F,
    ) -> Result<T, E>
    where
        E: From<sql::Error>,
        F: for<'c> FnOnce(&'c mut PgConnection) -> TxFuture<'c, T, E>,
    {
        let mut tx = self.begin().await.inspect_err(|_| mark_error())?;
        if let Some(scope) = scope {
            // One round trip (migration 0144) for: is this person still a member (when the scope names one), bind the
            // org, is it deleted. A deleted organization is kept, with its data, until the retention purge, but
            // nothing acts in it any more: people, agents and the gateway all stop here. An id
            // with no row at all (the dev header may name one) is not a deleted organization.
            let opened: String = sql::query_scalar("SELECT open_tenant($1, $2)")
                .bind(scope.org_id)
                .bind(scope.member)
                .fetch_one(&mut *tx)
                .await
                .inspect_err(|_| mark_error())?;
            let refused = match opened.as_str() {
                "ok" => None,
                "not_a_member" => Some(sql::Error::Configuration(Box::new(NotAMember))),
                "deleted" => Some(sql::Error::Configuration(Box::new(OrgDeleted))),
                _ => Some(sql::Error::Protocol("open_tenant: unknown answer".into())),
            };
            if let Some(e) = refused {
                mark_error();
                let _ = tx.rollback().await;
                return Err(e.into());
            }
        }
        if let Some(login) = login {
            sql::query(
                "SELECT set_config('app.login_issuer', $1, true), \
                        set_config('app.login_subject', $2, true), \
                        set_config('app.login_email', $3, true)",
            )
            .bind(login.issuer)
            .bind(login.subject)
            .bind(login.email.unwrap_or_default())
            .execute(&mut *tx)
            .await
            .inspect_err(|_| mark_error())?;
        }
        if let Some(user_id) = account {
            bind_account(&mut tx, user_id)
                .await
                .inspect_err(|_| mark_error())?;
        }
        let (done, noted) = match &self.live {
            Some(_) => live::noting(f(&mut tx)).await,
            None => (f(&mut tx).await, live::Noted::default()),
        };
        match done {
            Ok(value) => {
                tx.commit().await.inspect_err(|_| mark_error())?;
                // Only now: whoever is told reads what was just committed.
                if let Some(live) = &self.live {
                    live.publish(noted).await;
                }
                Ok(value)
            }
            Err(e) => {
                mark_error();
                // A failed rollback leaves the connection to be reset by the pool.
                let _ = tx.rollback().await;
                Err(e)
            }
        }
    }

    /// Start a background task that checks every `every` whether Postgres answers, and feeds
    /// the result into `readiness`. The task ends when the returned handle is aborted.
    ///
    /// With `on_demand`, a check runs only when a request used the database in the last [`ON_DEMAND_WINDOW`]: a
    /// paused serverless database is never woken by the probe, and readiness keeps the last answer until then. With
    /// `at_start` it also checks from the start until the first success. A process that sleeps between requests passes
    /// `false`: it is put to sleep before a paused database is up, so that check would fail and wake the database
    /// again and again.
    pub fn spawn_readiness_probe(
        &self,
        readiness: Arc<DbReadiness>,
        every: Duration,
        on_demand: bool,
        at_start: bool,
    ) -> tokio::task::JoinHandle<()> {
        let pool = self.pool.clone();
        let used = self.used.clone();
        tokio::spawn(async move {
            // With `at_start` the first probe always runs (a start has usually just migrated, so the database is
            // awake), so `/readyz` turns ready without waiting for a request. After that an on-demand probe runs only
            // while requests use the database, and an idle one keeps its last answer.
            let mut probed = !at_start;
            loop {
                if on_demand && probed && !used.within(ON_DEMAND_WINDOW) {
                    tokio::time::sleep(every).await;
                    continue;
                }
                let ok = tokio::time::timeout(PROBE_TIMEOUT, sql::query("SELECT 1").execute(&pool))
                    .await
                    .is_ok_and(|r| r.is_ok());
                readiness.reachable.store(ok, Ordering::Release);
                probed = probed || ok;
                tokio::time::sleep(every).await;
            }
        })
    }

    /// Close the pool, waiting for checked-out connections to return.
    pub async fn close(&self) {
        self.pool.close().await;
    }
}

/// The identity a sign-in transaction acts for; see [`Database::with_login`].
struct Login {
    issuer: String,
    subject: String,
    email: Option<String>,
}

/// What a tenant transaction is bound to: the org and, when a signed-in person chose that org with
/// `X-Locksmith-Org`, the person whose membership must still hold when the transaction opens
/// (T6 design decision 2: the header is validated in the transaction that binds the org).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub org_id: Uuid,
    pub member: Option<Uuid>,
}

impl From<Uuid> for Scope {
    /// An org with nobody's membership to check: the dev header, a service.
    fn from(org_id: Uuid) -> Self {
        Self {
            org_id,
            member: None,
        }
    }
}

/// The person a transaction was opened for is not, or is no longer, a member of its org. It
/// travels inside [`sql::Error::Configuration`], so every error type that takes a database error
/// carries it; `ApiError` answers it as the same `404` as an org that does not exist.
#[derive(Debug)]
pub struct NotAMember;

impl fmt::Display for NotAMember {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("not a member of the org")
    }
}

impl std::error::Error for NotAMember {}

/// The organization a transaction was opened for has been deleted (soft delete: its rows are kept
/// until the retention purge). Carried like [`NotAMember`], and answered as the same `404`.
#[derive(Debug)]
pub struct OrgDeleted;

impl fmt::Display for OrgDeleted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the org is deleted")
    }
}

impl std::error::Error for OrgDeleted {}

/// Bind `org_id` as the tenant for the rest of the current transaction (transaction-local, so it
/// resets at commit or rollback). [`Database::with_org`] does this first; a sign-in transaction
/// calls it once the workspace is known.
pub async fn bind_org(conn: &mut PgConnection, org_id: Uuid) -> sql::Result<()> {
    sql::query("SELECT set_config('app.org_id', $1, true)")
        .bind(org_id.to_string())
        .execute(conn)
        .await
        .map(|_| ())
}

/// Open `user_id`'s own account rows for the rest of the transaction (`app.account_user`, migration 0122), beside
/// any workspace it is bound to. Only for the user of a verified sign-in.
pub async fn bind_account(conn: &mut PgConnection, user_id: Uuid) -> sql::Result<()> {
    sql::query("SELECT set_config('app.account_user', $1, true)")
        .bind(user_id.to_string())
        .execute(conn)
        .await
        .map(|_| ())
}

fn mark_error() {
    tracing::Span::current().record("error", true);
}

/// How long one readiness probe may take before Postgres counts as unreachable.
pub const PROBE_TIMEOUT: Duration = Duration::from_secs(2);
/// How often the readiness probe runs. With [`PROBE_TIMEOUT`], an outage shows within 5 s.
pub const PROBE_INTERVAL: Duration = Duration::from_secs(1);
/// With an on-demand database, how recent a request's use must be for background work (the readiness probe, the
/// notification pass, automatic syncs) to touch the database.
pub const ON_DEMAND_WINDOW: Duration = Duration::from_secs(120);

/// Readiness backed by the database: ready once migrations are applied and while the last
/// probe reached Postgres.
#[derive(Debug, Default)]
pub struct DbReadiness {
    migrated: AtomicBool,
    reachable: AtomicBool,
}

impl DbReadiness {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record that every migration has been applied.
    pub fn set_migrated(&self) {
        self.migrated.store(true, Ordering::Release);
    }

    pub fn is_migrated(&self) -> bool {
        self.migrated.load(Ordering::Acquire)
    }

    pub fn is_reachable(&self) -> bool {
        self.reachable.load(Ordering::Acquire)
    }
}

impl Readiness for DbReadiness {
    fn is_ready(&self) -> bool {
        self.is_migrated() && self.is_reachable()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_use_counts_only_within_its_window() {
        let used = LastUse::new();
        assert!(!used.within(Duration::from_secs(3600)), "never used");
        used.mark();
        assert!(used.within(ON_DEMAND_WINDOW));

        // A use made at the first millisecond of a clock started twice the window ago is past it.
        let start = Instant::now()
            .checked_sub(ON_DEMAND_WINDOW * 2)
            .expect("the monotonic clock runs longer than four minutes");
        let old = LastUse {
            start,
            at_ms: AtomicU64::new(1),
        };
        assert!(!old.within(ON_DEMAND_WINDOW));
    }

    fn unreachable() -> Database {
        let url: SecretString = "postgres://nobody@127.0.0.1:1/none".to_owned().into();
        Database::connect_lazy(
            connect_options(&url).unwrap(),
            PoolSettings {
                acquire_timeout: Duration::from_millis(200),
                ..PoolSettings::default()
            },
        )
    }

    async fn touch(db: &Database) {
        let _: Result<(), sql::Error> = db
            .without_org(|c| {
                Box::pin(async move { sql::query("SELECT 1").execute(c).await.map(|_| ()) })
            })
            .await;
    }

    /// A process that sleeps between requests starts without touching a paused database; a request's use still starts
    /// the checks.
    #[tokio::test]
    async fn an_on_demand_probe_not_run_at_start_waits_for_a_request() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let url: SecretString = format!("postgres://nobody@127.0.0.1:{port}/none").into();
        let db = Database::connect_lazy(connect_options(&url).unwrap(), PoolSettings::default());
        let every = Duration::from_millis(10);
        let probe = db.spawn_readiness_probe(Arc::new(DbReadiness::new()), every, true, false);

        let idle = tokio::time::timeout(Duration::from_millis(500), listener.accept()).await;
        assert!(idle.is_err(), "the probe connected with no request");
        db.used.mark();
        tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("the probe runs after a request used the database")
            .unwrap();
        probe.abort();
    }

    #[tokio::test]
    async fn background_work_is_not_a_use_and_request_work_is() {
        let db = unreachable();
        touch(&db.for_background()).await;
        assert!(
            !db.used_within(ON_DEMAND_WINDOW),
            "a background job does not count"
        );
        touch(&db).await;
        assert!(
            db.used_within(ON_DEMAND_WINDOW),
            "request work counts, even when it fails"
        );
        assert!(
            db.for_background().used_within(ON_DEMAND_WINDOW),
            "both handles share one record"
        );
    }
}
