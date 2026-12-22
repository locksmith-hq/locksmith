//! `locksmithd`: the per-user broker daemon. Holds the unlocked vault key in memory, keeps
//! session leases in memory only (a restart drops them: fail closed), and spawns `smith run`
//! children itself so secrets never travel back over the socket.

mod agent_session;
mod aws;
mod db;
mod git;
mod http;
mod log;
mod policy;
// Off Unix `run::run` only refuses (no fd passing yet), so the rest of the module is unused.
#[cfg_attr(not(unix), allow(dead_code, unused_imports))]
mod run;
mod scan;

use ls_broker::{Denial, LeaseState, Leases, Manifest, Role};
use ls_ipc::{
    AuditEvent, DefaultListener, DefaultTransport, ErrorCode, Frame, LOCK_FILE, Listener, Request,
    Response, SelfReport, read_frame, write_frame,
};
use ls_platform::proc::{Peer, ProcId, id_of};
use ls_redact::binding::{Binding, parse as parse_binding};
use ls_vault::audit::{AuditRecord, StoredEvent};
use ls_vault::{Error as VErr, Vault};
use std::io::{Read, Write};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Lease operation scopes: `run` (M2), `git` (M5), `http` and `db` (M6).
pub const SCOPES: [&str; 5] = ["run", "git", "http", "db", "aws"];
const VERSION: &str = env!("CARGO_PKG_VERSION");
/// sun_path is 104 bytes on macOS and 108 on Linux.
const MAX_SOCKET_PATH: usize = 100;
/// BLOCKED events recorded while locked wait here until the next unlock (lost on restart).
const MAX_PENDING: usize = 1000;

pub struct Actor {
    pub pid: u32,
    pub start: u64,
    pub exe: String,
    /// Pinned digest the caller matched; empty for unattested callers.
    pub exe_hash: String,
}

impl Actor {
    fn of(p: &Peer, m: &Manifest) -> Actor {
        Actor {
            pid: p.id.pid,
            start: p.id.start,
            exe: p.exe.display().to_string(),
            exe_hash: m.digest_of(p).map(|d| d.hex()).unwrap_or_default(),
        }
    }
}

/// The daemon's own OS user id, the owner agent policies and agent roots must have. Windows has
/// no uid: `u32::MAX` there matches nothing, and both consumers fail closed off Unix anyway
/// (`policy::check_path` refuses, `ls_broker::agent_root` cannot read the process table).
pub fn own_uid() -> u32 {
    #[cfg(unix)]
    return ls_platform::current_uid();
    #[cfg(not(unix))]
    u32::MAX
}

pub fn now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

pub fn rec(
    a: &Actor,
    action: &str,
    target: Option<String>,
    rule: &str,
    decision: &str,
    session: Option<String>,
) -> AuditRecord {
    AuditRecord {
        ts: now(),
        session_id: session,
        actor_pid: a.pid,
        actor_start: a.start,
        actor_exe: a.exe.clone(),
        actor_exe_hash: a.exe_hash.clone(),
        action: action.into(),
        target,
        policy_rule: rule.into(),
        decision: decision.into(),
    }
}

pub struct State {
    pub vault: Option<Vault>,
    pub leases: Leases,
    pub last: Instant,
    pending: Vec<AuditRecord>,
    /// Agent policy read at the last unlock (`None` while locked). Not re-read per request: an
    /// agent at the human's uid could edit the file; changes apply from the next unlock.
    agent_policy: Option<Result<policy::Policy, String>>,
}

impl State {
    /// Read the agent policy (at unlock) and hand its `[relay] allow_private` to the relays.
    fn load_policy(&mut self) {
        let p = load_agent_policy();
        ls_proxy::forward::set_allow_private(
            p.as_ref().map(|p| p.allow_private()).unwrap_or_default(),
        );
        // The reason can quote the person's file, so it goes to who asks for an agent session, not to the log.
        if p.is_err() {
            let (level, message) = if policy::default_path().exists() {
                (
                    log::Level::Warn,
                    "agent policy refused; agent sessions are off and say why when one is started",
                )
            } else {
                (
                    log::Level::Info,
                    "no agent policy; agent-started sessions are off",
                )
            };
            log::line(level, message, &[]);
        }
        self.agent_policy = Some(p);
    }

    /// M10e D2: the hosts the agent policy lets the relay send `key` to for `project`. Empty
    /// (nothing relayed) when the key is not listed or no policy is loaded.
    pub fn policy_hosts(&self, project: &str, key: &str) -> Vec<String> {
        match &self.agent_policy {
            Some(Ok(p)) => p.relay_hosts(project, key),
            _ => Vec::new(),
        }
    }

    /// Append now when unlocked; while locked, queue (flushed on the next unlock).
    pub fn audit(&mut self, r: AuditRecord) -> Result<(), String> {
        log::audited(&r);
        let Some(v) = &self.vault else {
            if self.pending.len() < MAX_PENDING {
                self.pending.push(r);
            } else {
                log::line(
                    log::Level::Warn,
                    "audit event dropped: too many while the vault is locked",
                    &[("action", &r.action)],
                );
            }
            return Ok(());
        };
        // Most callers go on when a refusal could not be recorded, so the failure is said here.
        let append = |r: &AuditRecord| {
            v.audit_append(r).map(|_| ()).map_err(|e| {
                log::line(
                    log::Level::Warn,
                    "audit event not written",
                    &[("action", &r.action), ("error", &e)],
                );
                format!("audit failed: {e}")
            })
        };
        for p in std::mem::take(&mut self.pending) {
            let _ = append(&p);
        }
        append(&r)
    }
}

pub struct Daemon {
    st: Mutex<State>,
    manifest: Manifest,
    idle: Option<Duration>,
    me: Actor,
    git: git::Git,
    db: db::Db,
    http: http::Http,
    aws: aws::Aws,
}

impl Daemon {
    pub fn state(&self) -> MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Drop the key material (auditing first). Also the entry point for a future screen-lock
    /// watcher: call `lock_now("screen_lock")`.
    pub fn lock_now(&self, reason: &str) {
        self.lock_as(&self.me, reason);
    }

    fn lock_as(&self, a: &Actor, reason: &str) {
        let mut st = self.state();
        if st.vault.is_some() {
            let _ = st.audit(rec(a, "LOCK", None, reason, "ALLOW", None));
            st.vault = None;
            st.agent_policy = None;
        }
    }
}

fn err(code: ErrorCode, m: impl Into<String>) -> Response {
    Response::Error {
        code,
        message: m.into(),
    }
}

fn vault_dir() -> std::path::PathBuf {
    ls_core::config_dir().join("vault")
}

fn vault_open(passphrase: &[u8]) -> Result<Vault, Response> {
    let dir = vault_dir();
    if let Err(e) = ls_vault::check_perms(&dir) {
        return Err(err(ErrorCode::Internal, e.to_string()));
    }
    if !ls_vault::exists(&dir) {
        return Err(err(ErrorCode::NotFound, VErr::NotInitialized.to_string()));
    }
    Vault::open_passphrase(&dir, passphrase, weak_kdf()).map_err(|e| match e {
        VErr::BadCredentials => err(ErrorCode::Denied, e.to_string()),
        e => err(ErrorCode::Internal, e.to_string()),
    })
}

/// Weak KDF parameters are accepted only in debug builds with the test switch.
#[cfg(debug_assertions)]
fn weak_kdf() -> bool {
    std::env::var("LOCKSMITH_INSECURE_TEST_KDF").as_deref() == Ok("1")
}
#[cfg(not(debug_assertions))]
fn weak_kdf() -> bool {
    false
}

pub fn deny_response(d: &Denial) -> Response {
    match d {
        Denial::NoLease | Denial::Inactive { .. } => err(ErrorCode::Locked, d.to_string()),
        Denial::OutOfScope { .. } => err(ErrorCode::Denied, d.to_string()),
    }
}

pub fn deny_rule(d: &Denial) -> String {
    match d {
        Denial::NoLease => "no_lease".into(),
        Denial::Inactive { state, .. } if *state == LeaseState::Revoked => "revoked".into(),
        Denial::Inactive { .. } => "expired".into(),
        Denial::OutOfScope { why, .. } => format!("out_of_scope: {why}"),
    }
}

/// The binding a credential-routing request must use (M6 gates A3/A3b): the copy pinned when the
/// caller's session started, because an agent inside the session can edit `.locksmith.toml`.
/// The client's copy is accepted only when `same(client, pinned)` holds for the part the request
/// uses; otherwise the request is refused and audited `BLOCKED binding_changed`. A client that
/// sends no binding gets the pinned one. Without any lease the client copy is returned as is:
/// the scope check that follows refuses the request.
pub fn effective_binding(
    st: &mut State,
    peer: &Peer,
    actor: &Actor,
    target: &str,
    client: Option<&[u8]>,
    same: impl Fn(&Binding, &Binding) -> bool,
) -> Result<Binding, Response> {
    let mine = match client.map(parse_binding).transpose() {
        Ok(b) => b.unwrap_or_default(),
        Err(e) => return Err(err(ErrorCode::BadRequest, format!("invalid binding: {e}"))),
    };
    let Some(l) = st.leases.find(peer.id, now()) else {
        return Ok(mine);
    };
    let lease = l.id.clone();
    let pinned = l
        .binding
        .as_ref()
        .and_then(|p| parse_binding(&p.0).ok())
        .unwrap_or_default();
    if client.is_none() || same(&mine, &pinned) {
        return Ok(pinned);
    }
    let _ = st.audit(rec(
        actor,
        "BLOCKED",
        Some(target.to_string()),
        "binding_changed",
        "DENY",
        Some(lease),
    ));
    Err(err(
        ErrorCode::Denied,
        format!(
            "{target}: .locksmith.toml differs from the copy this session started with; nothing \
             was sent. Start a new session to use the edited file"
        ),
    ))
}

fn event(e: StoredEvent) -> AuditEvent {
    let r = e.record;
    AuditEvent {
        seq: e.seq,
        ts: r.ts,
        session_id: r.session_id,
        actor_pid: r.actor_pid,
        actor_exe: r.actor_exe,
        action: r.action,
        target: r.target,
        policy_rule: r.policy_rule,
        decision: r.decision,
    }
}

/// What each caller role may ask. `smith` gets everything except `SecretPut` (an agent can
/// reach an attested `smith`; writing vault values without the passphrase is the desktop
/// app's job only) and `AgentSessionStart` (the passphrase-less grant is the MCP server's). The desktop app gets an explicit allowlist (M14); everything else, `Ping`.
fn allowed(role: Role, req: &Request) -> bool {
    match role {
        Role::Smith => !matches!(
            req,
            Request::SecretPut { .. } | Request::AgentSessionStart { .. }
        ),
        Role::Desktop => matches!(
            req,
            Request::Ping
                | Request::Unlock { .. }
                | Request::Lock
                | Request::Status
                | Request::Revoke { .. }
                | Request::AuditList { .. }
                | Request::AuditVerify
                | Request::KeyNames { .. }
                | Request::TokenList
                | Request::TokenRevoke { .. }
                | Request::GitInfo
                | Request::HttpInfo
                | Request::AwsInfo
                | Request::SecretPut { .. }
        ),
        // The agent-facing MCP server: discovery and opaque tokens under the caller's lease only.
        Role::Mcp => matches!(
            req,
            Request::Ping
                | Request::Status
                | Request::LeaseKeys
                | Request::TokenIssue { .. }
                | Request::AgentSessionStart { .. }
        ),
        Role::Unknown => matches!(req, Request::Ping),
    }
}

/// `SecretPut`: a new version of the key, audited `SECRET_PUT` with the target only.
fn secret_put(
    st: &mut State,
    actor: &Actor,
    project: &str,
    env: &str,
    name: &str,
    value: &[u8],
) -> Response {
    let Some(v) = st.vault.as_mut() else {
        return err(ErrorCode::Locked, "vault is locked");
    };
    // The vault validates the name (as for `smith add`); its errors never echo the value.
    let ver = match v.put_secret(project, env, name, value) {
        Ok(ver) => ver,
        Err(e @ VErr::Invalid(_)) => return err(ErrorCode::BadRequest, e.to_string()),
        Err(e @ VErr::NotFound(_)) => return err(ErrorCode::NotFound, e.to_string()),
        Err(e) => return err(ErrorCode::Internal, e.to_string()),
    };
    let target = format!("{project}/{env}/{name}");
    match st.audit(rec(
        actor,
        "SECRET_PUT",
        Some(target),
        &format!("desktop v{ver}"),
        "ALLOW",
        None,
    )) {
        Ok(()) => Response::Ok,
        Err(e) => err(ErrorCode::Internal, e),
    }
}

fn load_agent_policy() -> Result<policy::Policy, String> {
    policy::load(&policy::default_path(), own_uid())
}

/// M10e D1: refuse a run (or `smith gh`) that would inject keys an agent lease may not have.
/// Audits `BLOCKED relay_only` once per key, with the key name only.
pub fn refuse_relay_only(
    st: &mut State,
    actor: &Actor,
    lease: &str,
    project: &str,
    env: &str,
    keys: &[&String],
) -> Response {
    for k in keys {
        let _ = st.audit(rec(
            actor,
            "BLOCKED",
            Some(format!("{project}/{env}/{k}")),
            "relay_only",
            "DENY",
            Some(lease.to_string()),
        ));
    }
    let names = keys
        .iter()
        .map(|k| k.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    err(
        ErrorCode::Denied,
        format!(
            "relay_only: {names} {} relay-only for agent sessions; nothing was injected or run. \
             Use an http token instead (locksmith_issue_token or `smith token issue {}`). To let \
             agent sessions inject a key, the human adds it to `inject` under [projects.{project}] \
             in {} and unlocks again",
            if keys.len() == 1 { "is" } else { "are" },
            keys[0],
            policy::default_path().display()
        ),
    )
}

/// Wire name of a source kind (snake_case, as in `LeaseInfo`), for audit text.
fn kind_str(k: ls_ipc::SourceKind) -> String {
    serde_json::to_value(k)
        .ok()
        .and_then(|v| v.as_str().map(String::from))
        .unwrap_or_default()
}

fn serve(d: Arc<Daemon>, mut s: DefaultTransport) {
    let Ok(peer) = Peer::of(&s) else { return };
    let role = d.manifest.classify(&peer);
    let actor = Actor::of(&peer, &d.manifest);
    loop {
        let req = match read_frame::<Request>(&mut s) {
            Ok(Some(Frame::Msg(r))) => r,
            Ok(Some(Frame::Version(v))) => {
                let _ = write_frame(
                    &mut s,
                    &err(
                        ErrorCode::Version,
                        format!(
                            "daemon speaks protocol v{}, got v{v}",
                            ls_ipc::PROTOCOL_VERSION
                        ),
                    ),
                );
                return;
            }
            _ => return,
        };
        if !peer.alive() {
            return;
        }
        if !allowed(role, &req) {
            let (rule, msg) = match role {
                Role::Unknown => (
                    "attestation".to_string(),
                    "caller is not an attested Locksmith binary".to_string(),
                ),
                r => (
                    format!("role: {}", r.as_str()),
                    format!("request not served to {}", r.as_str()),
                ),
            };
            let _ = d
                .state()
                .audit(rec(&actor, "BLOCKED", None, &rule, "DENY", None));
            if write_frame(&mut s, &err(ErrorCode::Denied, msg)).is_err() {
                return;
            }
            continue;
        }
        // The desktop tray polls Status every few seconds; that must not hold off idle lock.
        if !matches!(req, Request::Ping | Request::Status) {
            d.state().last = Instant::now();
        }
        if let Request::Run(spec) = req {
            run::run(&d, &peer, &actor, s, spec);
            return;
        }
        if write_frame(&mut s, &handle(&d, &peer, &actor, req)).is_err() {
            return;
        }
    }
}

fn handle(d: &Arc<Daemon>, peer: &Peer, actor: &Actor, req: Request) -> Response {
    let t = now();
    match req {
        Request::Ping => Response::Pong {
            version: VERSION.into(),
        },
        Request::Unlock { passphrase } => {
            if d.state().vault.is_some() {
                return Response::Ok;
            }
            match vault_open(passphrase.expose()) {
                Ok(v) => {
                    let mut st = d.state();
                    if st.vault.is_none() {
                        st.vault = Some(v);
                        st.load_policy();
                    }
                    let _ = st.audit(rec(actor, "UNLOCK", None, "passphrase", "ALLOW", None));
                    Response::Ok
                }
                Err(e) => e,
            }
        }
        Request::Lock => {
            d.lock_as(actor, "request");
            Response::Ok
        }
        Request::SessionStart {
            passphrase,
            ttl_secs,
            project,
            env,
            scopes,
            command,
            binding,
        } => {
            let scopes = if scopes.is_empty() {
                SCOPES.iter().map(|s| s.to_string()).collect()
            } else {
                scopes
            };
            if ttl_secs == 0 || scopes.iter().any(|s| !SCOPES.contains(&s.as_str())) {
                return err(
                    ErrorCode::BadRequest,
                    "ttl must be > 0 and scopes limited to 'run', 'git', 'http', 'db' and 'aws'",
                );
            }
            // Proof of the human: the passphrase opens the vault (and unlocks it if locked).
            // Run the KDF outside the state lock.
            let opened = vault_open(passphrase.expose());
            let mut st = d.state();
            match opened {
                Ok(v) => {
                    if st.vault.is_none() {
                        st.vault = Some(v);
                        st.load_policy();
                        let _ = st.audit(rec(actor, "UNLOCK", None, "passphrase", "ALLOW", None));
                    }
                }
                Err(e) => {
                    let _ = st.audit(rec(actor, "BLOCKED", None, "bad_passphrase", "DENY", None));
                    return e;
                }
            }
            // An agent must not mint itself a new (longer, wider) lease from inside a session.
            if let Some(l) = st
                .leases
                .find(peer.id, t)
                .filter(|l| l.info(t).state == "active")
            {
                return err(
                    ErrorCode::Denied,
                    format!("already inside session {}; sessions cannot be nested", l.id),
                );
            }
            let target = format!("{project}/{env}");
            let origin = ls_broker::source::detect(peer.id.pid, Some(&command));
            let rule = format!("{}; source {}", scopes.join(","), kind_str(origin.0.kind));
            let l = st
                .leases
                .start(peer.id, ttl_secs, project, env, scopes, command, t);
            let (id, expires_at) = (l.id.clone(), l.expires_at);
            st.leases.pin(&id, binding);
            st.leases.describe(&id, origin, None);
            if let Err(e) = st.audit(rec(
                actor,
                "SESSION_START",
                Some(target),
                &rule,
                "ALLOW",
                Some(id.clone()),
            )) {
                st.leases.revoke(Some(&id), t);
                return err(ErrorCode::Internal, e);
            }
            Response::Session { id, expires_at }
        }
        Request::AgentSessionStart {
            project,
            env,
            scopes,
            ttl_secs,
            command,
            binding,
            agent,
            model,
        } => {
            let mut st = d.state();
            let before = st.leases.active(t);
            let report = (agent.is_some() || model.is_some()).then_some(SelfReport {
                agent,
                model,
                reported: true,
            });
            let r = agent_session::agent_session_start(
                &mut st, peer.id, actor, project, env, scopes, ttl_secs, command, binding, report,
            );
            // A replaced lease's relays and tokens die with it, as on Revoke.
            let live = st.leases.active(t);
            let gone: Vec<String> = before
                .into_iter()
                .map(|l| l.id)
                .filter(|i| !live.iter().any(|l| &l.id == i))
                .collect();
            if !gone.is_empty() {
                http::prune(d, &st);
                aws::prune(d, &st);
                drop(st);
                db::sweep(d);
                aws::revoke_older(d, &gone);
            }
            r
        }
        Request::SessionEnd => {
            d.state().leases.end(peer.id);
            aws::prune(d, &d.state());
            db::sweep(d);
            Response::Ok
        }
        Request::Status => {
            let st = d.state();
            Response::Status {
                locked: st.vault.is_none(),
                leases: st.leases.with_recent(t, 10),
            }
        }
        Request::Revoke { id } => {
            let mut st = d.state();
            let ids: Vec<String> = st
                .leases
                .active(t)
                .into_iter()
                .map(|l| l.id)
                .filter(|i| id.as_ref().is_none_or(|w| w == i))
                .collect();
            let revoked = ids.clone();
            let count = st.leases.revoke(id.as_deref(), t);
            http::prune(d, &st); // relay tokens die with their lease
            aws::prune(d, &st);
            for i in ids {
                let _ = st.audit(rec(
                    actor,
                    "REVOKE",
                    Some(i.clone()),
                    "user",
                    "ALLOW",
                    Some(i),
                ));
            }
            drop(st);
            // Relayed database connections close now, not at the next watcher tick.
            db::sweep(d);
            aws::revoke_older(d, &revoked);
            Response::Revoked { count }
        }
        Request::AuditList { limit } => match &d.state().vault {
            None => err(ErrorCode::Locked, "vault is locked"),
            Some(v) => match v.audit_list(limit) {
                Ok(e) => Response::Audit {
                    events: e.into_iter().map(event).collect(),
                },
                Err(e) => err(ErrorCode::Internal, e.to_string()),
            },
        },
        Request::AuditVerify => match &d.state().vault {
            None => err(ErrorCode::Locked, "vault is locked"),
            Some(v) => match v.audit_verify(None) {
                Ok(r) => Response::AuditVerify {
                    events: r.events,
                    broken_at: r.broken_at,
                    detail: r.detail,
                },
                Err(e) => err(ErrorCode::Internal, e.to_string()),
            },
        },
        Request::GitCredential {
            host,
            repo,
            binding,
            remotes,
        } => git::credential(d, peer, actor, &host, &repo, binding.as_deref(), &remotes),
        Request::GitInfo => git::info(d),
        Request::DbConnect { name, binding } => {
            db::connect(d, peer, actor, &name, binding.as_deref())
        }
        Request::TokenIssue {
            key,
            provider,
            hosts,
            placement,
            binding,
        } => http::issue(
            d,
            peer,
            actor,
            &key,
            provider.as_deref(),
            &hosts,
            placement.as_deref(),
            binding.as_deref(),
        ),
        Request::TokenList => http::list(d),
        Request::TokenRevoke { token } => http::revoke(d, actor, token.as_deref()),
        Request::HttpInfo => http::info(d),
        Request::AwsInfo => aws::info(d),
        Request::KeyNames { project, env } => match &d.state().vault {
            None => err(ErrorCode::Locked, "vault is locked"),
            Some(v) => match v.list_secrets(Some(&project), Some(&env)) {
                Ok(m) => Response::Keys {
                    keys: m.into_iter().map(|m| m.name).collect(),
                },
                Err(e) => err(ErrorCode::Internal, e.to_string()),
            },
        },
        Request::LeaseKeys => {
            let st = d.state();
            let Some((p, e)) = st
                .leases
                .find(peer.id, t)
                .map(|l| (l.project.clone(), l.env.clone()))
            else {
                return err(ErrorCode::Locked, "no active session for this process");
            };
            match &st.vault {
                None => err(ErrorCode::Locked, "vault is locked"),
                Some(v) => match v.list_secrets(Some(&p), Some(&e)) {
                    Ok(m) => Response::Keys {
                        keys: m.into_iter().map(|m| m.name).collect(),
                    },
                    Err(e) => err(ErrorCode::Internal, e.to_string()),
                },
            }
        }
        Request::SecretPut {
            project,
            env,
            name,
            value,
        } => secret_put(&mut d.state(), actor, &project, &env, &name, value.expose()),
        Request::ScanText { text } => scan::scan_text(d, &text),
        Request::ScanPath { path } => scan::scan_path(d, &path),
        Request::HookAudit {
            agent,
            event,
            decision,
            rule,
            target,
        } => scan::hook_audit(d, actor, &agent, &event, &decision, &rule, &target),
        Request::Run(_) | Request::Signal { .. } => {
            err(ErrorCode::BadRequest, "unexpected request")
        }
    }
}

/// Idle timeout and sleep detection. Wall-clock time advances across a sleep but the monotonic
/// clock does not, so a gap of more than 5 s between them means the machine slept.
fn watch(d: Arc<Daemon>) {
    let (mut wall, mut mono) = (SystemTime::now(), Instant::now());
    loop {
        std::thread::sleep(Duration::from_secs(1));
        let (w, m) = (SystemTime::now(), Instant::now());
        let drift = w
            .duration_since(wall)
            .unwrap_or_default()
            .saturating_sub(m - mono);
        (wall, mono) = (w, m);
        db::sweep(&d); // leases that expired

        if drift > Duration::from_secs(5) {
            d.lock_now("sleep");
        } else if let Some(t) = d.idle {
            let st = d.state();
            if st.vault.is_some() && st.last.elapsed() >= t {
                drop(st);
                d.lock_now("idle");
            }
        }
    }
}

/// Git forwarder on a random loopback port (M5 D1). Failure is reported, not fatal: everything
/// else the daemon does still works, and Git through the forwarder fails closed.
fn start_git_forwarder(d: &Arc<Daemon>) {
    let l = match std::net::TcpListener::bind(("127.0.0.1", 0)) {
        Ok(l) => l,
        Err(e) => {
            return log::line(
                log::Level::Warn,
                "Git forwarder unavailable",
                &[("error", &e)],
            );
        }
    };
    let Ok(port) = l.local_addr().map(|a| a.port()) else {
        return;
    };
    let _ = d.git.port.set(port);
    if let Err(e) = git::write_include(port) {
        log::line(
            log::Level::Warn,
            "cannot write the Git include file",
            &[("error", &e)],
        );
    }
    let gate = Arc::new(git::Gate(d.clone()));
    let up = Arc::new(git::upstream());
    std::thread::spawn(move || ls_proxy::forward::serve(l, gate, up));
}

/// HTTP relay on a random loopback port (M6). Like the Git forwarder, failure is reported,
/// not fatal; relayed requests then fail closed.
fn start_http_relay(d: &Arc<Daemon>) {
    let l = match std::net::TcpListener::bind(("127.0.0.1", 0)) {
        Ok(l) => l,
        Err(e) => return log::line(log::Level::Warn, "HTTP relay unavailable", &[("error", &e)]),
    };
    let Ok(port) = l.local_addr().map(|a| a.port()) else {
        return;
    };
    let _ = d.http.port.set(port);
    let auth = Arc::new(http::Relay(d.clone()));
    let up = Arc::new(http::upstream());
    std::thread::spawn(move || ls_proxy::http::serve(l, auth, up));
}

/// SigV4 re-signing relay on its own random loopback port (M7).
fn start_aws_relay(d: &Arc<Daemon>) {
    let l = match std::net::TcpListener::bind(("127.0.0.1", 0)) {
        Ok(l) => l,
        Err(e) => return log::line(log::Level::Warn, "AWS relay unavailable", &[("error", &e)]),
    };
    let Ok(port) = l.local_addr().map(|a| a.port()) else {
        return;
    };
    let _ = d.aws.port.set(port);
    let auth = Arc::new(aws::Relay(d.clone()));
    let up = Arc::new(aws::upstream());
    std::thread::spawn(move || ls_proxy::aws::relay::serve(l, auth, up));
}

fn die(msg: String) -> ! {
    eprintln!("locksmithd: {msg}");
    std::process::exit(1);
}

fn main() {
    let _ = ls_platform::disable_core_dumps();
    ls_platform::proc::deny_debugger_attach();

    let dir = ls_ipc::runtime_dir();
    if let Err(e) = ls_platform::fs::ensure_private_dir(&dir) {
        die(format!("cannot create {}: {e}", dir.display()));
    }
    if !ls_platform::fs::is_private(&dir).unwrap_or(false) {
        die(format!("{} is not private (0700)", dir.display()));
    }
    let sock = ls_ipc::socket_path();
    if sock.as_os_str().len() > MAX_SOCKET_PATH {
        die(format!(
            "socket path is {} bytes (max {MAX_SOCKET_PATH}); set LOCKSMITH_RUNTIME_DIR to a shorter directory",
            sock.as_os_str().len()
        ));
    }

    let mut lock = ls_platform::fs::PrivateFile::new()
        .read(true)
        .open(dir.join(LOCK_FILE))
        .unwrap_or_else(|e| die(format!("cannot open lock file: {e}")));
    if lock.try_lock().is_err() {
        let mut pid = String::new();
        let _ = lock.read_to_string(&mut pid);
        die(format!(
            "already running (pid {}, socket {})",
            pid.trim(),
            sock.display()
        ));
    }
    let _ = lock.set_len(0);
    let _ = write!(lock, "{}", std::process::id());

    let _ = std::fs::remove_file(&sock); // stale: we hold the lock, so no live daemon owns it
    // Unix: socket file made 0600 by bind; Windows: named pipe with a current-user-only DACL
    // and a peer-SID check on every connection (ls-ipc transport).
    // Through the trait on purpose: UnixListener's inherent `bind` would skip the chmod.
    let listener = <DefaultListener as Listener>::bind(&sock)
        .unwrap_or_else(|e| die(format!("cannot bind {}: {e}", sock.display())));

    let idle = std::env::var("LOCKSMITH_IDLE_LOCK_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(1800);
    let me = Actor {
        pid: std::process::id(),
        start: id_of(std::process::id()).map_or(0, |i: ProcId| i.start),
        exe: std::env::current_exe()
            .map_or_else(|_| "locksmithd".into(), |p| p.display().to_string()),
        exe_hash: String::new(),
    };
    let d = Arc::new(Daemon {
        st: Mutex::new(State {
            vault: None,
            leases: Leases::default(),
            last: Instant::now(),
            pending: Vec::new(),
            agent_policy: None,
        }),
        manifest: Manifest::beside_current_exe(),
        idle: (idle > 0).then(|| Duration::from_secs(idle)),
        me,
        git: git::Git::default(),
        db: db::Db::default(),
        http: http::Http::default(),
        aws: aws::Aws::default(),
    });
    start_git_forwarder(&d);
    start_http_relay(&d);
    start_aws_relay(&d);
    let w = d.clone();
    std::thread::spawn(move || watch(w));
    let s = d.clone();
    if let Err(e) = ls_platform::screen::watch(move |r| s.lock_now(r)) {
        log::line(
            log::Level::Warn,
            "screen-lock watcher unavailable; idle and sleep auto-lock still apply",
            &[("error", &e)],
        );
    }
    log::line(
        log::Level::Info,
        "ready",
        &[
            ("version", &VERSION),
            ("pid", &std::process::id()),
            ("idle_lock_secs", &idle),
        ],
    );
    loop {
        // A failed accept (e.g. a Windows peer of another user, closed by the transport) only
        // drops that client. Blocking accept on the main thread: never inside a tokio runtime.
        let Ok(conn) = Listener::accept(&listener) else {
            continue;
        };
        let d = d.clone();
        std::thread::spawn(move || serve(d, conn));
    }
}

#[cfg(test)]
mod tests;
