//! The `locksmith` command: one binary for a self-hosted install (decision SH-3).
//!
//! ```text
//! locksmith serve [api|gateway|all]   run a part (default: api)
//! locksmith migrate                   apply the schema migrations and exit
//! locksmith keys export <file>        write a backup of the key directory to a new file (0600)
//! locksmith keys import <file>        restore a backup into an empty key directory
//! locksmith sign-in-rules reset       every sign-in method on, no email code required (lost mail server)
//! locksmith password-reset-link <email>  a one-time link for a user to choose a new password
//! locksmith audit-login on|off        give the audit verifier a fresh login (printed once) or take it away
//! locksmith kubernetes-operator         in a cluster: keep a Kubernetes Secret equal to an environment
//! locksmith healthcheck [URL]         exit 0 when URL answers 200 (default http://127.0.0.1:8080/readyz)
//! locksmith version
//! ```
//!
//! Settings are environment variables; `locksmith help` names where they are documented.

use std::process::ExitCode;
use std::time::Duration;

use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

use std::sync::Arc;

use crate::keys;
use crate::self_hosted::{Lookup, Mode};
use ls_control_plane::app::AppState;
use ls_gateway::server::Extensions;

/// The default readiness URL of `locksmith serve api`.
pub const DEFAULT_HEALTH_URL: &str = "http://127.0.0.1:8080/readyz";
const HEALTH_TIMEOUT: Duration = Duration::from_secs(3);

/// What to run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Serve(Part),
    Migrate,
    /// `keys export <file>`: back the key directory up to a new file.
    KeysExport(std::path::PathBuf),
    /// `keys import <file>`: restore a backup into an empty key directory.
    KeysImport(std::path::PathBuf),
    /// `sign-in-rules reset`: turn every sign-in method back on and stop requiring email codes.
    SignInRulesReset,
    /// `password-reset-link <email>`: a one-time link for a user who forgot their password.
    PasswordResetLink(String),
    /// `audit-login on|off`: give `audit_verifier` a fresh random password, or take its login away.
    AuditLogin(bool),
    /// `kubernetes-operator`: runs in a cluster ([`crate::kubernetes_operator`]).
    KubernetesOperator,
    Healthcheck(String),
    Version,
    Help,
}

/// The part `serve` runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    Api,
    Gateway,
    All,
}

/// Why the arguments were refused. Shown with the usage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Usage(pub String);

pub const USAGE: &str = "usage: locksmith <command>

  serve [api|gateway|all]  run a part of Locksmith (default: api)
                           api      the API, the core and the web console
                           gateway  the gateway agents call (the part that decrypts)
                           all      both in one process, for trying Locksmith on one machine
  migrate                  apply the database migrations and exit
  keys export <file>       write a backup of every key in $LOCKSMITH_DATA_DIR/keys to a new file
                           (never to the terminal); copy it off the host
  keys import <file>       restore a backup into an empty $LOCKSMITH_DATA_DIR/keys
  sign-in-rules reset      turn every sign-in method back on and stop asking for email codes, in every
                           workspace and for every user (for an install that can no longer send email)
  password-reset-link <email>
                           print a one-time link (24 hours) for that user to choose a new password, for
                           when nobody else can make one in the console
  audit-login on|off       on: give the audit verifier role a new random password and print its database URL
                           once, for `locksmith-audit verify --db` and `export`; off: take its login away
  kubernetes-operator      run in a Kubernetes cluster and keep one Kubernetes Secret equal to one environment
                           (the locksmith-operator Helm chart runs it)
  healthcheck [URL]        exit 0 when URL answers 200 (default http://127.0.0.1:8080/readyz)
  version                  print the version

Settings are environment variables (LOCKSMITH_*). See the self-hosting guide in the docs.";

/// Read the arguments after the program name.
pub fn parse(args: impl IntoIterator<Item = String>) -> Result<Command, Usage> {
    let args: Vec<String> = args.into_iter().collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        [] | ["serve"] | ["serve", "api"] => Ok(Command::Serve(Part::Api)),
        ["serve", "gateway"] => Ok(Command::Serve(Part::Gateway)),
        ["serve", "all"] => Ok(Command::Serve(Part::All)),
        ["serve", other] => Err(Usage(format!("unknown part: {other}"))),
        ["migrate"] => Ok(Command::Migrate),
        ["keys", "export" | "import", "-"] => Err(Usage(
            "a key backup is written to and read from a file, never the terminal".to_owned(),
        )),
        ["keys", "export", file] => Ok(Command::KeysExport((*file).into())),
        ["keys", "import", file] => Ok(Command::KeysImport((*file).into())),
        ["keys", ..] => Err(Usage(
            "usage: locksmith keys export|import <file>".to_owned(),
        )),
        ["sign-in-rules", "reset"] => Ok(Command::SignInRulesReset),
        ["sign-in-rules", ..] => Err(Usage("usage: locksmith sign-in-rules reset".to_owned())),
        ["password-reset-link", email] if email.contains('@') => {
            Ok(Command::PasswordResetLink((*email).to_owned()))
        }
        ["password-reset-link", ..] => Err(Usage(
            "usage: locksmith password-reset-link <email>".to_owned(),
        )),
        ["audit-login", "on"] => Ok(Command::AuditLogin(true)),
        ["audit-login", "off"] => Ok(Command::AuditLogin(false)),
        ["audit-login", ..] => Err(Usage("usage: locksmith audit-login on|off".to_owned())),
        ["kubernetes-operator"] => Ok(Command::KubernetesOperator),
        ["healthcheck"] => Ok(Command::Healthcheck(DEFAULT_HEALTH_URL.to_owned())),
        ["healthcheck", url] => Ok(Command::Healthcheck((*url).to_owned())),
        ["version" | "--version" | "-V"] => Ok(Command::Version),
        ["help" | "--help" | "-h"] => Ok(Command::Help),
        [first, ..] => Err(Usage(format!("unknown command: {first}"))),
    }
}

/// Every setting for `serve`: the environment, then, with `LOCKSMITH_DATA_DIR` set, the keys made on first start.
/// Runs before telemetry is up, so it reports on stderr (file names only, never a value).
fn settings() -> Result<Lookup, ExitCode> {
    let env = |k: &str| std::env::var(k).ok();
    let Some(dir) = env(keys::ENV_DATA_DIR).filter(|d| !d.trim().is_empty()) else {
        return Ok(Arc::new(env));
    };
    match keys::prepare(std::path::Path::new(&dir), env) {
        Ok(store) => {
            if !store.made().is_empty() {
                eprintln!(
                    "made new keys in {dir}/keys ({}). Back this directory up with the database: without it no secret can be opened.",
                    store.made().join(", ")
                );
            }
            if keys::never_exported(std::path::Path::new(&dir)) {
                eprintln!(
                    "warning: {}",
                    keys::never_exported_warning(std::path::Path::new(&dir))
                );
            }
            Ok(Arc::new(keys::overlay(env, store)))
        }
        Err(e) => {
            eprintln!("cannot start: {e}");
            Err(ExitCode::FAILURE)
        }
    }
}

async fn serve(
    part: Part,
    build: impl FnOnce(AppState) -> axum::Router,
    gateway: Extensions,
) -> ExitCode {
    let lookup = match settings() {
        Ok(l) => l,
        Err(code) => return code,
    };
    match part {
        Part::Api => crate::self_hosted::serve(Mode::Api, lookup, build, gateway).await,
        Part::All => crate::self_hosted::serve(Mode::All, lookup, build, gateway).await,
        Part::Gateway => {
            let lookup = crate::self_hosted::gateway_defaults(lookup);
            ls_gateway::server::run_with_lookup_and(move |k| lookup(k), gateway).await
        }
    }
}

/// Run a command to its end, with the open build of the API ([`ls_control_plane::app::build`]).
pub async fn run(command: Command) -> ExitCode {
    run_with(command, ls_control_plane::app::build).await
}

/// [`run`], with `build` turning the API's state into its router: the seam a private build of the same
/// `locksmith` command uses to pass its own implementation (AGENTS.md, "Open and paid").
pub async fn run_with(command: Command, build: impl FnOnce(AppState) -> axum::Router) -> ExitCode {
    run_extended(command, build, Extensions::default()).await
}

/// [`run_with`], with what a private build adds to the gateway ([`Extensions`]).
pub async fn run_extended(
    command: Command,
    build: impl FnOnce(AppState) -> axum::Router,
    gateway: Extensions,
) -> ExitCode {
    match command {
        Command::Serve(part) => serve(part, build, gateway).await,
        Command::Migrate => migrate().await,
        Command::SignInRulesReset => sign_in_rules_reset().await,
        Command::PasswordResetLink(email) => password_reset_link(&email).await,
        Command::AuditLogin(on) => audit_login(on).await,
        Command::KubernetesOperator => crate::kubernetes_operator::run().await,
        Command::KeysExport(file) => keys_command(&file, true),
        Command::KeysImport(file) => keys_command(&file, false),
        Command::Healthcheck(url) => match healthcheck(&url).await {
            Ok(()) => ExitCode::SUCCESS,
            Err(why) => {
                eprintln!("unhealthy: {why}");
                ExitCode::FAILURE
            }
        },
        Command::Version => {
            println!("locksmith {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        Command::Help => {
            println!("{USAGE}");
            ExitCode::SUCCESS
        }
    }
}

/// `keys export` (`export` true) or `keys import`, in `LOCKSMITH_DATA_DIR`. Prints file names only.
fn keys_command(file: &std::path::Path, export: bool) -> ExitCode {
    let Some(dir) = std::env::var(keys::ENV_DATA_DIR)
        .ok()
        .filter(|d| !d.trim().is_empty())
    else {
        eprintln!(
            "environment variable {} is not set: there is no key directory",
            keys::ENV_DATA_DIR
        );
        return ExitCode::FAILURE;
    };
    let dir = std::path::Path::new(&dir);
    let done = if export {
        keys::export(dir, file)
    } else {
        keys::import(dir, file)
    };
    match done {
        Ok(names) if export => {
            println!(
                "wrote {} keys ({}) to {}. Copy this file off the host to a safe place, then delete it here: \
                 with the database backup it opens every secret.",
                names.len(),
                names.join(", "),
                file.display()
            );
            ExitCode::SUCCESS
        }
        Ok(names) => {
            println!(
                "restored {} keys ({}) into {}",
                names.len(),
                names.join(", "),
                dir.join("keys").display()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}

/// The owner role's connection, from its URL. Says which variable is missing or invalid, never its value.
fn owner_options() -> Result<ls_control_plane::db::sql::PgConnectOptions, ExitCode> {
    use ls_control_plane::{config, db};
    let Ok(url) = std::env::var(config::ENV_DATABASE_OWNER_URL) else {
        eprintln!(
            "environment variable {} is not set",
            config::ENV_DATABASE_OWNER_URL
        );
        return Err(ExitCode::FAILURE);
    };
    db::connect_options(&secrecy::SecretString::from(url)).map_err(|_| {
        eprintln!(
            "environment variable {} has an invalid value",
            config::ENV_DATABASE_OWNER_URL
        );
        ExitCode::FAILURE
    })
}

/// Turn every sign-in method back on and stop requiring email codes (decision MF-8). Logs no connection details.
async fn sign_in_rules_reset() -> ExitCode {
    let options = match owner_options() {
        Ok(o) => o,
        Err(code) => return code,
    };
    match ls_control_plane::sign_in_reset::run(options).await {
        Ok(r) => {
            println!(
                "sign-in rules reset: {} workspace(s) back to every method with no email code, {} user(s) no longer asked for a code, {} authenticator app(s) removed",
                r.workspaces, r.users, r.authenticators
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("sign-in rules reset failed: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn password_reset_link(email: &str) -> ExitCode {
    let options = match owner_options() {
        Ok(o) => o,
        Err(code) => return code,
    };
    let console = std::env::var("LOCKSMITH_CONSOLE_URL")
        .ok()
        .filter(|u| !u.trim().is_empty())
        .unwrap_or_else(|| "http://localhost:8080".to_owned());
    match ls_control_plane::reset_link::run(options, email, &console).await {
        Ok(link) => {
            println!(
                "password reset link for {email} (works once, for 24 hours; send it only to them):"
            );
            println!("{link}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("no password reset link: {e}");
            ExitCode::FAILURE
        }
    }
}

/// Apply the embedded migrations with the owner role's URL. Logs no connection details.
async fn migrate() -> ExitCode {
    let options = match owner_options() {
        Ok(o) => o,
        Err(code) => return code,
    };
    // The app role's password is the operator's (or set at the next start): only the public logins are closed here.
    match ls_control_plane::migrate::run_and_harden(options, None).await {
        Ok(found) if found.is_empty() => {
            println!("migrations applied");
            ExitCode::SUCCESS
        }
        Ok(found) => {
            println!("migrations applied");
            for finding in found {
                eprintln!("{finding}");
            }
            ExitCode::FAILURE
        }
        Err(e) => {
            eprintln!("migrations failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// `audit-login on|off` through the owner URL. `on` prints the verifier's database URL once, on stdout only (the
/// operator asked for it at their terminal; it is never logged). Run again to replace the password.
async fn audit_login(on: bool) -> ExitCode {
    use ls_control_plane::db_roles::{self, VERIFIER};
    let options = match owner_options() {
        Ok(o) => o,
        Err(code) => return code,
    };
    let owner_url =
        std::env::var(ls_control_plane::config::ENV_DATABASE_OWNER_URL).unwrap_or_default();
    let pool = match db_roles::admin_pool(&options).await {
        Ok(p) => p,
        Err(e) => {
            eprintln!("could not reach the database: {e}");
            return ExitCode::FAILURE;
        }
    };
    let done = if on {
        let mut raw = zeroize::Zeroizing::new([0u8; 32]);
        if getrandom::fill(raw.as_mut()).is_err() {
            eprintln!("no random bytes");
            return ExitCode::FAILURE;
        }
        use base64::Engine as _;
        let password = zeroize::Zeroizing::new(
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(raw.as_ref()),
        );
        let secret = secrecy::SecretString::from(password.as_str().to_owned());
        match db_roles::set_password(&pool, VERIFIER, &secret).await {
            Ok(()) => match crate::app_role::role_url(&owner_url, VERIFIER, &password) {
                Some(url) => {
                    println!(
                        "{VERIFIER} may log in now. Its database URL, shown this once (keep it where you keep \
                         database passwords; run `locksmith audit-login on` again for a new one, `off` to close it):"
                    );
                    println!("LOCKSMITH_AUDIT_DATABASE_URL={url}");
                    Ok(())
                }
                None => {
                    eprintln!("environment variable DATABASE_OWNER_URL has an invalid value");
                    let _ = db_roles::disable_login(&pool, VERIFIER).await;
                    return ExitCode::FAILURE;
                }
            },
            Err(e) => Err(e),
        }
    } else {
        db_roles::disable_login(&pool, VERIFIER).await.map(|()| {
            println!("{VERIFIER} may no longer log in");
        })
    };
    pool.close().await;
    match done {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!(
                "could not change {VERIFIER}: {e} (DATABASE_OWNER_URL needs a superuser: the role bypasses row-level security)"
            );
            ExitCode::FAILURE
        }
    }
}

/// `host:port` and path of a plain `http://` URL. The healthcheck runs inside the container, so TLS is never needed.
fn split_http_url(url: &str) -> Result<(String, String), String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| "only http:// URLs are checked".to_owned())?;
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') {
        return Err("the URL has no usable host".to_owned());
    }
    let authority = if authority
        .rsplit_once(':')
        .is_some_and(|(_, p)| p.chars().all(|c| c.is_ascii_digit()))
        && !authority.ends_with(']')
    {
        authority.to_owned()
    } else {
        format!("{authority}:80")
    };
    Ok((authority, path.to_owned()))
}

/// GET the URL over HTTP/1.0 and require a `200` status line.
pub async fn healthcheck(url: &str) -> Result<(), String> {
    let (authority, path) = split_http_url(url)?;
    let check = async {
        let mut stream = tokio::net::TcpStream::connect(&authority)
            .await
            .map_err(|e| format!("cannot connect: {e}"))?;
        let host = authority
            .rsplit_once(':')
            .map_or(authority.as_str(), |(h, _)| h);
        stream
            .write_all(format!("GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n").as_bytes())
            .await
            .map_err(|e| format!("cannot send: {e}"))?;
        let mut head = vec![0u8; 64];
        let n = stream
            .read(&mut head)
            .await
            .map_err(|e| format!("cannot read: {e}"))?;
        let line = String::from_utf8_lossy(&head[..n]);
        let status = line.split_whitespace().nth(1).unwrap_or("");
        if status == "200" {
            Ok(())
        } else {
            Err(format!(
                "status {}",
                if status.is_empty() { "missing" } else { status }
            ))
        }
    };
    tokio::time::timeout(HEALTH_TIMEOUT, check)
        .await
        .map_err(|_| "timed out".to_owned())?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(args: &[&str]) -> Result<Command, Usage> {
        parse(args.iter().map(|s| (*s).to_owned()))
    }

    #[test]
    fn parses_every_command() {
        assert_eq!(p(&[]), Ok(Command::Serve(Part::Api)));
        assert_eq!(p(&["serve"]), Ok(Command::Serve(Part::Api)));
        assert_eq!(p(&["serve", "gateway"]), Ok(Command::Serve(Part::Gateway)));
        assert_eq!(p(&["serve", "all"]), Ok(Command::Serve(Part::All)));
        assert_eq!(p(&["migrate"]), Ok(Command::Migrate));
        assert_eq!(
            p(&["keys", "export", "/data/keys-backup.json"]),
            Ok(Command::KeysExport("/data/keys-backup.json".into()))
        );
        assert_eq!(
            p(&["keys", "import", "b.json"]),
            Ok(Command::KeysImport("b.json".into()))
        );
        assert!(p(&["keys", "export"]).is_err(), "a file is required");
        assert!(p(&["keys", "export", "-"]).is_err(), "never the terminal");
        assert!(p(&["keys", "import", "-"]).is_err());
        assert!(p(&["keys", "show", "x"]).is_err());
        assert_eq!(
            p(&["sign-in-rules", "reset"]),
            Ok(Command::SignInRulesReset)
        );
        assert!(p(&["sign-in-rules"]).is_err());
        assert!(p(&["sign-in-rules", "show"]).is_err());
        assert_eq!(
            p(&["password-reset-link", "ada@acme.test"]),
            Ok(Command::PasswordResetLink("ada@acme.test".to_owned()))
        );
        assert!(p(&["password-reset-link"]).is_err());
        assert!(p(&["password-reset-link", "ada"]).is_err());
        assert_eq!(p(&["audit-login", "on"]), Ok(Command::AuditLogin(true)));
        assert_eq!(p(&["audit-login", "off"]), Ok(Command::AuditLogin(false)));
        assert!(p(&["audit-login"]).is_err());
        assert_eq!(p(&["kubernetes-operator"]), Ok(Command::KubernetesOperator));
        assert!(p(&["kubernetes-operator", "x"]).is_err());
        assert_eq!(
            p(&["healthcheck"]),
            Ok(Command::Healthcheck(DEFAULT_HEALTH_URL.to_owned()))
        );
        assert_eq!(
            p(&["healthcheck", "http://127.0.0.1:8081/readyz"]),
            Ok(Command::Healthcheck(
                "http://127.0.0.1:8081/readyz".to_owned()
            ))
        );
        assert_eq!(p(&["--version"]), Ok(Command::Version));
        assert_eq!(p(&["help"]), Ok(Command::Help));
        assert!(p(&["serve", "core"]).is_err());
        assert!(p(&["start"]).is_err());
        assert!(p(&["serve", "api", "extra"]).is_err());
    }

    #[test]
    fn splits_plain_http_urls_only() {
        assert_eq!(
            split_http_url("http://127.0.0.1:8080/readyz"),
            Ok(("127.0.0.1:8080".to_owned(), "/readyz".to_owned()))
        );
        assert_eq!(
            split_http_url("http://localhost"),
            Ok(("localhost:80".to_owned(), "/".to_owned()))
        );
        assert!(split_http_url("https://example.com/").is_err());
        assert!(split_http_url("http://user@host/").is_err());
    }

    async fn one_answer(reply: &'static str) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 256];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(reply.as_bytes()).await;
        });
        format!("http://{addr}/readyz")
    }

    #[tokio::test]
    async fn healthcheck_wants_a_200() {
        let ok = one_answer("HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").await;
        assert_eq!(healthcheck(&ok).await, Ok(()));
        let down = one_answer("HTTP/1.1 503 Service Unavailable\r\n\r\n").await;
        assert_eq!(healthcheck(&down).await, Err("status 503".to_owned()));
        assert!(healthcheck("http://127.0.0.1:1/readyz").await.is_err());
    }
}
