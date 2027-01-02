//! `smith`: the Locksmith command-line interface.

use clap::{CommandFactory, Parser, Subcommand};
use ls_core::ExitCode;
use serde_json::json;
use std::process;

mod agents;
mod audit_cmds;
mod aws_cmd;
mod binding;
mod blocked;
mod connector;
mod daemon_vault;
mod db_cmd;
mod doctor_d2;
mod doctor_d3_db;
mod doctor_m4;
mod doctor_m5;
mod doctor_m6;
mod doctor_m6_db;
mod doctor_m7;
mod doctor_mcp;
mod doctor_t8;
mod doctor_workload;
mod dotenv;
mod export_cmd;
mod gcp_cmd;
mod git_cmd;
mod hook_cmd;
mod http_cmd;
mod import_cmd;
mod init_cmd;
mod input;
mod mcp_bridge;
mod precommit;
mod run_access;
mod run_cmd;
mod run_server;
mod scan_cmd;
mod scan_history;
mod scan_transcripts;
mod server_cmd;
mod session;
mod ssh_cmd;
mod support_bundle;
mod transfer;
mod user_login;
mod util;
mod vault_cmds;
mod vault_move;
mod whoami;
mod workspace;

// Keep the diagnostics crates linked so their `inventory` checks register.
use ls_broker as _; // daemon/platform/audit doctor checks
use ls_diag as _;
use ls_redact as _;
use ls_update as _;
use ls_vault as _;

const VERSION: &str = env!("CARGO_PKG_VERSION");
const COMMIT: &str = env!("SMITH_COMMIT");
const TARGET: &str = env!("SMITH_TARGET");
const CHANNEL: &str = env!("SMITH_CHANNEL");

const START_HERE: &str = "\
Start here:
  smith vault init                create the local vault
  smith init                      set up this repository
  smith run -- <command>          run a command with the project's secrets
  smith session start -- <agent>  run an agent that never sees a credential";

#[derive(Parser)]
#[command(
    name = "smith",
    about = "Locksmith: credentials for AI agents without exposure",
    after_help = START_HERE,
    disable_version_flag = true
)]
struct Cli {
    /// Print exactly one JSON document on stdout.
    #[arg(long, global = true)]
    json: bool,
    /// Print version information.
    #[arg(long, short = 'V')]
    version: bool,
    /// Read the passphrase from the first line of stdin instead of prompting (not allowed for `reveal`).
    #[arg(long, global = true)]
    passphrase_stdin: bool,
    /// Test hook (debug builds only): read the init confirmation words from stdin.
    #[cfg(debug_assertions)]
    #[arg(long, global = true, hide = true)]
    test_confirm_words_from_stdin: bool,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Check that Locksmith is healthy on this machine.
    Doctor,
    #[command(flatten)]
    Vault(vault_cmds::VaultCmds),
    /// Run a command with project secrets injected into its environment (output is redacted).
    Run(run_cmd::RunArgs),
    /// Print KEY= lines (names only) for the bound or selected keys.
    EnvTemplate(run_cmd::TemplateArgs),
    /// Set up this project: binding, .env import, .gitignore, pre-commit scanner, agent hooks.
    Init {
        /// Only write `.locksmith.toml` in the current directory.
        #[arg(long)]
        binding_only: bool,
        /// Apply every change without asking (CI).
        #[arg(long)]
        yes: bool,
        /// The workspace a `.env` goes to (`org_…`), when you are in more than one.
        #[arg(long, value_name = "ID")]
        org: Option<String>,
        /// Also add the remote Hub MCP server (`<URL>/mcp`, OAuth) for agents that support it.
        #[arg(long, value_name = "URL")]
        hub: Option<String>,
        /// Replace the repo's MCP entries for upstreams the gateway serves this agent (needs
        /// `smith login --agent`) with `smith mcp bridge <name>`, which holds no credential.
        #[arg(long)]
        mcp_gateway: bool,
        /// Print the planned changes and exit without writing anything.
        #[arg(long)]
        dry_run: bool,
    },
    /// Agent hook entry point: `smith hook <agent> <event>` reads the hook JSON on stdin.
    Hook { agent: String, event: String },
    /// Takes what the desktop app set up out of this user's account. Run by what removes the app.
    #[cfg(unix)]
    #[command(hide = true)]
    AppRemoved {
        /// Asks the user first.
        #[arg(long)]
        ask: bool,
    },
    /// Scan files for vault secrets and well-known key formats (names only, never values).
    Scan(scan_cmd::ScanArgs),
    /// Route Git for private hosts through Locksmith, so agents never hold a Git token.
    Git {
        #[command(subcommand)]
        cmd: git_cmd::GitCmd,
    },
    /// Password-less endpoints for the project's databases.
    ///
    /// Local ones inside a session, or the hosted gateway's Postgres listener with `--gateway`.
    Db {
        #[command(subcommand)]
        cmd: db_cmd::DbCmd,
    },
    /// Opaque tokens for the HTTP relay: the app holds `lsk_…`, Locksmith attaches the key.
    Token {
        #[command(subcommand)]
        cmd: http_cmd::TokenCmd,
    },
    /// HTTP relay status, provider catalog and the opt-in local CA (explicit-proxy mode).
    Http {
        #[command(subcommand)]
        cmd: http_cmd::HttpCmd,
    },
    /// Short-lived AWS credentials for a command or for the AWS CLI.
    ///
    /// `creds --contained -- <cmd>` runs a command with short-lived STS credentials;
    /// `setup`, `credential-process` and `teardown` give the AWS CLI keyless gateway-issued credentials
    /// (off unless the gateway binding allows it; the credentials are visible to the agent).
    Aws {
        #[command(subcommand)]
        cmd: aws_cmd::AwsCmd,
    },
    /// Short-lived Google Cloud credentials for a command, from the gateway.
    Gcp {
        #[command(subcommand)]
        cmd: gcp_cmd::GcpCmd,
    },
    /// Log in to servers over SSH with keys this machine does not have.
    Ssh {
        #[command(subcommand)]
        cmd: ssh_cmd::SshCmd,
    },
    /// Run the GitHub CLI with a token injected (contained: visible to `gh` only, output redacted).
    Gh(git_cmd::GhArgs),
    /// Manage the background daemon.
    Daemon {
        #[command(subcommand)]
        cmd: session::DaemonCmd,
    },
    /// Authorize an agent for a bounded time.
    Session {
        #[command(subcommand)]
        cmd: session::SessionCmd,
    },
    /// Show the daemon's lock state and active sessions.
    Status,
    /// Revoke a session (or all of them); effective immediately.
    Revoke {
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        id: Option<String>,
        #[arg(long)]
        all: bool,
    },
    /// Lock the vault now.
    Lock,
    /// Write a support bundle on this machine; nothing is uploaded.
    ///
    /// It holds recent logs, the doctor report, versions and settings, every secret removed.
    SupportBundle(support_bundle::BundleArgs),
    /// Inspect the tamper-evident audit ledger.
    Audit {
        #[command(subcommand)]
        cmd: audit_cmds::AuditCmd,
    },
    /// Sign in to a Locksmith server as an agent, a workload or a user.
    ///
    /// As an agent (`--agent`, short-lived gateway token), as a CI or cluster workload with no
    /// stored secret (`--workload github|kubernetes`, OIDC token exchange), or as a user
    /// (`--user`, approved in a browser, token in the OS keystore).
    Login(connector::LoginArgs),
    /// Sign out on this machine: forget the user and agent sign-ins (or only one of them).
    Logout(whoami::LogoutArgs),
    /// Show who this machine is signed in as, and to which server.
    Whoami,
    /// List a server workspace's projects, secret names and agent sessions, and revoke sessions.
    ///
    /// Works as the user signed in with `smith login --user`. Secret values are never shown.
    Server(server_cmd::ServerArgs),
    /// List the secrets this agent may use through the gateway (names and hosts, never values).
    Grants,
    /// Use the gateway's MCP servers with no credential in the agent's MCP file.
    ///
    /// `smith mcp bridge <name>` serves an upstream MCP server over stdio; the gateway holds
    /// its credential.
    Mcp {
        #[command(subcommand)]
        cmd: McpCmd,
    },
    /// Call an upstream through the gateway, which injects the granted secret; output is redacted.
    Relay(connector::RelayArgs),
    /// Use a KMS key through the gateway (encrypt, decrypt, sign, verify, MAC).
    ///
    /// The key never leaves the gateway. Inputs and outputs are base64; the answer is JSON.
    Kms(connector::KmsArgs),
    /// Print a shell completion script.
    Completions { shell: clap_complete::Shell },
    /// Manage the Locksmith installation itself.
    #[command(name = "self")]
    Smith {
        #[command(subcommand)]
        cmd: SelfCmd,
    },
}

#[derive(Subcommand)]
enum McpCmd {
    /// Serve the gateway's upstream MCP server `<name>` over stdio (a stdio MCP server entry).
    Bridge {
        /// Upstream name (see `smith init --mcp-gateway`).
        name: String,
    },
}

#[derive(Subcommand)]
enum SelfCmd {
    /// Install the latest verified release (or only check with --check).
    Update {
        #[arg(long)]
        check: bool,
    },
}

/// Error carrying the exit code it maps to.
struct Fail(ExitCode, String);

/// The command could not do what it was asked.
fn fail(msg: impl Into<String>) -> Fail {
    fail_with(ExitCode::Failure, msg)
}

/// The command was asked for something it cannot take.
fn usage(msg: impl Into<String>) -> Fail {
    fail_with(ExitCode::Usage, msg)
}

fn fail_with(code: ExitCode, msg: impl Into<String>) -> Fail {
    Fail(code, msg.into())
}

fn main() {
    let cli = Cli::parse(); // clap exits 2 on usage errors
    let json = cli.json;
    let code = match run(cli) {
        Ok(code) => code,
        Err(Fail(code, msg)) => {
            if json {
                println!("{}", json!({ "error": msg, "code": code as u8 }));
            } else {
                eprintln!("smith: {msg}");
            }
            code
        }
    };
    process::exit(code as i32);
}

fn run(cli: Cli) -> Result<ExitCode, Fail> {
    if cli.version {
        if cli.json {
            println!(
                "{}",
                json!({ "version": VERSION, "commit": COMMIT, "target": TARGET, "channel": CHANNEL })
            );
        } else {
            println!("smith {VERSION} ({COMMIT} {TARGET} {CHANNEL})");
        }
        return Ok(ExitCode::Ok);
    }
    let ro = opts(&cli);
    match cli.cmd {
        None => {
            Cli::command().print_help().ok();
            Ok(ExitCode::Usage)
        }
        Some(Cmd::Doctor) => {
            let report = ls_diag::run_all(VERSION);
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).expect("report serializes")
                );
            } else {
                print!("{}", report.render_human());
            }
            Ok(if report.failed() {
                ExitCode::Failure
            } else {
                ExitCode::Ok
            })
        }
        Some(Cmd::SupportBundle(a)) => support_bundle::run(
            cli.json,
            a,
            json!({ "smith": { "version": VERSION, "commit": COMMIT, "target": TARGET, "channel": CHANNEL } }),
            || serde_json::to_value(ls_diag::run_all(VERSION)).unwrap_or_default(),
        ),
        Some(Cmd::Init {
            binding_only,
            yes,
            org,
            hub,
            mcp_gateway,
            dry_run,
        }) => init_cmd::run(
            &ro,
            binding_only,
            yes,
            org.as_deref(),
            hub.as_deref(),
            mcp_gateway,
            dry_run,
        ),
        Some(Cmd::Login(a)) => connector::login(cli.json, a),
        Some(Cmd::Logout(a)) => whoami::logout(cli.json, &a),
        Some(Cmd::Whoami) => whoami::whoami(cli.json),
        Some(Cmd::Server(a)) => server_cmd::run(cli.json, a),
        Some(Cmd::Grants) => connector::grants(cli.json),
        Some(Cmd::Relay(a)) => connector::relay(cli.json, a),
        Some(Cmd::Kms(a)) => connector::kms(a),
        Some(Cmd::Mcp {
            cmd: McpCmd::Bridge { name },
        }) => mcp_bridge::run(&name),
        Some(Cmd::Hook { agent, event }) => {
            let done = hook_cmd::run(&agent, &event);
            #[cfg(target_os = "macos")]
            hook_cmd::ask_when_app_is_gone();
            done
        }
        #[cfg(unix)]
        Some(Cmd::AppRemoved { ask }) => {
            hook_cmd::app_removed(ask);
            Ok(ExitCode::Ok)
        }
        Some(Cmd::Scan(a)) => scan_cmd::run(&ro, a),
        Some(Cmd::Git { cmd }) => git_cmd::run(cli.json, cmd),
        Some(Cmd::Gh(a)) => git_cmd::gh(a),
        Some(Cmd::Aws { cmd }) => aws_cmd::run(&ro, cmd),
        Some(Cmd::Gcp { cmd }) => gcp_cmd::run(cmd),
        Some(Cmd::Ssh { cmd }) => ssh_cmd::run(cli.json, cmd),
        Some(Cmd::Db { cmd }) => db_cmd::run(cli.json, cmd),
        Some(Cmd::Token { cmd }) => http_cmd::token(cli.json, cmd),
        Some(Cmd::Http { cmd }) => http_cmd::http(&ro, cmd),
        Some(Cmd::Run(a)) => run_cmd::run(&ro, a),
        Some(Cmd::Daemon { cmd }) => session::daemon(cli.json, cmd),
        Some(Cmd::Session { cmd }) => session::session(&ro, cmd),
        Some(Cmd::Status) => session::status(cli.json),
        Some(Cmd::Revoke { id, .. }) => session::revoke(cli.json, id),
        Some(Cmd::Lock) => session::lock(cli.json),
        Some(Cmd::Audit { cmd }) => audit_cmds::run(&ro, cmd),
        Some(Cmd::EnvTemplate(a)) => run_cmd::env_template(&ro, a),
        Some(Cmd::Vault(c)) => vault_cmds::run(c, &ro),
        Some(Cmd::Completions { shell }) => {
            clap_complete::generate(shell, &mut Cli::command(), "smith", &mut std::io::stdout());
            Ok(ExitCode::Ok)
        }
        Some(Cmd::Smith {
            cmd: SelfCmd::Update { check },
        }) => self_update(check, cli.json),
    }
}

fn opts(cli: &Cli) -> input::Opts {
    input::Opts {
        json: cli.json,
        passphrase_stdin: cli.passphrase_stdin,
        #[cfg(debug_assertions)]
        test_confirm: cli.test_confirm_words_from_stdin,
        #[cfg(not(debug_assertions))]
        test_confirm: false,
    }
}

fn self_update(check: bool, json: bool) -> Result<ExitCode, Fail> {
    let fail = |e: ls_update::Error| Fail(ExitCode::Failure, e.to_string());
    let src =
        std::env::var("LOCKSMITH_UPDATE_URL").unwrap_or_else(|_| ls_update::DEFAULT_SOURCE.into());
    let current = semver::Version::parse(VERSION).expect("crate version is semver");
    let channel =
        ls_update::Channel::resolve(std::env::var("LOCKSMITH_CHANNEL").ok().as_deref(), &current)
            .map_err(fail)?;
    let updater = ls_update::Updater {
        source: ls_update::Source::parse(&src),
        pubkey_b64: ls_update::EMBEDDED_PUBKEY.into(),
        target: TARGET.into(),
        current,
        channel,
    };
    let outcome = if check {
        updater.check().map_err(fail)?
    } else {
        let exe = std::env::current_exe()
            .and_then(|p| p.canonicalize())
            .map_err(|e| Fail(ExitCode::Failure, format!("cannot locate own binary: {e}")))?;
        updater.install(&exe).map_err(fail)?
    };
    use ls_update::Outcome::*;
    let (status, msg, current, latest) = match &outcome {
        UpToDate { current, latest } => (
            "up_to_date",
            format!("smith {current} is up to date"),
            current,
            latest,
        ),
        Available { current, latest } => (
            "available",
            format!("update available: {current} -> {latest} (run `smith self update`)"),
            current,
            latest,
        ),
        Installed { from, to } => (
            "installed",
            format!("updated smith {from} -> {to}"),
            from,
            to,
        ),
    };
    util::answer(
        json,
        &msg,
        json!({ "status": status, "current": current, "latest": latest }),
    );
    Ok(ExitCode::Ok)
}
