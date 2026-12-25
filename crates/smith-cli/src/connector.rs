//! Remote mode (S4 task 3.1): `smith login --agent`, `smith grants`, `smith relay`.
//!
//! `login --agent` exchanges an enrollment secret (`lse_...`, from `LOCKSMITH_ENROLLMENT_SECRET`
//! or stdin, never argv) at the control plane's `POST /v1/agent-tokens` for a short-lived agent
//! token. Only that token, its expiry and the two endpoints are kept, in `agent.json` under the
//! config dir with mode 0600. The enrollment secret is never stored. `grants` and `relay` call
//! the gateway (`GET /v1/grants`, `POST /v1/relay`) with the token.
//!
//! The state file, request shapes and redaction live in `ls-connector`, shared with the
//! `locksmith-mcp` tools `list_grants` and `relay_request`. This module is the CLI surface:
//! argument parsing, secret ingress and printing. Errors are fixed slugs: no server or transport
//! text reaches the output. Honest label: containment, not prevention (a compromised agent can
//! use its token until it expires).

use std::io::{IsTerminal, Read, Write};

use clap::{Args, ValueEnum};
use ls_connector::{RelayBody, RelayRequest, State};
use ls_core::ExitCode;
use secrecy::SecretString;
use serde_json::json;
use zeroize::Zeroizing;

use crate::Fail;
use crate::input;

/// Environment variable holding the enrollment secret (alternative to stdin).
pub const ENROLLMENT_ENV: &str = ls_connector::ENROLLMENT_ENV;
const CONTROL_PLANE_ENV: &str = ls_connector::CONTROL_PLANE_ENV;
const GATEWAY_ENV: &str = ls_connector::GATEWAY_ENV;

#[derive(Args)]
pub struct LoginArgs {
    /// Log in as an agent: exchange an enrollment secret for a short-lived token. The secret is
    /// read from $LOCKSMITH_ENROLLMENT_SECRET, else from stdin (a no-echo prompt on a terminal).
    #[arg(
        long,
        required_unless_present_any = ["user", "workload"],
        conflicts_with_all = ["user", "workload"]
    )]
    pub agent: bool,
    /// Log in as a human with the OAuth device grant (RFC 8628): approve in any browser; the
    /// token is kept in the OS keystore.
    #[arg(long, conflicts_with = "workload")]
    pub user: bool,
    /// Log in as a CI or cluster workload with no stored secret: fetch the runner's OIDC token
    /// (`github`: $ACTIONS_ID_TOKEN_REQUEST_URL and $ACTIONS_ID_TOKEN_REQUEST_TOKEN, needs
    /// `permissions: id-token: write`; `kubernetes`: a projected token file) and exchange it for a
    /// 15-minute agent token under the trust policy named by --policy. Only the agent token is
    /// kept, in agent.json (0600); the external token is never written or printed.
    #[arg(long, value_enum)]
    pub workload: Option<Workload>,
    /// Trust policy handle (`lsw_...`, not a secret) for `--workload`.
    #[arg(long, env = ls_connector::WORKLOAD_POLICY_ENV, requires = "workload")]
    pub policy: Option<String>,
    /// Audience to request for the external token (`--workload`; default: the control plane URL,
    /// which is the policy default). Must equal the policy's audience.
    #[arg(long, env = ls_connector::WORKLOAD_AUDIENCE_ENV, requires = "workload")]
    pub audience: Option<String>,
    /// Projected service account token file for `--workload kubernetes` (default:
    /// the pod's service account token; mount a projected token with the policy audience).
    #[arg(long, env = ls_connector::WORKLOAD_TOKEN_FILE_ENV, requires = "workload")]
    pub token_file: Option<std::path::PathBuf>,
    /// Control plane base URL (`https`, or `http` on loopback only). Agent and workload login;
    /// with `--user`, where the sign-in service's address is read from (unless --issuer).
    #[arg(long, env = CONTROL_PLANE_ENV)]
    pub control_plane_url: Option<String>,
    /// Gateway base URL (`https`, or `http` on loopback only). Agent and workload login.
    #[arg(long, env = GATEWAY_ENV)]
    pub gateway_url: Option<String>,
    /// OIDC issuer URL for `--user` (Keycloak realm layout; `https`, or `http` on loopback).
    /// Default: the one the server at --control-plane-url publishes. Its variable is smith's own,
    /// not the server's `LOCKSMITH_OIDC_ISSUER`, which holds an address inside the server's network.
    #[arg(long, env = "SMITH_OIDC_ISSUER", requires = "user")]
    pub issuer: Option<String>,
    /// OAuth client id for `--user` (the issuer client must allow the device grant with PKCE).
    /// Default: `smith-cli`, the bundled sign-in service's client.
    #[arg(long, env = "SMITH_OIDC_CLIENT_ID", requires = "user")]
    pub client_id: Option<String>,
}

/// Where the external identity token comes from.
#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum Workload {
    /// GitHub Actions OIDC (runner request variables).
    Github,
    /// Kubernetes projected service account token file.
    Kubernetes,
}

/// `smith kms <operation> <key>`: run an operation with a KMS key through the gateway. The key
/// never leaves the gateway. A plaintext never goes on the command line (where `ps`, other users
/// and shell history see it): `encrypt` reads it from stdin as raw bytes. The other inputs are
/// base64 flags, as the gateway takes them.
#[derive(Args)]
pub struct KmsArgs {
    /// encrypt, decrypt, re_encrypt, generate_data_key, sign, verify, generate_mac or verify_mac.
    pub operation: String,
    /// The key's id from the console (`kms_...`).
    pub key: String,
    /// Base64 ciphertext to decrypt or re-encrypt.
    #[arg(long)]
    pub ciphertext: Option<String>,
    /// Base64 encryption context; the same context is needed again to decrypt.
    #[arg(long)]
    pub context: Option<String>,
    /// Base64 context for the new ciphertext of `re_encrypt` (default: --context).
    #[arg(long)]
    pub new_context: Option<String>,
    /// Base64 message to sign, verify or MAC. Without it, these read the message from stdin.
    #[arg(long)]
    pub message: Option<String>,
    /// Base64 signature to verify.
    #[arg(long)]
    pub signature: Option<String>,
    /// Base64 MAC to verify.
    #[arg(long)]
    pub mac: Option<String>,
}

/// Largest input read from stdin: the gateway's limit for a plaintext or a message.
const KMS_MAX_INPUT: u64 = 64 * 1024;

/// The request body, borrowed so the plaintext is copied only into zeroizing buffers.
#[derive(serde::Serialize)]
struct KmsBody<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    plaintext: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ciphertext: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    context: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    new_context: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    message: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mac: Option<&'a str>,
}

/// Stdin as base64, in zeroizing buffers.
fn stdin_b64(what: &str) -> Result<Zeroizing<String>, Fail> {
    use base64::Engine as _;
    if std::io::stdin().is_terminal() {
        return Err(Fail(
            ExitCode::Usage,
            format!("pipe the {what} on stdin, e.g. `printf '...' | smith kms ...`"),
        ));
    }
    let mut raw = Zeroizing::new(Vec::new());
    std::io::stdin()
        .take(KMS_MAX_INPUT + 1)
        .read_to_end(&mut raw)
        .map_err(|_| fail(&format!("could not read the {what} from stdin")))?;
    if raw.len() as u64 > KMS_MAX_INPUT {
        return Err(fail(&format!("the {what} must be at most 64 KiB")));
    }
    Ok(Zeroizing::new(
        base64::engine::general_purpose::STANDARD.encode(raw.as_slice()),
    ))
}

pub fn kms(a: KmsArgs) -> Result<ExitCode, Fail> {
    let st = State::load_fresh()?;
    let op = a.operation.trim();
    let plaintext = match op {
        "encrypt" => Some(stdin_b64("plaintext")?),
        _ => None,
    };
    let message = match (op, &a.message) {
        ("sign" | "verify" | "generate_mac" | "verify_mac", None) => Some(stdin_b64("message")?),
        _ => None,
    };
    let body = KmsBody {
        plaintext: plaintext.as_deref().map(String::as_str),
        ciphertext: a.ciphertext.as_deref(),
        context: a.context.as_deref(),
        new_context: a.new_context.as_deref(),
        message: message
            .as_deref()
            .map(String::as_str)
            .or(a.message.as_deref()),
        signature: a.signature.as_deref(),
        mac: a.mac.as_deref(),
    };
    let body =
        Zeroizing::new(serde_json::to_vec(&body).map_err(|_| fail("cannot encode the request"))?);
    drop(plaintext);
    let out = ls_connector::kms_call(&st, a.key.trim(), op, body)?;
    // The gateway's JSON answer (base64 fields and the key version). A decrypted plaintext is
    // written from a zeroizing buffer and kept nowhere else.
    let mut stdout = std::io::stdout().lock();
    stdout
        .write_all(out.as_bytes())
        .and_then(|()| stdout.write_all(b"\n"))
        .map_err(|_| fail("could not write the answer"))?;
    Ok(ExitCode::Ok)
}

#[derive(Args)]
pub struct RelayArgs {
    /// The key the gateway injects, as `smith grants` lists it: its id (`sec_...`) or its name. Must be granted
    /// to this agent.
    #[arg(long)]
    pub secret_id: String,
    /// Secret version to use. Default: the current version, as the gateway reports it for this agent's grant.
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
    pub version: Option<u32>,
    /// HTTP method of the upstream request.
    #[arg(long, short = 'X', default_value = "GET")]
    pub method: String,
    /// Extra upstream request header, `Name: value` (repeatable). Never put a credential here.
    #[arg(long = "header", short = 'H')]
    pub headers: Vec<String>,
    /// Upstream request body (text).
    #[arg(long, conflicts_with = "data_stdin")]
    pub data: Option<String>,
    /// Read the upstream request body from stdin.
    #[arg(long)]
    pub data_stdin: bool,
    /// How to show the response in human mode.
    #[arg(long, value_enum, default_value_t = Show::Body)]
    pub show: Show,
    /// Upstream URL.
    pub url: String,
}

#[derive(Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum Show {
    /// Status line and body.
    Body,
    /// Status line, headers and body.
    All,
}

impl From<ls_connector::Error> for Fail {
    fn from(e: ls_connector::Error) -> Self {
        let code = match e.kind {
            ls_connector::ErrorKind::Usage => ExitCode::Usage,
            ls_connector::ErrorKind::Failure => ExitCode::Failure,
        };
        Fail(code, e.message)
    }
}

fn fail(msg: &str) -> Fail {
    Fail(ExitCode::Failure, msg.to_owned())
}

fn enrollment_secret() -> Result<SecretString, Fail> {
    if let Ok(v) = std::env::var(ENROLLMENT_ENV) {
        let v = Zeroizing::new(v);
        let t = v.trim();
        if !t.is_empty() {
            return Ok(SecretString::from(t.to_owned()));
        }
    }
    let line = if std::io::stdin().is_terminal() {
        input::prompt_secret("Enrollment secret: ")?
    } else {
        input::read_line_stdin()?
    };
    let t = line.trim();
    if t.is_empty() {
        return Err(fail("no enrollment secret provided"));
    }
    Ok(SecretString::from(t.to_owned()))
}

pub fn login(json: bool, a: LoginArgs) -> Result<ExitCode, Fail> {
    if a.user {
        return crate::user_login::run(json, a.issuer, a.client_id, a.control_plane_url);
    }
    let (Some(control_plane_url), Some(gateway_url)) = (&a.control_plane_url, &a.gateway_url)
    else {
        return Err(Fail(
            ExitCode::Usage,
            "--control-plane-url and --gateway-url are required".into(),
        ));
    };
    if let Some(kind) = a.workload {
        return workload_login(json, kind, &a, control_plane_url, gateway_url);
    }
    // Validate both endpoints before asking for the secret.
    ls_connector::parse_endpoint(control_plane_url)?;
    ls_connector::parse_endpoint(gateway_url)?;
    let secret = enrollment_secret()?;
    let (state, expires_in) = ls_connector::login(control_plane_url, gateway_url, &secret)?;
    if json {
        println!(
            "{}",
            json!({ "status": "logged_in", "expires_in": expires_in, "expires_at_unix": state.expires_at() })
        );
    } else {
        println!("logged in as agent (token valid for {expires_in} s)");
    }
    Ok(ExitCode::Ok)
}

fn workload_login(
    json: bool,
    kind: Workload,
    a: &LoginArgs,
    control_plane_url: &str,
    gateway_url: &str,
) -> Result<ExitCode, Fail> {
    let usage = |m: &str| Fail(ExitCode::Usage, m.to_owned());
    // Validate everything that needs no secret before reading any token.
    let cp = ls_connector::parse_endpoint(control_plane_url)?;
    ls_connector::parse_endpoint(gateway_url)?;
    let policy = a
        .policy
        .as_deref()
        .map(str::trim)
        .filter(|p| !p.is_empty())
        .ok_or_else(|| {
            usage("--policy or $LOCKSMITH_WORKLOAD_POLICY is required for --workload")
        })?;
    if !ls_connector::valid_policy_handle(policy) {
        return Err(usage(
            "the workload policy handle is not valid (expected lsw_...)",
        ));
    }
    let audience = a.audience.clone().unwrap_or(cp);
    let external = match kind {
        Workload::Github => {
            let url = std::env::var(ls_connector::GITHUB_REQUEST_URL_ENV).map_err(|_| {
                fail(
                    "not running in GitHub Actions with OIDC: add `permissions: id-token: write` to the job",
                )
            })?;
            let tok = Zeroizing::new(
                std::env::var(ls_connector::GITHUB_REQUEST_TOKEN_ENV)
                    .map_err(|_| fail("the runner did not provide a token request token"))?,
            );
            let tok = SecretString::from(tok.to_string());
            ls_connector::fetch_github_token(&url, &tok, &audience)?
        }
        Workload::Kubernetes => {
            let default = std::path::PathBuf::from(ls_connector::KUBERNETES_DEFAULT_TOKEN_FILE);
            ls_connector::read_token_file(a.token_file.as_ref().unwrap_or(&default))?
        }
    };
    let (state, expires_in) =
        ls_connector::login_workload(control_plane_url, gateway_url, policy, &external)?;
    if json {
        println!(
            "{}",
            json!({ "status": "logged_in", "expires_in": expires_in, "expires_at_unix": state.expires_at() })
        );
    } else {
        println!("logged in as workload agent (token valid for {expires_in} s)");
    }
    Ok(ExitCode::Ok)
}

pub fn grants(json: bool) -> Result<ExitCode, Fail> {
    let st = State::load_fresh()?;
    // Names, modes, hosts and expiries only, already redacted for the token.
    let out = ls_connector::grants(&st)?;
    let red = st.redactor();
    let empty = Vec::new();
    let rows = out["grants"].as_array().unwrap_or(&empty);
    if json {
        println!("{}", ls_connector::redact_str(&red, &out.to_string()));
    } else if rows.is_empty() {
        println!("no grants");
    } else {
        let s = |r: &serde_json::Value, k: &str| {
            r.get(k).and_then(|x| x.as_str()).unwrap_or("-").to_owned()
        };
        for r in rows {
            // The id the console shows (`sec_...`); the internal one only from an older gateway.
            let id = r
                .get("public_id")
                .and_then(|x| x.as_str())
                .map_or_else(|| s(r, "secret_id"), str::to_owned);
            // Project and environment tell apart two keys with one name (self-host trial 9).
            let line = format!(
                "{}  {}  project={}  environment={}  {}  host={}  expires={}",
                id,
                s(r, "secret_name"),
                s(r, "project"),
                s(r, "environment"),
                s(r, "mode"),
                s(r, "allowed_origin"),
                s(r, "expires_at"),
            );
            println!("{}", ls_connector::redact_str(&red, &line));
        }
    }
    Ok(ExitCode::Ok)
}

/// The granted key `wanted` names in the gateway's grant list (`GET /v1/grants`), by its public id (`sec_...`), its
/// internal id or its name: its internal id and newest version. A name that two granted keys share is refused (use
/// the id), and a key that is not granted says so.
fn granted_key(grants: &serde_json::Value, wanted: &str) -> Result<(String, Option<u32>), Fail> {
    let empty = Vec::new();
    let rows = grants["grants"].as_array().unwrap_or(&empty);
    let text = |g: &serde_json::Value, k: &str| g[k].as_str().map(str::to_owned);
    let found: Vec<&serde_json::Value> = rows
        .iter()
        .filter(|g| text(g, "public_id").as_deref() == Some(wanted))
        .collect();
    let found = if found.is_empty() {
        rows.iter()
            .filter(|g| text(g, "secret_id").is_some_and(|id| id.eq_ignore_ascii_case(wanted)))
            .collect()
    } else {
        found
    };
    let found = if found.is_empty() {
        rows.iter()
            .filter(|g| text(g, "secret_name").as_deref() == Some(wanted))
            .collect()
    } else {
        found
    };
    match found.as_slice() {
        [] if wanted.starts_with("sec_")
            && !rows.is_empty()
            && rows.iter().all(|g| text(g, "public_id").is_none()) =>
        {
            Err(fail(
                "this gateway does not report key ids yet: pass the key's name, or update the gateway",
            ))
        }
        [] => Err(fail(
            "this key is not granted to this agent: `smith grants` lists the keys it can use",
        )),
        [g] => {
            let id = text(g, "secret_id")
                .ok_or_else(|| fail("grants failed: unexpected response from the gateway"))?;
            let version = g["current_version"]
                .as_u64()
                .and_then(|v| u32::try_from(v).ok())
                .filter(|v| *v > 0);
            Ok((ls_connector::uuid_like(&id).map_err(Fail::from)?, version))
        }
        _ => Err(Fail(
            ExitCode::Usage,
            "more than one granted key has this name: pass its id from `smith grants`".to_owned(),
        )),
    }
}

/// The internal id of the key `wanted` names among those the agent may be handed credentials of.
pub fn delegated_key(st: &State, wanted: &str) -> Result<String, Fail> {
    let mut grants = ls_connector::grants(st)?;
    if let Some(rows) = grants["grants"].as_array_mut() {
        // A key can also be granted for calls through the gateway, in a row of its own.
        rows.retain(|g| g["mode"] == "delegate");
    }
    granted_key(&grants, wanted).map(|(id, _)| id)
}

pub fn relay(json: bool, a: RelayArgs) -> Result<ExitCode, Fail> {
    let st = State::load_fresh()?;
    let wanted = a.secret_id.trim();
    // An internal id with a named version needs no lookup (older gateways and scripts keep working); anything else
    // is resolved through the agent's grant list.
    let (secret_id, current) = match (ls_connector::uuid_like(wanted), a.version) {
        (Ok(id), Some(v)) => (id, Some(v)),
        _ => granted_key(&ls_connector::grants(&st)?, wanted)?,
    };
    let mut headers = Vec::new();
    for h in &a.headers {
        let (n, v) = h
            .split_once(':')
            .ok_or_else(|| Fail(ExitCode::Usage, "header must be `Name: value`".into()))?;
        headers.push((n.trim().to_owned(), v.trim().to_owned()));
    }
    ls_connector::reject_credential_headers(&headers)?;
    let body = if let Some(d) = a.data {
        Some(RelayBody::Text(d))
    } else if a.data_stdin {
        let mut buf = Vec::new();
        std::io::stdin()
            .lock()
            .read_to_end(&mut buf)
            .map_err(|_| fail("cannot read stdin"))?;
        Some(RelayBody::Bytes(buf))
    } else {
        None
    };
    let version = match a.version {
        Some(v) => v,
        None => current.ok_or_else(|| {
            fail(
                "this key has no saved value yet: save one in the console first, or pass --version",
            )
        })?,
    };
    let r = ls_connector::relay(
        &st,
        RelayRequest {
            secret_id,
            version: Some(version),
            method: a.method,
            url: a.url,
            headers,
            body,
        },
    )?;
    if json {
        println!("{}", r.to_json());
    } else {
        println!("HTTP {}", r.status);
        if a.show == Show::All {
            for (n, v) in &r.headers {
                println!("{n}: {v}");
            }
            println!();
        }
        let mut so = std::io::stdout().lock();
        let _ = so.write_all(&r.body);
        if !r.body.ends_with(b"\n") {
            let _ = so.write_all(b"\n");
        }
    }
    Ok(ExitCode::Ok)
}

#[cfg(test)]
mod granted_key_tests {
    use super::granted_key;
    use serde_json::json;

    const A: &str = "01a25c6d-0000-7000-8000-000000000001";
    const B: &str = "01a25c6d-0000-7000-8000-000000000002";

    fn ok(l: &serde_json::Value, w: &str) -> (String, Option<u32>) {
        granted_key(l, w).unwrap_or_else(|e| panic!("{}", e.1))
    }

    fn refused(l: &serde_json::Value, w: &str) -> String {
        match granted_key(l, w) {
            Ok(k) => panic!("found {k:?}"),
            Err(e) => e.1,
        }
    }

    fn list() -> serde_json::Value {
        json!({ "grants": [
            { "secret_id": A, "public_id": "sec_83nure423j33n", "secret_name": "STRIPE_KEY", "current_version": 2 },
            { "secret_id": B, "public_id": "sec_9xk2b7fq1m0pa", "secret_name": "SHARED", "current_version": 1 },
            { "secret_id": "01a25c6d-0000-7000-8000-000000000003", "secret_name": "SHARED" },
        ]})
    }

    #[test]
    fn a_key_is_found_by_its_public_id_its_internal_id_or_its_name() {
        let l = list();
        assert_eq!(ok(&l, "sec_83nure423j33n"), (A.to_owned(), Some(2)));
        assert_eq!(ok(&l, &A.to_uppercase()), (A.to_owned(), Some(2)));
        assert_eq!(ok(&l, "STRIPE_KEY"), (A.to_owned(), Some(2)));
        assert_eq!(ok(&l, "sec_9xk2b7fq1m0pa"), (B.to_owned(), Some(1)));
    }

    #[test]
    fn a_key_that_is_not_granted_or_a_shared_name_says_so() {
        let l = list();
        let missing = refused(&l, "sec_notgranted0000");
        assert!(missing.contains("not granted"), "{missing}");
        let shared = refused(&l, "SHARED");
        assert!(shared.contains("more than one"), "{shared}");
    }

    #[test]
    fn a_public_id_on_a_gateway_that_reports_none_asks_for_the_name() {
        let l = json!({ "grants": [{ "secret_id": A, "secret_name": "STRIPE_KEY", "current_version": 2 }] });
        let old = refused(&l, "sec_83nure423j33n");
        assert!(old.contains("update the gateway"), "{old}");
        assert_eq!(ok(&l, "STRIPE_KEY"), (A.to_owned(), Some(2)));
    }
}
