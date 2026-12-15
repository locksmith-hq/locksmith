//! `smith support-bundle` (observability design, "On-premise: the organization controls its own
//! logs"): one `.tar.gz` on this machine with what a support engineer asks for first, so an
//! operator can review it and send it through their own support channel. Nothing is uploaded.
//!
//! The bundle holds:
//! - `logs-server.ndjson`: the server's recent log events for the range, read through the export
//!   API (`--server`, signed in with `smith login --user` as an owner or admin; the export is in
//!   the server's audit ledger);
//! - `logs-files.ndjson`: the same from the rotating log files (`--log-dir`, `LOCKSMITH_LOG_DIR`);
//! - `doctor.json`: the `smith doctor` report;
//! - `versions.json`: this CLI's build and, with `--server`, the server's version and whether its
//!   migrations are applied (its readiness);
//! - `settings.json`: the Locksmith settings in this environment and `--env-file`, with every
//!   secret-bearing value removed;
//! - `manifest.json`: every file, its size, and how many values the bundle's own scan redacted.
//!
//! Every log line was redacted when it was written; the bundle scans every value again with the
//! same scanner the services use ([`ls_redact::shapes`]) before anything is written.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use flate2::Compression;
use flate2::write::GzEncoder;
use ls_core::ExitCode;
use ls_redact::shapes::Redactor;
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Map, Value, json};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

use crate::Fail;

/// What replaces a removed setting.
pub const REMOVED: &str = "[REMOVED]";
/// The largest log section the bundle keeps (each source); older lines past it are dropped.
const MAX_LOG_BYTES: usize = 256 * 1024 * 1024;
/// The largest answer read from the server.
const MAX_SERVER_BYTES: u64 = 512 * 1024 * 1024;

/// Settings whose values are secrets whatever their names say (the Settings reference marks
/// them secret), plus the export headers, which usually carry a collector's API key.
const SECRET_SETTINGS: &[&str] = &[
    "POSTGRES_PASSWORD",
    "DATABASE_URL",
    "DATABASE_OWNER_URL",
    "LOCKSMITH_APP_DB_PASSWORD",
    "LOCKSMITH_SSO_ADMIN_CLIENT_SECRET",
    "LOCKSMITH_ISSUER_ADMIN_CLIENT_SECRET",
    "LOCKSMITH_SECURITY_HOOK_SEED",
    "SMTP_PASSWORD",
    "LOCKSMITH_LOCAL_KEK",
    "LOCKSMITH_AGENT_SIGNING_KEY",
    "LOCKSMITH_CORE_SEAL_SIGNING_KEY",
    "LOCKSMITH_LOCAL_CHECKPOINT_KEY",
    "LOCKSMITH_AUDIT_CHECKPOINT_ML_DSA_SEED",
    "LOCKSMITH_GATEWAY_SERVICE_TOKEN",
    "OTEL_EXPORTER_OTLP_HEADERS",
    "KC_DB_PASSWORD",
    "KC_BOOTSTRAP_ADMIN_PASSWORD",
];

/// The settings the bundle reads: Locksmith's own and those of the parts it runs with.
const SETTING_PREFIXES: &[&str] = &[
    "LOCKSMITH_",
    "SMITH_",
    "OTEL_",
    "SMTP_",
    "DATABASE_",
    "POSTGRES_",
    "KC_",
];
const SETTING_NAMES: &[&str] = &["RUST_LOG"];

#[derive(clap::Args, Debug, Default)]
pub struct BundleArgs {
    /// The file to write. Default: `locksmith-support-<time>.tar.gz` in this folder.
    #[arg(long, short)]
    pub out: Option<PathBuf>,
    /// How far back logs go: minutes, hours or days, such as `30m`, `24h` or `7d`.
    #[arg(long, default_value = "24h")]
    pub since: String,
    /// Also read the server's recent logs through its export API (an owner or admin signed in
    /// with `smith login --user`). The export is recorded in the server's audit ledger.
    #[arg(long, value_name = "URL")]
    pub server: Option<String>,
    /// The workspace's id, when you belong to more than one on that server.
    #[arg(long, requires = "server")]
    pub org: Option<String>,
    /// Read log files from this folder (the server's `LOCKSMITH_LOG_DIR`).
    #[arg(long, env = "LOCKSMITH_LOG_DIR", value_name = "DIR")]
    pub log_dir: Option<PathBuf>,
    /// Also read settings from this `.env` file (the compose bundle's), with secrets removed.
    #[arg(long, value_name = "FILE")]
    pub env_file: Option<PathBuf>,
}

/// One file of the bundle, and how many values the bundle's scan redacted in it.
#[derive(Debug)]
pub struct Part {
    pub name: &'static str,
    pub bytes: Vec<u8>,
    pub redacted: usize,
}

fn fail(msg: impl Into<String>) -> Fail {
    Fail(ExitCode::Failure, msg.into())
}

fn usage(msg: impl Into<String>) -> Fail {
    Fail(ExitCode::Usage, msg.into())
}

/// `30m`, `24h`, `7d`.
pub fn parse_since(s: &str) -> Option<Duration> {
    let s = s.trim();
    let (n, unit) = s.split_at(s.len().checked_sub(1)?);
    let n: u64 = n.parse().ok().filter(|n| *n > 0)?;
    let secs = match unit {
        "m" => n.checked_mul(60)?,
        "h" => n.checked_mul(3600)?,
        "d" => n.checked_mul(86_400)?,
        _ => return None,
    };
    Some(Duration::from_secs(secs))
}

/// Scans every string in `v` again: a value under a secret-bearing name is replaced whole, any
/// other string has secret shapes replaced. Returns how many values changed.
pub fn scan_json(v: &mut Value, r: &Redactor) -> usize {
    match v {
        Value::Object(map) => scan_map(map, r),
        Value::Array(items) => items.iter_mut().map(|i| scan_json(i, r)).sum(),
        Value::String(s) => {
            let scrubbed = r.scrub(s);
            if scrubbed != s.as_str() {
                *s = scrubbed.into_owned();
                1
            } else {
                0
            }
        }
        _ => 0,
    }
}

fn scan_map(map: &mut Map<String, Value>, r: &Redactor) -> usize {
    let mut n = 0;
    for (k, v) in map.iter_mut() {
        if r.is_denied_name(k) && !v.is_object() && !v.is_array() && !v.is_null() {
            if v.as_str() != Some(ls_redact::shapes::REDACTED) {
                *v = Value::String(ls_redact::shapes::REDACTED.to_owned());
                n += 1;
            }
        } else {
            n += scan_json(v, r);
        }
    }
    n
}

/// NDJSON log lines scanned again: each JSON line value by value, anything else as text.
pub fn scan_ndjson(text: &str, r: &Redactor) -> (Vec<u8>, usize) {
    let mut out = Vec::with_capacity(text.len());
    let mut n = 0;
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        match serde_json::from_str::<Value>(line) {
            Ok(mut v) => {
                n += scan_json(&mut v, r);
                serde_json::to_writer(&mut out, &v).expect("a JSON value serializes");
            }
            Err(_) => {
                let s = r.scrub(line);
                if s != line {
                    n += 1;
                }
                out.extend_from_slice(s.as_bytes());
            }
        }
        out.push(b'\n');
    }
    (out, n)
}

/// Whether a setting's value is a secret: listed as one, named like one, or a URL with a
/// password in it.
pub fn is_secret_setting(name: &str, value: &str, r: &Redactor) -> bool {
    SECRET_SETTINGS.contains(&name)
        || r.is_denied_name(name)
        || (value.contains("://")
            && value.split("://").nth(1).is_some_and(|rest| {
                rest.split(['/', '?', '#'])
                    .next()
                    .is_some_and(|auth| auth.contains('@'))
            }))
}

/// The settings to keep: Locksmith's, each secret-bearing value removed and the rest scanned.
/// Later sources win. Returns the settings (name to value and source) and how many values were
/// removed or redacted.
pub fn settings(
    sources: &[(&str, Vec<(String, String)>)],
    r: &Redactor,
) -> (BTreeMap<String, Value>, usize) {
    let mut out = BTreeMap::new();
    let mut n = 0;
    for (source, vars) in sources {
        for (name, value) in vars {
            let wanted = SETTING_NAMES.contains(&name.as_str())
                || SETTING_PREFIXES.iter().any(|p| name.starts_with(p));
            if !wanted {
                continue;
            }
            let shown = if value.is_empty() {
                String::new()
            } else if is_secret_setting(name, value, r) {
                n += 1;
                REMOVED.to_owned()
            } else {
                let s = r.scrub(value);
                if s != value.as_str() {
                    n += 1;
                }
                s.into_owned()
            };
            out.insert(name.clone(), json!({ "value": shown, "source": source }));
        }
    }
    (out, n)
}

/// `KEY=value` lines of a `.env` file: comments and blank lines skipped, one pair of quotes
/// taken off.
pub fn parse_env_file(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| {
            let l = l.strip_prefix("export ").unwrap_or(l);
            let (k, v) = l.split_once('=')?;
            let v = v.trim();
            let v = v
                .strip_prefix('"')
                .and_then(|x| x.strip_suffix('"'))
                .or_else(|| v.strip_prefix('\'').and_then(|x| x.strip_suffix('\'')))
                .unwrap_or(v);
            Some((k.trim().to_owned(), v.to_owned()))
        })
        .collect()
}

/// The log lines of every `*.ndjson` file in `dir` whose `timestamp` is at or after `from`,
/// oldest file first; at most [`MAX_LOG_BYTES`], newest kept.
pub fn read_log_dir(dir: &Path, from: OffsetDateTime) -> Result<String, Fail> {
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = fs::read_dir(dir)
        .map_err(|_| fail(format!("cannot read the log folder {}", dir.display())))?
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "ndjson"))
        .filter_map(|p| Some((fs::metadata(&p).ok()?.modified().ok()?, p)))
        .collect();
    files.sort();
    let mut lines = Vec::new();
    for (_, path) in files {
        let Ok(f) = File::open(&path) else { continue };
        for line in BufReader::new(f).lines().map_while(Result::ok) {
            let at = serde_json::from_str::<Value>(&line)
                .ok()
                .and_then(|v| v.get("timestamp")?.as_str().map(str::to_owned))
                .and_then(|t| OffsetDateTime::parse(&t, &Rfc3339).ok());
            if at.is_some_and(|at| at >= from) {
                lines.push(line);
            }
        }
    }
    lines.sort_by_cached_key(|l| timestamp_of(l));
    let mut kept = 0;
    let start = lines
        .iter()
        .rposition(|l| {
            kept += l.len() + 1;
            kept > MAX_LOG_BYTES
        })
        .map_or(0, |i| i + 1);
    let mut out = lines[start..].join("\n");
    if !out.is_empty() {
        out.push('\n');
    }
    Ok(out)
}

fn timestamp_of(line: &str) -> Option<OffsetDateTime> {
    let v: Value = serde_json::from_str(line).ok()?;
    OffsetDateTime::parse(v.get("timestamp")?.as_str()?, &Rfc3339).ok()
}

/// Whether the stored sign-in, issued for `signed_in_to`, may be sent to `server`: only when both
/// name the same origin (scheme, host and port). A sign-in that does not record its server
/// (`smith login --user --issuer …`, or one stored by an older smith) goes nowhere, so a typo or
/// a pasted address never receives the person's token.
pub fn token_may_go_to(server: &str, signed_in_to: Option<&str>) -> Result<(), Fail> {
    let again = format!("smith login --user --control-plane-url {server}");
    let Some(stored) = signed_in_to else {
        return Err(fail(format!(
            "the stored sign-in does not say which Locksmith server it is for, so smith will not send it; sign in again with {again}"
        )));
    };
    let origin = |u: &str| url::Url::parse(u).ok().map(|u| u.origin());
    match (origin(server), origin(stored)) {
        (Some(a), Some(b)) if a == b && a.is_tuple() => Ok(()),
        _ => Err(fail(format!(
            "the stored sign-in is for {stored}, not {server}, so smith will not send it there; check --server, or sign in to that server with {again}"
        ))),
    }
}

/// [`fetch_server`] with the stored sign-in, after [`token_may_go_to`] allowed it: nothing is
/// sent to a server the sign-in is not for.
pub fn fetch_server_signed_in(
    server: &str,
    token: &SecretString,
    signed_in_to: Option<&str>,
    org: Option<&str>,
    from: OffsetDateTime,
) -> Result<ServerPart, Fail> {
    token_may_go_to(server, signed_in_to)?;
    fetch_server(server, token, org, from)
}

/// What the server answers for the bundle: its recent logs, its version and its readiness.
pub struct ServerPart {
    pub logs: String,
    pub version: Option<String>,
    pub ready: Option<bool>,
}

/// Reads the server's logs for `[from, now]` through the export API, as the person `token`
/// signs in as, in the workspace `org` (or the one workspace they belong to).
pub fn fetch_server(
    server: &str,
    token: &SecretString,
    org: Option<&str>,
    from: OffsetDateTime,
) -> Result<ServerPart, Fail> {
    let client = ls_http::blocking_builder()
        .map_err(|_| fail("could not set up a secure connection"))?
        .timeout(Duration::from_secs(120))
        .build()
        .map_err(|_| fail("could not set up a secure connection"))?;
    let unreachable = || fail(format!("could not reach the Locksmith server at {server}"));
    let auth = format!("Bearer {}", token.expose_secret());
    let get = |path: &str, org: Option<&str>| {
        let mut req = client
            .get(format!("{server}{path}"))
            .header(reqwest::header::AUTHORIZATION, &auth);
        if let Some(o) = org {
            req = req.header("x-locksmith-org", o);
        }
        req.send().map_err(|_| unreachable())
    };
    let read = |resp: reqwest::blocking::Response| -> Result<Vec<u8>, Fail> {
        let mut body = Vec::new();
        resp.take(MAX_SERVER_BYTES)
            .read_to_end(&mut body)
            .map_err(|_| unreachable())?;
        Ok(body)
    };
    let org = match org {
        Some(o) => o.to_owned(),
        None => {
            let resp = get("/v1/orgs", None)?;
            if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
                return Err(fail(
                    "the server did not accept your sign-in: run smith login --user again",
                ));
            }
            if !resp.status().is_success() {
                return Err(fail(format!(
                    "the server answered {} to the list of workspaces",
                    resp.status().as_u16()
                )));
            }
            let v: Value = serde_json::from_slice(&read(resp)?).map_err(|_| unreachable())?;
            let shared: Vec<&str> = v["items"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|o| o["personal"] != Value::Bool(true))
                .filter_map(|o| o["id"].as_str())
                .collect();
            match shared.as_slice() {
                [one] => (*one).to_owned(),
                [] => return Err(fail("you are not in a workspace on that server")),
                _ => {
                    return Err(usage(
                        "you are in more than one workspace on that server: name one with --org",
                    ));
                }
            }
        }
    };
    let from_text = from.format(&Rfc3339).map_err(|_| fail("bad time range"))?;
    let path = format!(
        "/v1/admin/diagnostics/logs/export?format=ndjson&from={}",
        url::form_urlencoded::byte_serialize(from_text.as_bytes()).collect::<String>()
    );
    let resp = get(&path, Some(&org))?;
    match resp.status().as_u16() {
        200 => {}
        401 => {
            return Err(fail(
                "the server did not accept your sign-in: run smith login --user again",
            ));
        }
        403 => {
            return Err(fail(
                "exporting the server's logs needs an owner or admin (the diagnostics.export permission)",
            ));
        }
        404 => {
            return Err(fail(
                "that server does not serve its logs: they are on self-hosted installs with one workspace",
            ));
        }
        s => return Err(fail(format!("the server answered {s} to the log export"))),
    }
    let logs = String::from_utf8_lossy(&read(resp)?).into_owned();
    let version = get("/v1/install/update", Some(&org))
        .ok()
        .filter(|r| r.status().is_success())
        .and_then(|r| read(r).ok())
        .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
        .and_then(|v| v["current"].as_str().map(str::to_owned));
    let ready = get("/readyz", None).ok().map(|r| r.status().is_success());
    Ok(ServerPart {
        logs,
        version,
        ready,
    })
}

/// The manifest: what is in the bundle and how much the scan redacted.
pub fn manifest(
    parts: &[Part],
    created: OffsetDateTime,
    from: OffsetDateTime,
    notes: &[String],
) -> Value {
    let stamp = |t: OffsetDateTime| t.format(&Rfc3339).unwrap_or_default();
    json!({
        "schema": "locksmith.support-bundle/1",
        "created_at": stamp(created),
        "range": { "from": stamp(from), "to": stamp(created) },
        "uploaded": false,
        "files": parts.iter().map(|p| json!({
            "name": p.name,
            "bytes": p.bytes.len(),
            "redacted_by_bundle_scan": p.redacted,
        })).collect::<Vec<_>>(),
        "redacted_by_bundle_scan": parts.iter().map(|p| p.redacted).sum::<usize>(),
        "notes": notes,
    })
}

/// Writes the parts and the manifest as a `.tar.gz` that only this user can read.
pub fn write_bundle(path: &Path, parts: &[Part], manifest: &Value) -> Result<(), Fail> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let cannot = || fail(format!("cannot write {}", path.display()));
    let file = opts.open(path).map_err(|_| cannot())?;
    let mut tar = tar::Builder::new(GzEncoder::new(file, Compression::default()));
    let manifest = serde_json::to_vec_pretty(manifest).expect("the manifest serializes");
    let mtime = OffsetDateTime::now_utc().unix_timestamp().max(0) as u64;
    let named: Vec<(&str, &[u8])> = std::iter::once(("manifest.json", manifest.as_slice()))
        .chain(parts.iter().map(|p| (p.name, p.bytes.as_slice())))
        .collect();
    for (name, bytes) in named {
        let mut h = tar::Header::new_gnu();
        h.set_size(bytes.len() as u64);
        h.set_mode(0o600);
        h.set_mtime(mtime);
        h.set_cksum();
        tar.append_data(&mut h, format!("locksmith-support/{name}"), bytes)
            .map_err(|_| cannot())?;
    }
    tar.into_inner()
        .and_then(|gz| gz.finish())
        .and_then(|mut f| f.flush())
        .map_err(|_| cannot())
}

/// A JSON document scanned again, as a bundle file.
pub fn json_part(name: &'static str, mut v: Value, r: &Redactor) -> Part {
    let redacted = scan_json(&mut v, r);
    let mut bytes = serde_json::to_vec_pretty(&v).expect("a JSON value serializes");
    bytes.push(b'\n');
    Part {
        name,
        bytes,
        redacted,
    }
}

/// Everything but the doctor report and the server, from what was read: for tests and `run`.
pub struct Gathered {
    pub server: Option<ServerPart>,
    pub files_logs: Option<String>,
    pub doctor: Value,
    pub versions: Value,
    pub settings: Vec<(&'static str, Vec<(String, String)>)>,
}

/// The bundle's files, each scanned again.
pub fn parts(g: Gathered, r: &Redactor) -> Vec<Part> {
    let mut out = Vec::new();
    if let Some(s) = &g.server {
        let (bytes, redacted) = scan_ndjson(&s.logs, r);
        out.push(Part {
            name: "logs-server.ndjson",
            bytes,
            redacted,
        });
    }
    if let Some(logs) = &g.files_logs {
        let (bytes, redacted) = scan_ndjson(logs, r);
        out.push(Part {
            name: "logs-files.ndjson",
            bytes,
            redacted,
        });
    }
    out.push(json_part("doctor.json", g.doctor, r));
    let mut versions = g.versions;
    if let Some(s) = &g.server {
        versions["server"] = json!({ "version": s.version, "migrations_applied": s.ready });
    }
    out.push(json_part("versions.json", versions, r));
    let sources: Vec<(&str, Vec<(String, String)>)> = g.settings;
    // Already scanned value by value in `settings` (a JSON scan would take the field `value`
    // for a secret's name).
    let (settings, removed) = settings(&sources, r);
    let mut bytes = serde_json::to_vec_pretty(&settings).expect("settings serialize");
    bytes.push(b'\n');
    out.push(Part {
        name: "settings.json",
        bytes,
        redacted: removed,
    });
    out
}

/// `smith support-bundle`.
pub fn run(
    json_out: bool,
    a: BundleArgs,
    version: Value,
    doctor: impl FnOnce() -> Value,
) -> Result<ExitCode, Fail> {
    let since = parse_since(&a.since)
        .ok_or_else(|| usage("--since takes minutes, hours or days, such as 30m, 24h or 7d"))?;
    let now = OffsetDateTime::now_utc();
    let from = now - since;
    // Personal data stays out unless this machine's own setting keeps it.
    let (r, _) = Redactor::from_env();
    let mut notes = Vec::new();

    let server = match &a.server {
        Some(raw) => {
            let server = ls_connector::parse_endpoint(raw)?;
            let (token, signed_in_to) =
                crate::user_login::stored_access_token()?.ok_or_else(|| {
                    fail("sign in first with smith login --user (as an owner or admin)")
                })?;
            Some(fetch_server_signed_in(
                &server,
                &token,
                signed_in_to.as_deref(),
                a.org.as_deref(),
                from,
            )?)
        }
        None => None,
    };
    let files_logs = match &a.log_dir {
        Some(dir) => Some(read_log_dir(dir, from)?),
        None => None,
    };
    if server.is_none() && files_logs.is_none() {
        notes.push("No logs: give --server (the export API) or --log-dir (the server's LOCKSMITH_LOG_DIR).".to_owned());
    }
    let mut settings = vec![("environment", std::env::vars().collect::<Vec<_>>())];
    if let Some(f) = &a.env_file {
        let text =
            fs::read_to_string(f).map_err(|_| fail(format!("cannot read {}", f.display())))?;
        settings.push(("env-file", parse_env_file(&text)));
    }
    let parts = parts(
        Gathered {
            server,
            files_logs,
            doctor: doctor(),
            versions: version,
            settings,
        },
        &r,
    );
    let manifest = manifest(&parts, now, from, &notes);
    let stamp = format!(
        "{:04}{:02}{:02}T{:02}{:02}{:02}Z",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    );
    let path = a
        .out
        .unwrap_or_else(|| PathBuf::from(format!("locksmith-support-{stamp}.tar.gz")));
    write_bundle(&path, &parts, &manifest)?;
    let redacted: usize = parts.iter().map(|p| p.redacted).sum();
    if json_out {
        println!(
            "{}",
            json!({ "path": path.display().to_string(), "manifest": manifest })
        );
    } else {
        println!("Wrote {}", path.display());
        for p in &parts {
            println!("  {:<20} {:>10} bytes", p.name, p.bytes.len());
        }
        println!("The bundle's own scan redacted {redacted} more value(s). Nothing was uploaded.");
        for n in &notes {
            println!("Note: {n}");
        }
        println!("Look through it before you send it to anyone.");
    }
    Ok(ExitCode::Ok)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Secret-shaped values built in pieces, so no scanner flags this file.
    fn canary() -> String {
        ["ls", "k_", "Qw3rTy8UiOp2AsDf6GhJkL0Zx"].concat()
    }
    fn github() -> String {
        ["gh", "p_", &"a1B2c3D4e5".repeat(4)].concat()
    }

    #[test]
    fn since_takes_minutes_hours_and_days() {
        assert_eq!(parse_since("30m"), Some(Duration::from_secs(1800)));
        assert_eq!(parse_since("24h"), Some(Duration::from_secs(86_400)));
        assert_eq!(parse_since("7d"), Some(Duration::from_secs(7 * 86_400)));
        for bad in ["", "h", "0h", "5w", "-1d", "1.5h"] {
            assert_eq!(parse_since(bad), None, "{bad}");
        }
    }

    #[test]
    fn settings_keep_names_and_lose_every_secret() {
        let r = Redactor::new();
        let env = vec![
            ("POSTGRES_PASSWORD".to_owned(), canary()),
            ("SMTP_PASSWORD".to_owned(), canary()),
            (
                "OTEL_EXPORTER_OTLP_HEADERS".to_owned(),
                format!("x-api={}", canary()),
            ),
            ("LOCKSMITH_LOCAL_KEK".to_owned(), canary()),
            (
                "LOCKSMITH_SOME_URL".to_owned(),
                format!("https://ops:{}@db.example.test/x", canary()),
            ),
            ("LOCKSMITH_NOTE".to_owned(), format!("see {}", github())),
            ("LOCKSMITH_LOG".to_owned(), "info".to_owned()),
            (
                "LOCKSMITH_URL".to_owned(),
                "https://vault.example.test".to_owned(),
            ),
            ("LOCKSMITH_LOG_DIR".to_owned(), String::new()),
            ("HOME".to_owned(), "/home/ops".to_owned()),
        ];
        let (s, n) = settings(&[("environment", env)], &r);
        let text = serde_json::to_string(&s).unwrap();
        assert!(
            !text.contains(&canary()) && !text.contains(&github()),
            "{text}"
        );
        assert_eq!(s["POSTGRES_PASSWORD"]["value"], REMOVED);
        assert_eq!(s["OTEL_EXPORTER_OTLP_HEADERS"]["value"], REMOVED);
        assert_eq!(s["LOCKSMITH_SOME_URL"]["value"], REMOVED);
        assert_eq!(s["LOCKSMITH_LOG"]["value"], "info");
        assert_eq!(s["LOCKSMITH_URL"]["value"], "https://vault.example.test");
        assert_eq!(s["LOCKSMITH_LOG_DIR"]["value"], "");
        assert!(!s.contains_key("HOME"), "only Locksmith's settings");
        assert_eq!(n, 6);
    }

    #[test]
    fn env_files_are_read_and_later_sources_win() {
        let parsed = parse_env_file(
            "# c\n\nPOSTGRES_PASSWORD=abc\nexport LOCKSMITH_LOG=\"debug\"\nLOCKSMITH_URL='https://a.test'\nnot a line\n",
        );
        assert_eq!(
            parsed,
            vec![
                ("POSTGRES_PASSWORD".to_owned(), "abc".to_owned()),
                ("LOCKSMITH_LOG".to_owned(), "debug".to_owned()),
                ("LOCKSMITH_URL".to_owned(), "https://a.test".to_owned()),
            ]
        );
        let (s, _) = settings(
            &[
                (
                    "environment",
                    vec![("LOCKSMITH_LOG".to_owned(), "info".to_owned())],
                ),
                ("env-file", parsed),
            ],
            &Redactor::new(),
        );
        assert_eq!(
            s["LOCKSMITH_LOG"],
            json!({ "value": "debug", "source": "env-file" })
        );
    }

    #[test]
    fn the_second_scan_redacts_what_slipped_through_and_counts_it() {
        let r = Redactor::new();
        let lines = format!(
            "{}\n{}\nplain {}\n",
            json!({ "timestamp": "2026-12-01T10:00:00Z", "body": "ok", "attributes": { "trace_id": "abc", "n": 1 } }),
            json!({ "timestamp": "2026-12-01T10:01:00Z", "body": format!("token {}", canary()), "attributes": { "password": "hunter2", "user.email": "ada@example.test" } }),
            github(),
        );
        let (out, n) = scan_ndjson(&lines, &r);
        let text = String::from_utf8(out).unwrap();
        assert!(
            !text.contains(&canary()) && !text.contains(&github()) && !text.contains("hunter2")
        );
        assert!(
            !text.contains("ada@example.test"),
            "personal data stays out by default"
        );
        assert!(text.contains("\"trace_id\":\"abc\""));
        assert_eq!(n, 4);
        let (again, more) = scan_ndjson(&text, &r);
        assert_eq!(more, 0, "a scanned bundle has nothing left to redact");
        assert_eq!(String::from_utf8(again).unwrap(), text);
    }

    #[test]
    fn log_files_are_read_for_the_range_oldest_first() {
        let dir = std::env::temp_dir().join(format!("smith-bundle-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let line = |t: &str, b: &str| json!({ "timestamp": t, "body": b }).to_string();
        fs::write(
            dir.join("locksmith-api.20261201T000000.000000000Z.ndjson"),
            format!(
                "{}\n{}\n",
                line("2026-11-01T00:00:00Z", "too old"),
                line("2026-12-01T10:00:00Z", "first")
            ),
        )
        .unwrap();
        fs::write(
            dir.join("locksmith-api.ndjson"),
            format!("{}\nnot json\n", line("2026-12-01T11:00:00.5Z", "second")),
        )
        .unwrap();
        fs::write(dir.join("notes.txt"), "ignored").unwrap();
        let from = OffsetDateTime::parse("2026-12-01T00:00:00Z", &Rfc3339).unwrap();
        let text = read_log_dir(&dir, from).ok().expect("the folder is read");
        let bodies: Vec<String> = text
            .lines()
            .map(|l| {
                serde_json::from_str::<Value>(l).unwrap()["body"]
                    .as_str()
                    .unwrap()
                    .to_owned()
            })
            .collect();
        assert_eq!(bodies, ["first", "second"]);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn the_bundle_holds_every_part_and_a_manifest_and_no_secret() {
        let r = Redactor::new();
        let g = Gathered {
            server: Some(ServerPart {
                logs: format!(
                    "{}\n",
                    json!({ "timestamp": "2026-12-01T10:00:00Z", "body": canary() })
                ),
                version: Some("1.2.3".into()),
                ready: Some(true),
            }),
            files_logs: Some(String::new()),
            doctor: json!({ "checks": [{ "id": "x", "outcome": { "summary": format!("found {}", github()) } }] }),
            versions: json!({ "smith": "0.1.1" }),
            settings: vec![("environment", vec![("SMTP_PASSWORD".to_owned(), canary())])],
        };
        let parts = parts(g, &r);
        let now = OffsetDateTime::parse("2026-12-02T00:00:00Z", &Rfc3339).unwrap();
        let m = manifest(&parts, now, now - Duration::from_secs(86_400), &[]);
        assert_eq!(m["redacted_by_bundle_scan"], json!(3));
        assert_eq!(m["uploaded"], json!(false));
        let dir = std::env::temp_dir().join(format!("smith-bundle-out-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("b.tar.gz");
        assert!(write_bundle(&path, &parts, &m).is_ok());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
        assert!(
            write_bundle(&path, &parts, &m).is_err(),
            "never overwrites a file"
        );
        let mut archive =
            tar::Archive::new(flate2::read::GzDecoder::new(File::open(&path).unwrap()));
        let mut names = Vec::new();
        let mut all = String::new();
        for e in archive.entries().unwrap() {
            let mut e = e.unwrap();
            names.push(e.path().unwrap().display().to_string());
            e.read_to_string(&mut all).unwrap();
        }
        assert_eq!(
            names,
            [
                "locksmith-support/manifest.json",
                "locksmith-support/logs-server.ndjson",
                "locksmith-support/logs-files.ndjson",
                "locksmith-support/doctor.json",
                "locksmith-support/versions.json",
                "locksmith-support/settings.json",
            ]
        );
        assert!(!all.contains(&canary()) && !all.contains(&github()));
        assert!(all.contains("\"migrations_applied\": true"));
        assert!(
            all.contains("\"value\": \"[REMOVED]\""),
            "a removed setting says so"
        );
        fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn the_server_part_comes_from_the_export_api_of_the_one_workspace() {
        use wiremock::matchers::{header, method, path, query_param};
        use wiremock::{Mock, MockServer, ResponseTemplate};
        let s = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/orgs"))
            .and(header("authorization", "Bearer tok"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "items": [{ "id": "org_me", "personal": true }, { "id": "org_ws", "personal": false }]
            })))
            .mount(&s)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/admin/diagnostics/logs/export"))
            .and(query_param("format", "ndjson"))
            .and(query_param("from", "2026-12-01T00:00:00Z"))
            .and(header("x-locksmith-org", "org_ws"))
            .respond_with(ResponseTemplate::new(200).set_body_string("{\"body\":\"started\"}\n"))
            .mount(&s)
            .await;
        Mock::given(method("GET"))
            .and(path("/v1/install/update"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "current": "1.2.3" })))
            .mount(&s)
            .await;
        Mock::given(method("GET"))
            .and(path("/readyz"))
            .respond_with(ResponseTemplate::new(200))
            .mount(&s)
            .await;
        let uri = s.uri();
        let from = OffsetDateTime::parse("2026-12-01T00:00:00Z", &Rfc3339).unwrap();
        let part = tokio::task::spawn_blocking(move || {
            fetch_server(&uri, &SecretString::from("tok"), None, from)
                .ok()
                .expect("the server answers")
        })
        .await
        .unwrap();
        assert_eq!(part.logs, "{\"body\":\"started\"}\n");
        assert_eq!(part.version.as_deref(), Some("1.2.3"));
        assert_eq!(part.ready, Some(true));

        // A member is refused, and told why.
        let denied = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/v1/admin/diagnostics/logs/export"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&denied)
            .await;
        let uri = denied.uri();
        let err = tokio::task::spawn_blocking(move || {
            match fetch_server(&uri, &SecretString::from("tok"), Some("org_ws"), from) {
                Err(Fail(_, msg)) => msg,
                Ok(_) => String::new(),
            }
        })
        .await
        .unwrap();
        assert!(err.contains("owner or admin"), "{err}");
    }

    #[test]
    fn the_token_only_goes_to_the_server_it_was_issued_for() {
        let at = "https://vault.acme.test";
        assert!(token_may_go_to(at, Some(at)).is_ok());
        assert!(token_may_go_to("https://vault.acme.test/", Some(at)).is_ok());
        assert!(token_may_go_to("https://VAULT.acme.test", Some(at)).is_ok());
        for other in [
            "https://vault.acme.test.evil.test",
            "https://vau1t.acme.test",
            "https://vault.acme.test:8443",
            "http://localhost:8080",
        ] {
            let Err(Fail(_, msg)) = token_may_go_to(other, Some(at)) else {
                panic!("{other} must not get the token");
            };
            assert!(msg.contains(at) && msg.contains(other), "{msg}");
        }
        let Err(Fail(_, msg)) = token_may_go_to(at, None) else {
            panic!("a sign-in without a server goes nowhere");
        };
        assert!(
            msg.contains("smith login --user --control-plane-url"),
            "{msg}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_server_the_sign_in_is_not_for_receives_nothing() {
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::any};
        let s = MockServer::start().await;
        Mock::given(any())
            .respond_with(ResponseTemplate::new(200))
            .expect(0)
            .mount(&s)
            .await;
        let uri = s.uri();
        let from = OffsetDateTime::parse("2026-12-01T00:00:00Z", &Rfc3339).unwrap();
        let r = tokio::task::spawn_blocking(move || {
            fetch_server_signed_in(
                &uri,
                &SecretString::from("tok"),
                Some("https://vault.acme.test"),
                None,
                from,
            )
            .is_err()
        })
        .await
        .unwrap();
        assert!(r, "refused");
        assert!(
            s.received_requests().await.unwrap_or_default().is_empty(),
            "no request, so no Authorization header, reached the other server"
        );
    }
}
