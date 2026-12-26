//! `smith run --server` in a user's terminal: the command works with the server's secrets and never holds one.
//!
//! For each secret the command gets a placeholder, and a local address to use in place of the service's own. This
//! process listens there for as long as the command runs, and passes each call to the gateway, which adds the real
//! value on its way out (`POST /v1/relay`). So an agent that runs as the same user, and can read all that a terminal
//! can, finds no value to read.
//!
//! The calls are made as an agent of the user's own, "Terminal", which can use what the user may use. It is on the
//! console's Agents page like any other, its calls are in the audit log, and limits, approvals and blocks hold. Its
//! 15-minute token stays in this process, renewed from the user's sign-in (`smith login --user`).
//!
//! Only the command and the processes it starts are answered: the kernel names each connection's owner. A web page
//! cannot call either, as the `Host` must be this address.
//!
//! What this cannot do: serve a secret the program computes with (a signing or encryption key), a database, or a
//! program whose service address cannot be changed. The gateway answers whole responses, so a stream arrives at its end.

use std::io::{Read as _, Write as _};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ls_connector::identity::{Identities, SignIn};
use ls_connector::{RelayBody, RelayOutput, RelayRequest, State};
use ls_core::ExitCode;
use ls_platform::proc::ProcId;
use ls_proxy::http::{Request, read_request};
use serde_json::{Value, json};

use crate::run_server::{Job, Wanted, fits, loads_code, wanted};
use crate::{Fail, binding, user_login};

/// Largest request body: what the gateway takes.
const MAX_BODY: usize = 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(60);
const PLACEHOLDER: &str = "locksmith_placeholder_";

/// Not passed on: about this connection only, or a credential, which the gateway adds itself.
const DROPPED: &[&str] = &[
    "accept-encoding",
    "authorization",
    "connection",
    "content-length",
    "cookie",
    "expect",
    "host",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

fn fail(m: impl Into<String>) -> Fail {
    Fail(ExitCode::Failure, m.into())
}

/// One secret the command can use.
#[derive(Debug, Clone, PartialEq)]
struct Served {
    name: String,
    secret_id: String,
    /// Where the gateway sends it: `https://api.stripe.com`.
    origin: String,
}

/// Why the command does not get a secret.
#[derive(Debug, PartialEq)]
struct Left {
    name: String,
    why: &'static str,
}

/// Sorts the user's grants into what this command can use and what it cannot, by name.
fn choose(grants: &Value, w: &Wanted) -> (Vec<Served>, Vec<Left>) {
    let mut served: Vec<Served> = Vec::new();
    let mut left: Vec<Left> = Vec::new();
    let rows = grants["grants"].as_array().map_or(&[][..], Vec::as_slice);
    for g in rows {
        let text = |k: &str| g[k].as_str().unwrap_or_default();
        let name = text("secret_name");
        if text("project") != w.project || text("environment") != w.env {
            continue;
        }
        let asked = w.names.as_ref().map(|n| n.iter().any(|n| n == name));
        if asked == Some(false) {
            continue;
        }
        let row = if !fits(name) || (asked.is_none() && loads_code(name)) {
            Err("its name is not safe as a variable")
        } else {
            usable(g)
        };
        match row {
            Ok(s) => {
                left.retain(|l| l.name != name);
                if !served.iter().any(|s| s.name == name) {
                    served.push(s);
                }
            }
            // A second grant on the same secret may be the one that works.
            Err(why) if !served.iter().any(|s| s.name == name) => {
                if !left.iter().any(|l| l.name == name) {
                    left.push(Left {
                        name: name.to_owned(),
                        why,
                    });
                }
            }
            Err(_) => {}
        }
    }
    for n in w.names.iter().flatten() {
        if !served.iter().any(|s| s.name == *n) && !left.iter().any(|l| l.name == *n) {
            left.push(Left {
                name: n.clone(),
                why: "it does not exist, or you have no access to it",
            });
        }
    }
    served.sort_by(|a, b| a.name.cmp(&b.name));
    left.sort_by(|a, b| a.name.cmp(&b.name));
    (served, left)
}

fn usable(g: &Value) -> Result<Served, &'static str> {
    let text = |k: &str| g[k].as_str().unwrap_or_default();
    let origin = text("allowed_origin");
    if origin.is_empty() {
        return Err("no binding says which service it is for; add one in the console");
    }
    if origin.starts_with("ssh://") {
        return Err("it is an SSH key; use smith ssh");
    }
    if origin.starts_with("postgresql://") {
        return Err("it is a database login; use smith db connect with --gateway");
    }
    if origin.contains(".amazonaws.com") {
        return Err("AWS calls are signed by the gateway; use smith relay, or smith aws setup");
    }
    if origin.contains(".googleapis.com") && origin.contains('*') {
        return Err("it is a Google Cloud role; use smith gcp run");
    }
    if text("mode") != "relay" {
        return Err("your access hands out short-lived credentials, and has no calls to pass on");
    }
    let host = origin.strip_prefix("https://").unwrap_or_default();
    if host.is_empty()
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return Err("it is not for one https address");
    }
    if g["current_version"].as_u64().is_none() {
        return Err("no value was saved yet");
    }
    let secret_id =
        ls_connector::uuid_like(text("secret_id")).map_err(|_| "the gateway did not name it")?;
    Ok(Served {
        name: text("secret_name").to_owned(),
        secret_id,
        origin: origin.to_owned(),
    })
}

fn placeholder(name: &str) -> String {
    format!("{PLACEHOLDER}{name}")
}

/// The command's variables. A service the catalog knows gets the variable its own library reads, for the first secret
/// that is for it; every secret has `<NAME>_BASE_URL`.
fn variables(served: &[Served], port: u16) -> Vec<(String, String)> {
    let mut vars: Vec<(String, String)> = Vec::new();
    for s in served {
        vars.push((s.name.clone(), placeholder(&s.name)));
        let known = ls_proxy::catalog::all().iter().find(|p| {
            p.base_url
                .strip_prefix(&s.origin)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        });
        let base = known.map_or("", |p| &p.base_url[s.origin.len()..]);
        let url = format!("http://127.0.0.1:{port}/{}{base}", s.name);
        let own = known.map_or(&[][..], |p| &p.base_url_env);
        for var in own.iter().cloned().chain([format!("{}_BASE_URL", s.name)]) {
            if !vars.iter().any(|(k, _)| *k == var) && !served.iter().any(|s| s.name == var) {
                vars.push((var, url.clone()));
            }
        }
    }
    vars
}

/// Signs in as the user's own "Terminal" agent.
struct Access {
    org: Option<String>,
    state: Mutex<Arc<State>>,
}

impl Access {
    fn sign_in(org: Option<&str>) -> Result<State, Fail> {
        let hint = "to use the server's secrets, sign in with smith login --user; in a CI job or on a server, name a service account's trust \
                    with --trust or $LOCKSMITH_TRUST, or set $LOCKSMITH_API_KEY to the account's API key";
        let me = user_login::session()
            .map_err(|e| Fail(e.0, format!("{}; {hint}", e.1)))?
            .ok_or_else(|| fail(hint))?;
        let server = me.about.server.as_deref().ok_or_else(|| {
            fail("the stored sign-in does not say which Locksmith server it is for: run smith login --user --control-plane-url <url>")
        })?;
        Ok(Identities::here().token(&SignIn {
            server,
            workspace: org,
            agent: "terminal",
            name: "Terminal",
            user_token: &me.access,
        })?)
    }

    fn new(org: Option<&str>) -> Result<Self, Fail> {
        Ok(Self {
            org: org.map(str::to_owned),
            state: Mutex::new(Arc::new(Self::sign_in(org)?)),
        })
    }

    /// The token, renewed first when it is about to end. Calls wait for one renewal instead of each asking.
    fn state(&self) -> Result<Arc<State>, String> {
        let mut held = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if held.ensure_fresh().is_err() {
            *held = Arc::new(Self::sign_in(self.org.as_deref()).map_err(|e| e.1)?);
        }
        Ok(held.clone())
    }
}

/// The request as the gateway takes it, or the status to answer with. Nothing of a placeholder is passed on.
fn to_relay(req: Request, served: &[Served]) -> Result<(RelayRequest, &Served), u16> {
    let rest = req.target.strip_prefix('/').ok_or(400u16)?;
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (name, path) = rest.split_at(end);
    let s = served.iter().find(|s| s.name == name).ok_or(404u16)?;
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let query: Vec<&str> = query
        .split('&')
        .filter(|p| !p.is_empty() && !p.contains(PLACEHOLDER))
        .collect();
    let mut url = format!("{}{}", s.origin, if path.is_empty() { "/" } else { path });
    if !query.is_empty() {
        url.push('?');
        url.push_str(&query.join("&"));
    }
    let named: Vec<String> = req
        .headers
        .iter()
        .filter(|(n, _)| n.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, v)| {
            String::from_utf8_lossy(v)
                .split(',')
                .map(|t| t.trim().to_ascii_lowercase())
                .collect::<Vec<_>>()
        })
        .collect();
    let headers = req
        .headers
        .into_iter()
        .filter_map(|(n, v)| {
            let lower = n.to_ascii_lowercase();
            let v = String::from_utf8(v).ok()?;
            let kept = !DROPPED.contains(&lower.as_str())
                && !named.contains(&lower)
                && !v.contains(PLACEHOLDER);
            kept.then_some((n, v))
        })
        .collect();
    let relay = RelayRequest {
        secret_id: s.secret_id.clone(),
        // The newest at each call: the secret may be rotated while the command runs.
        version: None,
        method: req.method,
        url,
        headers,
        body: (!req.body.is_empty()).then_some(RelayBody::Bytes(req.body)),
    };
    Ok((relay, s))
}

struct Relay {
    addr: SocketAddr,
    served: Vec<Served>,
    access: Access,
    /// This process: the command and what it starts descend from it.
    me: ProcId,
}

impl Relay {
    fn is_ours(&self, stream: &TcpStream) -> bool {
        let Ok(peer) = stream.peer_addr() else {
            return false;
        };
        ls_platform::net::tcp_peer_owners(peer, self.addr).is_ok_and(|owners| {
            !owners.is_empty()
                && owners
                    .iter()
                    .all(|p| ls_platform::proc::descends_from(*p, &[self.me]))
        })
    }

    fn serve(&self, mut stream: TcpStream) {
        let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
        let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
        let Ok(req) = read_request(&mut stream, MAX_BODY) else {
            return;
        };
        let head_only = matches!(&req, Ok(r) if r.method == "HEAD");
        let (status, headers, body) = match req {
            Err(status) => refusal(status, "the request could not be read, or is too large"),
            Ok(r) if !self.is_here(&r) || !self.is_ours(&stream) => {
                refusal(403, "only the command that smith run started may call here")
            }
            Ok(r) => self.answer(r),
        };
        let mut head = format!("HTTP/1.1 {status} Locksmith\r\n");
        for (n, v) in &headers {
            if !v.contains(['\r', '\n']) {
                head.push_str(&format!("{n}: {v}\r\n"));
            }
        }
        head.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        ));
        let sent = stream.write_all(head.as_bytes());
        if !head_only && sent.is_ok() {
            let _ = stream.write_all(&body);
        }
        // What is left unread would turn the close into a reset, and the answer would be lost.
        let _ = stream.shutdown(std::net::Shutdown::Write);
        let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
        let _ = std::io::copy(&mut stream.take(MAX_BODY as u64), &mut std::io::sink());
    }

    /// A browser page that made its own name point here sends that name.
    fn is_here(&self, r: &Request) -> bool {
        let port = self.addr.port();
        let mut hosts = r
            .headers
            .iter()
            .filter(|(n, _)| n.eq_ignore_ascii_case("host"));
        let ok = hosts.next().is_some_and(|(_, v)| {
            *v == format!("127.0.0.1:{port}").as_bytes()
                || *v == format!("localhost:{port}").as_bytes()
        });
        ok && hosts.next().is_none()
    }

    fn answer(&self, req: Request) -> Answer {
        let (relay, s) = match to_relay(req, &self.served) {
            Ok(r) => r,
            Err(status) => return refusal(status, "no secret of this command has that address"),
        };
        let out = self
            .access
            .state()
            .and_then(|st| ls_connector::relay(&st, relay).map_err(|e| e.message));
        match out {
            Ok(out) => passed_back(out, s, self.addr.port()),
            Err(why) => {
                // The command may hide it, and the user is who can act on it.
                eprintln!("smith: {}: {why}", s.name);
                refusal(502, &why)
            }
        }
    }
}

type Answer = (u16, Vec<(String, String)>, Vec<u8>);

fn refusal(status: u16, why: &str) -> Answer {
    let body = json!({ "error": { "type": "locksmith", "message": why } });
    (
        status,
        vec![("Content-Type".into(), "application/json".into())],
        body.to_string().into_bytes(),
    )
}

/// The service's answer. A redirect to the service itself comes back here, where the call can work.
fn passed_back(out: RelayOutput, s: &Served, port: u16) -> Answer {
    let headers = out
        .headers
        .into_iter()
        .filter(|(n, _)| {
            ![
                "connection",
                "content-length",
                "keep-alive",
                "transfer-encoding",
            ]
            .contains(&n.to_ascii_lowercase().as_str())
        })
        .map(|(n, v)| {
            let here = n
                .eq_ignore_ascii_case("location")
                .then(|| v.strip_prefix(&s.origin))
                .flatten()
                .filter(|rest| rest.is_empty() || rest.starts_with(['/', '?']))
                .map(|rest| format!("http://127.0.0.1:{port}/{}{rest}", s.name));
            (n, here.unwrap_or(v))
        })
        .collect();
    (out.status, headers, out.body)
}

pub fn run(org: Option<&str>, job: Job) -> Result<ExitCode, Fail> {
    if crate::session::in_session() {
        return Err(Fail(
            ExitCode::Blocked,
            "this is an agent's session, which has its own access; use smith relay".into(),
        ));
    }
    let bound = binding::bound()?;
    let w = wanted(&job, bound.as_ref().map(|(b, _)| b))?;
    let access = Access::new(org)?;
    let grants = ls_connector::grants(&*access.state().map_err(fail)?)?;
    let (served, left) = choose(&grants, &w);
    for l in &left {
        // Names come from the server: quoted, so that none can write to the terminal.
        eprintln!("smith: left out {:?}: {}", l.name, l.why);
    }
    if served.is_empty() {
        return Err(Fail(
            ExitCode::NotFound,
            format!(
                "no secret of {:?}/{:?} can be used from here; nothing was started",
                w.project, w.env
            ),
        ));
    }

    let deaf = |_| fail("cannot listen on the loopback address");
    let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(deaf)?;
    let addr = listener.local_addr().map_err(deaf)?;
    let vars = variables(&served, addr.port());
    eprintln!(
        "smith: access to {} secret(s) of {}/{}, no values. Calls go through the gateway:",
        served.len(),
        crate::util::plain(&w.project),
        crate::util::plain(&w.env)
    );
    for s in &served {
        eprintln!("  {}  {} -> {}_BASE_URL", s.name, s.origin, s.name);
    }
    let me = ls_platform::proc::id_of(std::process::id())
        .map_err(|_| fail("cannot tell this process from others"))?;
    let relay = Arc::new(Relay {
        addr,
        served,
        access,
        me,
    });
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let relay = relay.clone();
            std::thread::spawn(move || relay.serve(stream));
        }
    });

    let mut cmd = std::process::Command::new(&job.cmd[0]);
    cmd.args(&job.cmd[1..]);
    for k in crate::run_cmd::own_vars() {
        cmd.env_remove(k);
    }
    cmd.envs(vars);
    for k in ["NO_PROXY", "no_proxy"] {
        let now = std::env::var(k).ok();
        cmd.env(k, crate::gcp_cmd::no_proxy(now.as_deref()));
    }
    let code = match cmd.spawn() {
        Ok(mut child) => {
            crate::run_cmd::forward_signals(child.id(), false, None);
            child.wait().map_or(1, crate::run_cmd::exit_code)
        }
        Err(e) => {
            eprintln!("smith: cannot run {}: {e}", job.cmd[0]);
            if e.kind() == std::io::ErrorKind::NotFound {
                127
            } else {
                126
            }
        }
    };
    std::process::exit(code); // the command's own code, not an ExitCode variant
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "00000000-0000-4000-8000-00000000000a";
    const B: &str = "00000000-0000-4000-8000-00000000000b";

    fn grant(name: &str, origin: Value) -> Value {
        json!({ "secret_id": A, "secret_name": name, "mode": "relay", "allowed_origin": origin,
                "current_version": 3, "project": "shop", "environment": "dev" })
    }

    fn want(names: Option<&[&str]>) -> Wanted {
        Wanted {
            project: "shop".into(),
            env: "dev".into(),
            names: names.map(|n| n.iter().map(|s| (*s).to_owned()).collect()),
        }
    }

    fn served(name: &str, origin: &str) -> Served {
        Served {
            name: name.into(),
            secret_id: A.into(),
            origin: origin.into(),
        }
    }

    #[test]
    fn only_what_can_be_used_is_served_and_the_rest_is_named_with_a_reason() {
        let mut other = grant("OTHER_ENV", json!("https://a.test"));
        other["environment"] = "prod".into();
        let mut empty = grant("EMPTY", json!("https://a.test"));
        empty["current_version"] = Value::Null;
        let mut handed = grant("HANDED", json!("https://a.test"));
        handed["mode"] = "delegate".into();
        let rows = json!({ "grants": [
            grant("OK_KEY", json!("https://a.test")),
            grant("UNBOUND", Value::Null),
            grant("CLOUD", json!("https://*.amazonaws.com")),
            grant("GOOGLE", json!("https://*.googleapis.com")),
            grant("LOGIN", json!("ssh://me@a.test:22")),
            grant("ORDERS", json!("postgresql://app@db.test:5432/orders")),
            grant("ODD", json!("https://a.test/x@b")),
            grant("LD_PRELOAD", json!("https://a.test")),
            other, empty, handed,
        ] });
        let names = |l: &[Left]| l.iter().map(|l| l.name.clone()).collect::<Vec<_>>();
        let (ok, left) = choose(&rows, &want(None));
        assert_eq!(ok, [served("OK_KEY", "https://a.test")]);
        assert_eq!(
            names(&left),
            [
                "CLOUD",
                "EMPTY",
                "GOOGLE",
                "HANDED",
                "LD_PRELOAD",
                "LOGIN",
                "ODD",
                "ORDERS",
                "UNBOUND"
            ]
        );
        let (ok, left) = choose(&rows, &want(Some(&["OK_KEY", "OTHER_ENV"])));
        assert_eq!((ok.len(), names(&left)), (1, vec!["OTHER_ENV".to_owned()]));
        assert!(left[0].why.contains("no access"));
    }

    #[test]
    fn a_second_grant_on_a_secret_can_be_the_one_that_works() {
        let mut handed = grant("KEY", json!("https://a.test"));
        handed["mode"] = "delegate".into();
        let works = grant("KEY", json!("https://a.test"));
        for rows in [[&handed, &works], [&works, &handed]] {
            let (ok, left) = choose(&json!({ "grants": rows }), &want(None));
            assert_eq!((ok.len(), left.len()), (1, 0));
        }
    }

    #[test]
    fn a_known_service_gets_the_variable_its_library_reads() {
        let vars = variables(
            &[
                served("OPENAI_API_KEY", "https://api.openai.com"),
                served("SECOND", "https://api.openai.com"),
                served("OWN", "https://api.openai.com.evil.test"),
            ],
            9,
        );
        let get = |k: &str| {
            let mut found = vars.iter().filter(|(n, _)| n == k);
            let v = found.next().map(|(_, v)| v.as_str());
            assert!(found.next().is_none(), "{k} twice");
            v
        };
        assert_eq!(
            get("OPENAI_API_KEY"),
            Some("locksmith_placeholder_OPENAI_API_KEY")
        );
        let first = Some("http://127.0.0.1:9/OPENAI_API_KEY/v1");
        assert_eq!(get("OPENAI_BASE_URL"), first);
        assert_eq!(get("OPENAI_API_KEY_BASE_URL"), first);
        assert_eq!(get("SECOND_BASE_URL"), Some("http://127.0.0.1:9/SECOND/v1"));
        assert_eq!(get("OWN_BASE_URL"), Some("http://127.0.0.1:9/OWN"));
    }

    fn ask(target: &str, headers: &[(&str, &str)]) -> Request {
        Request {
            method: "GET".into(),
            target: target.into(),
            headers: headers
                .iter()
                .map(|(n, v)| ((*n).to_owned(), v.as_bytes().to_vec()))
                .collect(),
            body: Vec::new(),
        }
    }

    #[test]
    fn a_call_goes_to_the_secrets_own_address_without_the_placeholder() {
        let mut second = served("B", "https://b.test");
        second.secret_id = B.into();
        let all = [served("A", "https://a.test"), second];
        let sent = [
            ("Host", "127.0.0.1:9"),
            ("Authorization", "Basic bG9jaw=="),
            ("X-Api-Key", "locksmith_placeholder_B"),
            ("Cookie", "a=b"),
            ("Connection", "close, X-Hop"),
            ("X-Hop", "1"),
            ("Accept", "*/*"),
        ];
        let (r, _) = to_relay(ask("/B/v1/x?key=locksmith_placeholder_B&q=1", &sent), &all)
            .ok()
            .unwrap();
        assert_eq!(
            (r.secret_id.as_str(), r.url.as_str()),
            (B, "https://b.test/v1/x?q=1")
        );
        assert_eq!(r.headers, [("Accept".to_owned(), "*/*".to_owned())]);
        let url = |t: &str| to_relay(ask(t, &[]), &all).map(|(r, _)| r.url);
        assert_eq!(url("/A"), Ok("https://a.test/".into()));
        assert_eq!(
            url("/A//evil.test/"),
            Ok("https://a.test//evil.test/".into())
        );
        for (bad, status) in [("/A@evil.test/", 404), ("/", 404), ("http://a.test/", 400)] {
            assert_eq!(url(bad), Err(status), "{bad}");
        }
    }

    #[test]
    fn a_redirect_to_the_same_service_comes_back_here() {
        let s = served("A", "https://a.test");
        let to = |v: &str| {
            let out = RelayOutput {
                status: 302,
                headers: vec![
                    ("Location".into(), v.into()),
                    ("Content-Length".into(), "9".into()),
                ],
                body: Vec::new(),
            };
            let (_, h, _) = passed_back(out, &s, 9);
            assert_eq!(h.len(), 1);
            h[0].1.clone()
        };
        assert_eq!(to("https://a.test/n?x"), "http://127.0.0.1:9/A/n?x");
        assert_eq!(to("https://a.test.evil/n"), "https://a.test.evil/n");
        assert_eq!(to("/n"), "/n");
    }
}
