//! `smith server …`: a workspace on a Locksmith server, as the signed-in user
//! (`smith login --user`) or with an API key (`LOCKSMITH_API_KEY`). Names, ids and times only: the API gives users no secret value, and
//! this file asks for none. A decoy secret looks like any other here, because an agent may be
//! the one reading the list.

use crate::user_login::{self, TokenSet};
use crate::util::{self, plain, when};
use crate::{Fail, input};
use clap::{Args, Subcommand};
use ls_core::ExitCode;
use reqwest::Method;
use reqwest::blocking::{Client, Response};
use reqwest::header::{AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use secrecy::{ExposeSecret, SecretString};
use serde_json::{Value, json};
use std::io::Read;
use std::time::Duration;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;

/// SHA-256 of an empty body: the cloud API's front needs it on a POST (see `ls-connector`).
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// Largest page of a list that is read.
const MAX_PAGE: u64 = 8 << 20;
/// A list longer than this many pages of 100 is an error, never a silently short answer.
const MAX_PAGES: usize = 200;
const SIGN_IN_AGAIN: &str = "the server did not accept your sign-in: run smith login --user again";

#[derive(Args)]
pub struct ServerArgs {
    /// The workspace's id (`org_…`), when you are in more than one.
    #[arg(long, global = true, value_name = "ID")]
    org: Option<String>,
    #[command(subcommand)]
    cmd: ServerCmd,
}

#[derive(Subcommand)]
pub enum ServerCmd {
    /// List the workspace's projects.
    Projects,
    /// List a project's environments.
    Envs {
        /// Project name or id.
        project: String,
    },
    /// List a project's secrets: names and versions, never values.
    Secrets {
        /// Project name or id.
        project: String,
        /// Only this environment (name or id).
        #[arg(short, long)]
        env: Option<String>,
    },
    /// List the workspace's live agent sessions.
    Sessions {
        /// Also the ones that expired or were revoked in the last day.
        #[arg(long)]
        all: bool,
    },
    /// Revoke an agent session, or every live one in the workspace; effective immediately.
    Revoke {
        /// The session's id (`smith server sessions`).
        #[arg(required_unless_present = "all", conflicts_with = "all")]
        id: Option<String>,
        /// Every live session of every agent in the workspace.
        #[arg(long)]
        all: bool,
        /// Do not ask before --all.
        #[arg(long)]
        yes: bool,
    },
}

fn fail(msg: impl Into<String>) -> Fail {
    Fail(ExitCode::Failure, msg.into())
}

fn usage(msg: impl Into<String>) -> Fail {
    Fail(ExitCode::Usage, msg.into())
}

/// A Locksmith server's API, called as the user a token belongs to. No Debug.
pub struct Api {
    client: Client,
    base: String,
    auth: HeaderValue,
    /// What to say when the server does not accept the credential.
    refused: &'static str,
    /// Unix time the user's sign-in ends unless it is renewed; none for an API key.
    ends: Option<i64>,
    /// The workspace, once known.
    pub org: Option<String>,
}

impl Api {
    /// The caller has checked that `token` is for the server at `base`.
    pub fn new(base: &str, token: &SecretString, timeout: Duration) -> Result<Self, Fail> {
        let setup = || fail("could not set up a secure connection");
        Ok(Self {
            client: ls_http::blocking_builder()
                .map_err(|_| setup())?
                .timeout(timeout)
                .build()
                .map_err(|_| setup())?,
            base: base.trim_end_matches('/').to_owned(),
            auth: bearer(token)?,
            refused: SIGN_IN_AGAIN,
            ends: None,
            org: None,
        })
    }

    /// With an API key instead of a sign-in. The key says which workspace it is for.
    fn with_key(key: &SecretString, server: Option<&str>, org: Option<&str>) -> Result<Self, Fail> {
        let server = server.filter(|s| !s.trim().is_empty()).ok_or_else(|| {
            usage("LOCKSMITH_API_KEY is set: give the Locksmith server's address in LOCKSMITH_CONTROL_PLANE_URL too")
        })?;
        if org.is_some() {
            return Err(usage(
                "--org does not go with LOCKSMITH_API_KEY: a key works in the workspace it was made in",
            ));
        }
        // https, or http on this machine: a key is never sent in the clear.
        let server = ls_connector::parse_endpoint(server)?;
        let mut api = Self::new(&server, key, Duration::from_secs(30))
            .map_err(|_| fail("LOCKSMITH_API_KEY is not usable: it holds characters no key has"))?;
        api.refused = "the server did not accept LOCKSMITH_API_KEY: the key ended, was revoked, or is not allowed from this address";
        Ok(api)
    }

    /// The server the stored user sign-in is for, and nowhere else.
    fn signed_in(t: &TokenSet) -> Result<Self, Fail> {
        let server = t.about.server.as_deref().ok_or_else(|| {
            fail("the stored sign-in does not say which Locksmith server it is for: run smith login --user --control-plane-url <url>")
        })?;
        let mut api = Self::new(server, &t.access, Duration::from_secs(30))?;
        api.ends = Some(t.about.expires_at);
        Ok(api)
    }

    /// The server's address.
    pub fn server(&self) -> &str {
        &self.base
    }

    /// Before each step of long work: a user's sign-in lasts minutes, so one about to end is renewed. An error when
    /// somebody signed in elsewhere meanwhile.
    pub fn keep_signed_in(&mut self) -> Result<(), Fail> {
        let soon = OffsetDateTime::now_utc().unix_timestamp() + 60;
        if self.ends.is_none_or(|ends| ends > soon) {
            return Ok(());
        }
        let t = user_login::session()?.ok_or_else(|| fail(SIGN_IN_AGAIN))?;
        if t.about.server.as_deref().map(|s| s.trim_end_matches('/')) != Some(&self.base) {
            return Err(fail(
                "smith was signed in to another server meanwhile: sign in to this one and run the command again",
            ));
        }
        self.auth = bearer(&t.access)?;
        self.ends = Some(t.about.expires_at);
        Ok(())
    }

    pub fn unreachable(&self) -> Fail {
        fail(format!(
            "could not reach the Locksmith server at {}",
            self.base
        ))
    }

    /// Any answer, whatever its status.
    pub fn send(&self, method: Method, path: &str) -> Result<Response, Fail> {
        self.send_body(method, path, None)
    }

    fn send_body(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<Response, Fail> {
        let post = method == Method::POST;
        let mut req = self
            .client
            .request(method, format!("{}{path}", self.base))
            .header(AUTHORIZATION, self.auth.clone());
        if let Some(b) = body {
            let b = b.to_string().into_bytes();
            req = req
                .header(CONTENT_TYPE, "application/json")
                .header("x-amz-content-sha256", ls_connector::body_sha256(&b))
                .body(b);
        } else if post {
            req = req.header("x-amz-content-sha256", EMPTY_SHA256).body("");
        }
        if let Some(o) = &self.org {
            req = req.header("x-locksmith-org", o);
        }
        req.send().map_err(|_| self.unreachable())
    }

    /// Any answer, read: its status and its body.
    pub fn ask(
        &self,
        method: Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<(u16, Vec<u8>), Fail> {
        let resp = self.send_body(method, path, body)?;
        let status = resp.status().as_u16();
        let mut read = Vec::new();
        resp.take(MAX_PAGE)
            .read_to_end(&mut read)
            .map_err(|_| self.unreachable())?;
        Ok((status, read))
    }

    /// The JSON of a successful answer (null when it has no body); `what` names the request in
    /// an error.
    pub fn json(&self, method: Method, path: &str, what: &str) -> Result<Value, Fail> {
        let (status, body) = self.ask(method, path, None)?;
        self.read(status, &body, what)
    }

    /// The JSON of an answer when it is a success. Of an error only the fixed slug is shown, never other text of the
    /// server.
    pub fn read(&self, status: u16, body: &[u8], what: &str) -> Result<Value, Fail> {
        if (200..300).contains(&status) {
            if body.is_empty() {
                return Ok(Value::Null);
            }
            return serde_json::from_slice(body)
                .map_err(|_| fail(format!("the server's answer to {what} could not be read")));
        }
        let slug = ls_connector::error_slug(body);
        Err(match status {
            401 => fail(self.refused),
            403 => Fail(
                ExitCode::Blocked,
                format!("you are not allowed to {what} ({slug})"),
            ),
            404 => Fail(
                ExitCode::NotFound,
                format!("cannot {what}: not found on the server"),
            ),
            s => fail(format!("cannot {what}: the server answered {s} ({slug})")),
        })
    }

    /// Every item of a paged list.
    pub fn list(&self, path: &str, what: &str) -> Result<Vec<Value>, Fail> {
        let mut items = Vec::new();
        let mut cursor = String::new();
        for _ in 0..MAX_PAGES {
            let mut page = self.json(Method::GET, &format!("{path}?limit=100{cursor}"), what)?;
            match page["items"].take() {
                Value::Array(a) => items.extend(a),
                _ => return Err(fail(format!("the server's answer to {what} has no list"))),
            }
            match page["next"].as_str() {
                Some(n) => cursor = format!("&cursor={}", encoded(n)),
                None => return Ok(items),
            }
        }
        Err(fail(format!("cannot {what}: the list is too long")))
    }

    /// Sets the workspace: the one named, else the only one the user is in.
    pub fn choose_workspace(&mut self, named: Option<&str>) -> Result<(), Fail> {
        if let Some(o) = named {
            self.org = Some(o.to_owned());
            return Ok(());
        }
        let orgs = self.list("/v1/orgs", "list your workspaces")?;
        self.org = Some(match orgs.as_slice() {
            [one] => text(one, "id").to_owned(),
            [] => return Err(fail("you are not in a workspace on that server")),
            many => {
                let names: Vec<String> = many
                    .iter()
                    .map(|o| format!("{} ({})", plain(text(o, "id")), plain(text(o, "name"))))
                    .collect();
                return Err(usage(format!(
                    "you are in more than one workspace on that server; name one with --org: {}",
                    names.join(", ")
                )));
            }
        });
        Ok(())
    }
}

fn bearer(token: &SecretString) -> Result<HeaderValue, Fail> {
    let mut auth = HeaderValue::from_str(&format!("Bearer {}", token.expose_secret()))
        .map_err(|_| fail("the stored sign-in is not usable: run smith login --user again"))?;
    auth.set_sensitive(true);
    Ok(auth)
}

pub fn encoded(s: &str) -> String {
    url::form_urlencoded::byte_serialize(s.as_bytes()).collect()
}

pub fn text<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or_default()
}

/// The server's RFC 3339 time, as the rest of smith shows times.
fn at(v: &Value, key: &str) -> String {
    OffsetDateTime::parse(text(v, key), &Rfc3339)
        .map_or_else(|_| "-".into(), |t| when(t.unix_timestamp()))
}

/// Only `keys` of each item: what a command says is chosen here, not by the server.
fn only(items: &[Value], keys: &[&str]) -> Vec<Value> {
    items
        .iter()
        .map(|i| {
            keys.iter()
                .map(|k| ((*k).to_owned(), i[*k].clone()))
                .collect::<serde_json::Map<_, _>>()
                .into()
        })
        .collect()
}

/// The item whose id or name is `wanted`. An id wins; a name two items share is refused.
fn find<'a>(items: &'a [Value], wanted: &str, kind: &str) -> Result<&'a Value, Fail> {
    if let Some(i) = items.iter().find(|i| text(i, "id") == wanted) {
        return Ok(i);
    }
    let named: Vec<&Value> = items.iter().filter(|i| text(i, "name") == wanted).collect();
    match named.as_slice() {
        [one] => Ok(one),
        [] => Err(Fail(
            ExitCode::NotFound,
            format!("no {kind} '{wanted}' on the server that you can see"),
        )),
        _ => Err(usage(format!(
            "more than one {kind} is named '{wanted}': use its id"
        ))),
    }
}

/// Prints `lines`, or `none` when there are none; or the document.
fn show(json: bool, lines: &[String], none: &str, doc: Value) {
    let body = lines.join("\n");
    util::answer(json, if lines.is_empty() { none } else { &body }, doc);
}

/// A setting from the environment; one that is empty is not set.
fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.trim().is_empty())
}

/// The server as the signed-in user, in the workspace `org` names or their only one.
pub fn as_user(org: Option<&str>, or: &str) -> Result<Api, Fail> {
    let session = user_login::session()?.ok_or_else(|| {
        fail(format!(
            "sign in first with smith login --user --control-plane-url <url>{or}"
        ))
    })?;
    let mut api = Api::signed_in(&session)?;
    api.choose_workspace(org)?;
    Ok(api)
}

pub fn run(json: bool, a: ServerArgs) -> Result<ExitCode, Fail> {
    let key = env("LOCKSMITH_API_KEY").map(SecretString::from);
    let api = if let Some(key) = key {
        let server = env("LOCKSMITH_CONTROL_PLANE_URL");
        Api::with_key(&key, server.as_deref(), a.org.as_deref())?
    } else {
        as_user(a.org.as_deref(), ", or set LOCKSMITH_API_KEY")?
    };
    if let ServerCmd::Revoke {
        all: true,
        yes: false,
        ..
    } = &a.cmd
        && !input::tty_line("Revoke every live agent session in the workspace? [y/N] ")
            .is_some_and(|s| s.eq_ignore_ascii_case("y"))
    {
        return Err(Fail(
            ExitCode::Blocked,
            "not confirmed; nothing revoked (use --yes in scripts)".into(),
        ));
    }
    command(json, &api, a.cmd)
}

fn command(json: bool, api: &Api, cmd: ServerCmd) -> Result<ExitCode, Fail> {
    match cmd {
        ServerCmd::Projects => {
            let all = api.list("/v1/projects", "list the projects")?;
            let lines: Vec<String> = all
                .iter()
                .map(|p| format!("{}  {}", plain(text(p, "id")), plain(text(p, "name"))))
                .collect();
            let doc = json!({ "projects": only(&all, &["id", "name", "description", "created_at", "updated_at"]) });
            show(json, &lines, "no projects", doc);
        }
        ServerCmd::Envs { project } => {
            let (_, envs) = environments(api, &project)?;
            let lines: Vec<String> = envs
                .iter()
                .map(|e| {
                    let mark = if e["production"] == true {
                        "  (production)"
                    } else {
                        ""
                    };
                    format!("{}  {}{mark}", plain(text(e, "id")), plain(text(e, "name")))
                })
                .collect();
            let keys = [
                "id",
                "name",
                "description",
                "production",
                "restricted",
                "created_at",
                "updated_at",
            ];
            show(
                json,
                &lines,
                "no environments",
                json!({ "environments": only(&envs, &keys) }),
            );
        }
        ServerCmd::Secrets { project, env } => {
            let (project_id, mut envs) = environments(api, &project)?;
            if let Some(e) = env {
                envs = vec![find(&envs, &e, "environment")?.clone()];
            }
            let (mut lines, mut rows) = (Vec::new(), Vec::new());
            for e in &envs {
                let path = format!(
                    "/v1/projects/{}/environments/{}/secrets",
                    encoded(&project_id),
                    encoded(text(e, "id"))
                );
                let all = api.list(&path, "list the secrets")?;
                for s in &all {
                    lines.push(format!(
                        "{}  {}  v{}  updated {}",
                        plain(text(e, "name")),
                        plain(text(s, "name")),
                        s["version_count"],
                        at(s, "updated_at")
                    ));
                }
                let keys = [
                    "id",
                    "name",
                    "description",
                    "version_count",
                    "restricted",
                    "dynamic",
                    "created_at",
                    "updated_at",
                ];
                for mut s in only(&all, &keys) {
                    s["environment"] = e["name"].clone();
                    rows.push(s);
                }
            }
            show(json, &lines, "no secrets", json!({ "secrets": rows }));
        }
        ServerCmd::Sessions { all } => {
            let mut got = api.json(Method::GET, "/v1/agent-sessions", "list the agent sessions")?;
            let Value::Array(mut rows) = got["items"].take() else {
                return Err(fail("the server's answer has no list of sessions"));
            };
            rows.retain(|s| all || s["state"] == "live");
            let lines: Vec<String> = rows
                .iter()
                .map(|s| {
                    format!(
                        "{}  {}  {}  started {}  last seen {}  {} call(s)",
                        plain(text(s, "id")),
                        plain(text(s, "agent_name")),
                        if s["blocked"] == true {
                            "blocked".to_owned()
                        } else {
                            plain(text(s, "state"))
                        },
                        at(s, "started_at"),
                        at(s, "last_seen_at"),
                        s["calls"]
                    )
                })
                .collect();
            let keys = [
                "id",
                "agent_id",
                "agent_name",
                "conversation",
                "state",
                "started_at",
                "last_seen_at",
                "ended_at",
                "calls",
            ];
            let none = if all {
                "no agent sessions"
            } else {
                "no live agent sessions"
            };
            show(
                json,
                &lines,
                none,
                json!({ "sessions": only(&rows, &keys) }),
            );
        }
        ServerCmd::Revoke { id: Some(id), .. } => {
            let path = format!("/v1/agent-sessions/{}/revoke", encoded(&id));
            api.json(Method::POST, &path, "revoke that session")?;
            util::answer(json, "revoked 1 session(s)", json!({ "revoked": 1 }));
        }
        ServerCmd::Revoke { id: None, .. } => {
            let r = api.json(
                Method::POST,
                "/v1/agent-sessions/revoke-all",
                "revoke the agent sessions",
            )?;
            let n = r["revoked"]
                .as_i64()
                .ok_or_else(|| fail("the server did not say how many sessions it revoked"))?;
            util::answer(
                json,
                &format!("revoked {n} session(s)"),
                json!({ "revoked": n }),
            );
        }
    }
    Ok(ExitCode::Ok)
}

/// A project's id and its environments, from the project's name or id.
fn environments(api: &Api, project: &str) -> Result<(String, Vec<Value>), Fail> {
    let projects = api.list("/v1/projects", "list the projects")?;
    let id = text(find(&projects, project, "project")?, "id").to_owned();
    let path = format!("/v1/projects/{}/environments", encoded(&id));
    let envs = api.list(&path, "list the environments")?;
    Ok((id, envs))
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{header, method, path, query_param, query_param_is_missing};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    async fn on<T: Send + 'static>(
        s: &MockServer,
        f: impl FnOnce(Api) -> Result<T, Fail> + Send + 'static,
    ) -> Result<T, Fail> {
        let uri = s.uri();
        tokio::task::spawn_blocking(move || {
            f(Api::new(&uri, &"tok".into(), Duration::from_secs(5))?)
        })
        .await
        .unwrap()
    }

    fn page(v: Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_json(v)
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn lists_follow_every_page_in_the_workspace() {
        let s = MockServer::start().await;
        Mock::given(path("/v1/projects"))
            .and(header("authorization", "Bearer tok"))
            .and(header("x-locksmith-org", "org_a"))
            .and(query_param_is_missing("cursor"))
            .respond_with(page(json!({ "items": [{ "id": "p1" }], "next": "a+b" })))
            .mount(&s)
            .await;
        Mock::given(path("/v1/projects"))
            .and(query_param("cursor", "a+b"))
            .respond_with(page(json!({ "items": [{ "id": "p2" }], "next": null })))
            .mount(&s)
            .await;
        let got = on(&s, |mut api| {
            api.choose_workspace(Some("org_a"))?;
            api.list("/v1/projects", "list the projects")
        })
        .await;
        let Ok(got) = got else { panic!() };
        assert_eq!(got, [json!({ "id": "p1" }), json!({ "id": "p2" })]);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn two_workspaces_need_a_name() {
        let s = MockServer::start().await;
        Mock::given(path("/v1/orgs"))
            .respond_with(page(json!({ "items": [
                { "id": "org_a", "name": "Acme" }, { "id": "org_b", "name": "B\u{1b}[31m" }
            ]})))
            .mount(&s)
            .await;
        let r = on(&s, |mut api| api.choose_workspace(None)).await;
        let Err(Fail(code, msg)) = r else { panic!() };
        assert_eq!(code, ExitCode::Usage);
        assert!(
            msg.contains("org_a (Acme)") && !msg.contains('\u{1b}'),
            "{msg}"
        );
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn revoking_posts_and_a_refusal_is_explained() {
        let s = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/v1/agent-sessions/ses_1/revoke"))
            .and(header("x-amz-content-sha256", EMPTY_SHA256))
            .respond_with(ResponseTemplate::new(204))
            .expect(1)
            .mount(&s)
            .await;
        Mock::given(method("POST"))
            .and(path("/v1/agent-sessions/revoke-all"))
            .respond_with(ResponseTemplate::new(403).set_body_json(
                json!({ "type": "urn:locksmith:problem:forbidden", "detail": "BODY_CANARY" }),
            ))
            .mount(&s)
            .await;
        let revoke = |id: Option<&str>| ServerCmd::Revoke {
            id: id.map(str::to_owned),
            all: id.is_none(),
            yes: true,
        };
        let one = revoke(Some("ses_1"));
        assert!(on(&s, move |api| command(true, &api, one)).await.is_ok());
        // An id cannot reach another route.
        let odd = revoke(Some("../orgs"));
        let r = on(&s, move |api| command(true, &api, odd)).await;
        assert!(matches!(r, Err(Fail(ExitCode::NotFound, _))));
        let all = revoke(None);
        let r = on(&s, move |api| command(true, &api, all)).await;
        let Err(Fail(code, msg)) = r else { panic!() };
        assert_eq!(code, ExitCode::Blocked);
        assert_eq!(
            msg,
            "you are not allowed to revoke the agent sessions (forbidden)"
        );
    }

    #[test]
    fn a_name_or_an_id_is_found_and_a_shared_name_refused() {
        let v = [
            json!({ "id": "p1", "name": "api" }),
            json!({ "id": "p2", "name": "web" }),
            json!({ "id": "p3", "name": "web" }),
        ];
        assert!(find(&v, "api", "project").is_ok_and(|p| p["id"] == "p1"));
        assert!(find(&v, "p3", "project").is_ok_and(|p| p["id"] == "p3"));
        assert!(matches!(
            find(&v, "web", "project"),
            Err(Fail(ExitCode::Usage, _))
        ));
        assert!(matches!(
            find(&v, "x", "project"),
            Err(Fail(ExitCode::NotFound, _))
        ));
    }

    #[test]
    fn what_the_server_marks_as_a_decoy_is_not_repeated() {
        let s = [json!({ "id": "s", "name": "K", "decoy": true, "seal_ref": "r" })];
        assert_eq!(
            only(&s, &["id", "name"]),
            [json!({ "id": "s", "name": "K" })]
        );
    }
}
