//! An agent's own identity on a user's computer, from the user's sign-in: no browser step and nothing to register.
//!
//! Two programs meet in one folder only the user can open (`agents` under the config dir):
//!
//! - `locksmith-mcp --agent claude-code`, which the agent starts, reads that agent's token ([`Identities::load`]). When
//!   there is none that works it leaves a request, an empty file, and waits for the answer.
//! - The Locksmith app, which holds the user's sign-in, sees the request ([`Identities::wanted`]) and gets the token as
//!   the user ([`Identities::sign_in`]).
//!
//! So the program an agent starts never reads the user's sign-in, and the folder holds only tokens that end within 15
//! minutes. The honest label is the same as for the rest of this crate: another program of the same user can read them.

use std::path::{Path, PathBuf};
use std::time::Duration;

use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use serde_json::json;
use zeroize::Zeroizing;

use crate::{
    Error, Result, State, body_sha256, client, error_slug, fail, http_fail, now_unix,
    parse_endpoint, read_body, send, usage,
};

/// The folder under the config dir.
const DIR: &str = "agents";
/// This computer's random id, made once. Not a secret: it only tells the user's own agents apart.
const DEVICE: &str = "device";
/// A request nobody answered for this long is dropped: the program that left it has gone.
const REQUEST_LIFE: Duration = Duration::from_secs(60);
/// How long a program an agent started waits for the app.
pub const WAIT: Duration = Duration::from_secs(10);
const MAX_AGENT: usize = 48;
/// Longest refusal read back.
const MAX_REFUSAL: usize = 600;

const NOBODY: &str =
    "Locksmith did not answer: open the Locksmith app on this computer and sign in, then try again";

/// Whether `agent` can name an agent: 1 to 48 lower-case letters, digits and hyphens. It names files.
pub fn valid_agent(agent: &str) -> bool {
    (1..=MAX_AGENT).contains(&agent.len())
        && agent
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// What the app signs an agent in with. No `Debug` or `Clone`: it holds the user's access token.
pub struct SignIn<'a> {
    /// The Locksmith server the user signed in to.
    pub server: &'a str,
    /// Public id (`org_...`) of the workspace; the user's own choice of default when absent.
    pub workspace: Option<&'a str>,
    /// Such as `claude-code`.
    pub agent: &'a str,
    /// Such as `Claude Code`: what the console calls it.
    pub name: &'a str,
    pub user_token: &'a SecretString,
}

#[derive(Deserialize)]
struct Answer {
    access_token: String,
    expires_in: u64,
    gateway_url: Option<String>,
}

/// Why there is no token.
struct Refused {
    /// The server does not take the user's token (any more).
    ended: bool,
    why: Error,
}

impl From<Error> for Refused {
    fn from(why: Error) -> Self {
        Self { ended: false, why }
    }
}

/// The agents' identities on this computer.
pub struct Identities {
    dir: PathBuf,
}

impl Identities {
    /// The current user's.
    pub fn here() -> Self {
        Self::at(&ls_core::config_dir())
    }

    /// Those under another config dir.
    pub fn at(config_dir: &Path) -> Self {
        Self {
            dir: config_dir.join(DIR),
        }
    }

    /// The folder, for the app to watch: a `.want` file appears in it when an agent needs a token.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    fn file(&self, agent: &str, kind: &str) -> Result<PathBuf> {
        if !valid_agent(agent) {
            return Err(usage(
                "an agent's id is 1 to 48 lower-case letters, digits and hyphens",
            ));
        }
        Ok(self.dir.join(format!("{agent}.{kind}")))
    }

    /// The folder, there and closed to others.
    fn ready(&self) -> Result<()> {
        ls_platform::fs::ensure_private_dir(&self.dir)
            .map_err(|_| fail("cannot create the folder for agents' sign-ins"))
    }

    /// Puts the whole text there in one step: the other program may read the file at any moment.
    fn write(&self, path: &Path, text: &str) -> Result<()> {
        use std::io::Write as _;
        let tmp = self.dir.join(format!(".{}.tmp", uuid::Uuid::new_v4()));
        ls_platform::fs::PrivateFile::new()
            .create_new(true)
            .open(&tmp)
            .and_then(|mut f| f.write_all(text.as_bytes()))
            .and_then(|()| std::fs::rename(&tmp, path))
            .map_err(|_| {
                let _ = std::fs::remove_file(&tmp);
                fail("cannot write to the folder for agents' sign-ins")
            })
    }

    /// The agent's token, asking the app for one and waiting up to `wait` when there is none that works.
    pub fn load(&self, agent: &str, wait: Duration) -> Result<State> {
        let (token, want, refusal) = (
            self.file(agent, "json")?,
            self.file(agent, "want")?,
            self.file(agent, "refused")?,
        );
        let fresh = || {
            State::load_from(&token)
                .ok()
                .filter(|s| s.ensure_fresh().is_ok())
        };
        if let Some(state) = fresh() {
            return Ok(state);
        }
        self.ready()?;
        let _ = std::fs::remove_file(&refusal);
        self.write(&want, "")?;
        let until = std::time::Instant::now() + wait;
        loop {
            if let Some(state) = fresh() {
                return Ok(state);
            }
            if let Ok(said) = std::fs::read_to_string(&refusal) {
                return Err(fail(&said.chars().take(MAX_REFUSAL).collect::<String>()));
            }
            if std::time::Instant::now() >= until {
                let _ = std::fs::remove_file(&want);
                return Err(fail(NOBODY));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// The agents waiting for a token, in order. One read of the folder.
    pub fn wanted(&self) -> Vec<String> {
        let Ok(files) = std::fs::read_dir(&self.dir) else {
            return Vec::new();
        };
        let mut agents = Vec::new();
        for file in files.flatten() {
            let name = file.file_name();
            let Some(agent) = name.to_str().and_then(|n| n.strip_suffix(".want")) else {
                continue;
            };
            let old = file
                .metadata()
                .and_then(|m| m.modified())
                .is_ok_and(|t| t.elapsed().is_ok_and(|age| age > REQUEST_LIFE));
            if old {
                let _ = std::fs::remove_file(file.path());
            } else if valid_agent(agent) {
                agents.push(agent.to_owned());
            }
        }
        agents.sort_unstable();
        agents
    }

    /// Gets the agent a token as the user and answers its request: with the token, or with why there is none. When the
    /// server no longer takes the user's token, `renew` gives a new one for a second try; the agent hears nothing of
    /// the first, because it stops waiting at a refusal. Returns the token's lifetime in seconds. Blocks: call it from
    /// a thread that may.
    pub fn sign_in(
        &self,
        with: &SignIn<'_>,
        renew: impl FnOnce() -> Option<SecretString>,
    ) -> Result<u64> {
        let (token, want, refusal) = (
            self.file(with.agent, "json")?,
            self.file(with.agent, "want")?,
            self.file(with.agent, "refused")?,
        );
        self.ready()?;
        let mut asked = self.ask(with);
        if matches!(asked, Err(Refused { ended: true, .. }))
            && let Some(user_token) = renew()
        {
            asked = self.ask(&SignIn {
                user_token: &user_token,
                ..*with
            });
        }
        let answer = asked.map_err(|r| r.why).and_then(|(state, life)| {
            state.save_to(&token)?;
            Ok(life)
        });
        match &answer {
            Ok(_) => {
                let _ = std::fs::remove_file(&refusal);
            }
            Err(e) => self.write(&refusal, &e.message)?,
        }
        let _ = std::fs::remove_file(&want);
        answer
    }

    /// Gets a token as the user and keeps it in memory only, for a program that holds the user's sign-in itself.
    pub fn token(&self, with: &SignIn<'_>) -> Result<State> {
        if !valid_agent(with.agent) {
            return Err(usage(
                "an agent's id is 1 to 48 lower-case letters, digits and hyphens",
            ));
        }
        self.ready()?;
        self.ask(with).map(|(state, _)| state).map_err(|r| r.why)
    }

    fn ask(&self, with: &SignIn<'_>) -> std::result::Result<(State, u64), Refused> {
        let server = parse_endpoint(with.server)?;
        let body = json!({ "client": with.agent, "name": with.name, "device": self.device()? })
            .to_string();
        let bearer = Zeroizing::new(format!("Bearer {}", with.user_token.expose_secret()));
        let mut request = client()?
            .post(format!("{server}/v1/me/agent-tokens"))
            .header("authorization", bearer.as_str())
            // Locksmith's cloud signs each request on its way to the API, which takes the Authorization header.
            .header("x-locksmith-authorization", bearer.as_str())
            .header("content-type", "application/json")
            .header("x-amz-content-sha256", body_sha256(body.as_bytes()));
        if let Some(workspace) = with.workspace {
            request = request.header("x-locksmith-org", workspace);
        }
        let resp = send("my_agent_token", request.body(body))?;
        let status = resp.status();
        let raw = read_body(resp)?;
        if !status.is_success() {
            return Err(Refused {
                ended: status == reqwest::StatusCode::UNAUTHORIZED,
                why: refused(status, &raw),
            });
        }
        let odd = || fail("agent sign-in failed: unexpected answer from the Locksmith server");
        let answer: Answer = serde_json::from_slice(&raw).map_err(|_| odd())?;
        let access = SecretString::from(answer.access_token);
        let gateway = answer.gateway_url.ok_or_else(|| {
            fail(
                "this Locksmith server does not say where its gateway is: whoever runs it sets LOCKSMITH_GATEWAY_URL",
            )
        })?;
        let state = State {
            token: access,
            expires_at: now_unix() + answer.expires_in,
            control_plane_url: server,
            gateway_url: parse_endpoint(&gateway)?,
            conversation: crate::started_in(),
        };
        Ok((state, answer.expires_in))
    }

    fn device(&self) -> Result<String> {
        let path = self.dir.join(DEVICE);
        if let Ok(id) = std::fs::read_to_string(&path)
            && uuid::Uuid::parse_str(&id).is_ok()
        {
            return Ok(id);
        }
        let id = uuid::Uuid::new_v4().to_string();
        self.write(&path, &id)?;
        Ok(id)
    }

    /// Drops every agent's token and request, when the user signs out or changes workspace. The computer keeps its id,
    /// so the same agents are found again.
    pub fn forget_all(&self) -> Result<()> {
        let files = match std::fs::read_dir(&self.dir) {
            Ok(files) => files,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(_) => return Err(fail("cannot read the folder for agents' sign-ins")),
        };
        let mut left = false;
        for file in files.flatten() {
            if file.file_name() != DEVICE {
                left |= std::fs::remove_file(file.path()).is_err();
            }
        }
        if left {
            return Err(fail("cannot remove an agent's sign-in from this computer"));
        }
        Ok(())
    }
}

/// Why the server gave no token, in fixed words an agent can pass on.
fn refused(status: reqwest::StatusCode, body: &[u8]) -> Error {
    let why = match (status.as_u16(), error_slug(body).as_str()) {
        (401, _) => "the user's sign-in has ended; sign in again in the Locksmith app",
        (_, "plan-limit") => {
            "the workspace's plan has no room for another agent; an owner can remove agents or change the plan"
        }
        (403, "forbidden") => {
            "this agent is blocked in the workspace or reached its end date; an owner or admin can see it on the Agents page"
        }
        (404, _) => {
            "the user is not a member of this workspace, or the server is too old to sign agents in this way"
        }
        _ => return http_fail(status, body, "agent sign-in"),
    };
    fail(&format!("agent sign-in refused: {why}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Server;
    use serde_json::Value;

    const USER: &str = "user.TOKEN_CANARY.signature";
    const AGENT: &str = "agent.TOKEN_CANARY.signature";

    /// A config dir of its own, removed at the end.
    struct Home(PathBuf);

    impl Home {
        fn new() -> (Self, Identities) {
            let dir = std::env::temp_dir().join(format!("ls-identity-{}", uuid::Uuid::new_v4()));
            let ids = Identities::at(&dir);
            (Self(dir), ids)
        }
    }

    impl Drop for Home {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn token() -> (u16, Value) {
        let body = json!({ "access_token": AGENT, "expires_in": 900, "agent_id": "agt_x",
                           "agent_name": "Claude Code", "gateway_url": "https://gw.example.test/" });
        (200, body)
    }

    fn sign_in(ids: &Identities, server: &str, agent: &str) -> Result<u64> {
        sign_in_or(ids, server, agent, || None)
    }

    fn sign_in_or(
        ids: &Identities,
        server: &str,
        agent: &str,
        renew: impl FnOnce() -> Option<SecretString>,
    ) -> Result<u64> {
        let with = SignIn {
            server,
            workspace: Some("org_abc"),
            agent,
            name: "Claude Code",
            user_token: &SecretString::from(USER),
        };
        ids.sign_in(&with, renew)
    }

    fn message<T>(r: Result<T>) -> String {
        r.err().unwrap().message
    }

    fn files(ids: &Identities) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(ids.dir())
            .unwrap()
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn an_agent_asks_and_the_app_answers_with_a_token() {
        let s = Server::json(vec![token()]);
        let (_home, ids) = Home::new();
        std::thread::scope(|t| {
            let agent = t.spawn(|| ids.load("claude-code", Duration::from_secs(20)));
            while ids.wanted().is_empty() {
                std::thread::sleep(Duration::from_millis(10));
            }
            assert_eq!(ids.wanted(), ["claude-code"]);
            assert_eq!(sign_in(&ids, &s.url, "claude-code").unwrap(), 900);
            let state = agent.join().unwrap().unwrap();
            assert_eq!(state.gateway_url(), "https://gw.example.test");
            assert_eq!(state.token_secret().expose_secret(), AGENT);
        });
        // Asked once, as the user, and the user's token is nowhere on the disk.
        assert!(ids.wanted().is_empty());
        assert!(ids.load("claude-code", Duration::ZERO).is_ok());
        let sent = s.requests();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].starts_with("POST /v1/me/agent-tokens "));
        let head = sent[0].to_lowercase();
        assert!(head.contains(&format!(
            "\r\nauthorization: bearer {}",
            USER.to_lowercase()
        )));
        assert!(head.contains("x-locksmith-org: org_abc"));
        assert_eq!(files(&ids), ["claude-code.json", "device"]);
        for f in files(&ids) {
            let path = ids.dir().join(f);
            assert!(!std::fs::read_to_string(&path).unwrap().contains(USER));
            assert!(ls_platform::fs::is_private(&path).unwrap());
        }
    }

    #[test]
    fn a_refusal_reaches_the_agent_in_our_own_words() {
        let problem = |slug: &str| json!({ "type": format!("urn:locksmith:problem:{slug}"), "detail": "DETAIL_CANARY" });
        let (_home, ids) = Home::new();
        for (status, slug, says) in [
            (401, "unauthenticated", "sign-in has ended"),
            (403, "forbidden", "blocked"),
            (403, "plan-limit", "no room for another agent"),
            (404, "not-found", "not a member"),
            (423, "workspace-held", "this workspace is paused"),
            (500, "internal", "agent sign-in failed: 500 internal"),
        ] {
            let s = Server::json(vec![(status, problem(slug))]);
            std::thread::scope(|t| {
                let agent = t.spawn(|| ids.load("codex", Duration::from_secs(20)));
                while ids.wanted().is_empty() {
                    std::thread::sleep(Duration::from_millis(10));
                }
                assert!(sign_in(&ids, &s.url, "codex").is_err());
                let m = message(agent.join().unwrap());
                assert!(m.contains(says), "{m}");
                assert!(!m.contains("CANARY"), "{m}");
            });
        }
    }

    #[test]
    fn an_agent_that_waits_hears_nothing_of_a_token_that_was_renewed() {
        let s = Server::json(vec![(401, json!({})), token()]);
        let (_home, ids) = Home::new();
        std::thread::scope(|t| {
            let agent = t.spawn(|| ids.load("codex", Duration::from_secs(20)));
            while ids.wanted().is_empty() {
                std::thread::sleep(Duration::from_millis(10));
            }
            // Longer than the agent takes to look again.
            let slow = || {
                std::thread::sleep(Duration::from_millis(500));
                Some(SecretString::from("renewed"))
            };
            assert_eq!(sign_in_or(&ids, &s.url, "codex", slow).unwrap(), 900);
            assert!(agent.join().unwrap().is_ok());
        });
        assert!(s.requests()[1].contains("Bearer renewed"));
    }

    #[test]
    fn a_renewed_token_is_tried_once_and_only_when_the_first_was_refused() {
        let (_home, ids) = Home::new();
        let s = Server::json(vec![(401, json!({})), (401, json!({}))]);
        let new = || Some(SecretString::from("renewed"));
        let m = message(sign_in_or(&ids, &s.url, "codex", new));
        assert!(m.contains("sign-in has ended"), "{m}");
        let s = Server::json(vec![(403, json!({}))]);
        let never = || panic!("a 403 is an answer");
        assert!(sign_in_or(&ids, &s.url, "codex", never).is_err());
    }

    #[test]
    fn an_answer_that_is_not_the_servers_or_names_no_gateway_is_refused() {
        let no_gateway = json!({ "access_token": AGENT, "expires_in": 900 });
        let bad_gateway =
            json!({ "access_token": AGENT, "expires_in": 900, "gateway_url": "http://gw.example" });
        let s = Server::json(vec![
            (200, json!({ "token": AGENT })),
            (200, no_gateway),
            (200, bad_gateway),
        ]);
        let (_home, ids) = Home::new();
        for says in ["unexpected answer", "LOCKSMITH_GATEWAY_URL", "https URL"] {
            let m = message(sign_in(&ids, &s.url, "codex"));
            assert!(m.contains(says) && !m.contains("CANARY"), "{m}");
        }
        assert_eq!(files(&ids), ["codex.refused", "device"]);
    }

    #[test]
    fn nobody_answers_when_the_app_is_not_there() {
        let (_home, ids) = Home::new();
        assert!(ids.wanted().is_empty());
        let m = message(ids.load("codex", Duration::ZERO));
        assert!(m.contains("open the Locksmith app"), "{m}");
        assert!(ids.wanted().is_empty(), "the request is taken back");
    }

    #[test]
    fn an_id_cannot_name_another_file() {
        let (_home, ids) = Home::new();
        let long = "a".repeat(49);
        for bad in ["", "../agent", "a/b", "Claude", "a.b", long.as_str()] {
            assert!(ids.load(bad, Duration::ZERO).is_err(), "{bad}");
            assert!(sign_in(&ids, "https://x.example", bad).is_err(), "{bad}");
        }
        assert!(!ids.dir().exists());
    }

    #[test]
    fn signing_out_leaves_only_the_computers_id_and_it_stays_the_same() {
        let s = Server::json(vec![token(), token()]);
        let (_home, ids) = Home::new();
        ids.forget_all().unwrap();
        sign_in(&ids, &s.url, "claude-code").unwrap();
        ids.forget_all().unwrap();
        assert_eq!(files(&ids), ["device"]);
        sign_in(&ids, &s.url, "claude-code").unwrap();
        let sent = s.requests();
        let body = |i: usize| sent[i].split("\r\n\r\n").nth(1).unwrap().to_owned();
        assert_eq!(body(0), body(1));
    }

    #[test]
    fn an_old_request_is_dropped() {
        let (_home, ids) = Home::new();
        ids.ready().unwrap();
        let want = ids.dir().join("codex.want");
        ids.write(&want, "").unwrap();
        let old = std::time::SystemTime::now() - Duration::from_secs(120);
        let f = std::fs::File::options().write(true).open(&want).unwrap();
        f.set_modified(old).unwrap();
        assert!(ids.wanted().is_empty());
        assert!(!want.exists());
    }
}
