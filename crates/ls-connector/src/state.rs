//! The connector's state file: its enrolment and the token it signs in with.

use super::*;

/// What the state file holds: the short-lived token, its expiry and the endpoints. Nothing else.
/// No Debug or Clone (the token is a bearer credential).
pub struct State {
    pub(super) token: SecretString,
    pub(super) expires_at: u64,
    pub(super) control_plane_url: String,
    pub(super) gateway_url: String,
    /// The conversation the calls are of ([`Self::in_conversation`]). Never in the file.
    pub(super) conversation: Option<String>,
}

#[derive(Serialize)]
struct StateOut<'a> {
    access_token: &'a str,
    expires_at_unix: u64,
    control_plane_url: &'a str,
    gateway_url: &'a str,
}

#[derive(Deserialize)]
struct StateIn {
    access_token: String,
    expires_at_unix: u64,
    control_plane_url: String,
    gateway_url: String,
}

impl State {
    /// `<config dir>/agent.json`.
    pub fn path() -> PathBuf {
        ls_core::config_dir().join(STATE_FILE)
    }

    /// Unix expiry of the token.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Write atomically with mode 0600 (the file never exists with wider permissions).
    pub fn save(&self) -> Result<()> {
        self.save_to(&Self::path())
    }

    pub(super) fn save_to(&self, path: &Path) -> Result<()> {
        let dir = path.parent().map(PathBuf::from).unwrap_or_default();
        ls_platform::fs::ensure_private_dir(&dir)
            .map_err(|_| fail("cannot create the state directory"))?;
        let mut body = Zeroizing::new(
            serde_json::to_vec(&StateOut {
                access_token: self.token.expose_secret(),
                expires_at_unix: self.expires_at,
                control_plane_url: &self.control_plane_url,
                gateway_url: &self.gateway_url,
            })
            .map_err(|_| fail("cannot encode the state file"))?,
        );
        let tmp = dir.join(format!(".{}.tmp", uuid::Uuid::new_v4()));
        let write = || -> std::io::Result<()> {
            let _ = std::fs::remove_file(&tmp);
            let mut f = ls_platform::fs::PrivateFile::new()
                .create_new(true)
                .open(&tmp)?;
            f.write_all(&body)?;
            f.sync_all()?;
            std::fs::rename(&tmp, path)
        };
        let r = write();
        body.zeroize();
        if r.is_err() {
            let _ = std::fs::remove_file(&tmp);
            return Err(fail("cannot write the state file"));
        }
        Ok(())
    }

    /// Read the state file; refused when it is accessible to group or others.
    pub fn load() -> Result<State> {
        Self::load_from(&Self::path())
    }

    pub(super) fn load_from(path: &Path) -> Result<State> {
        let raw = std::fs::read(path)
            .map(Zeroizing::new)
            .map_err(|_| fail("not logged in: run `smith login --agent`"))?;
        // Unix: no group/other mode bits (0600); Windows: owner-only ACL. An unreadable ACL fails
        // closed like an open one.
        if !ls_platform::fs::is_private(path).unwrap_or(false) {
            return Err(fail(
                "the agent state file is accessible to others (expected mode 0600 or an \
                 owner-only ACL); run `smith login --agent` again",
            ));
        }
        let s: StateIn = serde_json::from_slice(&raw)
            .map_err(|_| fail("the agent state file is unreadable: run `smith login --agent`"))?;
        Ok(State {
            token: SecretString::from(s.access_token),
            expires_at: s.expires_at_unix,
            control_plane_url: s.control_plane_url,
            gateway_url: s.gateway_url,
            conversation: started_in(),
        })
    }

    /// Load a token that is still valid. An expired one is renewed at the same control plane when
    /// the caller's environment holds the enrollment secret ([`ENROLLMENT_ENV`], as `smith login
    /// --agent` reads it); the secret is never stored, so without it the agent logs in again.
    pub fn load_fresh() -> Result<State> {
        let st = Self::load()?;
        let Err(expired) = st.ensure_fresh() else {
            return Ok(st);
        };
        match std::env::var(ENROLLMENT_ENV).map(Zeroizing::new) {
            Ok(secret) if !secret.trim().is_empty() => {
                let secret = SecretString::from(secret.trim().to_owned());
                login(&st.control_plane_url, &st.gateway_url, &secret).map(|(st, _)| st)
            }
            _ => Err(expired),
        }
    }

    /// Token still valid (30 s margin), else a clear instruction.
    pub fn ensure_fresh(&self) -> Result<()> {
        if now_unix() + 30 >= self.expires_at {
            return Err(fail(
                "the agent token has expired: run `smith login --agent`, or set \
                 LOCKSMITH_ENROLLMENT_SECRET to have it renewed by itself",
            ));
        }
        Ok(())
    }

    /// Gateway base URL (no trailing slash).
    pub fn gateway_url(&self) -> &str {
        &self.gateway_url
    }

    /// The conversation of an agent that the next calls are of, by the agent's own id, or none. A command that an agent
    /// runs has it from the start; a process that outlives a conversation says it for each call.
    pub fn in_conversation(mut self, id: Option<&str>) -> Self {
        self.conversation = id.filter(|id| is_conversation(id)).map(str::to_owned);
        self
    }

    /// The header that says the conversation to the gateway: what the agent does belongs to one session there.
    pub(super) fn said(&self) -> HeaderMap {
        let id = self
            .conversation
            .as_deref()
            .and_then(|id| HeaderValue::from_str(id).ok());
        id.map(|id| (HeaderName::from_static(CONVERSATION_HEADER), id))
            .into_iter()
            .collect()
    }

    /// Git credential-helper answer (`username=` / `password=` lines). The only place the token
    /// leaves this crate, and only toward Git, which sends it to the gateway as the Basic password.
    /// The user name says the conversation, as [`Self::said`] does elsewhere.
    pub fn git_credential_lines(&self) -> Zeroizing<String> {
        Zeroizing::new(format!(
            "username={}\npassword={}\n",
            match &self.conversation {
                Some(id) => format!("conversation={id}"),
                None => GIT_USER.to_owned(),
            },
            self.token.expose_secret()
        ))
    }

    /// The agent token as a secret, for `smith db connect --gateway`: the caller puts it in a
    /// child process environment (`PGPASSWORD`) and nowhere else.
    pub fn token_secret(&self) -> SecretString {
        SecretString::from(self.token.expose_secret().to_owned())
    }

    /// Redactor for this agent's own token.
    pub fn redactor(&self) -> Redactor {
        Redactor::new(&[Secret::new("TOKEN", self.token.expose_secret().as_bytes())])
    }
}

pub(super) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}
