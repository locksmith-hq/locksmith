//! Secrets of a Locksmith server for a CI job or a server (`smith run --server`).
//!
//! The job signs in with its platform's identity token at `POST /v1/service-account-tokens`, then reads what its
//! service account was given at `POST /v1/service-account-reads`. The values come sealed to a key pair made here for
//! this one read: its private half never leaves this process's memory, so neither the server's API nor anything
//! between can open them.
//!
//! The identity token is always asked for with the address it is about to be sent to as its audience. There is no
//! setting for it: a changed address then only gets a token that the real server refuses.
//!
//! Nothing here is written to disk, and no token or value is part of an error. Unlike the rest of this crate, a refusal
//! of the read carries the server's own sentence: it names the secrets that were asked for, and without that a failed
//! deployment says nothing about what to fix.

use ls_envelope::{SecretKey32, ShareBinding, link_public_key, open_share};

use super::*;

/// Environment variable naming the trust handle (`lst_...`, not a secret).
pub const TRUST_ENV: &str = "LOCKSMITH_TRUST";
/// Environment variable holding the platform's identity token, where the platform sets variables (GitLab).
pub const IDENTITY_TOKEN_ENV: &str = "LOCKSMITH_IDENTITY_TOKEN";
/// Environment variable with the path of a file holding the identity token (Kubernetes, CircleCI).
pub const IDENTITY_TOKEN_FILE_ENV: &str = "LOCKSMITH_IDENTITY_TOKEN_FILE";
/// Longest server sentence passed on.
const MAX_DETAIL: usize = 600;

/// Where the job signs in, and as what.
pub struct ServiceSignIn {
    control_plane: String,
    trust: String,
}

/// What to read, by name.
pub struct SecretsAsk<'a> {
    pub project: &'a str,
    pub environment: &'a str,
    /// `None` for every secret of the environment the account was given.
    pub names: Option<&'a [String]>,
}

/// One secret's value. No `Debug`.
pub struct ServerSecret {
    pub name: String,
    pub value: Zeroizing<Vec<u8>>,
}

pub struct ServerSecrets {
    pub items: Vec<ServerSecret>,
    /// Secrets of the environment that have no value to give.
    pub left_out: Vec<String>,
}

#[derive(Deserialize)]
struct Token {
    access_token: String,
    first_use: bool,
}

#[derive(Deserialize)]
struct Answer {
    org_ref: String,
    items: Vec<Item>,
    #[serde(default)]
    left_out: Vec<Named>,
}

/// A value as the server answers it.
#[derive(Deserialize)]
pub(crate) struct Item {
    name: String,
    bind_ref: String,
    version: u32,
    ciphertext: String,
    wrapped_dek: String,
}

#[derive(Deserialize)]
struct Named {
    name: String,
}

/// `lst_` followed by base64url characters: shape check only, the server decides validity.
fn valid_trust_handle(h: &str) -> bool {
    h.len() <= 256
        && h.strip_prefix("lst_").is_some_and(|r| {
            !r.is_empty()
                && r.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
}

impl ServiceSignIn {
    /// Checks both before any token is asked for.
    pub fn new(control_plane: &str, trust: &str) -> Result<Self> {
        let trust = trust.trim();
        if !valid_trust_handle(trust) {
            return Err(usage(
                "the service account's trust is not valid (expected lst_...)",
            ));
        }
        Ok(Self {
            control_plane: parse_endpoint(control_plane)?,
            trust: trust.to_owned(),
        })
    }

    /// The audience the identity token must be made for: this server.
    pub fn audience(&self) -> String {
        format!("{}/v1/oauth", self.control_plane)
    }

    /// The platform's identity token: the variable, else the file, else the GitHub Actions runner.
    pub fn identity(&self) -> Result<SecretString> {
        let var = |name: &str| {
            std::env::var(name)
                .ok()
                .map(Zeroizing::new)
                .filter(|v| !v.trim().is_empty())
        };
        if let Some(t) = var(IDENTITY_TOKEN_ENV) {
            return Ok(SecretString::from(t.trim().to_owned()));
        }
        if let Some(path) = var(IDENTITY_TOKEN_FILE_ENV) {
            return workload::read_token_file(std::path::Path::new(path.trim()));
        }
        let (Some(url), Some(token)) = (
            var(workload::GITHUB_REQUEST_URL_ENV),
            var(workload::GITHUB_REQUEST_TOKEN_ENV),
        ) else {
            return Err(usage(
                "no identity token: on GitHub Actions give the job `permissions: id-token: write`; elsewhere set \
                 LOCKSMITH_IDENTITY_TOKEN or LOCKSMITH_IDENTITY_TOKEN_FILE",
            ));
        };
        let token = SecretString::from(token.as_str().to_owned());
        workload::fetch_github_token(&url, &token, &self.audience())
    }

    /// Sign in with `identity` and read `ask`. All of it, or an error.
    pub fn read(&self, identity: &SecretString, ask: &SecretsAsk<'_>) -> Result<ServerSecrets> {
        let key = SecretKey32::random().map_err(|_| fail("cannot make a key"))?;
        let public = B64.encode(link_public_key(copy(&key)).to_bytes());
        let token = self.sign_in(identity, &public)?;
        let mut body = json!({
            "project": ask.project, "environment": ask.environment, "public_key": public,
        });
        if let Some(names) = ask.names {
            body["secrets"] = json!(names);
        }
        let body = Zeroizing::new(
            serde_json::to_vec(&body).map_err(|_| fail("cannot encode the request"))?,
        );
        let (status, answer) =
            self.post("service_account_read", "reads", body, Some(token.as_str()))?;
        if status != 200 {
            return Err(refused(status, &answer));
        }
        let answer: Answer = serde_json::from_slice(&answer)
            .map_err(|_| fail("reading the secrets failed: unexpected response from the server"))?;
        let org_id = ref_bytes(&answer.org_ref)?;
        let items = answer
            .items
            .into_iter()
            .map(|i| open(&key, org_id, i))
            .collect::<Result<Vec<_>>>()?;
        Ok(ServerSecrets {
            items,
            left_out: answer.left_out.into_iter().map(|n| n.name).collect(),
        })
    }

    fn sign_in(&self, identity: &SecretString, public_key: &str) -> Result<Zeroizing<String>> {
        let body = Zeroizing::new(
            serde_json::to_vec(&json!({
                "trust": self.trust, "token": identity.expose_secret(), "public_key": public_key,
            }))
            .map_err(|_| fail("cannot encode the request"))?,
        );
        let (status, answer) = self.post("service_account_token", "tokens", body, None)?;
        if status == 401 {
            return Err(fail(&format!(
                "the server refused this job's identity (401). Check that the trust matches this repository, \
                 environment or branch, that the service account is not paused, and that the identity token is made \
                 for {}",
                self.audience()
            )));
        }
        if status != 200 {
            return Err(fail(&format!("signing in to the server failed ({status})")));
        }
        let t: Token = serde_json::from_slice(&answer)
            .map_err(|_| fail("signing in failed: unexpected response from the server"))?;
        let token = Zeroizing::new(t.access_token);
        if !t.first_use {
            return Err(fail(
                "this identity token was used before, and only its first use can read secrets. Ask the platform for a \
                 new one for each `smith run --server`, or run the commands in one",
            ));
        }
        Ok(token)
    }

    fn post(
        &self,
        call: &'static str,
        route: &str,
        mut body: Zeroizing<Vec<u8>>,
        bearer: Option<&str>,
    ) -> Result<(u16, Zeroizing<Vec<u8>>)> {
        let mut req = client()?
            .post(format!("{}/v1/service-account-{route}", self.control_plane))
            .header("content-type", "application/json")
            .header("x-amz-content-sha256", body_sha256(&body));
        if let Some(token) = bearer {
            req = req.bearer_auth(token);
        }
        let resp = send(call, req.body(std::mem::take(&mut *body)))?;
        Ok((resp.status().as_u16(), read_body(resp)?))
    }
}

/// A name nobody can guess, for a private folder.
pub fn random_name() -> String {
    uuid::Uuid::new_v4().simple().to_string()
}

/// `open_share` and `link_public_key` each take the key; the copy is wiped like the original.
pub(crate) fn copy(key: &SecretKey32) -> SecretKey32 {
    SecretKey32::from_bytes(*key.expose())
}

pub(crate) fn ref_bytes(s: &str) -> Result<[u8; 16]> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(|| fail("reading the secrets failed: unexpected response from the server"))
}

pub(crate) fn open(key: &SecretKey32, org_id: [u8; 16], i: Item) -> Result<ServerSecret> {
    let bad = || fail("a secret's value could not be opened");
    let binding = ShareBinding {
        org_id,
        bind_id: ref_bytes(&i.bind_ref)?,
        version: i.version,
    };
    let blob = |s: &str| B64.decode(s).map_err(|_| bad());
    let (ciphertext, wrapped) = (blob(&i.ciphertext)?, blob(&i.wrapped_dek)?);
    let value = open_share(copy(key), &binding, &ciphertext, &wrapped).map_err(|_| bad())?;
    Ok(ServerSecret {
        name: i.name,
        value: Zeroizing::new(value.expose().to_vec()),
    })
}

/// The server's sentence, as one plain line: it reaches a terminal and a CI log, where a control character or a line
/// that starts with `::` would mean something.
fn refused(status: u16, body: &[u8]) -> Error {
    let detail = serde_json::from_slice::<Value>(body)
        .ok()
        .and_then(|v| v["detail"].as_str().map(str::to_owned))
        .unwrap_or_default();
    let detail: String = detail
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_DETAIL)
        .collect();
    let detail = if detail.trim().is_empty() {
        "no reason given"
    } else {
        detail.trim()
    };
    fail(&format!(
        "the server did not give the secrets ({status}): {detail}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::Server;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    const TRUST: &str = "lst_AAECAwQF";

    fn message<T>(r: Result<T>) -> String {
        r.err().unwrap().message
    }

    #[test]
    fn a_wrong_address_or_trust_is_refused_before_a_token_is_asked_for() {
        for (url, trust) in [
            ("http://ls.example", TRUST),
            ("https://u:p@ls.example", TRUST),
            ("https://ls.example", "lsw_AAECAwQF"),
            ("https://ls.example", "lst_"),
            ("https://ls.example", "lst_a b"),
        ] {
            assert!(ServiceSignIn::new(url, trust).is_err(), "{url} {trust}");
        }
        let s = ServiceSignIn::new("https://ls.example/", TRUST).unwrap();
        assert_eq!(s.audience(), "https://ls.example/v1/oauth");
    }

    #[test]
    fn a_refused_sign_in_and_a_used_identity_token_say_what_to_do() {
        let s = Server::json(vec![
            (401, json!({"detail": "CANARY"})),
            (503, json!({"detail": "CANARY"})),
            (200, json!({"access_token": "CANARY", "first_use": false})),
            (200, json!({"nothing": "CANARY"})),
        ]);
        let sign_in = ServiceSignIn::new(&s.url, TRUST).unwrap();
        let ask = SecretsAsk {
            project: "shop",
            environment: "production",
            names: None,
        };
        let read = || message(sign_in.read(&SecretString::from("external.jwt"), &ask));
        for part in [
            &sign_in.audience(),
            "failed (503)",
            "used before",
            "unexpected response",
        ] {
            let m = read();
            assert!(m.contains(part) && !m.contains("CANARY"), "{m}");
        }
        // The read never followed.
        assert!(
            s.requests()
                .iter()
                .all(|r| r.starts_with("POST /v1/service-account-tokens "))
        );
    }

    #[test]
    fn a_refused_read_passes_on_one_plain_line_and_a_value_for_another_key_does_not_open() {
        let token = json!({"access_token": "job.jwt", "first_use": true});
        let id = URL_SAFE_NO_PAD.encode([7u8; 16]);
        let item = json!({
            "name": "API_KEY", "bind_ref": id, "version": 1, "ciphertext": "AAAA", "wrapped_dek": "AAAA",
        });
        let s = Server::json(vec![
            (200, token.clone()),
            (
                403,
                json!({"detail": "can't read: DB_URL\n::set-output\u{1b}[2J"}),
            ),
            (200, token),
            (200, json!({"org_ref": id, "items": [item]})),
        ]);
        let sign_in = ServiceSignIn::new(&s.url, TRUST).unwrap();
        let names = ["DB_URL".to_owned()];
        let ask = SecretsAsk {
            project: "shop",
            environment: "production",
            names: Some(&names),
        };
        let read = || message(sign_in.read(&SecretString::from("external.jwt"), &ask));
        let m = read();
        assert!(m.contains("(403): can't read: DB_URL ::set-output"), "{m}");
        assert!(!m.contains(char::is_control), "{m}");
        assert_eq!(read(), "a secret's value could not be opened");
        let asked = &s.requests()[1];
        assert!(asked.contains("authorization: Bearer job.jwt"), "{asked}");
        assert!(asked.contains(r#""secrets":["DB_URL"]"#), "{asked}");
        assert!(!asked.contains("external.jwt"));
    }
}
