//! Writes secret values to a workspace, each encrypted here for its environment, as the console does in the browser:
//! the server stores ciphertext and never sees a value or a data key.

use crate::server_cmd::{Api, text};
use crate::{Fail, user_login};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ls_core::ExitCode;
use ls_crypto::SecretBytes;
use ls_envelope::{EnvelopeError, KeyId, SealKey, SealTarget, SealedWrite, seal_for_environment};
use reqwest::Method;
use serde::Deserialize;
use serde_json::json;

/// The largest value the API takes, whose limit is on the encrypted one in base64.
pub const MAX_VALUE: usize = 74_000;

fn fail(msg: impl Into<String>) -> Fail {
    Fail(ExitCode::Failure, msg.into())
}

fn unexpected() -> Fail {
    fail("the server's answer about the environment's key could not be read; nothing was sent")
}

#[derive(Deserialize)]
struct Key {
    key_ref: String,
    org_ref: String,
    environment_ref: String,
    public_key: String,
    signature: String,
}

/// An environment that can be written to.
pub struct Environment {
    /// `/v1/projects/…/environments/…`
    path: String,
    key: Key,
}

/// The keys that may have signed an environment's key, as the server publishes them for its console.
pub struct Signers(Vec<Vec<u8>>);

/// A secret in the workspace.
pub struct Secret {
    pub id: String,
    pub seal_ref: String,
}

/// What became of a write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    /// It is this version of the secret.
    Saved(u32),
    /// The environment's changes need another user's approval first.
    Waits,
}

pub fn signers(api: &Api) -> Result<Signers, Fail> {
    let settings = user_login::server_settings(api.server())?;
    let keys: Vec<Vec<u8>> = settings
        .as_ref()
        .and_then(|d| d.get("sealVerifyingKey")?.as_str())
        .unwrap_or_default()
        .split(',')
        .filter_map(|k| STANDARD.decode(k.trim()).ok())
        .filter(|k| !k.is_empty())
        .collect();
    if keys.is_empty() {
        return Err(fail(
            "this Locksmith server does not say which key signs its environments' keys, so no value can be encrypted for it",
        ));
    }
    Ok(Signers(keys))
}

fn id16(s: &str) -> Result<[u8; 16], Fail> {
    URL_SAFE_NO_PAD
        .decode(s)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(unexpected)
}

fn seal(
    signers: &Signers,
    key: &Key,
    secret: &Secret,
    version: u32,
    value: &SecretBytes,
) -> Result<SealedWrite, Fail> {
    let bytes = |s: &str| STANDARD.decode(s).map_err(|_| unexpected());
    let sealed_to = SealKey {
        key_id: KeyId(id16(&key.key_ref)?),
        public_key: bytes(&key.public_key)?,
        signature: bytes(&key.signature)?,
    };
    let target = SealTarget {
        org_id: id16(&key.org_ref)?,
        environment_id: id16(&key.environment_ref)?,
        secret_id: id16(&secret.seal_ref)?,
        version,
    };
    let mut refused = EnvelopeError::Integrity;
    for signer in &signers.0 {
        match seal_for_environment(signer, &sealed_to, &target, value) {
            Ok(w) => return Ok(w),
            Err(e) => refused = e,
        }
    }
    Err(match refused {
        EnvelopeError::Integrity => {
            fail("the environment's key could not be verified, so no value was sent")
        }
        _ => unexpected(),
    })
}

impl Environment {
    /// Asks for the environment's key: an error when the user may not write there.
    pub fn open(api: &Api, path: String) -> Result<Self, Fail> {
        let key = api.json(
            Method::GET,
            &format!("{path}/seal-key"),
            "add secrets to that environment",
        )?;
        let key = serde_json::from_value(key).map_err(|_| unexpected())?;
        Ok(Self { path, key })
    }

    /// Makes a secret with no value yet. `None`: one with that name is there, perhaps hidden from this user.
    pub fn create(&self, api: &Api, name: &str) -> Result<Option<Secret>, Fail> {
        let new = json!({ "name": name });
        let (status, body) =
            api.ask(Method::POST, &format!("{}/secrets", self.path), Some(&new))?;
        if status == 409 {
            return Ok(None);
        }
        let made = api.read(status, &body, "add a secret to that environment")?;
        let secret = Secret {
            id: text(&made, "id").to_owned(),
            seal_ref: text(&made, "seal_ref").to_owned(),
        };
        if secret.id.is_empty() {
            return Err(fail("the server did not say which secret it made"));
        }
        Ok(Some(secret))
    }

    /// Saves `value` as `version` of `secret`. `client_ref` names this write, so that sending it twice saves it once;
    /// never derive it from the value.
    pub fn write(
        &mut self,
        api: &Api,
        signers: &Signers,
        secret: &Secret,
        version: u32,
        value: &SecretBytes,
        client_ref: &str,
    ) -> Result<Written, Fail> {
        let what = "save a value in that environment";
        let path = format!(
            "{}/secrets/{}/sealed-versions",
            self.path,
            crate::server_cmd::encoded(&secret.id)
        );
        let mut again = true;
        loop {
            let sealed = seal(signers, &self.key, secret, version, value)?;
            let mut body = json!({
                "version": version,
                "key_ref": self.key.key_ref,
                "ciphertext": STANDARD.encode(&sealed.ciphertext),
                "wrapped_dek": STANDARD.encode(&sealed.wrapped_dek),
                "client_ref": client_ref,
            });
            if let Some(service) = ls_connector::known_service(value.expose()) {
                body["service"] = json!(service);
            }
            let (status, answer) = api.ask(Method::POST, &path, Some(&body))?;
            if status == 403 && ls_connector::error_slug(&answer) == "approval-required" {
                return Ok(Written::Waits);
            }
            // The environment got a new key since it was read.
            if status == 409 && again {
                again = false;
                *self = Self::open(api, std::mem::take(&mut self.path))?;
                continue;
            }
            if status == 409 {
                return Err(fail(
                    "somebody changed that secret at the same time: run the command again",
                ));
            }
            let saved = api.read(status, &answer, what)?;
            return version_of(&saved)
                .map(Written::Saved)
                .ok_or_else(|| fail("the server did not say which version it saved"));
        }
    }
}

fn version_of(v: &serde_json::Value) -> Option<u32> {
    v["version"].as_u64().and_then(|n| u32::try_from(n).ok())
}

/// What became of the write named `client_ref`. `None`: there is none, or it was refused.
pub fn written(
    api: &Api,
    environment: &str,
    secret_id: &str,
    client_ref: &str,
) -> Result<Option<Written>, Fail> {
    let path = format!(
        "{environment}/secrets/{}/writes/{}",
        crate::server_cmd::encoded(secret_id),
        crate::server_cmd::encoded(client_ref)
    );
    let (status, body) = api.ask(Method::GET, &path, None)?;
    if status == 404 {
        return Ok(None);
    }
    let v = api.read(status, &body, "read a secret's versions")?;
    Ok(match text(&v, "state") {
        "saved" => version_of(&v).map(Written::Saved),
        "waiting_for_approval" => Some(Written::Waits),
        _ => None,
    })
}
