//! A found key's way into the workspace: sealed here for the environment, so the server never sees it.

use crate::api::{Answer, send};
use crate::error::{Error, Kind, Result, err};
use crate::http::Http;
use crate::session::Session;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use ls_envelope::{
    EnvelopeError, KeyId, SealKey, SealTarget, SealedWrite, SecretBytes, seal_for_environment,
};
use serde::Deserialize;
use serde_json::json;

/// Known services by the start of their keys, as in `packages/service-catalog`. The API learns only the service's name
/// and lets agents use the key at that service's address.
const SERVICES: &[(&str, &[&str])] = &[
    (
        "github",
        &["ghp_", "github_pat_", "gho_", "ghu_", "ghs_", "ghr_"],
    ),
    ("gitlab", &["glpat-"]),
    ("anthropic", &["sk-ant-"]),
    ("openai", &["sk-proj-", "sk-svcacct-", "sk-"]),
    ("stripe", &["sk_live_", "sk_test_", "rk_live_", "rk_test_"]),
    ("slack", &["xoxb-", "xoxp-", "xoxe-"]),
    ("sendgrid", &["SG."]),
    ("resend", &["re_"]),
    ("huggingface", &["hf_"]),
    ("npm", &["npm_"]),
    ("linear", &["lin_api_"]),
    ("groq", &["gsk_"]),
    ("digitalocean", &["dop_v1_"]),
];

fn service(value: &[u8]) -> Option<&'static str> {
    SERVICES
        .iter()
        .flat_map(|(id, starts)| starts.iter().map(move |s| (*id, s.as_bytes())))
        .filter(|(_, s)| value.starts_with(s) && value.len() > s.len())
        .max_by_key(|(_, s)| s.len())
        .map(|(id, _)| id)
}

/// Where the user puts the key: public ids, and the new secret's name.
pub struct Target {
    pub project: String,
    pub environment: String,
    pub name: String,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Saved {
    Now,
    /// The environment's changes need another user's approval first.
    WaitsForApproval,
}

#[derive(Deserialize)]
struct Seal {
    key_ref: String,
    org_ref: String,
    environment_id: String,
    environment_ref: String,
    public_key: String,
    signature: String,
}

#[derive(Deserialize)]
struct Created {
    id: String,
    seal_ref: String,
}

fn unexpected() -> Error {
    err(
        Kind::Unavailable,
        "Locksmith could not save the key. The file is unchanged.",
    )
}

/// The answer's text when it is a success, else what to tell the user. Never what the server wrote.
fn ok(a: Answer, name: &str) -> Result<String> {
    Err(match a.status {
        200..=299 => return Ok(a.body),
        400 => err(Kind::BadRequest, "Locksmith does not take that name."),
        401 => crate::error::signed_out(),
        403 => err(Kind::Denied, "You may not add secrets to this environment."),
        404 => err(Kind::BadRequest, "That environment is no longer there."),
        409 => err(
            Kind::BadRequest,
            format!("{name} already exists in this environment. Choose another name."),
        ),
        423 => err(Kind::Denied, "A workspace hold stops changes for now."),
        _ => unexpected(),
    })
}

fn json<T: serde::de::DeserializeOwned>(body: &str) -> Result<T> {
    serde_json::from_str(body).map_err(|_| unexpected())
}

fn is_id(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn id16(s: &str) -> Result<[u8; 16]> {
    URL_SAFE_NO_PAD
        .decode(s)
        .ok()
        .and_then(|b| b.try_into().ok())
        .ok_or_else(unexpected)
}

/// The keys that may have signed an environment's seal key, as the server publishes them for its console.
fn signers(session: &Session) -> Result<Vec<Vec<u8>>> {
    let console = session.pass(false)?.console;
    let doc = Http::new()?
        .get_json(&format!("{console}/config.json"))
        .map_err(|()| unexpected())?;
    let keys: Vec<Vec<u8>> = doc
        .as_ref()
        .and_then(|d| d.get("sealVerifyingKey")?.as_str())
        .unwrap_or_default()
        .split(',')
        .filter_map(|k| STANDARD.decode(k.trim()).ok())
        .filter(|k| !k.is_empty())
        .collect();
    if keys.is_empty() {
        return Err(err(
            Kind::Unavailable,
            "This Locksmith server cannot take keys from the app yet. The file is unchanged.",
        ));
    }
    Ok(keys)
}

fn seal(signers: &[Vec<u8>], key: &Seal, secret: &str, value: &SecretBytes) -> Result<SealedWrite> {
    let bytes = |s: &str| STANDARD.decode(s).map_err(|_| unexpected());
    let sealed_to = SealKey {
        key_id: KeyId(id16(&key.key_ref)?),
        public_key: bytes(&key.public_key)?,
        signature: bytes(&key.signature)?,
    };
    let target = SealTarget {
        org_id: id16(&key.org_ref)?,
        environment_id: id16(&key.environment_ref)?,
        secret_id: id16(secret)?,
        version: 1,
    };
    let mut refused = EnvelopeError::Integrity;
    for signer in signers {
        match seal_for_environment(signer, &sealed_to, &target, value) {
            Ok(w) => return Ok(w),
            Err(e) => refused = e,
        }
    }
    Err(match refused {
        EnvelopeError::Integrity => err(
            Kind::Denied,
            "This environment's key could not be verified, so nothing was sent. The file is unchanged.",
        ),
        _ => unexpected(),
    })
}

/// Saves `value` as a new secret. After an error nothing is left in the workspace, or the error says what is.
pub fn save(session: &Session, to: &Target, value: &SecretBytes) -> Result<Saved> {
    let name_ok = !to.name.is_empty()
        && to
            .name
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
    if !name_ok {
        return Err(err(
            Kind::BadRequest,
            "Use upper case letters, digits and underscores, such as STRIPE_API_KEY.",
        ));
    }
    if !is_id(&to.project) || !is_id(&to.environment) {
        return Err(err(
            Kind::BadRequest,
            "Choose a project and an environment.",
        ));
    }
    let signers = signers(session)?;
    let environment = format!(
        "/v1/projects/{}/environments/{}",
        to.project, to.environment
    );
    let key = send(session, "GET", &format!("{environment}/seal-key"), None)?;
    let key: Seal = json(&ok(key, &to.name)?)?;
    if key.environment_id != to.environment {
        return Err(unexpected());
    }
    // The secret comes first: its id is part of what is sealed.
    let new = json!({ "name": to.name }).to_string();
    let made = send(
        session,
        "POST",
        &format!("{environment}/secrets"),
        Some(&new),
    )?;
    let made: Created = json(&ok(made, &to.name)?)?;
    if !is_id(&made.id) {
        return Err(unexpected());
    }
    let secret = format!("{environment}/secrets/{}", made.id);
    let written = write(session, &secret, &signers, &key, &made, value, &to.name);
    if let Err(e) = &written {
        let gone = send(session, "DELETE", &secret, None);
        if !gone.is_ok_and(|a| matches!(a.status, 200..=299 | 404)) {
            return Err(err(
                e.kind,
                format!(
                    "{} A secret named {} may be left in the workspace: delete it there before you try again.",
                    e.message, to.name
                ),
            ));
        }
    }
    written
}

fn write(
    session: &Session,
    secret: &str,
    signers: &[Vec<u8>],
    key: &Seal,
    made: &Created,
    value: &SecretBytes,
    name: &str,
) -> Result<Saved> {
    let sealed = seal(signers, key, &made.seal_ref, value)?;
    let mut body = json!({
        "version": 1,
        "key_ref": key.key_ref,
        "ciphertext": STANDARD.encode(&sealed.ciphertext),
        "wrapped_dek": STANDARD.encode(&sealed.wrapped_dek),
    });
    if let Some(s) = service(value.expose()) {
        body["service"] = json!(s);
    }
    let path = format!("{secret}/sealed-versions");
    let a = send(session, "POST", &path, Some(&body.to_string()))?;
    let waits = a.status == 403
        && serde_json::from_str::<serde_json::Value>(&a.body)
            .ok()
            .and_then(|p| Some(p.get("type")?.as_str()?.ends_with("approval-required")))
            .unwrap_or(false);
    if waits {
        return Ok(Saved::WaitsForApproval);
    }
    if a.status == 409 {
        return Err(err(
            Kind::Unavailable,
            "The environment's key just changed. The file is unchanged: try again.",
        ));
    }
    ok(a, name).map(|_| Saved::Now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_services_are_the_consoles() {
        let ts = include_str!("../../../../../packages/service-catalog/src/index.ts");
        let theirs: Vec<(&str, Vec<&str>)> = ts
            .split("id: \"")
            .skip(1)
            .map(|s| {
                let list = s.split_once("prefixes: [").unwrap().1;
                let list = list.split_once(']').unwrap().0;
                let starts = list.split('"').skip(1).step_by(2).collect();
                (s.split_once('"').unwrap().0, starts)
            })
            .collect();
        let ours: Vec<_> = SERVICES.iter().map(|(id, s)| (*id, s.to_vec())).collect();
        assert_eq!(ours, theirs);
        assert_eq!(service(b"sk-ant-abc"), Some("anthropic"));
        assert_eq!(service(b"sk-abc"), Some("openai"));
        assert_eq!(service(b"ghp_"), None);
    }
}
