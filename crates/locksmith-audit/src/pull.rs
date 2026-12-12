//! `locksmith-audit pull --url <api> --dir <export>`: copy a workspace's ledger from the
//! Locksmith API (`GET /v1/audit/ledger`, owners and admins) into an export directory, then check
//! it offline like `verify --dir`.
//!
//! The copy is checked against the signed checkpoints, so a server that rewrote, dropped or
//! reordered an event is caught, as long as the checkpoint key is one you trust. Pin it with
//! `--config` (the verifier config your operator publishes). Without one, the key the server
//! names in `GET /v1/audit/status` is used and its fingerprint printed, to compare with the
//! operator's: a key taken from the server proves only that the copy matches what that server
//! signed.
//!
//! Resumes from the directory's cursor, like `export`: a page that does not extend what is
//! already in the directory is refused and nothing of it is written. The token is read from the
//! environment and never printed.

use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ls_audit::export::{
    BatchProblem, Cursor, check_batch, parse_checkpoint_line, parse_event_line,
};
use ls_audit::verifier::KeyRing;
use secrecy::{ExposeSecret, SecretString};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::Error;
use crate::sink::{AuditSink, FileSink};

/// Most bytes one API answer may hold (a page of 1000 events with hybrid checkpoints is far less).
const MAX_ANSWER: usize = 64 * 1024 * 1024;

/// The checkpoint key the server says it signs with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerKey {
    pub key_id: String,
    pub public_key: Vec<u8>,
    pub fingerprint: String,
}

/// What a pull copied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pulled {
    /// `None` when the workspace has no events yet.
    pub org_id: Option<Uuid>,
    pub events: u64,
    pub checkpoints: u64,
    /// Why a page was refused (the copy stops at the directory's cursor).
    pub refused: Option<BatchProblem>,
    /// The key the server names, when it names one.
    pub server_key: Option<ServerKey>,
}

/// A client of the Locksmith API with a bearer token.
pub struct Api {
    base: String,
    token: SecretString,
    client: reqwest::Client,
}

impl Api {
    pub fn new(base: &str, token: SecretString) -> Result<Self, Error> {
        let base = base.trim_end_matches('/').to_owned();
        // Compare the parsed host, not a prefix: `http://localhost.example` is another host.
        let url = reqwest::Url::parse(&base)
            .map_err(|_| Error::Config("--url is not an address".into()))?;
        let local = matches!(url.host_str(), Some("localhost" | "127.0.0.1" | "[::1]"));
        if !(url.scheme() == "https" || (url.scheme() == "http" && local)) {
            return Err(Error::Config(
                "--url must be https (http only for localhost)".into(),
            ));
        }
        let client = ls_http::builder()
            .and_then(|b| b.build().map_err(|_| ls_http::BuildError))
            .map_err(|_| Error::Api("cannot build the HTTPS client".into()))?;
        Ok(Self {
            base,
            token,
            client,
        })
    }

    async fn get(&self, path_and_query: &str) -> Result<Value, Error> {
        let url = format!("{}{path_and_query}", self.base);
        let response = self
            .client
            .get(&url)
            .bearer_auth(self.token.expose_secret())
            .send()
            .await
            .map_err(|e| Error::Api(format!("{}: {}", self.base, e.without_url())))?;
        let status = response.status();
        let body = ls_http::read_capped(response, MAX_ANSWER)
            .await
            .map_err(|_| {
                Error::Api(format!(
                    "{path_and_query}: the answer is too large or cut off"
                ))
            })?;
        if !status.is_success() {
            let detail = serde_json::from_slice::<Value>(&body)
                .ok()
                .and_then(|v| v.get("detail").and_then(Value::as_str).map(str::to_owned))
                .unwrap_or_default();
            return Err(Error::Api(format!(
                "{path_and_query}: {status}{}{detail}",
                if detail.is_empty() { "" } else { ": " }
            )));
        }
        serde_json::from_slice(&body)
            .map_err(|_| Error::Api(format!("{path_and_query}: the answer is not JSON")))
    }

    /// The checkpoint key from `GET /v1/audit/status`, when the server names one.
    pub async fn server_key(&self) -> Result<Option<ServerKey>, Error> {
        let status = self.get("/v1/audit/status").await?;
        let Some(k) = status.get("checkpoint_key") else {
            return Ok(None);
        };
        let field = |name: &str| {
            k.get(name)
                .and_then(Value::as_str)
                .map(str::to_owned)
                .ok_or_else(|| Error::Api(format!("checkpoint_key has no {name}")))
        };
        let public_key = B64
            .decode(field("public_key")?)
            .map_err(|_| Error::Api("checkpoint_key.public_key is not base64".into()))?;
        // The fingerprint we print is the one of the key we verify with, never the server's word
        // for it: a server could pair its own key with the operator's real fingerprint.
        let fingerprint = hex::encode(Sha256::digest(&public_key));
        if field("fingerprint")? != fingerprint {
            return Err(Error::Api(
                "checkpoint_key.fingerprint does not match its public_key".into(),
            ));
        }
        Ok(Some(ServerKey {
            key_id: field("key_id")?,
            fingerprint,
            public_key,
        }))
    }
}

/// Copy the ledger into `dir`, page by page from the directory's cursor.
pub async fn pull(api: &Api, dir: &Path) -> Result<Pulled, Error> {
    let mut sink = FileSink::open(dir)?;
    let mut out = Pulled {
        org_id: None,
        events: 0,
        checkpoints: 0,
        refused: None,
        server_key: api.server_key().await?,
    };
    // The directory holds one workspace: its cursor says where to go on from.
    let mut cursor: Option<Cursor> = None;
    if let Some(org) = only_org(dir)? {
        cursor = sink.cursor(org)?;
        out.org_id = Some(org);
    }
    loop {
        let after = cursor.map_or(0, |c| c.seq);
        let page = api.get(&format!("/v1/audit/ledger?after={after}")).await?;
        let lines = |name: &str| {
            page.get(name)
                .and_then(Value::as_array)
                .cloned()
                .ok_or_else(|| Error::Api(format!("the ledger page has no {name}")))
        };
        let events = lines("events")?
            .iter()
            .map(|v| {
                parse_event_line(v).ok_or_else(|| Error::Api("an event line does not parse".into()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let checkpoints = lines("checkpoints")?
            .iter()
            .map(|v| {
                parse_checkpoint_line(v)
                    .ok_or_else(|| Error::Api("a checkpoint line does not parse".into()))
            })
            .collect::<Result<Vec<_>, _>>()?;
        let Some(org) = events
            .first()
            .map(|r| r.org_id)
            .or_else(|| checkpoints.first().map(|c| c.body.org_id))
            .or(out.org_id)
        else {
            break;
        };
        if out.org_id.is_some_and(|o| o != org)
            || events.iter().any(|r| r.org_id != org)
            || checkpoints.iter().any(|c| c.body.org_id != org)
        {
            return Err(Error::Api(
                "the ledger names another workspace than the directory holds".into(),
            ));
        }
        out.org_id = Some(org);
        let from = cursor.unwrap_or(Cursor::start(org));
        if events.is_empty() && checkpoints.is_empty() {
            break;
        }
        if let Err(p) = check_batch(&from, &events, &checkpoints) {
            out.refused = Some(p);
            break;
        }
        cursor = Some(sink.commit(&from, &events, &checkpoints)?);
        out.events += events.len() as u64;
        out.checkpoints += checkpoints.len() as u64;
        if page.get("next_after").and_then(Value::as_u64).is_none() {
            break;
        }
    }
    Ok(out)
}

/// The keys to check the copy with: the pinned ones, or else the one the server names.
pub fn keys_for(pinned: Option<KeyRing>, pulled: &Pulled) -> Result<KeyRing, Error> {
    if let Some(ring) = pinned {
        return Ok(ring);
    }
    let mut ring = KeyRing::new();
    if let Some(k) = &pulled.server_key {
        ring.insert(k.key_id.clone(), &k.public_key)
            .map_err(|_| Error::Api("the server's checkpoint key is not a valid key".into()))?;
    }
    Ok(ring)
}

/// The one workspace directory in `dir`, if there is one; an error for more than one.
fn only_org(dir: &Path) -> Result<Option<Uuid>, Error> {
    let mut found = None;
    for entry in std::fs::read_dir(dir).map_err(|e| Error::Io(format!("{}: {e}", dir.display())))? {
        let entry = entry.map_err(|e| Error::Io(format!("{}: {e}", dir.display())))?;
        if let Some(org) = entry
            .file_name()
            .to_str()
            .and_then(|n| Uuid::parse_str(n).ok())
            .filter(|_| entry.path().is_dir())
            && found.replace(org).is_some()
        {
            return Err(Error::Io(format!(
                "{} holds more than one workspace; pull into a directory of its own",
                dir.display()
            )));
        }
    }
    Ok(found)
}
