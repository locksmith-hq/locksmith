//! Signing in to ElastiCache with IAM instead of a password, so no store secret exists anywhere.
//! Each new connection sends, as its password, a token: a SigV4 presigned `connect` request for
//! the cache, valid 15 minutes, signed with the process's AWS credentials (on Lambda, the
//! function role's, from `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` and `AWS_SESSION_TOKEN`).
//! ElastiCache ends an IAM connection after 12 hours; the store then reconnects with a new token.

use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// How long a token is good for, the most ElastiCache accepts.
const EXPIRES_SECS: u32 = 900;
/// SHA-256 of an empty body: a presigned `GET` signs no payload.
const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The cache a token is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Iam {
    cache: String,
    serverless: bool,
    region: String,
}

impl Iam {
    /// Reads a `..._IAM_CACHE` setting: a serverless cache's name, or `replication-group:<id>`,
    /// in `region`. `None` for a value that is not a lowercase ElastiCache name.
    pub fn from_setting(value: &str, region: &str) -> Option<Self> {
        let value = value.trim();
        let (cache, serverless) = match value.strip_prefix("replication-group:") {
            Some(id) => (id, false),
            None => (value, true),
        };
        let name = |s: &str, max: usize| {
            !s.is_empty()
                && s.len() <= max
                && s.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        (name(cache, 40) && name(region, 32)).then(|| Self {
            cache: cache.to_owned(),
            serverless,
            region: region.to_owned(),
        })
    }

    /// A token for `user`, signed now with the process's AWS credentials.
    pub(crate) fn token(&self, user: &str) -> Result<Zeroizing<String>, NoCredentials> {
        let get = |k: &str| {
            std::env::var(k)
                .ok()
                .filter(|v| !v.is_empty())
                .map(Zeroizing::new)
        };
        let (Some(key_id), Some(secret)) = (get("AWS_ACCESS_KEY_ID"), get("AWS_SECRET_ACCESS_KEY"))
        else {
            return Err(NoCredentials);
        };
        let session = get("AWS_SESSION_TOKEN");
        let mut params = vec![("Action", "connect"), ("User", user)];
        if self.serverless {
            params.push(("ResourceType", "ServerlessCache"));
        }
        Ok(presign(
            &self.cache,
            "elasticache",
            &self.region,
            &params,
            &Credentials {
                key_id: &key_id,
                secret: &secret,
                session: session.as_deref().map(String::as_str),
            },
            time::OffsetDateTime::now_utc(),
        ))
    }
}

/// The process has no AWS credentials to sign with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NoCredentials;

pub(crate) struct Credentials<'a> {
    pub key_id: &'a str,
    pub secret: &'a str,
    pub session: Option<&'a str>,
}

/// `<host>/?<query>&X-Amz-Signature=<sig>`: a SigV4 presigned `GET http://<host>/`, signing only
/// the host header, as the AWS SDKs build IAM auth tokens (ElastiCache, RDS).
pub(crate) fn presign(
    host: &str,
    service: &str,
    region: &str,
    params: &[(&str, &str)],
    creds: &Credentials<'_>,
    now: time::OffsetDateTime,
) -> Zeroizing<String> {
    let date = format!(
        "{:04}{:02}{:02}",
        now.year(),
        u8::from(now.month()),
        now.day()
    );
    let stamp = format!(
        "{date}T{:02}{:02}{:02}Z",
        now.hour(),
        now.minute(),
        now.second()
    );
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let credential = format!("{}/{scope}", creds.key_id);
    let expires = EXPIRES_SECS.to_string();
    let mut query: Vec<(String, String)> =
        params.iter().map(|(k, v)| (encode(k), encode(v))).collect();
    for (k, v) in [
        ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
        ("X-Amz-Credential", credential.as_str()),
        ("X-Amz-Date", stamp.as_str()),
        ("X-Amz-Expires", expires.as_str()),
        ("X-Amz-SignedHeaders", "host"),
    ] {
        query.push((encode(k), encode(v)));
    }
    if let Some(token) = creds.session {
        query.push((encode("X-Amz-Security-Token"), encode(token)));
    }
    query.sort();
    let query = query
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");
    let request = format!("GET\n/\n{query}\nhost:{host}\n\nhost\n{EMPTY_SHA256}");
    let to_sign = format!(
        "AWS4-HMAC-SHA256\n{stamp}\n{scope}\n{}",
        hex(&Sha256::digest(request.as_bytes()))
    );
    let mut key = Zeroizing::new(format!("AWS4{}", creds.secret).into_bytes());
    for part in [date.as_str(), region, service, "aws4_request"] {
        key = Zeroizing::new(hmac(&key, part.as_bytes()));
    }
    let signature = hex(&hmac(&key, to_sign.as_bytes()));
    Zeroizing::new(format!("{host}/?{query}&X-Amz-Signature={signature}"))
}

fn hmac(key: &[u8], data: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key)
        .unwrap_or_else(|_| unreachable!("HMAC accepts every key length"));
    m.update(data);
    m.finalize().into_bytes().to_vec()
}

fn hex(b: &[u8]) -> String {
    use std::fmt::Write as _;
    b.iter()
        .fold(String::with_capacity(b.len() * 2), |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        })
}

/// SigV4 URI encoding: every byte but `A-Z a-z 0-9 - _ . ~` as `%XX`.
fn encode(s: &str) -> String {
    use std::fmt::Write as _;
    s.bytes()
        .fold(String::with_capacity(s.len()), |mut out, b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                out.push(char::from(b));
            } else {
                let _ = write!(out, "%{b:02X}");
            }
            out
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_matches_the_aws_cli() {
        // `aws rds generate-db-auth-token --hostname mycache --port 6379 --username iam-user
        // --region us-east-1` (botocore), with these example credentials, at 2026-12-17 15:02:33Z.
        let now = time::macros::datetime!(2026-12-17 15:02:33 UTC);
        let token = presign(
            "mycache:6379",
            "rds-db",
            "us-east-1",
            &[("Action", "connect"), ("DBUser", "iam-user")],
            &Credentials {
                key_id: "AKIDEXAMPLE",
                secret: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY",
                session: Some("session-token-example"),
            },
            now,
        );
        assert!(token.starts_with("mycache:6379/?Action=connect&DBUser=iam-user&"));
        assert!(token.ends_with(
            "&X-Amz-Signature=098aa0a0282af5745e3335b58373ae694d81277f88c7ef5b254e19988b25d4b4"
        ));
    }

    #[test]
    fn an_elasticache_token_names_the_cache_user_and_kind() {
        let iam = Iam::from_setting("locksmith-dev", "us-east-1").unwrap();
        let creds = Credentials {
            key_id: "AKIDEXAMPLE",
            secret: "secret",
            session: None,
        };
        let now = time::macros::datetime!(2026-12-17 15:02:33 UTC);
        let token = presign(
            &iam.cache,
            "elasticache",
            &iam.region,
            &[
                ("Action", "connect"),
                ("User", "locksmith-api"),
                ("ResourceType", "ServerlessCache"),
            ],
            &creds,
            now,
        );
        assert!(token.starts_with(
            "locksmith-dev/?Action=connect&ResourceType=ServerlessCache&User=locksmith-api&"
        ));
        assert!(token.contains("%2Fus-east-1%2Felasticache%2Faws4_request&X-Amz-Date="));
        assert!(!token.contains("X-Amz-Security-Token"));
    }

    #[test]
    fn the_setting_names_a_serverless_cache_or_a_replication_group() {
        let s = Iam::from_setting("locksmith-dev", "us-east-1").unwrap();
        assert!(s.serverless);
        let g = Iam::from_setting("replication-group:sessions-1", "eu-west-1").unwrap();
        assert!(!g.serverless);
        assert_eq!(g.cache, "sessions-1");
        for bad in ["", "Upper", "a b", "replication-group:", &"x".repeat(41)] {
            assert_eq!(Iam::from_setting(bad, "us-east-1"), None, "{bad}");
        }
        assert_eq!(Iam::from_setting("cache", ""), None);
    }

    /// Checks the token in a child process that has its own AWS environment (the workspace forbids `unsafe`, which
    /// `set_var` needs). Ignored so it only runs through the test below.
    #[test]
    #[ignore = "child process of a_token_is_signed_with_the_process_credentials"]
    fn token_child() {
        let token = |setting| {
            Iam::from_setting(setting, "us-east-1")
                .unwrap()
                .token("api")
        };
        if std::env::var("AWS_SECRET_ACCESS_KEY").unwrap().is_empty() {
            assert!(token("sessions") == Err(NoCredentials));
            return;
        }
        let serverless = token("sessions").unwrap();
        assert!(serverless.starts_with("sessions/?Action=connect&ResourceType=ServerlessCache&"));
        assert!(serverless.contains("&X-Amz-Credential=AKIDEXAMPLE%2F"));
        assert!(serverless.contains("&X-Amz-Security-Token=session%2Fexample&"));
        assert!(!serverless.contains("example-signing-key"));
        let group = token("replication-group:sessions").unwrap();
        assert!(!group.contains("ResourceType"));
    }

    #[test]
    fn a_token_is_signed_with_the_process_credentials() {
        for secret in ["example-signing-key", ""] {
            let out = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "iam::tests::token_child", "--ignored"])
                .env("AWS_ACCESS_KEY_ID", "AKIDEXAMPLE")
                .env("AWS_SECRET_ACCESS_KEY", secret)
                .env("AWS_SESSION_TOKEN", "session/example")
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stdout)
            );
            assert!(String::from_utf8_lossy(&out.stdout).contains("1 passed"));
        }
    }
}
