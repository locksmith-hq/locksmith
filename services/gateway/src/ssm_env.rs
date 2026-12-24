//! Settings from SSM Parameter Store, read once at start ([`ENV_SSM_ENV`]).
//!
//! On Lambda the secrets (the service token, the bindings) must not sit in the function's
//! environment, which anyone who can read the function's configuration sees. Instead
//! `LOCKSMITH_GATEWAY_SSM_ENV=NAME=/param,NAME2=/param2` names, for each setting, the parameter
//! that holds it. Signed `GetParameters` calls (with decryption), ten names each, read them all, and the values
//! stand in for those environment variables when the configuration loads. A parameter that does
//! not exist stops the start; its name (never a value) is logged.

use std::collections::HashMap;
use std::time::{Duration, SystemTime};

use secrecy::{ExposeSecret, SecretString};
use serde::Deserialize;
use url::Url;

use crate::aws_sign::{AwsSigner, SignerError};
use crate::http_client;

/// `NAME=/param,...`: which settings come from which SSM parameters.
pub const ENV_SSM_ENV: &str = "LOCKSMITH_GATEWAY_SSM_ENV";
/// The SSM endpoint (default `https://ssm.<region>.amazonaws.com/`). Tests and Floci only.
pub const ENV_SSM_ENDPOINT: &str = "LOCKSMITH_GATEWAY_SSM_ENDPOINT";
/// `GetParameters` takes at most this many names.
const NAMES_PER_CALL: usize = 10;
/// Most distinct parameters read at start.
const MAX_NAMES: usize = 40;
const MAX_RESPONSE: usize = 256 * 1024;

/// Why the SSM settings could not be read. Carries variable and parameter names only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsmEnvError {
    Invalid(&'static str),
    Signer(SignerError),
    Unavailable,
    Denied,
    NotFound(Vec<String>),
}

impl std::fmt::Display for SsmEnvError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(v) => write!(f, "{v} has an invalid value"),
            Self::Signer(e) => write!(f, "AWS credentials for SSM: {e}"),
            Self::Unavailable => write!(f, "SSM did not answer"),
            Self::Denied => write!(f, "SSM refused GetParameters"),
            Self::NotFound(names) => write!(f, "SSM parameters not found: {}", names.join(", ")),
        }
    }
}

/// Settings read from SSM, by environment variable name. No `Debug` or `Clone`.
#[derive(Default)]
pub struct SsmEnv {
    values: HashMap<String, SecretString>,
}

impl SsmEnv {
    /// The value standing in for environment variable `name`, if SSM supplied one.
    pub fn get(&self, name: &str) -> Option<String> {
        self.values.get(name).map(|v| v.expose_secret().to_owned())
    }

    pub fn len(&self) -> usize {
        self.values.len()
    }

    pub fn is_empty(&self) -> bool {
        self.values.is_empty()
    }

    /// Read what [`ENV_SSM_ENV`] names; empty when it is unset.
    pub async fn load_from_env() -> Result<Self, SsmEnvError> {
        let get = |k: &str| std::env::var(k).ok();
        let Some(spec) = get(ENV_SSM_ENV).filter(|v| !v.trim().is_empty()) else {
            return Ok(Self::default());
        };
        let pairs = parse_spec(&spec)?;
        let signer = AwsSigner::from_env("ssm").map_err(SsmEnvError::Signer)?;
        let endpoint = match get(ENV_SSM_ENDPOINT).filter(|v| !v.trim().is_empty()) {
            Some(e) => Url::parse(&e).map_err(|_| SsmEnvError::Invalid(ENV_SSM_ENDPOINT))?,
            None => Url::parse(&format!("https://ssm.{}.amazonaws.com/", signer.region()))
                .map_err(|_| SsmEnvError::Invalid("AWS_REGION"))?,
        };
        let client = http_client::build(Duration::from_secs(3), Duration::from_secs(10), None)
            .map_err(|_| SsmEnvError::Unavailable)?;
        Self::load(&client, &endpoint, &signer, &pairs).await
    }

    /// Reads `pairs` (variable, parameter).
    pub async fn load(
        client: &reqwest::Client,
        endpoint: &Url,
        signer: &AwsSigner,
        pairs: &[(String, String)],
    ) -> Result<Self, SsmEnvError> {
        let mut names: Vec<&str> = pairs.iter().map(|(_, p)| p.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        let mut by_param = HashMap::new();
        for names in names.chunks(NAMES_PER_CALL) {
            let read = Self::get_parameters(client, endpoint, signer, names).await?;
            by_param.extend(
                read.into_iter()
                    .map(|p| (p.name, SecretString::from(p.value))),
            );
        }
        let mut values = HashMap::new();
        let mut missing = Vec::new();
        for (var, param) in pairs {
            match by_param.get(param) {
                Some(v) => {
                    values.insert(
                        var.clone(),
                        SecretString::from(v.expose_secret().to_owned()),
                    );
                }
                None => missing.push(param.clone()),
            }
        }
        if !missing.is_empty() {
            return Err(SsmEnvError::NotFound(missing));
        }
        Ok(Self { values })
    }

    /// One `GetParameters` call.
    async fn get_parameters(
        client: &reqwest::Client,
        endpoint: &Url,
        signer: &AwsSigner,
        names: &[&str],
    ) -> Result<Vec<Parameter>, SsmEnvError> {
        let body = serde_json::to_vec(&serde_json::json!({
            "Names": names,
            "WithDecryption": true,
        }))
        .map_err(|_| SsmEnvError::Unavailable)?;
        let extra = [
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", "AmazonSSM.GetParameters"),
        ];
        let mut req = client.post(endpoint.clone());
        for (k, v) in extra {
            req = req.header(k, v);
        }
        for (k, v) in signer.sign(
            &reqwest::Method::POST,
            endpoint,
            &extra,
            &body,
            SystemTime::now(),
        ) {
            req = req.header(k, v);
        }
        let resp = req
            .body(body)
            .send()
            .await
            .map_err(|_| SsmEnvError::Unavailable)?;
        match resp.status().as_u16() {
            200 => {}
            400 | 401 | 403 => return Err(SsmEnvError::Denied),
            _ => return Err(SsmEnvError::Unavailable),
        }
        let raw = ls_http::read_capped(resp, MAX_RESPONSE)
            .await
            .map_err(|_| SsmEnvError::Unavailable)?;
        let parsed: GetParametersOutput =
            serde_json::from_slice(&raw).map_err(|_| SsmEnvError::Unavailable)?;
        drop(raw);
        if !parsed.invalid_parameters.is_empty() {
            return Err(SsmEnvError::NotFound(parsed.invalid_parameters));
        }
        Ok(parsed.parameters)
    }
}

#[derive(Deserialize)]
struct GetParametersOutput {
    #[serde(rename = "Parameters", default)]
    parameters: Vec<Parameter>,
    #[serde(rename = "InvalidParameters", default)]
    invalid_parameters: Vec<String>,
}

#[derive(Deserialize)]
struct Parameter {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Value")]
    value: String,
}

/// `NAME=/param,...` into (variable, parameter) pairs. Variables are upper-case `A-Z0-9_`, each
/// named once; parameters are absolute names; at most [`MAX_NAMES`] distinct parameters.
pub fn parse_spec(spec: &str) -> Result<Vec<(String, String)>, SsmEnvError> {
    let bad = SsmEnvError::Invalid(ENV_SSM_ENV);
    let mut out: Vec<(String, String)> = Vec::new();
    for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let (var, param) = item.split_once('=').ok_or(bad.clone())?;
        let (var, param) = (var.trim(), param.trim());
        let var_ok = !var.is_empty()
            && var
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_');
        let param_ok = param.len() > 1
            && param.starts_with('/')
            && param
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/_.-".contains(&b));
        if !var_ok || !param_ok || out.iter().any(|(v, _)| v == var) {
            return Err(bad);
        }
        out.push((var.to_owned(), param.to_owned()));
    }
    let mut params: Vec<&str> = out.iter().map(|(_, p)| p.as_str()).collect();
    params.sort_unstable();
    params.dedup();
    if out.is_empty() || params.len() > MAX_NAMES {
        return Err(bad);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wiremock::matchers::{body_json, header, header_exists, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn http() -> reqwest::Client {
        http_client::build(Duration::from_secs(3), Duration::from_secs(10), None).unwrap()
    }

    fn signer() -> AwsSigner {
        AwsSigner::new("AKID".into(), "secret".into(), None, "us-east-1", "ssm").unwrap()
    }

    fn pairs() -> Vec<(String, String)> {
        parse_spec("A_TOKEN=/dev/console/t, B_TOML=/dev/gateway/bindings").unwrap()
    }

    #[test]
    fn the_spec_is_parsed_strictly() {
        assert_eq!(
            pairs(),
            vec![
                ("A_TOKEN".to_owned(), "/dev/console/t".to_owned()),
                ("B_TOML".to_owned(), "/dev/gateway/bindings".to_owned())
            ]
        );
        for bad in [
            "",
            "A",
            "a=/p",
            "A=p",
            "A=/",
            "A=/p,A=/q",
            "A=/p q",
            "A=/p;rm",
        ] {
            assert_eq!(
                parse_spec(bad),
                Err(SsmEnvError::Invalid(ENV_SSM_ENV)),
                "{bad}"
            );
        }
        let many = |n: usize| {
            let items: Vec<String> = (0..n).map(|i| format!("V{i}=/p{i}")).collect();
            parse_spec(&items.join(","))
        };
        assert_eq!(many(MAX_NAMES).unwrap().len(), MAX_NAMES);
        assert!(many(MAX_NAMES + 1).is_err());
    }

    #[tokio::test]
    async fn one_signed_call_reads_every_parameter() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(header("x-amz-target", "AmazonSSM.GetParameters"))
            .and(header("content-type", "application/x-amz-json-1.1"))
            .and(header_exists("authorization"))
            .and(header_exists("x-amz-content-sha256"))
            .and(body_json(serde_json::json!({
                "Names": ["/dev/console/t", "/dev/gateway/bindings"],
                "WithDecryption": true,
            })))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "Parameters": [
                    {"Name": "/dev/console/t", "Value": "token-value", "Type": "SecureString"},
                    {"Name": "/dev/gateway/bindings", "Value": "org_id = \"x\"", "Type": "String"},
                ],
                "InvalidParameters": [],
            })))
            .expect(1)
            .mount(&server)
            .await;
        let env = SsmEnv::load(
            &http(),
            &Url::parse(&server.uri()).unwrap(),
            &signer(),
            &pairs(),
        )
        .await
        .unwrap();
        assert_eq!(env.len(), 2);
        assert_eq!(env.get("A_TOKEN").as_deref(), Some("token-value"));
        assert_eq!(env.get("B_TOML").as_deref(), Some("org_id = \"x\""));
        assert_eq!(env.get("OTHER"), None);
    }

    #[tokio::test]
    async fn more_than_ten_parameters_take_more_calls() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(|r: &wiremock::Request| {
                let asked: serde_json::Value = serde_json::from_slice(&r.body).unwrap();
                let names = asked["Names"].as_array().unwrap();
                assert!(names.len() <= 10);
                let found: Vec<_> = names
                    .iter()
                    .map(|n| serde_json::json!({ "Name": n, "Value": format!("of {}", n.as_str().unwrap()) }))
                    .collect();
                ResponseTemplate::new(200).set_body_json(serde_json::json!({ "Parameters": found }))
            })
            .expect(2)
            .mount(&server)
            .await;
        let spec: Vec<String> = (0..12).map(|i| format!("V{i}=/p{i}")).collect();
        let pairs = parse_spec(&spec.join(",")).unwrap();
        let env = SsmEnv::load(
            &http(),
            &Url::parse(&server.uri()).unwrap(),
            &signer(),
            &pairs,
        )
        .await
        .unwrap();
        assert_eq!(env.len(), 12);
        assert_eq!(env.get("V11").as_deref(), Some("of /p11"));
    }

    #[tokio::test]
    async fn a_missing_parameter_stops_the_start_by_name() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "Parameters": [{"Name": "/dev/console/t", "Value": "v"}],
                "InvalidParameters": ["/dev/gateway/bindings"],
            })))
            .mount(&server)
            .await;
        let err = SsmEnv::load(
            &http(),
            &Url::parse(&server.uri()).unwrap(),
            &signer(),
            &pairs(),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(
            err,
            SsmEnvError::NotFound(vec!["/dev/gateway/bindings".to_owned()])
        );
    }

    #[tokio::test]
    async fn a_refusal_is_denied_and_carries_no_body() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(400).set_body_string("AccessDeniedException"))
            .mount(&server)
            .await;
        let err = SsmEnv::load(
            &http(),
            &Url::parse(&server.uri()).unwrap(),
            &signer(),
            &pairs(),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err, SsmEnvError::Denied);
    }

    /// Against Floci (`floci` in compose, `FLOCI_URL`): put a SecureString, read it back through
    /// the loader. Skips when Floci is unreachable, unless `E2E_REQUIRE_FLOCI=1`.
    #[tokio::test]
    async fn floci_reads_a_secure_string() {
        let base = std::env::var("FLOCI_URL").unwrap_or_else(|_| "http://127.0.0.1:4566".into());
        let client = http();
        let up = client
            .get(format!("{base}/_floci/health"))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success());
        if !up {
            assert!(
                std::env::var("E2E_REQUIRE_FLOCI").is_err(),
                "Floci is not reachable at {base} and E2E_REQUIRE_FLOCI is set"
            );
            eprintln!("floci_reads_a_secure_string: skipped, Floci is not reachable at {base}");
            return;
        }
        let endpoint = Url::parse(&format!("{base}/")).unwrap();
        let s = AwsSigner::new("test".into(), "test".into(), None, "us-east-1", "ssm").unwrap();
        let name = format!("/gw-test/{}/token", uuid::Uuid::now_v7());
        let body = serde_json::to_vec(&serde_json::json!({
            "Name": name, "Value": "floci-token-value", "Type": "SecureString", "Overwrite": true,
        }))
        .unwrap();
        let extra = [
            ("content-type", "application/x-amz-json-1.1"),
            ("x-amz-target", "AmazonSSM.PutParameter"),
        ];
        let mut req = client.post(endpoint.clone());
        for (k, v) in extra {
            req = req.header(k, v);
        }
        for (k, v) in s.sign(
            &reqwest::Method::POST,
            &endpoint,
            &extra,
            &body,
            SystemTime::now(),
        ) {
            req = req.header(k, v);
        }
        assert!(req.body(body).send().await.unwrap().status().is_success());
        let env = SsmEnv::load(&client, &endpoint, &s, &[("TOKEN".to_owned(), name)])
            .await
            .unwrap();
        assert_eq!(env.get("TOKEN").as_deref(), Some("floci-token-value"));
    }
}
