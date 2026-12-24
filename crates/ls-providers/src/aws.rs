//! AWS Secrets Manager (https://docs.aws.amazon.com/secretsmanager/latest/apireference/) and Systems Manager
//! Parameter Store (https://docs.aws.amazon.com/systems-manager/latest/APIReference/). A native adapter, because AWS
//! takes a request only signed with Signature Version 4, which a manifest's templates cannot do.
//!
//! Both services speak the AWS JSON 1.1 protocol: a `POST /` to the regional endpoint whose `X-Amz-Target` header
//! names the operation. The connection names the region (and, for a VPC or FIPS endpoint, its URL); the sign-in is an
//! IAM access key. The scope keeps every call inside one name prefix (Secrets Manager) or one path (Parameter Store),
//! so a sync never reads or writes anything else in the account.

use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use hmac::{Hmac, KeyInit, Mac};
use reqwest::header::{CONTENT_TYPE, HeaderValue, RETRY_AFTER};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::Mutex;
use zeroize::Zeroizing;

use crate::Provider;
use crate::error::ProviderError;
use crate::manifest::{Manifest, host_allowed};
use crate::model::{AuthContext, Item, PutResult, RemoteKey, Scope, SecretBytes};

/// Largest answer read.
const MAX_BODY: usize = 4 * 1024 * 1024;
/// Pages a listing follows at most.
const MAX_PAGES: usize = 200;
/// Secrets in one `ListSecrets` answer, the most AWS gives.
const SM_PAGE: u32 = 100;
/// Parameter Store answers and takes at most ten names per call.
const SSM_BATCH: usize = 10;
/// Days a deleted secret can still be restored (the shortest Secrets Manager allows is 7).
const RECOVERY_DAYS: u32 = 7;
const JSON_11: &str = "application/x-amz-json-1.1";
pub const ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// Which AWS service a connection syncs to.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Service {
    SecretsManager,
    ParameterStore,
}

impl Service {
    /// The manifest id this adapter serves.
    pub fn of(id: &str) -> Option<Self> {
        match id {
            "aws-secrets-manager" => Some(Self::SecretsManager),
            "aws-parameter-store" => Some(Self::ParameterStore),
            _ => None,
        }
    }

    /// The endpoint prefix and the name requests are signed for.
    fn signing_name(self) -> &'static str {
        match self {
            Self::SecretsManager => "secretsmanager",
            Self::ParameterStore => "ssm",
        }
    }

    fn target(self, op: &str) -> String {
        match self {
            Self::SecretsManager => format!("secretsmanager.{op}"),
            Self::ParameterStore => format!("AmazonSSM.{op}"),
        }
    }
}

/// An IAM access key. No Debug, Display or Clone.
pub struct Credentials {
    pub access_key_id: Zeroizing<String>,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
}

/// Secrets Manager or Parameter Store for one connection's access key.
pub struct AwsProvider {
    manifest: Arc<Manifest>,
    client: reqwest::Client,
    service: Service,
    creds: Credentials,
    allow_http: bool,
    /// When the last write left: writes keep the manifest's `rps` apart.
    pace: Mutex<Option<Instant>>,
}

/// An error AWS answered: the kind the runtime sees, and AWS's error code to branch on. The code is a fixed name
/// from AWS's API model (`ResourceExistsException`), never text from a request or a value.
struct AwsError {
    kind: ProviderError,
    code: String,
}

impl From<ProviderError> for AwsError {
    fn from(kind: ProviderError) -> Self {
        Self {
            kind,
            code: String::new(),
        }
    }
}

/// The error kind of an AWS error code (`__type`, without its namespace), or of the status when the code says nothing.
fn kind_of(code: &str, status: u16, retry_after: Option<Duration>) -> ProviderError {
    match code {
        "ThrottlingException"
        | "TooManyUpdates"
        | "ThrottledException"
        | "RequestLimitExceeded"
        | "TooManyRequestsException" => ProviderError::RateLimited { retry_after },
        "AccessDeniedException"
        | "AccessDenied"
        | "UnrecognizedClientException"
        | "InvalidSignatureException"
        | "SignatureDoesNotMatch"
        | "IncompleteSignature"
        | "InvalidClientTokenId"
        | "MissingAuthenticationToken"
        | "ExpiredTokenException"
        | "UnauthorizedOperation" => ProviderError::Auth,
        "ResourceNotFoundException" | "ParameterNotFound" => ProviderError::NotFound,
        "ResourceExistsException" | "ParameterAlreadyExists" => ProviderError::Conflict,
        "InternalServiceError" | "InternalServerError" | "ServiceUnavailable" => {
            ProviderError::Transient
        }
        _ if status >= 500 => ProviderError::Transient,
        _ => ProviderError::from_status(if status == 403 { 403 } else { 400 }, retry_after),
    }
}

/// `x/y#Name` or `Name:http://...` to `Name`.
fn short_code(raw: &str) -> &str {
    let raw = raw.split(':').next().unwrap_or(raw);
    raw.rsplit('#').next().unwrap_or(raw).trim()
}

fn field<'a>(scope: &'a Scope, name: &str) -> Option<&'a str> {
    scope
        .fields
        .get(name)
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
}

/// A random idempotency token (Secrets Manager asks a raw request for one on every version it writes).
fn request_token() -> String {
    let mut b = [0u8; 16];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut b);
    hex::encode(b)
}

impl AwsProvider {
    /// `client` should come from `ls-http` (and, in the gateway, carry its private-address guard). The connection
    /// signs in with an access key: `access_key_id`, `secret_access_key` and, for temporary credentials,
    /// `session_token`.
    pub fn new(
        manifest: Arc<Manifest>,
        client: reqwest::Client,
        auth: AuthContext,
    ) -> Result<Self, ProviderError> {
        let service = Service::of(&manifest.id).ok_or(ProviderError::Unsupported)?;
        if !manifest
            .auth
            .iter()
            .any(|a| a.method.as_str() == auth.method)
        {
            return Err(ProviderError::Auth);
        }
        let get = |name: &str| {
            auth.get(name)
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(|v| Zeroizing::new(v.to_owned()))
        };
        let creds = Credentials {
            access_key_id: get("access_key_id").ok_or(ProviderError::Auth)?,
            secret_access_key: get("secret_access_key").ok_or(ProviderError::Auth)?,
            session_token: get("session_token"),
        };
        Ok(Self {
            manifest,
            client,
            service,
            creds,
            allow_http: false,
            pace: Mutex::new(None),
        })
    }

    /// Allow plain `http` (local tests against a mock server only).
    pub fn allow_http_for_tests(mut self) -> Self {
        self.allow_http = true;
        self
    }

    fn region<'a>(&self, scope: &'a Scope) -> Result<&'a str, ProviderError> {
        let r = scope
            .config
            .get("region")
            .map(|v| v.trim())
            .filter(|v| !v.is_empty())
            .ok_or(ProviderError::Invalid)?;
        let ok = r.len() <= 32
            && r.split('-').count() >= 3
            && r.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if ok {
            Ok(r)
        } else {
            Err(ProviderError::Invalid)
        }
    }

    fn url(&self, scope: &Scope, region: &str) -> Result<url::Url, ProviderError> {
        let base = scope
            .config
            .get("endpoint")
            .map(|v| v.trim().trim_end_matches('/').to_owned())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| {
                format!(
                    "https://{}.{region}.{}",
                    self.service.signing_name(),
                    // The China regions have their own domain.
                    if region.starts_with("cn-") {
                        "amazonaws.com.cn"
                    } else {
                        "amazonaws.com"
                    }
                )
            });
        let url = url::Url::parse(&format!("{base}/")).map_err(|_| ProviderError::Invalid)?;
        let scheme_ok = url.scheme() == "https" || (self.allow_http && url.scheme() == "http");
        let host = url.host_str().ok_or(ProviderError::EgressDenied)?;
        if !scheme_ok || !url.username().is_empty() || url.password().is_some() || url.path() != "/"
        {
            return Err(ProviderError::EgressDenied);
        }
        let config_hosts: Vec<(String, String)> = scope
            .config
            .iter()
            .filter_map(|(k, v)| {
                url::Url::parse(v)
                    .ok()
                    .and_then(|u| u.host_str().map(|h| (k.clone(), h.to_owned())))
            })
            .collect();
        if !host_allowed(&self.manifest.egress, host, &config_hosts) {
            return Err(ProviderError::EgressDenied);
        }
        Ok(url)
    }

    async fn pace(&self) {
        let Some(rps) = self.manifest.limits.rps.filter(|r| *r > 0.0) else {
            return;
        };
        let gap = Duration::from_secs_f64(1.0 / rps);
        let mut last = self.pace.lock().await;
        if let Some(t) = *last {
            let since = t.elapsed();
            if since < gap {
                tokio::time::sleep(gap - since).await;
            }
        }
        *last = Some(Instant::now());
    }

    /// One operation. `write` paces it. The body is built by the caller and may hold a value: it is dropped (and
    /// zeroized) here once sent.
    async fn call(
        &self,
        scope: &Scope,
        op: &str,
        body: Zeroizing<Vec<u8>>,
        write: bool,
    ) -> Result<Value, AwsError> {
        let region = self.region(scope)?;
        let url = self.url(scope, region)?;
        if write {
            self.pace().await;
        }
        let host = match url.port() {
            Some(p) => format!("{}:{p}", url.host_str().unwrap_or_default()),
            None => url.host_str().unwrap_or_default().to_owned(),
        };
        let amz_date = amz_date(SystemTime::now());
        let target = self.service.target(op);
        let mut headers: Vec<(&str, &str)> = vec![
            ("content-type", JSON_11),
            ("host", &host),
            ("x-amz-date", &amz_date),
            ("x-amz-target", &target),
        ];
        if let Some(t) = &self.creds.session_token {
            headers.push(("x-amz-security-token", t.as_str()));
        }
        let authorization = authorization(
            &self.creds,
            region,
            self.service.signing_name(),
            &amz_date,
            &mut headers,
            &body,
        );
        let mut auth = HeaderValue::from_str(&authorization).map_err(|_| ProviderError::Auth)?;
        auth.set_sensitive(true);
        let mut rb = self
            .client
            .post(url)
            .header(CONTENT_TYPE, JSON_11)
            .header("x-amz-date", &amz_date)
            .header("x-amz-target", &target)
            .header("authorization", auth);
        if let Some(t) = &self.creds.session_token {
            let mut v = HeaderValue::from_str(t).map_err(|_| ProviderError::Auth)?;
            v.set_sensitive(true);
            rb = rb.header("x-amz-security-token", v);
        }
        let mut body = body;
        let mut resp = rb
            .body(std::mem::take(&mut *body))
            .send()
            .await
            .map_err(|_| ProviderError::Transient)?;
        let status = resp.status();
        let retry = resp
            .headers()
            .get(RETRY_AFTER)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.trim().parse::<u64>().ok())
            .map(Duration::from_secs);
        let header_code = resp
            .headers()
            .get("x-amzn-errortype")
            .and_then(|v| v.to_str().ok())
            .map(|v| short_code(v).to_owned());
        let mut buf = Vec::new();
        while let Some(chunk) = resp.chunk().await.map_err(|_| ProviderError::Transient)? {
            if buf.len() + chunk.len() > MAX_BODY {
                return Err(ProviderError::Invalid.into());
            }
            buf.extend_from_slice(&chunk);
        }
        // Zeroized when dropped: a read answers values.
        let buf = Zeroizing::new(buf);
        if !status.is_success() {
            let code = serde_json::from_slice::<Value>(&buf)
                .ok()
                .and_then(|v| {
                    v.get("__type")
                        .and_then(Value::as_str)
                        .map(|c| short_code(c).to_owned())
                })
                .or(header_code)
                .unwrap_or_default();
            return Err(AwsError {
                kind: kind_of(&code, status.as_u16(), retry),
                code,
            });
        }
        if buf.iter().all(u8::is_ascii_whitespace) {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&buf).map_err(|_| ProviderError::Invalid.into())
    }

    /// [`Self::call`] with a body that holds no value.
    async fn plain(
        &self,
        scope: &Scope,
        op: &str,
        body: Value,
        write: bool,
    ) -> Result<Value, AwsError> {
        let bytes = serde_json::to_vec(&body).map_err(|_| ProviderError::Invalid)?;
        self.call(scope, op, Zeroizing::new(bytes), write).await
    }
}

/// `YYYYMMDDTHHMMSSZ` in UTC.
pub fn amz_date(t: SystemTime) -> String {
    let secs = t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rem) = (secs / 86_400, secs % 86_400);
    // Days since 1970-01-01 to a civil date (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

fn hmac(key: &[u8], data: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut mac =
        <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(data);
    Zeroizing::new(mac.finalize().into_bytes().to_vec())
}

/// The `Authorization` header of a request to `/` with no query (SigV4,
/// https://docs.aws.amazon.com/IAM/latest/UserGuide/create-signed-request.html). `headers` are lower-case names with
/// their values, `host` and `x-amz-date` among them; every one is signed. They are sorted in place.
pub fn authorization(
    creds: &Credentials,
    region: &str,
    service: &str,
    amz_date: &str,
    headers: &mut [(&str, &str)],
    body: &[u8],
) -> String {
    headers.sort_by(|a, b| a.0.cmp(b.0));
    let mut canonical = String::from("POST\n/\n\n");
    for (k, v) in headers.iter() {
        canonical.push_str(k);
        canonical.push(':');
        canonical.push_str(v.trim());
        canonical.push('\n');
    }
    let signed = headers
        .iter()
        .map(|(k, _)| *k)
        .collect::<Vec<_>>()
        .join(";");
    canonical.push('\n');
    canonical.push_str(&signed);
    canonical.push('\n');
    canonical.push_str(&hex::encode(Sha256::digest(body)));
    let date = &amz_date[..8];
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let to_sign = format!(
        "{ALGORITHM}\n{amz_date}\n{scope}\n{}",
        hex::encode(Sha256::digest(canonical.as_bytes()))
    );
    let secret = Zeroizing::new(format!("AWS4{}", creds.secret_access_key.as_str()));
    let k = hmac(secret.as_bytes(), date.as_bytes());
    let k = hmac(&k, region.as_bytes());
    let k = hmac(&k, service.as_bytes());
    let k = hmac(&k, b"aws4_request");
    let sig = hex::encode(hmac(&k, to_sign.as_bytes()).as_slice());
    format!(
        "{ALGORITHM} Credential={}/{scope}, SignedHeaders={signed}, Signature={sig}",
        creds.access_key_id.as_str()
    )
}

/// The value as Secrets Manager takes it: `SecretString` for text, `SecretBinary` (base64) otherwise.
fn secret_body(mut body: Value, value: &[u8]) -> Result<Zeroizing<Vec<u8>>, ProviderError> {
    let (k, v) = match std::str::from_utf8(value) {
        Ok(s) => ("SecretString", Zeroizing::new(s.to_owned())),
        Err(_) => ("SecretBinary", Zeroizing::new(B64.encode(value))),
    };
    body[k] = Value::String(v.as_str().to_owned());
    let out = serde_json::to_vec(&body).map_err(|_| ProviderError::Invalid);
    if let Some(Value::String(s)) = body.get_mut(k) {
        zeroize::Zeroize::zeroize(s);
    }
    Ok(Zeroizing::new(out?))
}

/// The secret value in a `GetSecretValue` answer.
fn secret_value(v: &mut Value) -> Option<SecretBytes> {
    if let Some(Value::String(s)) = v.get_mut("SecretString") {
        let out = SecretBytes::new(s.as_bytes().to_vec());
        zeroize::Zeroize::zeroize(s);
        return Some(out);
    }
    let b = v.get("SecretBinary").and_then(Value::as_str)?;
    B64.decode(b).ok().map(SecretBytes::new)
}

/// Wipes every string in an answer that held values.
fn wipe(v: &mut Value) {
    match v {
        Value::String(s) => zeroize::Zeroize::zeroize(s),
        Value::Array(a) => a.iter_mut().for_each(wipe),
        Value::Object(o) => o.values_mut().for_each(wipe),
        _ => {}
    }
}

impl AwsProvider {
    /// Secrets Manager: the name prefix every secret of the sync starts with.
    fn prefix(scope: &Scope) -> Result<&str, ProviderError> {
        field(scope, "prefix").ok_or(ProviderError::Invalid)
    }

    /// Parameter Store: the path, without a trailing `/` (empty for the root).
    fn path(scope: &Scope) -> Result<String, ProviderError> {
        let p = field(scope, "path").ok_or(ProviderError::Invalid)?;
        if !p.starts_with('/') {
            return Err(ProviderError::Invalid);
        }
        Ok(p.trim_end_matches('/').to_owned())
    }

    fn ssm_path(base: &str) -> String {
        if base.is_empty() {
            "/".to_owned()
        } else {
            base.to_owned()
        }
    }

    async fn sm_list(&self, scope: &Scope) -> Result<Vec<RemoteKey>, ProviderError> {
        let prefix = Self::prefix(scope)?;
        let mut out = Vec::new();
        let mut next: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut body = json!({
                "MaxResults": SM_PAGE,
                "Filters": [{"Key": "name", "Values": [prefix]}],
            });
            if let Some(t) = &next {
                body["NextToken"] = Value::from(t.as_str());
            }
            let v = self
                .plain(scope, "ListSecrets", body, false)
                .await
                .map_err(|e| e.kind)?;
            let list = v
                .get("SecretList")
                .and_then(Value::as_array)
                .ok_or(ProviderError::Invalid)?;
            // The name filter matches a prefix of any word in the name: keep only names that start with it.
            out.extend(
                list.iter()
                    .filter_map(|s| s.get("Name").and_then(Value::as_str))
                    .filter_map(|n| n.strip_prefix(prefix))
                    .filter(|rest| !rest.is_empty())
                    .map(RemoteKey::named),
            );
            next = v
                .get("NextToken")
                .and_then(Value::as_str)
                .map(str::to_owned);
            if next.is_none() {
                return Ok(out);
            }
        }
        Err(ProviderError::TooManyEntries)
    }

    async fn ssm_list(&self, scope: &Scope) -> Result<Vec<RemoteKey>, ProviderError> {
        let base = Self::path(scope)?;
        let mut out = Vec::new();
        let mut next: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let mut body = json!({
                "Path": Self::ssm_path(&base),
                "Recursive": false,
                "WithDecryption": false,
                "MaxResults": SSM_BATCH,
            });
            if let Some(t) = &next {
                body["NextToken"] = Value::from(t.as_str());
            }
            let mut v = self
                .plain(scope, "GetParametersByPath", body, false)
                .await
                .map_err(|e| e.kind)?;
            let list = v
                .get("Parameters")
                .and_then(Value::as_array)
                .ok_or(ProviderError::Invalid)?;
            out.extend(
                list.iter()
                    .filter_map(|p| p.get("Name").and_then(Value::as_str))
                    .filter_map(|n| n.strip_prefix(&base)?.strip_prefix('/'))
                    .filter(|rest| !rest.is_empty() && !rest.contains('/'))
                    .map(RemoteKey::named),
            );
            next = v
                .get("NextToken")
                .and_then(Value::as_str)
                .map(str::to_owned);
            // A SecureString read without decryption answers its ciphertext: wipe it all the same.
            wipe(&mut v);
            if next.is_none() {
                return Ok(out);
            }
        }
        Err(ProviderError::TooManyEntries)
    }

    async fn sm_put_value(&self, scope: &Scope, id: &str, value: &[u8]) -> Result<(), AwsError> {
        let body = secret_body(
            json!({"SecretId": id, "ClientRequestToken": request_token()}),
            value,
        )?;
        self.call(scope, "PutSecretValue", body, true)
            .await
            .map(|_| ())
    }

    /// Creates the secret; one that exists gets the value, or with `only_new` is left as it is
    /// ([`ProviderError::Conflict`]). One scheduled for deletion is restored and written either way ([`Provider::put_new`]).
    async fn sm_put(
        &self,
        scope: &Scope,
        id: &str,
        value: &[u8],
        only_new: bool,
    ) -> Result<(), ProviderError> {
        let body = secret_body(
            json!({"Name": id, "ClientRequestToken": request_token()}),
            value,
        )?;
        match self.call(scope, "CreateSecret", body, true).await {
            Ok(_) => Ok(()),
            Err(e) if e.code == "ResourceExistsException" && only_new => {
                Err(ProviderError::Conflict)
            }
            Err(e) if e.code == "ResourceExistsException" => {
                match self.sm_put_value(scope, id, value).await {
                    Ok(()) => Ok(()),
                    // Scheduled for deletion: restore it, then write.
                    Err(e) if e.code == "InvalidRequestException" => {
                        self.sm_restore_pending(scope, id, value, e.kind).await
                    }
                    Err(e) => Err(e.kind),
                }
            }
            // A secret of that name may be scheduled for deletion.
            Err(e) if e.code == "InvalidRequestException" => {
                self.sm_restore_pending(scope, id, value, e.kind).await
            }
            Err(e) => Err(e.kind),
        }
    }

    /// Whether the secret is scheduled for deletion. AWS answers `InvalidRequestException` for that and for other
    /// refusals too (a primary secret with replicas, a secret another AWS service manages), so it is asked.
    async fn sm_pending_deletion(&self, scope: &Scope, id: &str) -> Result<bool, ProviderError> {
        let v = self
            .plain(scope, "DescribeSecret", json!({"SecretId": id}), false)
            .await
            .map_err(|e| e.kind)?;
        Ok(v.get("DeletedDate").is_some_and(|d| !d.is_null()))
    }

    /// Restores a secret scheduled for deletion and writes it; any other refusal stays `refused`.
    async fn sm_restore_pending(
        &self,
        scope: &Scope,
        id: &str,
        value: &[u8],
        refused: ProviderError,
    ) -> Result<(), ProviderError> {
        if !self.sm_pending_deletion(scope, id).await? {
            return Err(refused);
        }
        self.plain(scope, "RestoreSecret", json!({"SecretId": id}), true)
            .await
            .map_err(|e| match e.kind {
                // It may have gone through.
                ProviderError::Transient => ProviderError::Unfinished,
                kind => kind,
            })?;
        // From here on the old value is back under this sync's name.
        self.sm_put_value(scope, id, value)
            .await
            .map_err(|_| ProviderError::Unfinished)
    }

    /// Writes each item. With `only_new` an entry in use is left as it is and answers [`ProviderError::Conflict`].
    async fn write(
        &self,
        scope: &Scope,
        items: Vec<Item>,
        only_new: bool,
    ) -> Result<Vec<PutResult>, ProviderError> {
        let mut out = Vec::with_capacity(items.len());
        match self.service {
            Service::SecretsManager => {
                let prefix = Self::prefix(scope)?;
                for item in items {
                    let name = item.key.name.clone();
                    self.sm_put(
                        scope,
                        &format!("{prefix}{name}"),
                        item.value.expose(),
                        only_new,
                    )
                    .await?;
                    drop(item);
                    out.push(PutResult {
                        name,
                        remote_id: None,
                    });
                }
            }
            Service::ParameterStore => {
                let base = Self::path(scope)?;
                for item in items {
                    let name = item.key.name.clone();
                    // Parameter Store keeps text only.
                    let value = item.value_str().ok_or(ProviderError::Invalid)?;
                    let mut body = json!({
                        "Name": format!("{base}/{name}"),
                        "Value": value,
                        "Type": "SecureString",
                        "Overwrite": !only_new,
                    });
                    let bytes = serde_json::to_vec(&body).map_err(|_| ProviderError::Invalid);
                    wipe(&mut body);
                    drop(item);
                    self.call(scope, "PutParameter", Zeroizing::new(bytes?), true)
                        .await
                        .map_err(|e| match e.code.as_str() {
                            "ParameterAlreadyExists" => ProviderError::Conflict,
                            _ => e.kind,
                        })?;
                    out.push(PutResult {
                        name,
                        remote_id: None,
                    });
                }
            }
        }
        Ok(out)
    }
}

#[async_trait]
impl Provider for AwsProvider {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    /// Lists one entry: proves the key, the region and the read permission, and writes nothing.
    async fn check(&self, scope: &Scope) -> Result<(), ProviderError> {
        match self.service {
            Service::SecretsManager => {
                self.plain(scope, "ListSecrets", json!({"MaxResults": 1}), false)
                    .await
                    .map_err(|e| e.kind)?;
            }
            // No path yet (a connection no sync uses). AWS checks who signed before what they may do, so a sign-in
            // that is refused only this listing is a good one: its policy may cover just the paths it syncs to.
            Service::ParameterStore if field(scope, "path").is_none() => {
                match self
                    .plain(scope, "DescribeParameters", json!({"MaxResults": 1}), false)
                    .await
                {
                    Err(e) if e.code != "AccessDeniedException" => return Err(e.kind),
                    _ => {}
                }
            }
            Service::ParameterStore => {
                let path = Self::ssm_path(&Self::path(scope)?);
                let body = json!({
                    "Path": path,
                    "Recursive": false,
                    "WithDecryption": false,
                    "MaxResults": 1,
                });
                let mut v = self
                    .plain(scope, "GetParametersByPath", body, false)
                    .await
                    .map_err(|e| e.kind)?;
                let listed = v.get("Parameters").is_some_and(Value::is_array);
                wipe(&mut v);
                if !listed {
                    return Err(ProviderError::Invalid);
                }
            }
        }
        Ok(())
    }

    async fn list(&self, scope: &Scope) -> Result<Vec<RemoteKey>, ProviderError> {
        match self.service {
            Service::SecretsManager => self.sm_list(scope).await,
            Service::ParameterStore => self.ssm_list(scope).await,
        }
    }

    async fn get(&self, scope: &Scope, keys: &[RemoteKey]) -> Result<Vec<Item>, ProviderError> {
        let mut out = Vec::with_capacity(keys.len());
        match self.service {
            Service::SecretsManager => {
                let prefix = Self::prefix(scope)?;
                for k in keys {
                    let id = format!("{prefix}{}", k.name);
                    match self
                        .plain(scope, "GetSecretValue", json!({"SecretId": id}), false)
                        .await
                    {
                        Ok(mut v) => {
                            let value = secret_value(&mut v);
                            wipe(&mut v);
                            if let Some(value) = value {
                                out.push(Item::new(k.clone(), value));
                            }
                        }
                        Err(e) if e.kind == ProviderError::NotFound => {}
                        // Scheduled for deletion counts as gone; any other refusal is an error.
                        Err(e) if e.code == "InvalidRequestException" => {
                            if !self.sm_pending_deletion(scope, &id).await? {
                                return Err(e.kind);
                            }
                        }
                        Err(e) => return Err(e.kind),
                    }
                }
            }
            Service::ParameterStore => {
                let base = Self::path(scope)?;
                for chunk in keys.chunks(SSM_BATCH) {
                    let names: Vec<String> =
                        chunk.iter().map(|k| format!("{base}/{}", k.name)).collect();
                    let mut v = self
                        .plain(
                            scope,
                            "GetParameters",
                            json!({"Names": names, "WithDecryption": true}),
                            false,
                        )
                        .await
                        .map_err(|e| e.kind)?;
                    if let Some(list) = v.get_mut("Parameters").and_then(Value::as_array_mut) {
                        for p in list.iter_mut() {
                            let Some(i) = p
                                .get("Name")
                                .and_then(Value::as_str)
                                .and_then(|n| names.iter().position(|x| x == n))
                            else {
                                continue;
                            };
                            if let Some(Value::String(s)) = p.get_mut("Value") {
                                out.push(Item::new(
                                    chunk[i].clone(),
                                    SecretBytes::new(s.as_bytes().to_vec()),
                                ));
                            }
                        }
                    }
                    wipe(&mut v);
                }
            }
        }
        Ok(out)
    }

    async fn put(&self, scope: &Scope, items: Vec<Item>) -> Result<Vec<PutResult>, ProviderError> {
        self.write(scope, items, false).await
    }

    async fn put_new(
        &self,
        scope: &Scope,
        items: Vec<Item>,
    ) -> Result<Vec<PutResult>, ProviderError> {
        self.write(scope, items, true).await
    }

    async fn delete(&self, scope: &Scope, keys: &[RemoteKey]) -> Result<(), ProviderError> {
        match self.service {
            Service::SecretsManager => {
                let prefix = Self::prefix(scope)?;
                for k in keys {
                    let id = format!("{prefix}{}", k.name);
                    let body = json!({"SecretId": id, "RecoveryWindowInDays": RECOVERY_DAYS});
                    match self.plain(scope, "DeleteSecret", body, true).await {
                        Ok(_) => {}
                        Err(e) if e.kind == ProviderError::NotFound => {}
                        // Already scheduled for deletion is done; a refusal (replicas, a secret another service
                        // manages) is not, and the secret stays managed.
                        Err(e) if e.code == "InvalidRequestException" => {
                            match self.sm_pending_deletion(scope, &id).await {
                                Ok(true) | Err(ProviderError::NotFound) => {}
                                Ok(false) => return Err(e.kind),
                                Err(other) => return Err(other),
                            }
                        }
                        Err(e) => return Err(e.kind),
                    }
                }
            }
            Service::ParameterStore => {
                let base = Self::path(scope)?;
                for chunk in keys.chunks(SSM_BATCH) {
                    let names: Vec<String> =
                        chunk.iter().map(|k| format!("{base}/{}", k.name)).collect();
                    // Names it does not have come back under `InvalidParameters`, which is not an error.
                    self.plain(scope, "DeleteParameters", json!({"Names": names}), true)
                        .await
                        .map_err(|e| e.kind)?;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn creds() -> Credentials {
        Credentials {
            access_key_id: Zeroizing::new("AKIDEXAMPLE".into()),
            secret_access_key: Zeroizing::new("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into()),
            session_token: None,
        }
    }

    /// The AWS Signature Version 4 test suite's `post-vanilla` (also in ls-proxy's fixtures).
    #[test]
    fn signs_the_aws_test_suite_post_vanilla_request() {
        let mut headers = [
            ("x-amz-date", "20150830T123600Z"),
            ("host", "example.amazonaws.com"),
        ];
        let a = authorization(
            &creds(),
            "us-east-1",
            "service",
            "20150830T123600Z",
            &mut headers,
            b"",
        );
        assert_eq!(
            a,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"
        );
    }

    #[test]
    fn dates_are_utc_basic_format() {
        let t = UNIX_EPOCH + Duration::from_secs(1_440_938_160);
        assert_eq!(amz_date(t), "20150830T123600Z");
        assert_eq!(
            amz_date(UNIX_EPOCH + Duration::from_secs(951_782_400)),
            "20000229T000000Z"
        );
        assert_eq!(amz_date(UNIX_EPOCH), "19700101T000000Z");
    }

    #[test]
    fn error_codes_map_to_kinds() {
        assert_eq!(
            short_code("com.amazonaws.secretsmanager#ResourceNotFoundException"),
            "ResourceNotFoundException"
        );
        assert_eq!(
            short_code("ThrottlingException:http://internal.amazon.com/"),
            "ThrottlingException"
        );
        assert!(matches!(
            kind_of("ThrottlingException", 400, None),
            ProviderError::RateLimited { .. }
        ));
        assert_eq!(
            kind_of("UnrecognizedClientException", 400, None),
            ProviderError::Auth
        );
        assert_eq!(
            kind_of("ParameterNotFound", 400, None),
            ProviderError::NotFound
        );
        assert_eq!(
            kind_of("ValidationException", 400, None),
            ProviderError::Invalid
        );
        assert_eq!(kind_of("", 503, None), ProviderError::Transient);
    }
}
