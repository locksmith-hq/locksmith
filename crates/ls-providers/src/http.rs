//! The declarative HTTP adapter: a [`Provider`] made from a manifest's `[ops]`, with no provider-specific code.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use async_trait::async_trait;
use reqwest::Method;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, RETRY_AFTER};
use serde_json::Value;
use serde_json_path::JsonPath;
use tokio::sync::Mutex;
use zeroize::{Zeroize as _, Zeroizing};

use crate::Provider;
use crate::error::ProviderError;
use crate::manifest::{
    Adapter, AuthMode, BodyFormat, ListOp, Manifest, OptionsOp, Request, WriteOp, host_allowed,
    jsonpath,
};
use crate::model::{AuthContext, Choice, Item, PutResult, RemoteKey, Scope, SecretBytes};
use crate::template::{Ctx, Encoding, Template};

/// Largest answer read from a provider.
const MAX_BODY: usize = 10 * 1024 * 1024;
/// Most pages one listing follows.
const MAX_PAGES: usize = 1000;
/// Pages a picker reads at most.
const MAX_OPTION_PAGES: usize = 5;

/// A provider built from a manifest's HTTP operations, bound to one connection's credential.
pub struct HttpProvider {
    manifest: Arc<Manifest>,
    client: reqwest::Client,
    auth: AuthContext,
    allow_http: bool,
    pace: Mutex<Option<Instant>>,
}

impl HttpProvider {
    /// `client` should come from `ls-http` (and, in the gateway, carry its private-address guard). The manifest
    /// must use the HTTP adapter.
    pub fn new(
        manifest: Arc<Manifest>,
        client: reqwest::Client,
        auth: AuthContext,
    ) -> Result<Self, ProviderError> {
        if manifest.adapter != Adapter::Http || manifest.ops.is_none() {
            return Err(ProviderError::Unsupported);
        }
        if !manifest
            .auth
            .iter()
            .any(|a| a.method.as_str() == auth.method)
        {
            return Err(ProviderError::Auth);
        }
        Ok(Self {
            manifest,
            client,
            auth,
            allow_http: false,
            pace: Mutex::new(None),
        })
    }

    /// Allow plain `http` (local tests against a mock server only).
    pub fn allow_http_for_tests(mut self) -> Self {
        self.allow_http = true;
        self
    }

    fn ops(&self) -> &crate::manifest::Ops {
        self.manifest.ops.as_ref().expect("checked in new")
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

    fn config_hosts(&self, scope: &Scope) -> Vec<(String, String)> {
        scope
            .config
            .iter()
            .filter_map(|(k, v)| {
                url::Url::parse(v)
                    .ok()
                    .and_then(|u| u.host_str().map(|h| (k.clone(), h.to_owned())))
            })
            .collect()
    }

    fn check_url(&self, url: &url::Url, scope: &Scope) -> Result<(), ProviderError> {
        let scheme_ok = url.scheme() == "https" || (self.allow_http && url.scheme() == "http");
        let host = url.host_str().ok_or(ProviderError::EgressDenied)?;
        if !scheme_ok || !url.username().is_empty() || url.password().is_some() {
            return Err(ProviderError::EgressDenied);
        }
        if !host_allowed(&self.manifest.egress, host, &self.config_hosts(scope)) {
            return Err(ProviderError::EgressDenied);
        }
        Ok(())
    }

    fn url(&self, req: &Request, ctx: &Ctx<'_>) -> Result<url::Url, ProviderError> {
        let base = Template::parse(self.manifest.base_url.as_deref().unwrap_or_default())
            .map_err(|_| ProviderError::Invalid)?
            .render(ctx, Encoding::Raw)?;
        let path = Template::parse(&req.path)
            .map_err(|_| ProviderError::Invalid)?
            .render(ctx, Encoding::Segment)?;
        let mut url = url::Url::parse(&format!("{}{}", base.trim_end_matches('/'), path.as_str()))
            .map_err(|_| ProviderError::Invalid)?;
        if !req.query.is_empty() {
            let mut q = url.query_pairs_mut();
            for (k, v) in &req.query {
                let v = Template::parse(v)
                    .map_err(|_| ProviderError::Invalid)?
                    .render(ctx, Encoding::Raw)?;
                q.append_pair(k, &v);
            }
        }
        self.check_url(&url, ctx.scope)?;
        Ok(url)
    }

    fn headers(&self, req: &Request, ctx: &Ctx<'_>) -> Result<HeaderMap, ProviderError> {
        let mut h = HeaderMap::new();
        let method = self
            .manifest
            .auth
            .iter()
            .find(|a| a.method.as_str() == self.auth.method)
            .ok_or(ProviderError::Auth)?;
        for (name, t) in method.headers.iter().chain(req.headers.iter()) {
            let v = Template::parse(t)
                .map_err(|_| ProviderError::Invalid)?
                .render(ctx, Encoding::Raw)?;
            let name = HeaderName::try_from(name.as_str()).map_err(|_| ProviderError::Invalid)?;
            let mut v = HeaderValue::from_str(&v).map_err(|_| ProviderError::Invalid)?;
            v.set_sensitive(true);
            h.insert(name, v);
        }
        Ok(h)
    }

    fn body(&self, req: &Request, ctx: &Ctx<'_>) -> Result<Option<Body>, ProviderError> {
        let Some(b) = &req.body else { return Ok(None) };
        // The rendered body holds the value (and maybe a credential): its strings are wiped when it drops.
        let json = Answer(render_body(b, ctx)?);
        let json = &json.0;
        Ok(Some(match req.body_format {
            BodyFormat::Json => (
                Zeroizing::new(serde_json::to_vec(json).map_err(|_| ProviderError::Invalid)?),
                "application/json",
            ),
            BodyFormat::Form => {
                let Value::Object(map) = &json else {
                    return Err(ProviderError::Invalid);
                };
                let mut ser = url::form_urlencoded::Serializer::new(String::new());
                for (k, v) in map {
                    let text =
                        Zeroizing::new(json_text(v).ok_or(ProviderError::Invalid)?.into_owned());
                    ser.append_pair(k, &text);
                }
                (
                    Zeroizing::new(ser.finish().into_bytes()),
                    "application/x-www-form-urlencoded",
                )
            }
        }))
    }

    /// Send one request; answer the parsed JSON (or `Null` for an empty body).
    async fn send(
        &self,
        req: &Request,
        ctx: &Ctx<'_>,
        url: Option<url::Url>,
    ) -> Result<Value, ProviderError> {
        let url = match url {
            Some(u) => {
                self.check_url(&u, ctx.scope)?;
                u
            }
            None => self.url(req, ctx)?,
        };
        let method =
            Method::from_bytes(req.method.as_bytes()).map_err(|_| ProviderError::Invalid)?;
        let headers = self.headers(req, ctx)?;
        // A manifest may name its own media type (JSON:API's `application/vnd.api+json`); the body's is the default.
        let own_type = headers.contains_key(reqwest::header::CONTENT_TYPE);
        let mut rb = self.client.request(method, url).headers(headers);
        if let Some((mut bytes, ct)) = self.body(req, ctx)? {
            if !own_type {
                rb = rb.header(reqwest::header::CONTENT_TYPE, ct);
            }
            // reqwest owns the body it sends and never wipes it: that one copy is known. Moving the buffer out
            // leaves no second copy here.
            rb = rb.body(std::mem::take(&mut *bytes));
        }
        self.pace().await;
        let mut resp = rb.send().await.map_err(|_| ProviderError::Transient)?;
        let status = resp.status();
        if !status.is_success() {
            let retry = resp
                .headers()
                .get(RETRY_AFTER)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| v.trim().parse::<u64>().ok())
                .map(Duration::from_secs);
            return Err(ProviderError::from_status(status.as_u16(), retry));
        }
        let mut body = Zeroizing::new(Vec::new());
        while let Some(chunk) = resp.chunk().await.map_err(|_| ProviderError::Transient)? {
            if body.len() + chunk.len() > MAX_BODY {
                return Err(ProviderError::Invalid);
            }
            body.extend_from_slice(&chunk);
        }
        if body.iter().all(u8::is_ascii_whitespace) {
            return Ok(Value::Null);
        }
        serde_json::from_slice(&body).map_err(|_| ProviderError::Invalid)
    }

    /// Every entry of the listing, with its value when the listing carries one.
    async fn list_entries(
        &self,
        scope: &Scope,
    ) -> Result<Vec<(RemoteKey, Option<Zeroizing<String>>)>, ProviderError> {
        let op: &ListOp = self.ops().list.as_ref().ok_or(ProviderError::Unsupported)?;
        let items = path(&op.items)?;
        let key = path(&op.key)?;
        let value = op.value.as_deref().map(path).transpose()?;
        let rid = op.remote_id.as_deref().map(path).transpose()?;
        let meta: Vec<(String, JsonPath)> = op
            .metadata
            .iter()
            .map(|(k, p)| Ok((k.clone(), path(p)?)))
            .collect::<Result<_, ProviderError>>()?;
        let next = op.paginate.as_ref().map(|p| path(&p.next)).transpose()?;

        let ctx = Ctx::new(scope, Some(&self.auth));
        let mut out = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let page_url = match (
                &cursor,
                op.paginate.as_ref().and_then(|p| p.param.as_deref()),
            ) {
                (None, _) => None,
                (Some(c), Some(param)) => {
                    let mut u = self.url(&op.request, &ctx)?;
                    u.query_pairs_mut().append_pair(param, c);
                    Some(u)
                }
                (Some(c), None) => Some(url::Url::parse(c).map_err(|_| ProviderError::Invalid)?),
            };
            let answer = Answer(self.send(&op.request, &ctx, page_url).await?);
            for entry in items.query(&answer.0).all() {
                let Some(name) = first_text(&key, entry) else {
                    continue;
                };
                let mut rk = RemoteKey::named(&name);
                rk.remote_id = rid.as_ref().and_then(|p| first_text(p, entry));
                rk.metadata = meta
                    .iter()
                    .filter_map(|(k, p)| first_text(p, entry).map(|v| (k.clone(), v)))
                    .collect();
                let v = value
                    .as_ref()
                    .and_then(|p| first_text(p, entry))
                    .map(Zeroizing::new);
                out.push((rk, v));
            }
            cursor = next
                .as_ref()
                .and_then(|p| first_text(p, &answer.0))
                .filter(|c| !c.is_empty());
            if cursor.is_none() {
                return Ok(out);
            }
        }
        Err(ProviderError::TooManyEntries)
    }

    async fn write(&self, op: &WriteOp, ctx: &Ctx<'_>) -> Result<Option<String>, ProviderError> {
        let answer = Answer(self.send(&op.request, ctx, None).await?);
        // A 2xx that lists refused entries is a refusal: the entry was not written.
        if let Some(p) = &op.failed
            && !path(p)?.query(&answer.0).all().is_empty()
        {
            return Err(ProviderError::Invalid);
        }
        Ok(match &op.remote_id {
            Some(p) => first_text(&path(p)?, &answer.0),
            None => None,
        })
    }
}

impl AuthMode {
    /// The id used in [`AuthContext::method`] and the manifest.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ApiKey => "api-key",
            Self::Basic => "basic",
            Self::Oauth2 => "oauth2",
            Self::Oauth2ClientCredentials => "oauth2-client-credentials",
            Self::GithubApp => "github-app",
            Self::AwsRole => "aws-role",
            Self::GcpServiceAccountKey => "gcp-service-account-key",
            Self::GcpImpersonation => "gcp-impersonation",
            Self::AzureFederated => "azure-federated",
            Self::VaultJwt => "vault-jwt",
        }
    }
}

#[async_trait]
impl Provider for HttpProvider {
    fn manifest(&self) -> &Manifest {
        &self.manifest
    }

    async fn check(&self, scope: &Scope) -> Result<(), ProviderError> {
        let op = self
            .ops()
            .check
            .as_ref()
            .ok_or(ProviderError::Unsupported)?;
        let ctx = Ctx::new(scope, Some(&self.auth));
        // The answer is read only to be dropped: a check proves access, it never keeps what came back.
        drop(Answer(self.send(&op.request, &ctx, None).await?));
        Ok(())
    }

    async fn options(&self, field: &str, scope: &Scope) -> Result<Vec<Choice>, ProviderError> {
        let op: &OptionsOp = self
            .ops()
            .options
            .iter()
            .find(|o| o.field == field)
            .ok_or(ProviderError::Unsupported)?;
        let items = path(&op.items)?;
        let value = path(&op.value)?;
        let label = op.label.as_deref().map(path).transpose()?;
        let next = op.paginate.as_ref().map(|p| path(&p.next)).transpose()?;
        let ctx = Ctx::new(scope, Some(&self.auth));
        let mut out: Vec<Choice> = Vec::new();
        let mut cursor: Option<String> = None;
        // A picker is a convenience: a few pages, and past MAX_CHOICES the person types the id.
        for _ in 0..MAX_OPTION_PAGES {
            let page_url = match (
                &cursor,
                op.paginate.as_ref().and_then(|p| p.param.as_deref()),
            ) {
                (None, _) => None,
                (Some(c), Some(param)) => {
                    let mut u = self.url(&op.request, &ctx)?;
                    u.query_pairs_mut().append_pair(param, c);
                    Some(u)
                }
                (Some(c), None) => Some(url::Url::parse(c).map_err(|_| ProviderError::Invalid)?),
            };
            let answer = Answer(self.send(&op.request, &ctx, page_url).await?);
            for entry in items.query(&answer.0).all() {
                let Some(v) = first_text(&value, entry).filter(|v| !v.is_empty()) else {
                    continue;
                };
                let l = label
                    .as_ref()
                    .and_then(|p| first_text(p, entry))
                    .filter(|l| !l.is_empty())
                    .unwrap_or_else(|| v.clone());
                if out.len() < crate::MAX_CHOICES && !out.iter().any(|c| c.value == v) {
                    out.push(Choice { value: v, label: l });
                }
            }
            cursor = next
                .as_ref()
                .and_then(|p| first_text(p, &answer.0))
                .filter(|c| !c.is_empty());
            if cursor.is_none() || out.len() >= crate::MAX_CHOICES {
                break;
            }
        }
        out.sort_by_key(|a| a.label.to_lowercase());
        Ok(out)
    }

    async fn list(&self, scope: &Scope) -> Result<Vec<RemoteKey>, ProviderError> {
        Ok(self
            .list_entries(scope)
            .await?
            .into_iter()
            .map(|(k, _)| k)
            .collect())
    }

    async fn get(&self, scope: &Scope, keys: &[RemoteKey]) -> Result<Vec<Item>, ProviderError> {
        let c = &self.manifest.capabilities;
        if !(c.import || c.reference) {
            return Err(ProviderError::Unsupported);
        }
        let ops = self.ops();
        if let Some(g) = &ops.get {
            let value = path(&g.value)?;
            let needs_id = g.request.uses_remote_id();
            // A key named without its provider id (a reference, a first import) is looked up in the listing once.
            let ids: BTreeMap<String, Option<String>> =
                if needs_id && keys.iter().any(|k| k.remote_id.is_none()) {
                    self.list(scope)
                        .await?
                        .into_iter()
                        .map(|k| (k.name, k.remote_id))
                        .collect()
                } else {
                    BTreeMap::new()
                };
            let mut out = Vec::new();
            for k in keys {
                let mut k = k.clone();
                if needs_id && k.remote_id.is_none() {
                    match ids.get(&k.name).cloned().flatten() {
                        Some(id) => k.remote_id = Some(id),
                        None => continue,
                    }
                }
                let k = &k;
                let mut ctx = Ctx::new(scope, Some(&self.auth));
                ctx.key = Some(&k.name);
                ctx.remote_id = k.remote_id.as_deref();
                match self.send(&g.request, &ctx, None).await {
                    Ok(answer) => {
                        let answer = Answer(answer);
                        if let Some(v) = first_text(&value, &answer.0) {
                            out.push(Item::new(k.clone(), SecretBytes::new(v.into_bytes())));
                        }
                    }
                    Err(ProviderError::NotFound) => {}
                    Err(e) => return Err(e),
                }
            }
            return Ok(out);
        }
        let wanted: BTreeMap<&str, &RemoteKey> =
            keys.iter().map(|k| (k.name.as_str(), k)).collect();
        Ok(self
            .list_entries(scope)
            .await?
            .into_iter()
            .filter_map(|(rk, v)| {
                let v = v?;
                wanted
                    .contains_key(rk.name.as_str())
                    .then(|| Item::new(rk, SecretBytes::new(v.as_bytes().to_vec())))
            })
            .collect())
    }

    async fn put(&self, scope: &Scope, items: Vec<Item>) -> Result<Vec<PutResult>, ProviderError> {
        if !self.manifest.capabilities.sync_out {
            return Err(ProviderError::Unsupported);
        }
        let ops = self.ops();
        let mut out = Vec::with_capacity(items.len());
        for item in items {
            let value = item.value_str().ok_or(ProviderError::Invalid)?;
            let mut ctx = Ctx::new(scope, Some(&self.auth));
            ctx.key = Some(&item.key.name);
            ctx.remote_id = item.key.remote_id.as_deref();
            ctx.value = Some(value);
            let op = match (&ops.put, &ops.create, &ops.update, &item.key.remote_id) {
                (Some(p), _, _, _) => p,
                (None, _, Some(u), Some(_)) => u,
                (None, Some(c), _, None) => c,
                _ => return Err(ProviderError::Unsupported),
            };
            let rid = self.write(op, &ctx).await?;
            out.push(PutResult {
                name: item.key.name.clone(),
                remote_id: rid.or_else(|| item.key.remote_id.clone()),
            });
        }
        Ok(out)
    }

    async fn delete(&self, scope: &Scope, keys: &[RemoteKey]) -> Result<(), ProviderError> {
        let op = self
            .ops()
            .delete
            .as_ref()
            .ok_or(ProviderError::Unsupported)?;
        for k in keys {
            let mut ctx = Ctx::new(scope, Some(&self.auth));
            ctx.key = Some(&k.name);
            ctx.remote_id = k.remote_id.as_deref();
            match self.write(op, &ctx).await {
                Ok(_) | Err(ProviderError::NotFound) => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }
}

/// A rendered request body and its content type.
type Body = (Zeroizing<Vec<u8>>, &'static str);

/// A provider's parsed answer. Its strings may be values, so they are zeroized when it is dropped.
struct Answer(Value);

impl Drop for Answer {
    fn drop(&mut self) {
        fn wipe(v: &mut Value) {
            match v {
                Value::String(s) => s.zeroize(),
                Value::Array(a) => a.iter_mut().for_each(wipe),
                Value::Object(o) => o.values_mut().for_each(wipe),
                _ => {}
            }
        }
        wipe(&mut self.0);
    }
}

fn path(p: &str) -> Result<JsonPath, ProviderError> {
    jsonpath(p).map_err(|_| ProviderError::Invalid)
}

/// The first match of `p` in `v`, as text (strings as they are, numbers and booleans printed, null and objects none).
fn first_text(p: &JsonPath, v: &Value) -> Option<String> {
    p.query(v)
        .first()
        .and_then(json_text)
        .map(|s| s.to_string())
}

fn json_text(v: &Value) -> Option<std::borrow::Cow<'_, str>> {
    match v {
        Value::String(s) => Some(s.as_str().into()),
        Value::Number(n) => Some(n.to_string().into()),
        Value::Bool(b) => Some(b.to_string().into()),
        _ => None,
    }
}

/// Turn the manifest's TOML body into JSON, rendering placeholders in string leaves.
fn render_body(v: &toml::Value, ctx: &Ctx<'_>) -> Result<Value, ProviderError> {
    Ok(match v {
        toml::Value::String(s) => {
            let t = Template::parse(s).map_err(|_| ProviderError::Invalid)?;
            Value::String(t.render(ctx, Encoding::Raw)?.as_str().to_owned())
        }
        toml::Value::Integer(i) => Value::from(*i),
        toml::Value::Float(f) => Value::from(*f),
        toml::Value::Boolean(b) => Value::Bool(*b),
        toml::Value::Array(a) => Value::Array(
            a.iter()
                .map(|x| render_body(x, ctx))
                .collect::<Result<_, _>>()?,
        ),
        toml::Value::Table(t) => Value::Object(
            t.iter()
                .map(|(k, x)| Ok((k.clone(), render_body(x, ctx)?)))
                .collect::<Result<_, ProviderError>>()?,
        ),
        toml::Value::Datetime(d) => Value::String(d.to_string()),
    })
}
