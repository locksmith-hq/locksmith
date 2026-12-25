//! Provider manifests: one TOML file per provider, checked when loaded. A REST provider is a manifest and nothing
//! else; a provider that needs request signing or an SDK sets `adapter = "native"` and keeps the rest (identity,
//! auth, capabilities, naming, scope), which the console and CLI read the same way.

use std::collections::{BTreeMap, BTreeSet};

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::error::{ManifestError, bad};
use crate::template::{Names, Place, Template, Var};

/// What kind of system a provider is (groups the console's list).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    Cloud,
    Ci,
    Hosting,
    Vault,
    Database,
    Platform,
    Other,
}

/// How values map to the provider's entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Granularity {
    /// One entry per key.
    PerKey,
    /// The whole environment as one JSON object in one entry.
    JsonBlob,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    /// `list` and `get` return plaintext, so keys can be imported.
    #[serde(default)]
    pub import: bool,
    /// `put` works, so an environment can be synced out.
    #[serde(default)]
    pub sync_out: bool,
    /// `delete` works.
    #[serde(default)]
    pub delete: bool,
    /// A single `get` is fast enough to fetch a value at use time.
    #[serde(default)]
    pub reference: bool,
    /// The provider never returns values (CI secret stores): no import, no reference, no "unchanged" detection.
    #[serde(default)]
    pub write_only: bool,
    /// Non-secret metadata names the provider keeps per entry.
    #[serde(default)]
    pub metadata: Vec<String>,
    #[serde(default = "per_key")]
    pub granularity: Vec<Granularity>,
}

fn per_key() -> Vec<Granularity> {
    vec![Granularity::PerKey]
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Case {
    #[default]
    Any,
    Upper,
    Lower,
    /// Names keep their case, but the provider reads names that differ only in case as one.
    Insensitive,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Naming {
    /// A regex every remote name must match.
    pub allowed: Option<String>,
    pub max_len: Option<usize>,
    #[serde(default)]
    pub case: Case,
    /// What stands for `_` in a remote name, on a provider that does not take one. An import turns it back.
    pub underscore: Option<char>,
}

impl Naming {
    /// `name` as names are compared: two that give the same are one entry on the provider.
    pub fn canonical(&self, name: &str) -> String {
        match self.case {
            Case::Insensitive => name.to_lowercase(),
            _ => name.to_owned(),
        }
    }

    /// `s`, part of a local name or its affix, as the provider spells it.
    pub fn spell(&self, s: &str) -> String {
        let s = match self.case {
            Case::Any | Case::Insensitive => s.to_owned(),
            Case::Upper => s.to_uppercase(),
            Case::Lower => s.to_lowercase(),
        };
        match self.underscore {
            Some(c) => s.replace('_', c.encode_utf8(&mut [0; 4])),
            None => s,
        }
    }
}

/// A form field: a connection credential, a connection config value or a scope choice.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Field {
    pub name: String,
    pub label: String,
    /// A credential: sealed when stored, never shown again.
    #[serde(default)]
    pub secret: bool,
    #[serde(default = "yes")]
    pub required: bool,
    pub default: Option<String>,
    pub pattern: Option<String>,
    #[serde(rename = "enum")]
    pub choices: Option<Vec<String>>,
    pub example: Option<String>,
    pub help: Option<String>,
}

fn yes() -> bool {
    true
}

/// The auth modes every provider is built from (see the design doc's "common protocol for connections").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum AuthMode {
    ApiKey,
    Basic,
    Oauth2,
    Oauth2ClientCredentials,
    GithubApp,
    AwsRole,
    GcpServiceAccountKey,
    /// The gateway's own Google identity makes tokens for the customer's service account.
    GcpImpersonation,
    AzureFederated,
    VaultJwt,
}

impl AuthMode {
    /// A sign-in made through the gateway's broker (an OAuth consent or a GitHub App install): what it keeps is sealed
    /// by the gateway and named by a `credential_ref`, never typed in or picked from the project's secrets.
    pub fn is_brokered(self) -> bool {
        matches!(self, Self::Oauth2 | Self::GithubApp)
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthMethod {
    pub method: AuthMode,
    pub label: Option<String>,
    /// What the user types (or the connect flow produces): tokens, usernames, passwords.
    #[serde(default)]
    pub fields: Vec<Field>,
    /// How the credential goes on each request: header name to template (`Bearer {{auth.token}}`).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// OAuth: the provider's endpoints and the scopes Locksmith asks for.
    pub authorization_url: Option<String>,
    pub token_url: Option<String>,
    #[serde(default)]
    pub scopes: Vec<String>,
    pub scope_separator: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopeSpec {
    #[serde(default)]
    pub fields: Vec<Field>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Adapter {
    #[default]
    Http,
    Native,
}

/// A native adapter's check and pickers, for the connect flow.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Native {
    /// The scope fields it offers a picker for (as `[[ops.options]]`).
    #[serde(default)]
    pub options: Vec<String>,
    /// What else it lists by name, for a form that is not a sync's.
    #[serde(default)]
    pub lists: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BodyFormat {
    #[default]
    Json,
    Form,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[serde(default = "get")]
    pub method: String,
    /// Appended to `base_url`.
    pub path: String,
    #[serde(default)]
    pub query: BTreeMap<String, String>,
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// A TOML table or array; string leaves may hold placeholders.
    pub body: Option<toml::Value>,
    #[serde(default)]
    pub body_format: BodyFormat,
}

fn get() -> String {
    "GET".to_owned()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Paginate {
    /// JSONPath to the next cursor (or next URL) in the answer; absent or null ends the listing.
    pub next: String,
    /// The query parameter the cursor goes in. When absent, `next` is a full URL on an allowed host.
    pub param: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListOp {
    pub request: Request,
    /// JSONPath to the entries in the answer.
    pub items: String,
    /// JSONPath, inside one entry, to its name.
    pub key: String,
    /// JSONPath, inside one entry, to its value, when the list returns values.
    pub value: Option<String>,
    pub remote_id: Option<String>,
    #[serde(default)]
    pub metadata: BTreeMap<String, String>,
    pub paginate: Option<Paginate>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GetOp {
    pub request: Request,
    /// JSONPath to the value in the answer.
    pub value: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WriteOp {
    pub request: Request,
    /// JSONPath to the entry's id in the answer, when the provider addresses entries by id.
    pub remote_id: Option<String>,
    /// JSONPath to the errors a provider reports inside a successful answer (one that writes in bulk and answers
    /// 2xx with a list of what it refused). Any match means the write did not happen.
    pub failed: Option<String>,
}

/// A cheap call that proves a connection works before it is saved: any 2xx passes. It should use the
/// connection's settings and sign-in only, so it can run before any sync exists. One that has to name a sync's scope
/// leaves a new connection unchecked until its first sync ([`Manifest::check_scope_fields`]).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckOp {
    pub request: Request,
}

/// Lists the choices for one of a sync's scope fields (a project, a repository), so the console offers a picker in
/// place of a typed id. Like the check, it uses the connection's settings and sign-in only.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OptionsOp {
    /// The scope field it fills.
    pub field: String,
    pub request: Request,
    /// JSONPath to the entries in the answer.
    pub items: String,
    /// JSONPath, inside one entry, to what the scope field stores (an id).
    pub value: String,
    /// JSONPath, inside one entry, to the name shown. Without one the value is shown.
    pub label: Option<String>,
    pub paginate: Option<Paginate>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ops {
    /// Proves the connection works (verified connections, CV1). Every HTTP provider has one.
    pub check: Option<CheckOp>,
    /// Pickers for scope fields, at most one per field.
    #[serde(default)]
    pub options: Vec<OptionsOp>,
    pub list: Option<ListOp>,
    pub get: Option<GetOp>,
    /// Create or update in one call.
    pub put: Option<WriteOp>,
    /// When the provider has separate calls: `create` for new keys, `update` (by `remote_id`) for existing ones.
    pub create: Option<WriteOp>,
    pub update: Option<WriteOp>,
    pub delete: Option<WriteOp>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Requests per second the runtime keeps under.
    pub rps: Option<f64>,
}

/// One provider.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub id: String,
    pub name: String,
    pub category: Category,
    pub docs: Option<String>,
    /// Hosts the adapter may call: exact (`api.example.com`), a subdomain wildcard (`*.example.com`) or
    /// `config:<field>` for the host of a connection config URL (a self-hosted instance).
    pub egress: Vec<String>,
    pub capabilities: Capabilities,
    #[serde(default)]
    pub naming: Naming,
    pub auth: Vec<AuthMethod>,
    /// Non-secret connection settings (an instance URL, a region, an account id).
    #[serde(default)]
    pub config: Vec<Field>,
    #[serde(default)]
    pub scope: ScopeSpec,
    #[serde(default)]
    pub adapter: Adapter,
    /// What a native adapter can do beyond the four operations (HTTP providers say it in `[ops]`).
    #[serde(default)]
    pub native: Native,
    pub base_url: Option<String>,
    pub ops: Option<Ops>,
    #[serde(default)]
    pub limits: Limits,
}

const ID: &str = r"^[a-z0-9][a-z0-9-]{1,47}$";
const FIELD: &str = r"^[a-z][a-z0-9_]{0,47}$";

impl Manifest {
    /// Parse and check a manifest.
    pub fn parse(src: &str) -> Result<Self, ManifestError> {
        let m: Manifest = toml::from_str(src).map_err(|e| bad(e.message().to_string()))?;
        m.validate()?;
        Ok(m)
    }

    fn names(&self) -> Names {
        Names {
            scope: self.scope.fields.iter().map(|f| f.name.clone()).collect(),
            config: self.config.iter().map(|f| f.name.clone()).collect(),
            auth: self
                .auth
                .iter()
                .flat_map(|a| a.fields.iter().map(|f| f.name.clone()))
                .collect(),
        }
    }

    pub fn validate(&self) -> Result<(), ManifestError> {
        let id = Regex::new(ID).expect("static regex");
        let field = Regex::new(FIELD).expect("static regex");
        if !id.is_match(&self.id) {
            return Err(bad("id must be lowercase letters, digits and dashes"));
        }
        if self.name.trim().is_empty() {
            return Err(bad("name is empty"));
        }
        if self.auth.is_empty() {
            return Err(bad("at least one [[auth]] method is required"));
        }
        let mut seen = BTreeSet::new();
        for f in self
            .config
            .iter()
            .chain(self.scope.fields.iter())
            .chain(self.auth.iter().flat_map(|a| a.fields.iter()))
        {
            if !field.is_match(&f.name) {
                return Err(bad(format!("field name {:?} is not snake_case", f.name)));
            }
            if let Some(p) = &f.pattern {
                Regex::new(p)
                    .map_err(|_| bad(format!("field {}: pattern does not compile", f.name)))?;
            }
        }
        for f in &self.config {
            if f.secret {
                return Err(bad(format!(
                    "config field {} is secret: put credentials in [[auth]] fields",
                    f.name
                )));
            }
            if !seen.insert(("config", f.name.clone())) {
                return Err(bad(format!("config field {} appears twice", f.name)));
            }
        }
        for f in &self.scope.fields {
            if f.secret {
                return Err(bad(format!("scope field {} is secret", f.name)));
            }
        }
        if let Some(a) = &self.naming.allowed {
            Regex::new(a).map_err(|_| bad("naming.allowed does not compile"))?;
        }
        self.validate_egress()?;
        self.validate_capabilities()?;
        let names = self.names();
        for a in &self.auth {
            for (h, t) in &a.headers {
                Template::parse(t)?.check(
                    Place::Header,
                    &names,
                    false,
                    &format!("auth header {h}"),
                )?;
            }
            if matches!(
                a.method,
                AuthMode::Oauth2 | AuthMode::Oauth2ClientCredentials
            ) && a.token_url.is_none()
            {
                return Err(bad("oauth2 auth needs token_url"));
            }
            if a.method == AuthMode::Oauth2ClientCredentials {
                let url = Template::parse(a.token_url.as_deref().unwrap_or_default())?;
                // The tenant may be in the path; a secret never is.
                let public = |v: &Var| match v {
                    Var::Auth(n) => a.fields.iter().any(|f| f.name == *n && !f.secret),
                    _ => false,
                };
                if !url.vars().all(public) {
                    return Err(bad("token_url may name only fields that are not secret"));
                }
                for (name, secret) in [("client_id", false), ("client_secret", true)] {
                    if !a
                        .fields
                        .iter()
                        .any(|f| f.name == name && f.secret == secret)
                    {
                        return Err(bad(format!("client credentials need the field {name}")));
                    }
                }
            }
            if a.method == AuthMode::Oauth2 && a.authorization_url.is_none() {
                return Err(bad("oauth2 auth needs authorization_url"));
            }
        }
        match self.adapter {
            Adapter::Native => {
                if self.ops.is_some() {
                    return Err(bad("a native adapter has no [ops]"));
                }
                for f in &self.native.options {
                    if !names.scope.contains(f) {
                        return Err(bad(format!("native: no scope field {f}")));
                    }
                }
            }
            Adapter::Http => {
                if !self.native.options.is_empty() || !self.native.lists.is_empty() {
                    return Err(bad("[native] is for native adapters"));
                }
                self.validate_ops(&names)?
            }
        }
        Ok(())
    }

    fn validate_egress(&self) -> Result<(), ManifestError> {
        if self.egress.is_empty() {
            return Err(bad("egress lists no host"));
        }
        let host =
            Regex::new(r"^(\*\.)?[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
                .expect("static");
        for e in &self.egress {
            if let Some(f) = e.strip_prefix("config:") {
                if !self.config.iter().any(|c| c.name == f) {
                    return Err(bad(format!("egress {e}: no config field {f}")));
                }
            } else if !host.is_match(e) {
                return Err(bad(format!("egress {e:?} is not a host name")));
            }
        }
        Ok(())
    }

    fn validate_capabilities(&self) -> Result<(), ManifestError> {
        let c = &self.capabilities;
        if c.write_only && (c.import || c.reference) {
            return Err(bad(
                "a write_only provider cannot import or serve references",
            ));
        }
        if !(c.import || c.sync_out || c.reference) {
            return Err(bad("capabilities enable nothing"));
        }
        if c.granularity.is_empty() {
            return Err(bad("granularity is empty"));
        }
        Ok(())
    }

    fn validate_ops(&self, names: &Names) -> Result<(), ManifestError> {
        let base = self
            .base_url
            .as_deref()
            .ok_or_else(|| bad("an http adapter needs base_url"))?;
        let t = Template::parse(base)?;
        t.check(Place::BaseUrl, names, false, "base_url")?;
        if t.vars().next().is_none() {
            let u = url::Url::parse(base).map_err(|_| bad("base_url is not a URL"))?;
            if u.scheme() != "https" {
                return Err(bad("base_url must be https"));
            }
            let h = u.host_str().unwrap_or_default();
            if !host_allowed(&self.egress, h, &[]) {
                return Err(bad("base_url's host is not in egress"));
            }
        }
        let ops = self
            .ops
            .as_ref()
            .ok_or_else(|| bad("an http adapter needs [ops]"))?;
        let check = ops.check.as_ref().ok_or_else(|| {
            bad("an http adapter needs ops.check, so a connection is tested before it is saved")
        })?;
        // The check may name a sync's scope (a repository-scoped token can only be tried on its repository); a new
        // connection then waits for its first sync to be checked. It never names a key or a value.
        check_request(&check.request, names, false, "ops.check")?;
        let mut picked = BTreeSet::new();
        for o in &ops.options {
            let what = format!("ops.options ({})", o.field);
            if !self.scope.fields.iter().any(|f| f.name == o.field) {
                return Err(bad(format!("{what}: not a scope field")));
            }
            if !picked.insert(o.field.as_str()) {
                return Err(bad(format!("{what}: one picker per field")));
            }
            check_request(&o.request, names, false, &what)?;
            // It runs before the sync's target is known, so it cannot name one.
            if !scope_vars(&o.request).is_empty() {
                return Err(bad(format!("{what}: a picker cannot use a sync's scope")));
            }
            for p in [Some(&o.items), Some(&o.value), o.label.as_ref()]
                .into_iter()
                .flatten()
            {
                jsonpath(p)?;
            }
            if let Some(pg) = &o.paginate {
                jsonpath(&pg.next)?;
            }
        }
        let c = &self.capabilities;
        let reads_values =
            ops.get.is_some() || ops.list.as_ref().is_some_and(|l| l.value.is_some());
        if (c.import || c.sync_out || c.delete) && ops.list.is_none() {
            return Err(bad("import, sync_out and delete need ops.list"));
        }
        if (c.import || c.reference) && !reads_values {
            return Err(bad(
                "import and reference need ops.get or a value in ops.list",
            ));
        }
        if c.write_only && reads_values {
            return Err(bad("a write_only provider must not read values"));
        }
        if c.sync_out && ops.put.is_none() && !(ops.create.is_some() && ops.update.is_some()) {
            return Err(bad("sync_out needs ops.put, or ops.create and ops.update"));
        }
        if ops.put.is_some() && (ops.create.is_some() || ops.update.is_some()) {
            return Err(bad("use ops.put or ops.create + ops.update, not both"));
        }
        if c.delete != ops.delete.is_some() {
            return Err(bad("capabilities.delete and ops.delete must agree"));
        }
        if let Some(l) = &ops.list {
            check_request(&l.request, names, false, "ops.list")?;
            for p in [
                Some(&l.items),
                Some(&l.key),
                l.value.as_ref(),
                l.remote_id.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                jsonpath(p)?;
            }
            for p in l.metadata.values() {
                jsonpath(p)?;
            }
            if let Some(pg) = &l.paginate {
                jsonpath(&pg.next)?;
            }
        }
        let by_id = ops.get.as_ref().is_some_and(|g| g.request.uses_remote_id())
            || [&ops.put, &ops.create, &ops.update, &ops.delete]
                .into_iter()
                .flatten()
                .any(|w| w.request.uses_remote_id());
        if by_id && ops.list.as_ref().is_none_or(|l| l.remote_id.is_none()) {
            return Err(bad(
                "a request that names {{remote_id}} needs ops.list.remote_id to find it",
            ));
        }
        if let Some(g) = &ops.get {
            check_request(&g.request, names, true, "ops.get")?;
            if g.request.body.as_ref().is_some_and(body_has_value) {
                return Err(bad("ops.get: a read request cannot carry a value"));
            }
            jsonpath(&g.value)?;
        }
        for (name, w) in [
            ("ops.put", &ops.put),
            ("ops.create", &ops.create),
            ("ops.update", &ops.update),
            ("ops.delete", &ops.delete),
        ] {
            if let Some(w) = w {
                check_request(&w.request, names, true, name)?;
                for p in [&w.remote_id, &w.failed].into_iter().flatten() {
                    jsonpath(p)?;
                }
                if name == "ops.delete" && w.request.body.as_ref().is_some_and(body_has_value) {
                    return Err(bad("ops.delete cannot carry a value"));
                }
            }
        }
        Ok(())
    }
}

impl Manifest {
    /// The scope fields the connection check has to name, taken from the connection's first sync. Connecting never asks
    /// for them, and until a sync names them the sign-in is not checked. Empty for nearly every provider: only a
    /// sign-in made for one target (Bitbucket's repository token) needs any.
    pub fn check_scope_fields(&self) -> BTreeSet<String> {
        self.ops
            .as_ref()
            .and_then(|o| o.check.as_ref())
            .map(|c| scope_vars(&c.request))
            .unwrap_or_default()
    }

    /// Whether the provider lists `what`: the choices of a scope field, or one of its other lists.
    pub fn lists(&self, what: &str) -> bool {
        self.option_fields().iter().any(|f| f == what)
            || self.native.lists.iter().any(|l| l == what)
    }

    /// The scope fields the console can offer a picker for.
    pub fn option_fields(&self) -> Vec<String> {
        if self.adapter == Adapter::Native {
            return self.native.options.clone();
        }
        self.ops
            .as_ref()
            .map(|o| o.options.iter().map(|x| x.field.clone()).collect())
            .unwrap_or_default()
    }
}

/// The scope fields a request names.
fn scope_vars(r: &Request) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    {
        let mut add = |t: &str| {
            if let Ok(t) = Template::parse(t) {
                for v in t.vars() {
                    if let crate::template::Var::Scope(n) = v {
                        out.insert(n.clone());
                    }
                }
            }
        };
        add(&r.path);
        r.query.values().for_each(|v| add(v));
        r.headers.values().for_each(|v| add(v));
        if let Some(b) = &r.body {
            let _ = walk_strings(b, &mut |t| {
                add(t);
                Ok(())
            });
        }
    }
    out
}

impl Request {
    /// Whether the path, the query, a header or the body names `{{remote_id}}`.
    pub fn uses_remote_id(&self) -> bool {
        let has = |t: &str| {
            Template::parse(t).is_ok_and(|t| t.vars().any(|v| *v == crate::template::Var::RemoteId))
        };
        let mut in_body = false;
        if let Some(b) = &self.body {
            let _ = walk_strings(b, &mut |t| {
                in_body |= has(t);
                Ok(())
            });
        }
        has(&self.path)
            || self.query.values().any(|v| has(v))
            || self.headers.values().any(|v| has(v))
            || in_body
    }
}

fn check_request(
    r: &Request,
    names: &Names,
    per_key: bool,
    what: &str,
) -> Result<(), ManifestError> {
    let m = r.method.as_str();
    if !matches!(m, "GET" | "POST" | "PUT" | "PATCH" | "DELETE") {
        return Err(bad(format!("{what}: method {m:?} is not allowed")));
    }
    if !r.path.starts_with('/') {
        return Err(bad(format!("{what}: path must start with /")));
    }
    Template::parse(&r.path)?.check(Place::Url, names, per_key, what)?;
    for v in r.query.values() {
        Template::parse(v)?.check(Place::Url, names, per_key, what)?;
    }
    for v in r.headers.values() {
        Template::parse(v)?.check(Place::Header, names, per_key, what)?;
    }
    if let Some(b) = &r.body {
        walk_strings(b, &mut |s| {
            Template::parse(s)?.check(Place::Body, names, per_key, what)
        })?;
    }
    Ok(())
}

fn body_has_value(b: &toml::Value) -> bool {
    let mut found = false;
    let _ = walk_strings(b, &mut |s| {
        if s.contains("{{value}}") || s.contains("{{ value }}") {
            found = true;
        }
        Ok(())
    });
    found
}

pub(crate) fn walk_strings(
    v: &toml::Value,
    f: &mut dyn FnMut(&str) -> Result<(), ManifestError>,
) -> Result<(), ManifestError> {
    match v {
        toml::Value::String(s) => f(s),
        toml::Value::Array(a) => a.iter().try_for_each(|x| walk_strings(x, f)),
        toml::Value::Table(t) => t.values().try_for_each(|x| walk_strings(x, f)),
        _ => Ok(()),
    }
}

pub(crate) fn jsonpath(p: &str) -> Result<serde_json_path::JsonPath, ManifestError> {
    serde_json_path::JsonPath::parse(p).map_err(|_| bad(format!("JSONPath {p:?} does not parse")))
}

/// Whether `host` is allowed by the egress list. `config_hosts` are the hosts of the connection's `config:` URLs.
pub fn host_allowed(egress: &[String], host: &str, config_hosts: &[(String, String)]) -> bool {
    let host = host.to_ascii_lowercase();
    egress.iter().any(|e| {
        if let Some(f) = e.strip_prefix("config:") {
            config_hosts
                .iter()
                .any(|(name, h)| name == f && h.eq_ignore_ascii_case(&host))
        } else if let Some(suffix) = e.strip_prefix("*.") {
            host.len() > suffix.len() + 1 && host.ends_with(&format!(".{suffix}"))
        } else {
            *e == host
        }
    })
}
