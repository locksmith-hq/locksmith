//! The web console, served by the API process for a self-hosted install (`locksmith serve api`).
//!
//! The console is a built Vite bundle (`apps/web`, built with `VITE_RUNTIME_CONFIG=1`). Its files are read once at
//! start from [`ENV_CONSOLE_DIR`] and kept in memory; only those exact paths are ever answered, so no request path
//! reaches the file system. `/` and `/connect` (the agent sign-in page) answer `index.html`. Every other request goes
//! on to the API untouched, so the API's own routes (`/v1`, `/healthz`, `/readyz`, `/.well-known`) and its JSON 404
//! are unchanged.
//!
//! `/config.json` holds the install's public settings, which a cloud build bakes in at build time instead: the API
//! base (this origin), the sign-in issuer and client, and the seal verifying key of the core in this process. The
//! verifying key is public. A console that reads it from here trusts it as much as the JavaScript it runs, which
//! comes from the same origin; a cloud build keeps its build-time pin.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;

/// Where the built console is. Unset: the image's default, [`DEFAULT_CONSOLE_DIR`], if it exists; otherwise no
/// console is served.
pub const ENV_CONSOLE_DIR: &str = "LOCKSMITH_CONSOLE_DIR";
/// Where the image puts the console.
pub const DEFAULT_CONSOLE_DIR: &str = "/usr/share/locksmith/console";
/// The sign-in issuer as the browser reaches it. Unset: the API's `LOCKSMITH_OIDC_ISSUER`.
pub const ENV_CONSOLE_OIDC_ISSUER: &str = "LOCKSMITH_CONSOLE_OIDC_ISSUER";
/// The console's OAuth client id at that issuer.
pub const ENV_CONSOLE_OIDC_CLIENT_ID: &str = "LOCKSMITH_CONSOLE_OIDC_CLIENT_ID";
/// Optional: the `resource` the console asks the issuer for (the API's audience).
pub const ENV_CONSOLE_OIDC_RESOURCE: &str = "LOCKSMITH_CONSOLE_OIDC_RESOURCE";
/// Optional: `1` or `0` to show or hide the issuer's sign-up link.
pub const ENV_CONSOLE_OIDC_SIGNUP: &str = "LOCKSMITH_CONSOLE_OIDC_SIGNUP";
/// `1` lets the Bindings page fetch the icons of the domains it has no mark for from Google's favicon service, which
/// tells Google those domains. Off unless set.
pub const ENV_CONSOLE_FAVICONS: &str = "LOCKSMITH_CONSOLE_FAVICONS";
/// The API's issuer, the fallback for [`ENV_CONSOLE_OIDC_ISSUER`].
const ENV_API_OIDC_ISSUER: &str = "LOCKSMITH_OIDC_ISSUER";
/// The ways to sign in the console offers, comma-separated from `github`, `google` and `email`. Unset: only email on
/// a one-workspace install, whose bundled sign-in has no GitHub or Google set up; all three otherwise.
pub const ENV_CONSOLE_OIDC_PROVIDERS: &str = "LOCKSMITH_CONSOLE_OIDC_PROVIDERS";
/// The gateway's address as agents reach it, shown in the console's `smith login --agent` command.
const ENV_GATEWAY_URL: &str = "LOCKSMITH_GATEWAY_URL";

/// Largest console file kept in memory; a bigger one means the directory is not a console build.
const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;
/// Most files kept, for the same reason.
const MAX_FILES: usize = 2_000;

/// The console's public settings (`/config.json`). Public values only.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicSettings {
    /// Always `/`: the API is on this origin.
    pub api_url: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oidc_issuer: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oidc_client_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oidc_resource: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oidc_signup: Option<String>,
    /// The core's hybrid seal verifying key, standard base64. `None` when this process makes no seal keys.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seal_verifying_key: Option<String>,
    /// `"1"` on a self-hosted install with one workspace (`LOCKSMITH_INSTALL=single`): the console shows only the
    /// workspace and opens setup links.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub single_workspace: Option<String>,
    /// The ways to sign in, comma-separated (`email`, `github`, `google`). `None`: the console's own default.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oidc_providers: Option<String>,
    /// The gateway's public address ([`ENV_GATEWAY_URL`]), for the agent sign-in command.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway_url: Option<String>,
    /// The Hub MCP's public address (`LOCKSMITH_MCP_RESOURCE_URL`), shown on the console's Connect AI tools pages.
    /// `None`: the Hub MCP is not set up on this install.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hub_mcp_url: Option<String>,
    /// `"1"` when [`ENV_CONSOLE_FAVICONS`] turns the fetched domain icons on. Otherwise no binding host goes to Google,
    /// and the CSP does not allow its hosts.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub favicons: Option<String>,
}

impl PublicSettings {
    /// Read from `lookup`; `seal_verifying_keys` are the core's raw verifying keys, when there are any.
    pub fn from_lookup(
        lookup: impl Fn(&str) -> Option<String>,
        seal_verifying_keys: &[Vec<u8>],
    ) -> Self {
        let get = |k: &str| {
            lookup(k)
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        let single_workspace = get(ls_control_plane::install::ENV_INSTALL)
            .filter(|v| v.eq_ignore_ascii_case("single"))
            .map(|_| "1".to_owned());
        let oidc_providers = match get(ENV_CONSOLE_OIDC_PROVIDERS) {
            Some(v) => {
                let known: Vec<&str> = v
                    .split(',')
                    .map(str::trim)
                    .filter(|p| matches!(*p, "email" | "github" | "google"))
                    .collect();
                (!known.is_empty()).then(|| known.join(","))
            }
            None => single_workspace.as_ref().map(|_| "email".to_owned()),
        };
        Self {
            api_url: "/".to_owned(),
            oidc_issuer: get(ENV_CONSOLE_OIDC_ISSUER).or_else(|| get(ENV_API_OIDC_ISSUER)),
            oidc_client_id: get(ENV_CONSOLE_OIDC_CLIENT_ID),
            oidc_resource: get(ENV_CONSOLE_OIDC_RESOURCE),
            oidc_signup: get(ENV_CONSOLE_OIDC_SIGNUP).filter(|v| v == "0" || v == "1"),
            seal_verifying_key: (!seal_verifying_keys.is_empty()).then(|| {
                let keys: Vec<_> = seal_verifying_keys.iter().map(|k| B64.encode(k)).collect();
                keys.join(",")
            }),
            single_workspace,
            oidc_providers,
            gateway_url: get(ENV_GATEWAY_URL),
            hub_mcp_url: get(ls_control_plane::config::ENV_MCP_RESOURCE_URL),
            favicons: get(ENV_CONSOLE_FAVICONS).filter(|v| v == "1"),
        }
    }
}

/// One console file, in memory.
struct File {
    body: bytes::Bytes,
    /// The same, gzipped by the console's build (`<name>.gz` beside the file), for a browser that takes it.
    gzip: Option<bytes::Bytes>,
    content_type: &'static str,
    /// Vite's hashed assets never change under one name; everything else is checked on every load.
    immutable: bool,
}

/// The console's files and settings. Cheap to clone.
#[derive(Clone)]
pub struct Console {
    files: Arc<HashMap<String, File>>,
    config: bytes::Bytes,
    /// The Content-Security-Policy every console answer carries.
    csp: HeaderValue,
    /// `Strict-Transport-Security` on every console answer, when the console's address is https.
    hsts: Option<HeaderValue>,
}

/// Why the console directory could not be loaded. Names only.
#[derive(Debug, PartialEq, Eq)]
pub enum LoadError {
    /// No `index.html` in the directory.
    NoIndex,
    /// A file could not be read, or the directory is too large to be a console build.
    Unreadable,
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NoIndex => write!(
                f,
                "the console directory ({ENV_CONSOLE_DIR}) has no index.html"
            ),
            Self::Unreadable => write!(
                f,
                "the console directory ({ENV_CONSOLE_DIR}) could not be read"
            ),
        }
    }
}

/// The console directory to serve: [`ENV_CONSOLE_DIR`] when set, otherwise the image's default when it exists.
pub fn console_dir(lookup: impl Fn(&str) -> Option<String>) -> Option<PathBuf> {
    match lookup(ENV_CONSOLE_DIR).filter(|v| !v.trim().is_empty()) {
        Some(dir) => Some(PathBuf::from(dir)),
        None => Some(PathBuf::from(DEFAULT_CONSOLE_DIR)).filter(|p| p.join("index.html").is_file()),
    }
}

impl Console {
    /// Read every file under `dir` into memory.
    pub fn load(dir: &Path, settings: &PublicSettings) -> Result<Self, LoadError> {
        let mut files = HashMap::new();
        walk(dir, dir, &mut files)?;
        pair_gzip(&mut files);
        if !files.contains_key("/index.html") {
            return Err(LoadError::NoIndex);
        }
        let config = serde_json::to_vec(settings).map_err(|_| LoadError::Unreadable)?;
        let csp = content_security_policy(&files["/index.html"].body, settings);
        let csp = HeaderValue::from_str(&csp).map_err(|_| LoadError::Unreadable)?;
        Ok(Self {
            files: Arc::new(files),
            config: config.into(),
            csp,
            hsts: None,
        })
    }

    /// Send `Strict-Transport-Security` with every console answer
    /// ([`ls_control_plane::config::hsts_from`]).
    pub fn with_hsts(mut self, hsts: Option<HeaderValue>) -> Self {
        self.hsts = hsts;
        self
    }

    fn file_for(&self, path: &str) -> Option<&File> {
        let key = match path {
            "/" | "/connect" => "/index.html",
            p => p,
        };
        self.files.get(key)
    }
}

fn walk(root: &Path, dir: &Path, files: &mut HashMap<String, File>) -> Result<(), LoadError> {
    let entries = std::fs::read_dir(dir).map_err(|_| LoadError::Unreadable)?;
    for entry in entries {
        let entry = entry.map_err(|_| LoadError::Unreadable)?;
        let kind = entry.file_type().map_err(|_| LoadError::Unreadable)?;
        let path = entry.path();
        if kind.is_dir() {
            walk(root, &path, files)?;
        } else if kind.is_file() {
            let meta = entry.metadata().map_err(|_| LoadError::Unreadable)?;
            if meta.len() > MAX_FILE_BYTES || files.len() >= MAX_FILES {
                return Err(LoadError::Unreadable);
            }
            let rel = path.strip_prefix(root).map_err(|_| LoadError::Unreadable)?;
            let Some(rel) = rel.to_str() else { continue };
            let key = format!("/{}", rel.replace('\\', "/"));
            let body = std::fs::read(&path).map_err(|_| LoadError::Unreadable)?;
            files.insert(
                key.clone(),
                File {
                    body: body.into(),
                    gzip: None,
                    content_type: content_type(&key),
                    immutable: key.starts_with("/assets/"),
                },
            );
        }
        // Links and anything else are skipped: only plain files of the build are served.
    }
    Ok(())
}

/// Move each `<name>.gz` onto its file, so it is an encoding of that file and not a path of its own.
fn pair_gzip(files: &mut HashMap<String, File>) {
    let packed: Vec<String> = files
        .keys()
        .filter(|k| {
            k.strip_suffix(".gz")
                .is_some_and(|plain| files.contains_key(plain))
        })
        .cloned()
        .collect();
    for key in packed {
        let body = files.remove(&key).map(|f| f.body);
        if let Some(f) = files.get_mut(key.trim_end_matches(".gz")) {
            f.gzip = body;
        }
    }
}

/// Whether the browser takes a gzipped answer (`Accept-Encoding`, with `;q=0` meaning no).
fn takes_gzip(headers: &axum::http::HeaderMap) -> bool {
    headers
        .get_all(header::ACCEPT_ENCODING)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .any(|v| {
            let mut parts = v.split(';').map(str::trim);
            parts.next().is_some_and(|n| n.eq_ignore_ascii_case("gzip"))
                && !parts.any(|q| {
                    q.strip_prefix("q=")
                        .and_then(|q| q.parse::<f32>().ok())
                        .is_some_and(|q| q <= 0.0)
                })
        })
}

fn content_type(path: &str) -> &'static str {
    let ext = path.rsplit_once('.').map_or("", |(_, e)| e);
    match ext {
        "html" => "text/html; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" | "map" => "application/json",
        "webmanifest" => "application/manifest+json",
        "wasm" => "application/wasm",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "txt" => "text/plain; charset=utf-8",
        _ => "application/octet-stream",
    }
}

/// Google's favicon service and the hosts it redirects to, for the Bindings page's domain icons.
const FAVICONS: &str = "https://www.google.com https://t0.gstatic.com https://t1.gstatic.com \
                        https://t2.gstatic.com https://t3.gstatic.com";

/// The console's Content-Security-Policy. Scripts come only from this origin, plus the inline scripts of
/// `index.html` by their hash (the theme script that runs before the bundle) and WebAssembly (the browser seal).
/// The page talks only to this origin, the sign-in issuer and the gateway (opened share links). Styles allow inline
/// because components set `style` attributes; pictures are `data:` URLs, plus, only when
/// [`ENV_CONSOLE_FAVICONS`] turns them on, the favicons of the domains on the Bindings page from Google's favicon
/// service (`www.google.com`, which redirects to `t0`-`t3.gstatic.com`).
fn content_security_policy(index: &[u8], settings: &PublicSettings) -> String {
    use sha2::Digest as _;
    let mut script = vec!["'self'".to_owned(), "'wasm-unsafe-eval'".to_owned()];
    for body in inline_scripts(&String::from_utf8_lossy(index)) {
        script.push(format!(
            "'sha256-{}'",
            B64.encode(sha2::Sha256::digest(body.as_bytes()))
        ));
    }
    let mut connect = vec!["'self'".to_owned()];
    let mut form = vec!["'self'".to_owned()];
    if let Some(issuer) = settings.oidc_issuer.as_deref().and_then(origin) {
        connect.push(issuer.clone());
        form.push(issuer);
    }
    if let Some(gateway) = settings.gateway_url.as_deref().and_then(origin) {
        connect.push(gateway);
    }
    format!(
        "default-src 'self'; script-src {}; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:{}; \
         font-src 'self' data:; connect-src {}; worker-src 'self' blob:; object-src 'none'; base-uri 'self'; \
         form-action {}; frame-ancestors 'none'",
        script.join(" "),
        if settings.favicons.is_some() {
            format!(" {FAVICONS}")
        } else {
            String::new()
        },
        connect.join(" "),
        form.join(" ")
    )
}

/// The bodies of `<script>` elements without `src`, exactly as written.
fn inline_scripts(html: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = html;
    while let Some(start) = rest.find("<script") {
        let after = &rest[start..];
        let Some(open_end) = after.find('>') else {
            break;
        };
        let tag = &after[..open_end];
        let body_start = open_end + 1;
        let Some(close) = after[body_start..].find("</script>") else {
            break;
        };
        if !tag.contains(" src=") {
            out.push(&after[body_start..body_start + close]);
        }
        rest = &after[body_start + close..];
    }
    out
}

/// `scheme://host[:port]` of an http(s) URL, or `None` when it is not one. Only characters a URL host may hold
/// pass, so a setting can never add a directive.
fn origin(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if scheme != "https" && scheme != "http" {
        return None;
    }
    let host = rest.split(['/', '?', '#']).next()?;
    let ok = !host.is_empty()
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'));
    ok.then(|| format!("{scheme}://{host}"))
}

/// Middleware in front of the API's router: answers the console's files and `/config.json` for `GET` and `HEAD`,
/// and passes everything else on.
pub async fn serve(State(console): State<Console>, req: Request, next: Next) -> Response {
    if req.method() != Method::GET && req.method() != Method::HEAD {
        return next.run(req).await;
    }
    let path = req.uri().path();
    let mut res = if path == "/config.json" {
        respond(console.config.clone(), "application/json", false)
    } else {
        match console.file_for(path) {
            Some(f) => {
                let packed = f.gzip.clone().filter(|_| takes_gzip(req.headers()));
                let gzipped = packed.is_some();
                let mut res = respond(
                    packed.unwrap_or_else(|| f.body.clone()),
                    f.content_type,
                    f.immutable,
                );
                if f.gzip.is_some() {
                    res.headers_mut()
                        .insert(header::VARY, HeaderValue::from_static("accept-encoding"));
                }
                if gzipped {
                    res.headers_mut()
                        .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
                }
                res.headers_mut()
                    .insert(header::CONTENT_SECURITY_POLICY, console.csp.clone());
                res
            }
            None => return next.run(req).await,
        }
    };
    if let Some(v) = &console.hsts {
        res.headers_mut()
            .insert(header::STRICT_TRANSPORT_SECURITY, v.clone());
    }
    res
}

fn respond(body: bytes::Bytes, content_type: &'static str, immutable: bool) -> Response {
    let mut res = (StatusCode::OK, Body::from(body)).into_response();
    let h = res.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(if immutable {
            "public, max-age=31536000, immutable"
        } else {
            "no-cache"
        }),
    );
    h.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    h.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    h.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::Router;
    use axum::routing::get;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    fn lookup<'a>(pairs: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
        move |k| {
            pairs
                .iter()
                .find(|(n, _)| *n == k)
                .map(|(_, v)| (*v).to_owned())
        }
    }

    fn build_dir() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("index.html"), "<html>console</html>").unwrap();
        std::fs::create_dir(dir.path().join("assets")).unwrap();
        std::fs::write(dir.path().join("assets/app-1234.js"), "console.log(1)").unwrap();
        dir
    }

    fn app(console: Console) -> Router {
        Router::new()
            .route("/v1/orgs", get(|| async { "api" }))
            .fallback(|| async { (StatusCode::NOT_FOUND, "api 404") })
            .layer(axum::middleware::from_fn_with_state(console, serve))
    }

    async fn call(
        app: &Router,
        method: Method,
        path: &str,
    ) -> (StatusCode, String, Option<String>) {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .body(Body::empty())
            .unwrap();
        let res = app.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let cache = res
            .headers()
            .get(header::CACHE_CONTROL)
            .map(|v| v.to_str().unwrap().to_owned());
        let body = res.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8_lossy(&body).into_owned(), cache)
    }

    #[test]
    fn settings_fall_back_to_the_api_issuer_and_encode_the_key() {
        let s = PublicSettings::from_lookup(
            lookup(&[
                (ENV_API_OIDC_ISSUER, "http://keycloak:8080/realms/locksmith"),
                (ENV_CONSOLE_OIDC_CLIENT_ID, "console"),
                (ENV_CONSOLE_OIDC_SIGNUP, "maybe"),
            ]),
            &[vec![1, 2, 3]],
        );
        assert_eq!(s.api_url, "/");
        assert_eq!(
            s.oidc_issuer.as_deref(),
            Some("http://keycloak:8080/realms/locksmith")
        );
        assert_eq!(s.oidc_client_id.as_deref(), Some("console"));
        assert_eq!(s.oidc_signup, None, "only 0 or 1 is passed on");
        assert_eq!(s.seal_verifying_key.as_deref(), Some("AQID"));
        // While the signing key is being replaced the console accepts both.
        let two = PublicSettings::from_lookup(lookup(&[]), &[vec![1, 2, 3], vec![4, 5, 6]]);
        assert_eq!(two.seal_verifying_key.as_deref(), Some("AQID,BAUG"));

        let browser = PublicSettings::from_lookup(
            lookup(&[
                (ENV_API_OIDC_ISSUER, "http://keycloak:8080/realms/locksmith"),
                (
                    ENV_CONSOLE_OIDC_ISSUER,
                    "http://localhost:8180/realms/locksmith",
                ),
            ]),
            &[],
        );
        assert_eq!(
            browser.oidc_issuer.as_deref(),
            Some("http://localhost:8180/realms/locksmith")
        );
        let json = serde_json::to_value(&browser).unwrap();
        assert!(json.get("sealVerifyingKey").is_none());
        assert_eq!(json["apiUrl"], "/");
        assert!(
            json.get("oidcProviders").is_none(),
            "a shared install offers every way"
        );
    }

    #[test]
    fn a_one_workspace_install_offers_email_and_names_the_gateway() {
        let s = PublicSettings::from_lookup(
            lookup(&[
                (ls_control_plane::install::ENV_INSTALL, "single"),
                (ENV_GATEWAY_URL, "http://localhost:8081"),
            ]),
            &[],
        );
        assert_eq!(s.oidc_providers.as_deref(), Some("email"));
        assert_eq!(s.gateway_url.as_deref(), Some("http://localhost:8081"));
        let chosen = PublicSettings::from_lookup(
            lookup(&[
                (ls_control_plane::install::ENV_INSTALL, "single"),
                (ENV_CONSOLE_OIDC_PROVIDERS, "google, bogus,email"),
            ]),
            &[],
        );
        assert_eq!(chosen.oidc_providers.as_deref(), Some("google,email"));
    }

    #[test]
    fn names_the_hub_mcp_only_when_it_is_set_up() {
        let none = PublicSettings::from_lookup(lookup(&[]), &[]);
        assert_eq!(none.hub_mcp_url, None);
        let json = serde_json::to_value(&none).unwrap();
        assert!(json.get("hubMcpUrl").is_none());
        let set = PublicSettings::from_lookup(
            lookup(&[(
                ls_control_plane::config::ENV_MCP_RESOURCE_URL,
                " https://locksmith.example.com/mcp ",
            )]),
            &[],
        );
        assert_eq!(
            set.hub_mcp_url.as_deref(),
            Some("https://locksmith.example.com/mcp")
        );
        assert_eq!(
            serde_json::to_value(&set).unwrap()["hubMcpUrl"],
            "https://locksmith.example.com/mcp"
        );
    }

    #[tokio::test]
    async fn answers_with_the_gzipped_file_only_to_a_browser_that_takes_it() {
        let dir = build_dir();
        std::fs::write(dir.path().join("assets/app-1234.js.gz"), "packed").unwrap();
        // A .gz with no file of its own beside it is a file like any other.
        std::fs::write(dir.path().join("assets/lone.gz"), "lone").unwrap();
        let app = app(Console::load(dir.path(), &PublicSettings::default()).unwrap());
        let ask = async |path: &str, accepts: Option<&str>| {
            let mut req = Request::get(path);
            if let Some(v) = accepts {
                req = req.header(header::ACCEPT_ENCODING, v);
            }
            let res = app
                .clone()
                .oneshot(req.body(Body::empty()).unwrap())
                .await
                .unwrap();
            let h = res.headers().clone();
            let body = res.into_body().collect().await.unwrap().to_bytes();
            (h, String::from_utf8(body.to_vec()).unwrap())
        };
        let js = "/assets/app-1234.js";
        let (h, body) = ask(js, Some("br, gzip;q=0.8")).await;
        assert_eq!(body, "packed");
        assert_eq!(h[header::CONTENT_ENCODING], "gzip");
        assert_eq!(h[header::VARY], "accept-encoding");
        assert_eq!(h[header::CONTENT_TYPE], "text/javascript; charset=utf-8");
        assert!(h.contains_key(header::CONTENT_SECURITY_POLICY));
        for plain in [None, Some("br"), Some("gzip;q=0"), Some("gzip; q=0.0, br")] {
            let (h, body) = ask(js, plain).await;
            assert_eq!(body, "console.log(1)", "{plain:?}");
            assert!(!h.contains_key(header::CONTENT_ENCODING));
            assert_eq!(h[header::VARY], "accept-encoding");
        }
        assert_eq!(ask("/assets/app-1234.js.gz", None).await.1, "api 404");
        assert_eq!(ask("/assets/lone.gz", None).await.1, "lone");
    }

    #[tokio::test]
    async fn serves_the_console_and_passes_the_rest_to_the_api() {
        let dir = build_dir();
        let settings =
            PublicSettings::from_lookup(lookup(&[(ENV_CONSOLE_OIDC_CLIENT_ID, "console")]), &[]);
        let app = app(Console::load(dir.path(), &settings).unwrap());

        let (s, body, cache) = call(&app, Method::GET, "/").await;
        assert_eq!(
            (s, body.as_str(), cache.as_deref()),
            (StatusCode::OK, "<html>console</html>", Some("no-cache"))
        );
        let (s, body, _) = call(&app, Method::GET, "/connect").await;
        assert_eq!((s, body.as_str()), (StatusCode::OK, "<html>console</html>"));
        let (s, body, cache) = call(&app, Method::GET, "/assets/app-1234.js").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(body, "console.log(1)");
        assert!(cache.unwrap().contains("immutable"));
        let (s, body, _) = call(&app, Method::GET, "/config.json").await;
        assert_eq!(s, StatusCode::OK);
        assert_eq!(body, r#"{"apiUrl":"/","oidcClientId":"console"}"#);
        let res = app
            .clone()
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert!(
            !res.headers()
                .contains_key(header::STRICT_TRANSPORT_SECURITY)
        );
        let hsts = ls_control_plane::config::hsts_from(|k| {
            (k == ls_control_plane::config::ENV_CONSOLE_URL)
                .then(|| "https://ls.example.com".to_owned())
        })
        .unwrap();
        let secure = self::app(
            Console::load(dir.path(), &settings)
                .unwrap()
                .with_hsts(hsts),
        );
        let res = secure
            .oneshot(Request::get("/").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            res.headers()[header::STRICT_TRANSPORT_SECURITY],
            "max-age=31536000"
        );

        assert_eq!(call(&app, Method::GET, "/v1/orgs").await.1, "api");
        assert_eq!(call(&app, Method::GET, "/missing.js").await.1, "api 404");
        assert_eq!(
            call(&app, Method::GET, "/assets/../index.html").await.1,
            "api 404"
        );
        assert_eq!(
            call(&app, Method::POST, "/").await.1,
            "api 404",
            "only GET and HEAD reach the console"
        );
    }

    #[test]
    fn a_directory_without_index_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("app.js"), "x").unwrap();
        assert_eq!(
            Console::load(dir.path(), &PublicSettings::default()).err(),
            Some(LoadError::NoIndex)
        );
        assert_eq!(
            Console::load(&dir.path().join("nope"), &PublicSettings::default()).err(),
            Some(LoadError::Unreadable)
        );
    }

    #[test]
    fn the_default_directory_is_used_only_when_it_exists() {
        let dir = build_dir();
        let path = dir.path().to_str().unwrap().to_owned();
        assert_eq!(
            console_dir(lookup(&[(ENV_CONSOLE_DIR, &path)])),
            Some(PathBuf::from(&path))
        );
        if !Path::new(DEFAULT_CONSOLE_DIR).exists() {
            assert_eq!(console_dir(lookup(&[])), None);
        }
    }

    #[test]
    fn the_policy_allows_only_this_origin_the_issuer_the_gateway_and_the_inline_theme_script() {
        use sha2::Digest as _;
        let theme = "\n      try { document.x = 1 } catch (e) {}\n    ";
        let index = format!(
            "<html><head><script>{theme}</script><style>html{{}}</style></head>\
             <body><script type=\"module\" src=\"/assets/app.js\"></script></body></html>"
        );
        let settings = PublicSettings {
            oidc_issuer: Some("https://login.example.com:8180/realms/locksmith".to_owned()),
            gateway_url: Some("https://gw.example.com/".to_owned()),
            ..PublicSettings::default()
        };
        let csp = content_security_policy(index.as_bytes(), &settings);
        let hash = B64.encode(sha2::Sha256::digest(theme.as_bytes()));
        assert!(csp.contains(&format!(
            "script-src 'self' 'wasm-unsafe-eval' 'sha256-{hash}';"
        )));
        assert!(
            csp.contains(
                "connect-src 'self' https://login.example.com:8180 https://gw.example.com;"
            )
        );
        // No Google host may serve an image unless the install asked for the fetched icons.
        assert!(csp.contains("img-src 'self' data: blob:;"));
        assert!(!csp.contains("google"));
        assert!(csp.contains("frame-ancestors 'none'"));
        assert!(!csp.contains("'unsafe-eval'"));
        // A setting can not add a directive.
        let bad = PublicSettings {
            gateway_url: Some("https://gw.example.com; script-src *".to_owned()),
            ..PublicSettings::default()
        };
        assert!(!content_security_policy(b"", &bad).contains('*'));
        let with = |v: &'static str| {
            PublicSettings::from_lookup(
                move |k| (k == ENV_CONSOLE_FAVICONS).then(|| v.to_owned()),
                &[],
            )
        };
        let on = with("1");
        assert_eq!(on.favicons.as_deref(), Some("1"));
        assert!(
            content_security_policy(b"", &on).contains(
                "img-src 'self' data: blob: https://www.google.com https://t0.gstatic.com"
            )
        );
        assert_eq!(with("0").favicons, None);
    }

    #[tokio::test]
    async fn console_answers_carry_the_policy() {
        let dir = build_dir();
        let console = Console::load(dir.path(), &PublicSettings::default()).unwrap();
        let req = Request::builder().uri("/").body(Body::empty()).unwrap();
        let res = app(console).oneshot(req).await.unwrap();
        let csp = res.headers().get(header::CONTENT_SECURITY_POLICY).unwrap();
        assert!(csp.to_str().unwrap().starts_with("default-src 'self';"));
    }
}
