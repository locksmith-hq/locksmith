//! Smith MCP's directory, second source (owner decision CV-8): the official MCP Registry's remote servers, mirrored
//! once a day into `mcp_registry_servers` (migration 0087).
//!
//! The mirror reads `GET {registry}/v0.1/servers?limit=100&version=latest&cursor=…` page by page, keeps each active
//! latest server that has an `https` streamable HTTP endpoint (no URL template), and writes it by name. A server
//! missing from a complete walk gets `removed_at`. Missing icons are fetched a batch per run, from public
//! addresses only (every resolved address is checked, so a name that points inside is refused), and kept only when
//! their bytes are PNG, JPEG or WebP of at most 64 KB; the API serves them as data URLs, so the console never loads a
//! third party's URL and a hostile SVG cannot run.
//!
//! The registry is public and anonymous: a request carries nothing about the install. `LOCKSMITH_MCP_REGISTRY=0`
//! turns the mirror off (an install without internet shows the curated list only, CV-10). Registry text is data,
//! shown as text: it is trimmed, cut to the column limits and never interpreted.

use std::collections::BTreeSet;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::db::{Database, sql};
use crate::problem::ApiError;

/// The official registry.
pub const REGISTRY_URL: &str = "https://registry.modelcontextprotocol.io";
/// How often the mirror runs.
pub const EVERY: Duration = Duration::from_secs(24 * 60 * 60);
/// The first run waits this long after start, so a restart loop does not walk the registry on every start.
const FIRST_AFTER: Duration = Duration::from_secs(3 * 60);
/// Most pages read in one run (100 servers each).
const MAX_PAGES: usize = 200;
/// A page is about 100 KB; anything much bigger is not the registry's answer.
const MAX_PAGE: usize = 4 * 1024 * 1024;
/// Largest icon kept.
pub const MAX_ICON: usize = 64 * 1024;
/// Most new icons fetched in one run; the rest come on the next runs.
const ICONS_PER_RUN: usize = 400;

/// One server, as the directory shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    pub key: String,
    pub name: String,
    pub title: String,
    pub description: String,
    pub version: String,
    pub url: String,
    pub website_url: Option<String>,
    pub repository_url: Option<String>,
    pub header: Option<String>,
    pub header_secret: bool,
    pub header_hint: Option<String>,
    pub icon_src: Option<String>,
    pub updated_at: Option<OffsetDateTime>,
    /// Its publisher marked it deprecated: read live only, never mirrored.
    pub deprecated: bool,
    /// What the publisher says about that, such as the server that replaces it.
    pub deprecation_note: Option<String>,
}

#[derive(Deserialize)]
struct Page {
    // Both required: a 200 with another shape (an error page, a format change) is not an empty registry.
    // Each read on its own, so one odd server does not lose its page.
    servers: Vec<serde_json::Value>,
    metadata: Metadata,
}

#[derive(Deserialize)]
struct Metadata {
    #[serde(default, rename = "nextCursor")]
    next_cursor: Option<String>,
}

#[derive(Deserialize)]
struct Item {
    server: Server,
    #[serde(default, rename = "_meta")]
    meta: Option<serde_json::Value>,
}

#[derive(Deserialize)]
struct Server {
    name: String,
    #[serde(default)]
    title: Option<String>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    version: Option<String>,
    #[serde(default, rename = "websiteUrl")]
    website_url: Option<String>,
    #[serde(default)]
    repository: Option<Repository>,
    #[serde(default)]
    icons: Vec<Icon>,
    #[serde(default)]
    remotes: Vec<Remote>,
}

#[derive(Deserialize)]
struct Repository {
    #[serde(default)]
    url: Option<String>,
}

#[derive(Deserialize)]
struct Icon {
    src: String,
    #[serde(default, rename = "mimeType")]
    mime_type: Option<String>,
    #[serde(default)]
    theme: Option<String>,
}

#[derive(Deserialize)]
struct Remote {
    #[serde(rename = "type")]
    kind: String,
    url: String,
    #[serde(default)]
    headers: Vec<Header>,
}

#[derive(Deserialize)]
struct Header {
    name: String,
    #[serde(default, rename = "isSecret")]
    is_secret: bool,
    #[serde(default)]
    description: Option<String>,
}

/// The row key of a registry name: no uuid leaves the API.
pub fn key_of(name: &str) -> String {
    hex::encode(&Sha256::digest(name.as_bytes())[..12])
}

fn name_ok(name: &str) -> bool {
    let Some((ns, rest)) = name.split_once('/') else {
        return false;
    };
    let part = |s: &str| {
        (1..=100).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    part(ns) && part(rest)
}

fn https(url: &str) -> Option<String> {
    let url = url.trim();
    (url.len() <= 2048
        && url.starts_with("https://")
        && url.len() > "https://".len()
        && !url.contains(|c: char| c.is_whitespace() || c == '{' || c == '}'))
    .then(|| url.to_owned())
}

/// An address whose host is a name, or a public IP. An IP literal is never looked up, so the resolver that refuses
/// private answers never sees it: it is checked here.
fn public_host(url: &str) -> bool {
    match url::Url::parse(url).ok().as_ref().and_then(url::Url::host) {
        Some(url::Host::Domain(_)) => true,
        Some(url::Host::Ipv4(ip)) => ls_oidc_verify::issuers::address_allowed(ip.into(), false),
        Some(url::Host::Ipv6(ip)) => ls_oidc_verify::issuers::address_allowed(ip.into(), false),
        None => false,
    }
}

/// Trim, drop control characters and cut to `max` characters.
fn text(s: &str, max: usize) -> String {
    s.trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(max)
        .collect::<String>()
        .trim_end()
        .to_owned()
}

fn header_name_ok(h: &str) -> bool {
    (1..=64).contains(&h.len()) && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn official(meta: Option<&serde_json::Value>) -> Option<&serde_json::Value> {
    meta?.get("io.modelcontextprotocol.registry/official")
}

/// The server, as the directory keeps it, or `None` when it has nothing the gateway can reach.
fn entry(item: Item) -> Option<Entry> {
    let official = official(item.meta.as_ref());
    let said = |field: &str| official.and_then(|o| o.get(field)).and_then(|v| v.as_str());
    let deprecated = match said("status") {
        None | Some("active") => false,
        Some("deprecated") => true,
        Some(_) => return None,
    };
    if official
        .and_then(|o| o.get("isLatest"))
        .and_then(|l| l.as_bool())
        == Some(false)
    {
        return None;
    }
    let s = item.server;
    if !name_ok(&s.name) {
        return None;
    }
    let remote = s
        .remotes
        .into_iter()
        .find(|r| r.kind == "streamable-http" && https(&r.url).is_some())?;
    let url = https(&remote.url)?;
    let header = remote.headers.into_iter().find(|h| header_name_ok(&h.name));
    let last = s.name.rsplit('/').next().unwrap_or(&s.name).to_owned();
    let title = s
        .title
        .as_deref()
        .map(|t| text(t, 100))
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| text(&last, 100));
    // An icon the API can keep: an https PNG, JPEG or WebP, dark theme first.
    let mut icons: Vec<&Icon> = s
        .icons
        .iter()
        .filter(|i| {
            https(&i.src).is_some()
                && i.mime_type
                    .as_deref()
                    .is_none_or(|m| matches!(m, "image/png" | "image/jpeg" | "image/webp"))
                && !i.src.to_ascii_lowercase().ends_with(".svg")
        })
        .collect();
    icons.sort_by_key(|i| match i.theme.as_deref() {
        Some("dark") => 0,
        None => 1,
        _ => 2,
    });
    let updated_at = said("updatedAt").and_then(|u| {
        OffsetDateTime::parse(u, &time::format_description::well_known::Rfc3339).ok()
    });
    let deprecation_note = said("statusMessage")
        .filter(|_| deprecated)
        .map(|m| text(m, 300))
        .filter(|m| !m.is_empty());
    Some(Entry {
        key: key_of(&s.name),
        title,
        description: s
            .description
            .as_deref()
            .map(|d| text(d, 300))
            .unwrap_or_default(),
        version: s
            .version
            .as_deref()
            .map(|v| text(v, 64))
            .unwrap_or_default(),
        url,
        website_url: s.website_url.as_deref().and_then(https),
        repository_url: s.repository.and_then(|r| r.url).as_deref().and_then(https),
        header_secret: header.as_ref().is_some_and(|h| h.is_secret),
        header_hint: header
            .as_ref()
            .and_then(|h| h.description.as_deref())
            .map(|d| text(d, 300))
            .filter(|d| !d.is_empty()),
        header: header.map(|h| h.name),
        icon_src: icons
            .first()
            .and_then(|i| https(&i.src))
            .filter(|u| public_host(u)),
        updated_at,
        deprecated,
        deprecation_note,
        name: s.name,
    })
}

/// Whether `s` holds a uuid-shaped run (8-4-4-4-12 hex). The API's edge turns every uuid in an answer into a public
/// id, so a registry server whose text carries one is left out rather than shown changed.
fn has_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.windows(36).any(|w| {
        w.iter().enumerate().all(|(i, c)| match i {
            8 | 13 | 18 | 23 => *c == b'-',
            _ => c.is_ascii_hexdigit(),
        })
    })
}

fn any_uuid(e: &Entry) -> bool {
    [
        Some(&e.title),
        Some(&e.description),
        Some(&e.version),
        Some(&e.url),
        e.website_url.as_ref(),
        e.repository_url.as_ref(),
        e.header_hint.as_ref(),
        e.deprecation_note.as_ref(),
    ]
    .into_iter()
    .flatten()
    .any(|t| has_uuid(t))
}

/// One page of the registry: the servers it keeps and the cursor of the next page. A server of an unexpected shape is
/// left out; a page of nothing else is an error, so a format change is not taken for an empty registry.
pub fn parse_page(body: &[u8]) -> Result<(Vec<Entry>, Option<String>), serde_json::Error> {
    let page: Page = serde_json::from_slice(body)?;
    let next = page.metadata.next_cursor.filter(|c| !c.is_empty());
    let any = !page.servers.is_empty();
    let items: Vec<Item> = page
        .servers
        .into_iter()
        .filter_map(|s| serde_json::from_value(s).ok())
        .collect();
    if any && items.is_empty() {
        return Err(serde::de::Error::custom("no server could be read"));
    }
    Ok((
        items
            .into_iter()
            .filter_map(entry)
            .filter(|e| !any_uuid(e))
            .collect(),
        next,
    ))
}

/// What the image's bytes are, when the API keeps that kind.
pub fn image_type(bytes: &[u8]) -> Option<&'static str> {
    if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        Some("image/png")
    } else if bytes.starts_with(&[0xff, 0xd8, 0xff]) {
        Some("image/jpeg")
    } else if bytes.len() > 12 && &bytes[..4] == b"RIFF" && &bytes[8..12] == b"WEBP" {
        Some("image/webp")
    } else {
        None
    }
}

/// Whether the publisher is a GitHub account; any other name is a domain. The registry lets nobody publish under a
/// name before they prove they own its account or domain.
pub fn on_github(name: &str) -> bool {
    name.starts_with("io.github.")
}

/// The registry's publisher of `name`: the GitHub account of `io.github.<account>/…`, else the reversed domain
/// (`com.example/x` is `example.com`).
pub fn publisher(name: &str) -> String {
    let ns = name.split('/').next().unwrap_or(name);
    if let Some(account) = ns
        .strip_prefix("io.github.")
        .or_else(|| ns.strip_prefix("com.github."))
    {
        return account.to_owned();
    }
    ns.split('.').rev().collect::<Vec<_>>().join(".")
}

/// Write one walk's servers. With `complete`, a live server the walk did not see gets `removed_at`, unless the walk
/// kept under half of the live servers (a registry that answered oddly is not a registry that emptied). Returns up
/// to [`ICONS_PER_RUN`] live servers whose icon is still missing, least recently tried first, marked as tried.
pub async fn store(
    db: &Database,
    entries: Vec<Entry>,
    complete: bool,
) -> Result<Vec<(String, String)>, ApiError> {
    db.without_org(move |c| {
        Box::pin(async move {
            let mut seen = BTreeSet::new();
            for e in entries {
                if !seen.insert(e.key.clone()) {
                    continue;
                }
                sql::query(
                    "INSERT INTO mcp_registry_servers (key, name, title, description, version, url, website_url, \
                       repository_url, header, header_secret, header_hint, icon_src, registry_updated_at) \
                     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13) \
                     ON CONFLICT (key) DO UPDATE SET title = excluded.title, description = excluded.description, \
                       version = excluded.version, url = excluded.url, website_url = excluded.website_url, \
                       repository_url = excluded.repository_url, header = excluded.header, \
                       header_secret = excluded.header_secret, header_hint = excluded.header_hint, \
                       icon_src = excluded.icon_src, \
                       icon = CASE WHEN mcp_registry_servers.icon_src IS DISTINCT FROM excluded.icon_src \
                              THEN NULL ELSE mcp_registry_servers.icon END, \
                       icon_type = CASE WHEN mcp_registry_servers.icon_src IS DISTINCT FROM excluded.icon_src \
                              THEN NULL ELSE mcp_registry_servers.icon_type END, \
                       icon_tried_at = CASE WHEN mcp_registry_servers.icon_src IS DISTINCT FROM excluded.icon_src \
                              THEN NULL ELSE mcp_registry_servers.icon_tried_at END, \
                       registry_updated_at = excluded.registry_updated_at, mirrored_at = now(), removed_at = NULL",
                )
                .bind(&e.key)
                .bind(&e.name)
                .bind(&e.title)
                .bind(&e.description)
                .bind(&e.version)
                .bind(&e.url)
                .bind(&e.website_url)
                .bind(&e.repository_url)
                .bind(&e.header)
                .bind(e.header_secret)
                .bind(&e.header_hint)
                .bind(&e.icon_src)
                .bind(e.updated_at)
                .execute(&mut *c)
                .await?;
            }
            let live: i64 = sql::query_scalar(
                "SELECT count(*) FROM mcp_registry_servers WHERE removed_at IS NULL",
            )
            .fetch_one(&mut *c)
            .await?;
            if complete && (seen.len() as i64) * 2 >= live {
                let keys: Vec<String> = seen.into_iter().collect();
                sql::query(
                    "UPDATE mcp_registry_servers SET removed_at = now() \
                     WHERE removed_at IS NULL AND NOT (key = ANY($1))",
                )
                .bind(&keys)
                .execute(&mut *c)
                .await?;
            }
            let fetch: Vec<(String, String)> = sql::query_as(
                "UPDATE mcp_registry_servers SET icon_tried_at = now() WHERE key IN ( \
                   SELECT key FROM mcp_registry_servers \
                   WHERE removed_at IS NULL AND icon IS NULL AND icon_src IS NOT NULL \
                   ORDER BY icon_tried_at NULLS FIRST, key LIMIT $1) \
                 RETURNING key, icon_src",
            )
            .bind(ICONS_PER_RUN as i64)
            .fetch_all(&mut *c)
            .await?;
            Ok(fetch)
        })
    })
    .await
}

/// Keep a fetched icon when its address is still the server's.
pub async fn store_icon(
    db: &Database,
    key: String,
    src: String,
    bytes: Vec<u8>,
) -> Result<bool, ApiError> {
    let Some(kind) = image_type(&bytes).filter(|_| bytes.len() <= MAX_ICON) else {
        return Ok(false);
    };
    db.without_org(move |c| {
        Box::pin(async move {
            let done = sql::query(
                "UPDATE mcp_registry_servers SET icon = $3, icon_type = $4 WHERE key = $1 AND icon_src = $2",
            )
            .bind(&key)
            .bind(&src)
            .bind(&bytes)
            .bind(kind)
            .execute(&mut *c)
            .await?;
            Ok(done.rows_affected() == 1)
        })
    })
    .await
}

/// The mirror: where the registry is, and the database it writes.
pub struct Mirror {
    pub db: Database,
    pub base: String,
}

impl Mirror {
    /// Walk the registry and write what it holds, then fetch new icons. Returns how many servers it kept.
    pub async fn run_once(
        &self,
        pages: &reqwest::Client,
        icons: &reqwest::Client,
    ) -> Result<usize, &'static str> {
        let mut entries = Vec::new();
        let mut cursor: Option<String> = None;
        let mut complete = false;
        for _ in 0..MAX_PAGES {
            let mut url = url::Url::parse(&self.base).map_err(|_| "registry url")?;
            url.path_segments_mut()
                .map_err(|_| "registry url")?
                .pop_if_empty()
                .extend(["v0.1", "servers"]);
            url.query_pairs_mut()
                .append_pair("limit", "100")
                .append_pair("version", "latest");
            if let Some(c) = &cursor {
                url.query_pairs_mut().append_pair("cursor", c);
            }
            let resp = pages.get(url).send().await.map_err(|_| "request failed")?;
            if !resp.status().is_success() {
                return Err("not 200");
            }
            let body = ls_http::read_capped(resp, MAX_PAGE)
                .await
                .map_err(|_| "body failed")?;
            let (found, next) = parse_page(&body).map_err(|_| "page did not parse")?;
            entries.extend(found.into_iter().filter(|e| !e.deprecated));
            match next {
                Some(n) if Some(&n) != cursor.as_ref() => cursor = Some(n),
                _ => {
                    complete = true;
                    break;
                }
            }
        }
        let kept = entries.len();
        let fetch = store(&self.db, entries, complete)
            .await
            .map_err(|_| "store failed")?;
        for (key, src) in fetch {
            if let Some(bytes) = fetch_icon(icons, &src).await {
                let _ = store_icon(&self.db, key, src, bytes).await;
            }
        }
        Ok(kept)
    }

    /// Run now and then every [`EVERY`], for the life of the process. A failed run is logged at debug: an install
    /// with no way out to the internet is normal.
    pub fn spawn(self) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let (Some(pages), Some(icons)) = (page_client(), icon_client()) else {
                tracing::warn!("mcp registry: no HTTP client, so no mirror");
                return;
            };
            let first = tokio::time::Instant::now() + FIRST_AFTER;
            let mut tick = tokio::time::interval_at(first, EVERY);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                match self.run_once(&pages, &icons).await {
                    Ok(kept) => tracing::info!(servers = kept, "mcp registry mirrored"),
                    Err(reason) => tracing::debug!(reason, "mcp registry: could not mirror"),
                }
            }
        })
    }
}

/// The client for the registry's pages: one fixed public address, through the egress proxy when there is one.
pub fn page_client() -> Option<reqwest::Client> {
    let b = ls_http::builder().ok()?;
    let b = match std::env::var("HTTPS_PROXY")
        .or_else(|_| std::env::var("https_proxy"))
        .ok()
        .filter(|p| !p.trim().is_empty())
        .and_then(|p| reqwest::Proxy::https(p.trim()).ok())
    {
        Some(p) => b.proxy(p),
        None => b,
    };
    b.connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(30))
        .user_agent("locksmith-mcp-directory")
        .build()
        .ok()
}

/// The client for icons: addresses the registry names, so `https` only, no proxy, no redirects, and a resolver that
/// refuses a name with any private, loopback or metadata answer.
pub fn icon_client() -> Option<reqwest::Client> {
    ls_http::builder()
        .ok()?
        .https_only(true)
        // A redirect could lead to an IP literal, which the resolver never sees.
        .redirect(reqwest::redirect::Policy::none())
        .dns_resolver(Arc::new(PublicOnly))
        .connect_timeout(Duration::from_secs(5))
        .timeout(Duration::from_secs(10))
        .user_agent("locksmith-mcp-directory")
        .build()
        .ok()
}

async fn fetch_icon(client: &reqwest::Client, src: &str) -> Option<Vec<u8>> {
    if !public_host(src) {
        return None;
    }
    let resp = client.get(src).send().await.ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let bytes = ls_http::read_capped(resp, MAX_ICON).await.ok()?;
    image_type(&bytes).map(|_| bytes)
}

/// Every answer for a name must be a public address.
pub fn answers_public(addrs: &[SocketAddr]) -> bool {
    !addrs.is_empty()
        && addrs
            .iter()
            .all(|a| ls_oidc_verify::issuers::address_allowed(a.ip(), false))
}

struct PublicOnly;

impl reqwest::dns::Resolve for PublicOnly {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0)).await?.collect();
            if !answers_public(&addrs) {
                return Err(Box::new(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "address not allowed",
                ))
                    as Box<dyn std::error::Error + Send + Sync>);
            }
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(items: serde_json::Value, next: Option<&str>) -> Vec<u8> {
        serde_json::json!({ "servers": items, "metadata": { "nextCursor": next, "count": 1 } })
            .to_string()
            .into_bytes()
    }

    fn meta(status: &str, latest: bool) -> serde_json::Value {
        serde_json::json!({ "io.modelcontextprotocol.registry/official": {
            "status": status, "isLatest": latest, "updatedAt": "2026-12-13T05:34:20.064657Z" } })
    }

    #[test]
    fn keeps_active_latest_servers_with_an_https_streamable_endpoint() {
        let body = page(
            serde_json::json!([
                { "server": { "name": "com.example/notes", "title": "Notes", "description": " Notes for teams. ",
                    "version": "1.2.0", "websiteUrl": "https://example.com",
                    "repository": { "url": "https://github.com/example/notes", "source": "github" },
                    "icons": [
                        { "src": "https://example.com/i.svg", "mimeType": "image/svg+xml" },
                        { "src": "https://example.com/light.png", "mimeType": "image/png", "theme": "light" },
                        { "src": "https://example.com/dark.png", "mimeType": "image/png", "theme": "dark" } ],
                    "remotes": [
                        { "type": "sse", "url": "https://example.com/sse" },
                        { "type": "streamable-http", "url": "https://example.com/mcp",
                          "headers": [{ "name": "Authorization", "isSecret": true,
                                        "description": "Bearer <your key>" }] } ] },
                  "_meta": meta("active", true) },
                { "server": { "name": "io.github.someone/tool", "version": "0.1.0",
                    "remotes": [{ "type": "streamable-http", "url": "https://tool.dev/mcp" }] } },
                // Not kept: deleted, an old version, only a local package, a URL template, plain http, a bad name.
                { "server": { "name": "com.example/old", "remotes": [{ "type": "streamable-http", "url": "https://a.dev/mcp" }] },
                  "_meta": meta("deleted", true) },
                { "server": { "name": "com.example/v1", "remotes": [{ "type": "streamable-http", "url": "https://a.dev/mcp" }] },
                  "_meta": meta("active", false) },
                { "server": { "name": "com.example/local", "packages": [{ "registryType": "npm" }] } },
                { "server": { "name": "com.example/tpl", "remotes": [{ "type": "streamable-http", "url": "https://{tenant}.a.dev/mcp" }] } },
                { "server": { "name": "com.example/plain", "remotes": [{ "type": "streamable-http", "url": "http://a.dev/mcp" }] } },
                { "server": { "name": "no slash", "remotes": [{ "type": "streamable-http", "url": "https://a.dev/mcp" }] } },
            ]),
            Some("com.example/notes:1.2.0"),
        );
        let (kept, next) = parse_page(&body).unwrap();
        assert_eq!(next.as_deref(), Some("com.example/notes:1.2.0"));
        assert_eq!(kept.len(), 2);
        let notes = &kept[0];
        assert_eq!(notes.key, key_of("com.example/notes"));
        assert_eq!(notes.key.len(), 24);
        assert_eq!(notes.title, "Notes");
        assert_eq!(notes.description, "Notes for teams.");
        assert_eq!(notes.url, "https://example.com/mcp");
        assert_eq!(notes.header.as_deref(), Some("Authorization"));
        assert!(notes.header_secret);
        assert_eq!(notes.header_hint.as_deref(), Some("Bearer <your key>"));
        assert_eq!(
            notes.icon_src.as_deref(),
            Some("https://example.com/dark.png")
        );
        assert_eq!(
            notes.repository_url.as_deref(),
            Some("https://github.com/example/notes")
        );
        assert!(notes.updated_at.is_some());
        let tool = &kept[1];
        assert_eq!(tool.title, "tool");
        assert_eq!(tool.header, None);
        assert_eq!(tool.icon_src, None);
    }

    #[test]
    fn a_deprecated_server_keeps_what_its_publisher_says() {
        let server = |name: &str, status: &str| {
            serde_json::json!({
                "server": { "name": name, "remotes": [{ "type": "streamable-http", "url": "https://a.dev/mcp" }] },
                "_meta": { "io.modelcontextprotocol.registry/official": {
                    "status": status, "statusMessage": " Renamed to com.example/new ", "isLatest": true } } })
        };
        let body = page(
            serde_json::json!([
                server("com.example/old", "deprecated"),
                server("com.example/new", "active")
            ]),
            None,
        );
        let (kept, _) = parse_page(&body).unwrap();
        assert!(kept[0].deprecated);
        assert_eq!(
            kept[0].deprecation_note.as_deref(),
            Some("Renamed to com.example/new")
        );
        assert!(!kept[1].deprecated);
        assert_eq!(kept[1].deprecation_note, None);
    }

    #[test]
    fn leaves_out_a_server_whose_text_holds_a_uuid() {
        let body = page(
            serde_json::json!([{ "server": { "name": "com.example/tenant",
                "remotes": [{ "type": "streamable-http",
                              "url": "https://a.dev/0198c0de-0000-7000-8000-000000000001/mcp" }] } }]),
            None,
        );
        assert!(parse_page(&body).unwrap().0.is_empty());
        assert!(!has_uuid("0198c0de00007000800000000000000"));
    }

    #[test]
    fn names_the_publisher() {
        assert_eq!(publisher("io.github.acme/tool"), "acme");
        assert_eq!(publisher("com.stripe/mcp"), "stripe.com");
        assert_eq!(publisher("ai.inference.sh/mcp"), "sh.inference.ai");
    }

    #[test]
    fn knows_images_by_their_bytes() {
        assert_eq!(image_type(b"\x89PNG\r\n\x1a\nrest"), Some("image/png"));
        assert_eq!(image_type(&[0xff, 0xd8, 0xff, 0xe0]), Some("image/jpeg"));
        assert_eq!(image_type(b"RIFF\0\0\0\0WEBPVP8 "), Some("image/webp"));
        assert_eq!(image_type(b"<svg onload=alert(1)>"), None);
        assert_eq!(image_type(b"GIF89a"), None);
    }

    #[test]
    fn icons_come_from_public_addresses_only() {
        let public: SocketAddr = "93.184.216.34:0".parse().unwrap();
        let private: SocketAddr = "10.0.0.5:0".parse().unwrap();
        let metadata: SocketAddr = "169.254.169.254:0".parse().unwrap();
        let loopback: SocketAddr = "[::1]:0".parse().unwrap();
        assert!(answers_public(&[public]));
        for bad in [private, metadata, loopback] {
            assert!(!answers_public(&[bad]));
            assert!(!answers_public(&[public, bad]));
        }
        assert!(!answers_public(&[]));
    }

    #[test]
    fn a_page_of_another_shape_is_an_error_not_an_empty_registry() {
        for body in [
            &b"{}"[..],
            br#"{"servers":[]}"#,
            br#"{"metadata":{}}"#,
            br#"{"error":"busy"}"#,
        ] {
            assert!(
                parse_page(body).is_err(),
                "{}",
                String::from_utf8_lossy(body)
            );
        }
        assert_eq!(
            parse_page(&page(serde_json::json!([]), None))
                .unwrap()
                .0
                .len(),
            0
        );
    }

    #[test]
    fn an_icon_at_a_private_ip_literal_is_not_kept() {
        for bad in [
            "https://10.0.0.5/i.png",
            "https://[::1]/i.png",
            "https://169.254.169.254/i.png",
            "https://[fd00::1]/i.png",
            "https://127.0.0.1:8443/i.png",
        ] {
            assert!(!public_host(bad), "{bad}");
        }
        for good in ["https://example.com/i.png", "https://93.184.215.14/i.png"] {
            assert!(public_host(good), "{good}");
        }
        let body = page(
            serde_json::json!([{ "server": { "name": "com.example/inside", "version": "1.0.0",
                "icons": [{ "src": "https://10.0.0.5/i.png", "mimeType": "image/png" }],
                "remotes": [{ "type": "streamable-http", "url": "https://example.com/mcp" }] } }]),
            None,
        );
        let (found, _) = parse_page(&body).unwrap();
        assert_eq!(found[0].icon_src, None);
    }
}
