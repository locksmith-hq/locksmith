//! Smith MCP's curated directory: the hosted MCP servers the console offers to connect. Each entry was checked
//! against its vendor's own documentation and its entry in the official MCP Registry when it was added. An `oauth`
//! entry signs each user in with OAuth, which the console offers first; one that is not `oauth_only` also takes a
//! credential in a header, shared by everyone. A `credential_optional` entry also answers with no
//! credential at all. A custom server covers anything else.

use serde::Serialize;
use utoipa::ToSchema;

use crate::api::mcp_servers::ServerAuth;

/// One server the catalog offers.
#[derive(Debug, Clone, Copy)]
pub struct Entry {
    pub key: &'static str,
    pub display_name: &'static str,
    pub url: &'static str,
    pub auth: ServerAuth,
    pub header: Option<&'static str>,
    pub template: Option<&'static str>,
    /// Where the vendor explains the server and its credential.
    pub docs_url: &'static str,
    /// What the secret is, in a few words.
    pub credential_hint: &'static str,
    /// Who runs the server.
    pub publisher: &'static str,
    /// What it lets agents do, in one line.
    pub summary: &'static str,
    pub category: Category,
    /// The publisher's page for the server.
    pub website_url: &'static str,
    /// The server signs its users in with OAuth, and the gateway can register there by itself.
    pub oauth: bool,
    /// OAuth is its only sign-in.
    pub oauth_only: bool,
    /// The server also lists and runs its tools with no credential (`auth: none`); a key adds the caller's account.
    pub credential_optional: bool,
}

/// The directory's groups, in the order the console lists them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    DeveloperTools,
    DataAndAnalytics,
    Payments,
    Productivity,
    AiAndAutomation,
}

/// A server that takes `Authorization: Bearer <secret>`. One argument per column keeps the table below readable.
#[allow(clippy::too_many_arguments)]
const fn bearer(
    key: &'static str,
    display_name: &'static str,
    url: &'static str,
    docs_url: &'static str,
    credential_hint: &'static str,
    publisher: &'static str,
    summary: &'static str,
    category: Category,
    website_url: &'static str,
) -> Entry {
    Entry {
        key,
        display_name,
        url,
        auth: ServerAuth::SecretHeader,
        header: Some("Authorization"),
        template: Some("Bearer {secret}"),
        docs_url,
        credential_hint,
        publisher,
        summary,
        category,
        website_url,
        oauth: false,
        oauth_only: false,
        credential_optional: false,
    }
}

/// A server that also works with no credential at all.
const fn or_without_credential(mut entry: Entry) -> Entry {
    entry.credential_optional = true;
    entry
}

/// A server that also signs its users in with OAuth. (GitHub and Render do too, but register no client by themselves.)
const fn or_oauth(mut entry: Entry) -> Entry {
    entry.oauth = true;
    entry
}

/// A server that takes no credential.
#[allow(clippy::too_many_arguments)]
const fn open(
    key: &'static str,
    display_name: &'static str,
    url: &'static str,
    docs_url: &'static str,
    publisher: &'static str,
    summary: &'static str,
    category: Category,
    website_url: &'static str,
) -> Entry {
    let mut entry = oauth(
        key,
        display_name,
        url,
        docs_url,
        publisher,
        summary,
        category,
        website_url,
    );
    entry.credential_hint = "No sign-in";
    entry.auth = ServerAuth::None;
    entry.oauth = false;
    entry.oauth_only = false;
    entry
}

/// A server that signs in only with OAuth.
#[allow(clippy::too_many_arguments)]
const fn oauth(
    key: &'static str,
    display_name: &'static str,
    url: &'static str,
    docs_url: &'static str,
    publisher: &'static str,
    summary: &'static str,
    category: Category,
    website_url: &'static str,
) -> Entry {
    Entry {
        key,
        display_name,
        url,
        auth: ServerAuth::Oauth,
        header: None,
        template: None,
        docs_url,
        credential_hint: "Signs in with OAuth",
        publisher,
        summary,
        category,
        website_url,
        oauth: true,
        oauth_only: true,
        credential_optional: false,
    }
}

const ENTRIES: &[Entry] = &[
    // https://docs.github.com/en/copilot/how-tos/provide-context/use-mcp-in-your-ide/set-up-the-github-mcp-server
    bearer(
        "github",
        "GitHub",
        "https://api.githubcopilot.com/mcp/",
        "https://docs.github.com/en/copilot/how-tos/provide-context/use-mcp-in-your-ide/set-up-the-github-mcp-server",
        "A GitHub personal access token",
        "GitHub",
        "Repositories, issues, pull requests and Actions runs.",
        Category::DeveloperTools,
        "https://github.com/github/github-mcp-server",
    ),
    // https://docs.stripe.com/mcp
    or_oauth(bearer(
        "stripe",
        "Stripe",
        "https://mcp.stripe.com",
        "https://docs.stripe.com/mcp",
        "A Stripe agent API key",
        "Stripe",
        "Customers, products, payments, invoices and refunds.",
        Category::Payments,
        "https://docs.stripe.com/mcp",
    )),
    // MCP Registry com.apify/apify-mcp-server: `Authorization: Bearer <apify-api-token>`, required.
    or_oauth(bearer(
        "apify",
        "Apify",
        "https://mcp.apify.com/",
        "https://docs.apify.com/platform/integrations/mcp",
        "An Apify API token",
        "Apify",
        "Run scrapers and crawlers from Apify Store and read their results.",
        Category::AiAndAutomation,
        "https://mcp.apify.com",
    )),
    // MCP Registry co.huggingface/hf-mcp-server: `Authorization` with a Hugging Face API token.
    // Without a token it searches public content (tried 2026-12-23: initialize and tools/list answer).
    or_oauth(or_without_credential(bearer(
        "huggingface",
        "Hugging Face",
        "https://huggingface.co/mcp",
        "https://huggingface.co/settings/mcp",
        "A Hugging Face access token",
        "Hugging Face",
        "Search models, datasets and papers, and run Spaces.",
        Category::AiAndAutomation,
        "https://github.com/huggingface/hf-mcp-server",
    ))),
    // https://linear.app/docs/mcp: "supports passing OAuth token and API keys directly in the Authorization: Bearer"
    or_oauth(bearer(
        "linear",
        "Linear",
        "https://mcp.linear.app/mcp",
        "https://linear.app/docs/mcp",
        "A Linear API key",
        "Linear",
        "Find, create and update issues, projects and documents.",
        Category::Productivity,
        "https://linear.app",
    )),
    // https://supabase.com/docs/guides/ai-tools/mcp: a personal access token in `Authorization: Bearer`.
    or_oauth(bearer(
        "supabase",
        "Supabase",
        "https://mcp.supabase.com/mcp",
        "https://supabase.com/docs/guides/ai-tools/mcp",
        "A Supabase personal access token",
        "Supabase",
        "Projects, tables, SQL, migrations, logs and Edge Functions.",
        Category::DataAndAnalytics,
        "https://supabase.com/mcp",
    )),
    // https://neon.com/docs/ai/connect-mcp-clients-to-neon: `Authorization: Bearer <NEON_API_KEY>`.
    or_oauth(bearer(
        "neon",
        "Neon",
        "https://mcp.neon.tech/mcp",
        "https://neon.com/docs/ai/neon-mcp-server",
        "A Neon API key",
        "Neon",
        "Postgres projects, branches, SQL and schema migrations.",
        Category::DataAndAnalytics,
        "https://neon.com",
    )),
    // https://posthog.com/docs/model-context-protocol: a personal API key with the MCP Server preset.
    or_oauth(bearer(
        "posthog",
        "PostHog",
        "https://mcp.posthog.com/mcp",
        "https://posthog.com/docs/model-context-protocol",
        "A PostHog personal API key (MCP Server preset)",
        "PostHog",
        "Analytics queries, feature flags, experiments and errors.",
        Category::DataAndAnalytics,
        "https://posthog.com",
    )),
    // https://render.com/docs/mcp-server: `Authorization: Bearer <YOUR_API_KEY>`.
    bearer(
        "render",
        "Render",
        "https://mcp.render.com/mcp",
        "https://render.com/docs/mcp-server",
        "A Render API key",
        "Render",
        "Services, deploys, logs, metrics and Postgres on Render.",
        Category::DeveloperTools,
        "https://render.com",
    ),
    // https://context7.com/docs/resources/all-clients: `Authorization: Bearer YOUR_API_KEY`.
    // Without a key it answers with lower rate limits (tried 2026-12-23: initialize and tools/list answer).
    or_without_credential(bearer(
        "context7",
        "Context7",
        "https://mcp.context7.com/mcp",
        "https://context7.com/docs/resources/all-clients",
        "A Context7 API key",
        "Upstash",
        "Current documentation and code examples for libraries.",
        Category::DeveloperTools,
        "https://context7.com",
    )),
    // https://learn.microsoft.com/en-us/training/support/mcp: no authentication required.
    open(
        "microsoft-learn",
        "Microsoft Learn",
        "https://learn.microsoft.com/api/mcp",
        "https://learn.microsoft.com/en-us/training/support/mcp",
        "Microsoft",
        "Search and read Microsoft's official documentation and code samples.",
        Category::DeveloperTools,
        "https://github.com/microsoftdocs/mcp",
    ),
    // MCP Registry io.draw/mcp: no header (tried 2026-12-23: initialize and tools/list answer).
    open(
        "drawio",
        "draw.io",
        "https://mcp.draw.io/mcp",
        "https://github.com/jgraph/drawio-mcp",
        "draw.io",
        "Turn Mermaid, XML or CSV into editable diagrams.",
        Category::Productivity,
        "https://www.drawio.com",
    ),
    // MCP Registry com.notion/mcp: no header; signs in with OAuth.
    oauth(
        "notion",
        "Notion",
        "https://mcp.notion.com/mcp",
        "https://developers.notion.com/docs/mcp",
        "Notion",
        "Search, read and update pages and databases.",
        Category::Productivity,
        "https://www.notion.com",
    ),
    // MCP Registry com.atlassian/atlassian-mcp-server: no header; signs in with OAuth.
    oauth(
        "atlassian",
        "Atlassian",
        "https://mcp.atlassian.com/v2/mcp",
        "https://support.atlassian.com/atlassian-rovo-mcp-server/docs/getting-started-with-the-atlassian-remote-mcp-server/",
        "Atlassian",
        "Jira issues and Confluence pages.",
        Category::Productivity,
        "https://www.atlassian.com",
    ),
    // MCP Registry com.figma.mcp/mcp: no header; signs in with OAuth.
    oauth(
        "figma",
        "Figma",
        "https://mcp.figma.com/mcp",
        "https://github.com/figma/mcp-server-guide",
        "Figma",
        "Design context from Figma files: frames, components and variables.",
        Category::Productivity,
        "https://www.figma.com",
    ),
    // MCP Registry com.gitlab/mcp: no header; signs in with OAuth.
    oauth(
        "gitlab",
        "GitLab",
        "https://gitlab.com/api/v4/mcp",
        "https://docs.gitlab.com/user/gitlab_duo/model_context_protocol/mcp_server/",
        "GitLab",
        "Projects, issues, merge requests and pipelines.",
        Category::DeveloperTools,
        "https://about.gitlab.com",
    ),
    // Tried 2026-12-23: asks for OAuth, and its authorization server registers clients.
    oauth(
        "sentry",
        "Sentry",
        "https://mcp.sentry.dev/mcp",
        "https://mcp.sentry.dev/",
        "Sentry",
        "Issues, errors, traces and releases.",
        Category::DeveloperTools,
        "https://sentry.io",
    ),
    // Tried 2026-12-23: asks for OAuth, and its authorization server registers clients.
    oauth(
        "cloudflare",
        "Cloudflare",
        "https://mcp.cloudflare.com/mcp",
        "https://developers.cloudflare.com/agents/model-context-protocol/cloudflare/servers-for-cloudflare/",
        "Cloudflare",
        "Workers, DNS, storage and the rest of the Cloudflare API.",
        Category::DeveloperTools,
        "https://www.cloudflare.com",
    ),
    // Tried 2026-12-23: asks for OAuth, and its authorization server registers clients.
    oauth(
        "miro",
        "Miro",
        "https://mcp.miro.com/",
        "https://developers.miro.com/docs/miro-mcp",
        "Miro",
        "Read boards and add diagrams, documents and notes to them.",
        Category::Productivity,
        "https://miro.com",
    ),
    // Tried 2026-12-23: asks for OAuth, and its authorization server registers clients.
    oauth(
        "canva",
        "Canva",
        "https://mcp.canva.com/mcp",
        "https://www.canva.dev/docs/apps/mcp/",
        "Canva",
        "Find, create and export designs.",
        Category::Productivity,
        "https://www.canva.com",
    ),
    // Tried 2026-12-23: asks for OAuth, and its authorization server registers clients.
    oauth(
        "intercom",
        "Intercom",
        "https://mcp.intercom.com/mcp",
        "https://developers.intercom.com/docs/guides/mcp",
        "Intercom",
        "Conversations, tickets, contacts and help articles.",
        Category::Productivity,
        "https://www.intercom.com",
    ),
];

/// The directory's popular servers, most popular first: the connectable entries whose own repository has the most
/// GitHub stars, as GitHub's MCP Registry (api.mcp.github.com) listed them on 2026-12-23. The official registry keeps
/// no popularity.
const POPULAR: &[&str] = &[
    "context7",
    "github",
    "apify",
    "drawio",
    "notion",
    "supabase",
    "figma",
    "stripe",
    "microsoft-learn",
    "atlassian",
    "sentry",
    "neon",
];

/// The entry served at this URL, a trailing `/` either way.
pub fn by_url(url: &str) -> Option<&'static Entry> {
    let want = url.trim_end_matches('/');
    ENTRIES
        .iter()
        .find(|e| e.url.trim_end_matches('/').eq_ignore_ascii_case(want))
}

/// The entry with this key.
pub fn find(key: &str) -> Option<&'static Entry> {
    ENTRIES.iter().find(|e| e.key == key)
}

#[derive(Debug, Serialize, ToSchema)]
pub struct McpCatalogEntry {
    /// What `catalog_key` names when a server is connected from this entry.
    pub catalog_key: &'static str,
    pub display_name: &'static str,
    pub url: &'static str,
    pub auth: ServerAuth,
    #[schema(required = true)]
    pub header: Option<&'static str>,
    #[schema(required = true)]
    pub template: Option<&'static str>,
    pub docs_url: &'static str,
    pub credential_hint: &'static str,
    pub publisher: &'static str,
    pub summary: &'static str,
    pub category: Category,
    pub website_url: &'static str,
    /// The server signs its users in with OAuth: offer it first, and the credential `auth` describes as the other way.
    pub oauth: bool,
    /// OAuth is its only sign-in.
    pub oauth_only: bool,
    /// The server also works with no credential: connect it with `auth: none`, or with the key `auth` describes.
    pub credential_optional: bool,
    /// Its place among the popular servers, 1 the most popular; `null` for one that is not among them.
    #[schema(required = true)]
    pub popular_rank: Option<usize>,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct McpCatalog {
    pub items: Vec<McpCatalogEntry>,
}

pub fn catalog() -> McpCatalog {
    let mut items: Vec<McpCatalogEntry> = ENTRIES
        .iter()
        .map(|e| McpCatalogEntry {
            catalog_key: e.key,
            display_name: e.display_name,
            url: e.url,
            auth: e.auth,
            header: e.header,
            template: e.template,
            docs_url: e.docs_url,
            credential_hint: e.credential_hint,
            publisher: e.publisher,
            summary: e.summary,
            category: e.category,
            website_url: e.website_url,
            oauth: e.oauth,
            oauth_only: e.oauth_only,
            credential_optional: e.credential_optional,
            popular_rank: POPULAR.iter().position(|k| *k == e.key).map(|i| i + 1),
        })
        .collect();
    items.sort_by_key(|e| (e.category, e.display_name));
    McpCatalog { items }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_popular_server_is_listed_once_and_can_be_connected() {
        let mut seen = std::collections::BTreeSet::new();
        for key in POPULAR {
            assert!(seen.insert(key), "{key} twice");
            assert!(find(key).is_some(), "{key}");
        }
    }

    #[test]
    fn every_entry_is_well_formed() {
        let mut keys = std::collections::BTreeSet::new();
        for e in ENTRIES {
            assert!(keys.insert(e.key), "{} twice", e.key);
            assert!(
                crate::gateway_binding_spec::https_url(e.url).is_some(),
                "{}",
                e.key
            );
            assert!(
                // The `catalog_key` column's check: ^[a-z0-9][a-z0-9-]{0,62}$
                e.key.len() <= 63
                    && !e.key.starts_with('-')
                    && e.key
                        .bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'),
                "{}",
                e.key
            );
            if let Some(t) = e.template {
                assert_eq!(t.matches("{secret}").count(), 1, "{}", e.key);
            }
            for link in [e.docs_url, e.website_url] {
                assert!(link.starts_with("https://"), "{}: {link}", e.key);
            }
            assert!(!e.summary.is_empty() && e.summary.len() <= 100, "{}", e.key);
            assert!(!e.publisher.is_empty(), "{}", e.key);
            // Only an entry that takes a key has a header to fill, with exactly the shape create expects.
            let key = e.auth == ServerAuth::SecretHeader;
            assert!(e.header.is_some() == key && e.template.is_some() == key);
            assert_eq!(e.oauth_only, e.auth == ServerAuth::Oauth, "{}", e.key);
            assert!(e.oauth || !e.oauth_only, "{}", e.key);
            // "Also works without a key" only means something for an entry that takes one.
            assert!(
                !e.credential_optional || e.auth == ServerAuth::SecretHeader,
                "{}",
                e.key
            );
        }
    }
}
