//! The MCP servers the console offers to connect. Each entry is a hosted server that takes a credential in a
//! header, checked against its vendor's own documentation when it was added. A custom server covers anything else.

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
}

const ENTRIES: &[Entry] = &[
    // https://docs.github.com/en/copilot/how-tos/provide-context/use-mcp-in-your-ide/set-up-the-github-mcp-server
    Entry {
        key: "github",
        display_name: "GitHub",
        url: "https://api.githubcopilot.com/mcp/",
        auth: ServerAuth::SecretHeader,
        header: Some("Authorization"),
        template: Some("Bearer {secret}"),
        docs_url: "https://docs.github.com/en/copilot/how-tos/provide-context/use-mcp-in-your-ide/set-up-the-github-mcp-server",
        credential_hint: "A GitHub personal access token",
    },
    // https://docs.stripe.com/mcp
    Entry {
        key: "stripe",
        display_name: "Stripe",
        url: "https://mcp.stripe.com",
        auth: ServerAuth::SecretHeader,
        header: Some("Authorization"),
        template: Some("Bearer {secret}"),
        docs_url: "https://docs.stripe.com/mcp",
        credential_hint: "A Stripe agent API key",
    },
];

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
        })
        .collect();
    items.sort_by_key(|e| e.display_name);
    McpCatalog { items }
}

#[cfg(test)]
mod tests {
    use super::*;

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
                e.key.len() <= 63 && e.key.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
            );
            if let Some(t) = e.template {
                assert_eq!(t.matches("{secret}").count(), 1, "{}", e.key);
            }
        }
    }
}
