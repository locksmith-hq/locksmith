//! Where MCP clients sign an agent in.

/// Where the agent sign-in for MCP clients lives. Public values only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentOAuth {
    /// The console's origin, without a trailing slash: its `/connect` page is the
    /// authorization endpoint.
    pub console_url: String,
    /// The issuer: `<console>/v1/oauth`, or another front door when MCP clients reach these
    /// routes through one (Locksmith Cloud: the gateway, because the API is not public there).
    pub issuer: String,
    /// The gateway's base URL (`LOCKSMITH_GATEWAY_URL`), whose `/mcp` a workload authorization
    /// grant may ask for as its `resource`. Unset: the issuer's origin when the issuer is
    /// `<gateway>/v1/oauth`.
    pub gateway_url: Option<String>,
    /// The address scripts call this API at (`LOCKSMITH_PUBLIC_API_URL`), when it is neither the console's nor the
    /// issuer's. Without a trailing slash.
    pub public_api_url: Option<String>,
}

impl AgentOAuth {
    /// What an identity token of a CI job must be made for: `/v1/oauth` at the address the job calls, which is how
    /// `smith` and the Terraform provider ask for it.
    pub fn job_audience(&self) -> String {
        self.public_api_url
            .as_ref()
            .map_or_else(|| self.issuer.clone(), |url| format!("{url}/v1/oauth"))
    }

    /// From `LOCKSMITH_CONSOLE_URL` and the optional `LOCKSMITH_OAUTH_ISSUER`.
    pub fn new(console_url: &str, issuer: Option<&str>) -> Self {
        let console_url = console_url.trim().trim_end_matches('/').to_owned();
        let issuer = issuer
            .map(|i| i.trim().trim_end_matches('/'))
            .filter(|i| !i.is_empty())
            .map_or_else(|| format!("{console_url}/v1/oauth"), str::to_owned);
        Self {
            console_url,
            issuer,
            gateway_url: None,
            public_api_url: None,
        }
    }
}
