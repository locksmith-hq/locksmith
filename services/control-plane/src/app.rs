//! Router construction: health endpoints and the tower-http layer stack.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::{MatchedPath, Request, State};
use axum::http::{HeaderName, HeaderValue, Method, StatusCode};
use axum::response::Response;
use axum::routing::get;
use axum::{Json, Router};
use ls_service::telemetry::Refusal;
use tower::ServiceBuilder;
use tower_http::cors::{AllowOrigin, CorsLayer};
use tower_http::limit::RequestBodyLimitLayer;
use tower_http::request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer};
use tower_http::trace::TraceLayer;
use utoipa::openapi::security::{ApiKey, ApiKeyValue, Http, HttpAuthScheme, SecurityScheme};
use utoipa::{Modify, OpenApi};
use utoipa_axum::router::OpenApiRouter;
use utoipa_axum::routes;

use crate::agent_token::AgentTokenSigner;
use crate::auth::abuse::{AbuseGuard, AbuseLimits};
use crate::auth::external::ExternalVerifier;
use crate::auth::human::HumanAuth;
use crate::auth::{OrgBinding, ServiceToken};
use crate::cluster_rewrap::ClusterRewrap;
use crate::database_check::DatabaseCheck;
use crate::db::Database;
use crate::integration_check::IntegrationCheck;
use crate::issuer_admin::IssuerAdmin;
use crate::kms::DekWrapper;
use crate::mcp_check::McpCheck;
use crate::mcp_endpoint::{self, McpEndpoint};
use crate::notify::mailer::Mailer;
use crate::problem::ApiError;
use crate::project_access::{Access, OpenAccess, ProjectAccessSource};
use crate::readiness::Readiness;
use crate::seal_keys::SealKeySource;
use crate::share_rewrap::ShareRewrap;
use crate::sync_run::SyncRunner;

pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
/// What a request gets after the longest wait for the database, so one that woke it is still answered.
const AFTER_WAKING: Duration = Duration::from_secs(5);
/// A person running a sync waits for the gateway, which answers within 50 s (its `RUN_LIMIT`); the control plane's
/// own call to it gives up at 60 s ([`crate::sync_run`]).
pub const SYNC_RUN_TIMEOUT: Duration = Duration::from_secs(70);

/// How long a request may take: [`SYNC_RUN_TIMEOUT`] for `POST /v1/syncs/{id}/run`, else [`REQUEST_TIMEOUT`],
/// or longer when `db_wait`, the wait for a database that may be paused, needs it.
fn request_timeout(method: &Method, path: &str, db_wait: Duration) -> Duration {
    let mut parts = path.trim_end_matches('/').split('/');
    let sync_run = method == Method::POST
        && matches!(
            (parts.next(), parts.next(), parts.next(), parts.next(), parts.next(), parts.next()),
            (Some(""), Some("v1"), Some("syncs"), Some(id), Some("run"), None) if !id.is_empty()
        );
    if sync_run {
        SYNC_RUN_TIMEOUT
    } else {
        REQUEST_TIMEOUT.max(db_wait + AFTER_WAKING)
    }
}

/// `408` when the handler takes longer than [`request_timeout`] allows.
async fn timeout(
    State(db_wait): State<Duration>,
    req: Request,
    next: axum::middleware::Next,
) -> Response {
    let limit = request_timeout(req.method(), req.uri().path(), db_wait);
    match tokio::time::timeout(limit, next.run(req)).await {
        Ok(res) => res,
        Err(_) => {
            let mut res = Response::new(axum::body::Body::empty());
            *res.status_mut() = StatusCode::REQUEST_TIMEOUT;
            Refusal {
                error_type: "timeout",
                message: Some("the handler took longer than the request may"),
                at: None,
            }
            .note(&mut res);
            res
        }
    }
}
/// The largest request body. 100 KB, as the NestJS API had: a workspace icon is up to 64 KB of
/// image as a base64 data URL (90,000 characters), which a 64 KB limit would refuse.
pub const BODY_LIMIT_BYTES: usize = 100 * 1024;
pub const REQUEST_ID_HEADER: &str = "x-request-id";

/// Document-level OpenAPI metadata; paths and schemas are collected from the routes.
#[derive(OpenApi)]
#[openapi(
    info(
        title = "Locksmith control-plane API",
        description = "Orgs, projects, environments, secret metadata, write-only secret versions, agents and their grants. A secret value can be written to a new version; no endpoint ever returns a value. An agent's enrollment secret is returned once, when it is created or rotated.",
        license(name = "see repository"),
    ),
    // The shared error sets in `api::responses` reference `Problem` by `$ref`.
    components(schemas(crate::problem::Problem)),
    modifiers(&DevOrgSecurity),
    tags(
        (name = "health", description = "Liveness and readiness"),
        (name = "auth", description = "Sign-in and sign-out markers for the audit ledger; human bearer token only"),
        (name = "me", description = "The signed-in user's own profile: display name, picture and how they signed in; email is read-only; human bearer token only"),
        (name = "orgs"), (name = "plans", description = "What the bound workspace's plan includes. A plan never gates reading, writing, unlocking or exporting a secret"), (name = "policies", description = "Built-in policies the workspace enforces (on by default) and production access on projects"), (name = "grants", description = "Keys and environments given to people and groups, and restricted secrets (PK-1 to PK-7)"), (name = "projects"), (name = "environments"), (name = "secrets"),
        (name = "announcements", description = "Notes from whoever runs this Locksmith to its users, by plan; human bearer token only"),
        (name = "notifications", description = "The caller's inbox, and the org's notification rules and channels (owners and admins)"),
        (name = "agents", description = "Agent identities, their relay grants, agent tokens and the token-signing JWKS"),
        (name = "service-accounts", description = "Service accounts: the identities of CI jobs, servers and Terraform"),
        (name = "workload-identities", description = "Workload identity trust policies and the exchange of an external OIDC token for an agent token"),
        (name = "diagnostics", description = "The install's own recent logs, searched and exported by its owners and admins (diagnostics.export); self-hosted installs only"),
        (name = "internal", description = "Service-to-service routes for the gateway; service token only, never exposed to users or agents"),
    )
)]
struct ApiDoc;

/// Registers the security schemes: `bearer` (a person's access token, what every client and SDK
/// sends), the dev-only org binding header, and the gateway's service token for `/internal`.
struct DevOrgSecurity;

impl Modify for DevOrgSecurity {
    fn modify(&self, openapi: &mut utoipa::openapi::OpenApi) {
        let components = openapi.components.get_or_insert_with(Default::default);
        components.add_security_scheme(
            "bearer",
            SecurityScheme::Http(
                Http::builder()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .description(Some(
                        "A person's access token from the install's OIDC issuer. A person acts in the org named by the optional X-Locksmith-Org header (its public id, org_...) when they are a member of it, else in the one they last opened or another they are a member of; one who is in none gets 409 no-workspace.",
                    ))
                    .build(),
            ),
        );
        components.add_security_scheme(
            "dev_org",
            SecurityScheme::ApiKey(ApiKey::Header(ApiKeyValue::with_description(
                crate::auth::DEV_ORG_HEADER,
                "Dev-only org binding, honoured only with LOCKSMITH_DEV_AUTH=1.",
            ))),
        );
        components.add_security_scheme(
            "service_account",
            SecurityScheme::Http(
                Http::builder()
                    .scheme(HttpAuthScheme::Bearer)
                    .bearer_format("JWT")
                    .description(Some(
                        "A service account token from POST /v1/service-account-tokens: a CI job or a server, for 15 minutes.",
                    ))
                    .build(),
            ),
        );
        components.add_security_scheme(
            "service_token",
            SecurityScheme::Http(
                Http::builder()
                    .scheme(HttpAuthScheme::Bearer)
                    .description(Some(
                        "Gateway service token (LOCKSMITH_GATEWAY_SERVICE_TOKEN); the org is named in the X-Locksmith-Org header.",
                    ))
                    .build(),
            ),
        );
    }
}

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

/// Shared, cheaply cloneable application state.
#[derive(Clone)]
pub struct AppState {
    dev_auth: bool,
    readiness: Arc<dyn Readiness>,
    db: Database,
    kms: Option<Arc<dyn DekWrapper>>,
    service_token: Option<Arc<ServiceToken>>,
    agent_signer: Option<Arc<AgentTokenSigner>>,
    human_auth: Option<Arc<HumanAuth>>,
    workload_verifier: Option<Arc<ExternalVerifier>>,
    workload_abuse: Arc<AbuseGuard>,
    mcp: Option<Arc<McpEndpoint>>,
    issuer_admin: Option<Arc<IssuerAdmin>>,
    web_origins: Vec<HeaderValue>,
    project_access: Arc<dyn ProjectAccessSource>,
    roles: crate::authz::roles::Roles,
    sign_in_policy: Arc<dyn crate::sign_in_policy::SignInPolicy>,
    sign_in_remover: Option<Arc<dyn crate::erasure::SignInRemover>>,
    seal_keys: Option<Arc<dyn SealKeySource>>,
    share_rewrap: Option<Arc<dyn ShareRewrap>>,
    scan_marks: Option<Arc<dyn crate::scan_marks::ScanMarks>>,
    cluster_rewrap: Option<Arc<dyn ClusterRewrap>>,
    read_rewrap: Option<Arc<dyn crate::read_rewrap::ReadRewrap>>,
    version_reseal: Option<Arc<dyn crate::version_restore::VersionReseal>>,
    mcp_check: Option<Arc<dyn McpCheck>>,
    database_check: Option<Arc<dyn DatabaseCheck>>,
    mcp_registry: Option<Arc<crate::mcp_registry_live::Live>>,
    integration_check: Option<Arc<dyn IntegrationCheck>>,
    oauth_apps: Option<Arc<dyn crate::oauth_apps::OAuthApps>>,
    aws_trust: crate::api::aws_role::AwsTrustSetup,
    gcp_trust_principal: Option<String>,
    ca_keys: Option<Arc<dyn crate::pki::CaKeySource>>,
    ca_signer: Option<Arc<dyn crate::pki::CaSigner>>,
    sync_runner: Option<Arc<dyn SyncRunner>>,
    deliverer: Option<Arc<dyn crate::delivery::Deliverer>>,
    agent_oauth: Option<Arc<AgentOAuth>>,
    mailer: Option<Arc<dyn Mailer>>,
    welcomes: bool,
    single: Option<Arc<crate::install::SingleWorkspace>>,
    /// The most workspaces one user may create and still own (decision WA-3); `None` is no limit.
    max_owned_workspaces: Option<u32>,
    update_check: Option<crate::update_check::UpdateCheck>,
    diagnostics: Option<Arc<ls_service::telemetry::LogRing>>,
    holds: crate::holds::HoldGate,
    public_ids: crate::public_id_layer::PublicIds,
    flags: Arc<dyn ls_flags::FlagReader>,
    checkpoint_key: Option<Arc<crate::checkpoint::CheckpointPublicKey>>,
    console_sessions: Option<Arc<crate::console_sessions::web::ConsoleSessions>>,
    console_client: Option<Arc<str>>,
    code_store: Option<Arc<crate::console_sessions::RedisSessions>>,
    terms: Option<Arc<crate::terms::Terms>>,
    http_guard: Option<Arc<crate::http_guard::HttpGuard>>,
    client_ip_header: Option<HeaderName>,
}

impl AppState {
    /// State without a KMS: secret version writes answer `503` until [`Self::with_kms`].
    pub fn new(dev_auth: bool, readiness: Arc<dyn Readiness>, db: Database) -> Self {
        Self {
            dev_auth,
            readiness,
            db,
            kms: None,
            service_token: None,
            agent_signer: None,
            human_auth: None,
            workload_verifier: None,
            workload_abuse: Arc::new(AbuseGuard::default()),
            mcp: None,
            issuer_admin: None,
            web_origins: Vec::new(),
            project_access: Arc::new(OpenAccess),
            roles: crate::authz::roles::Roles::default(),
            sign_in_policy: Arc::new(crate::sign_in_policy::OpenSignIn),
            sign_in_remover: None,
            seal_keys: None,
            share_rewrap: None,
            scan_marks: None,
            cluster_rewrap: None,
            read_rewrap: None,
            version_reseal: None,
            mcp_check: None,
            database_check: None,
            mcp_registry: None,
            integration_check: None,
            oauth_apps: None,
            aws_trust: Default::default(),
            gcp_trust_principal: None,
            ca_keys: None,
            ca_signer: None,
            sync_runner: None,
            deliverer: None,
            agent_oauth: None,
            mailer: None,
            welcomes: false,
            single: None,
            max_owned_workspaces: None,
            update_check: None,
            diagnostics: None,
            holds: crate::holds::HoldGate::default(),
            public_ids: Default::default(),
            flags: Arc::new(ls_flags::Flags::code_defaults()),
            checkpoint_key: None,
            console_sessions: None,
            console_client: None,
            code_store: None,
            terms: None,
            http_guard: None,
            client_ip_header: None,
        }
    }

    /// The terms of service users accept here ([`crate::terms`]). Without them nothing is asked or recorded.
    pub fn with_terms(mut self, terms: crate::terms::Terms) -> Self {
        self.terms = Some(Arc::new(terms));
        self
    }

    /// The uuid and public id pairs already read ([`crate::public_id_layer`]).
    pub(crate) fn public_ids(&self) -> &crate::public_id_layer::PublicIds {
        &self.public_ids
    }

    /// The terms of service users accept here, when this install has them.
    pub fn terms(&self) -> Option<&crate::terms::Terms> {
        self.terms.as_deref()
    }

    /// The key audit checkpoints are signed with, shown in `GET /v1/audit/status` so a copy of
    /// the ledger can be checked against it.
    pub fn with_checkpoint_key(mut self, key: crate::checkpoint::CheckpointPublicKey) -> Self {
        self.checkpoint_key = Some(Arc::new(key));
        self
    }

    /// The checkpoint signing key, when this install knows it.
    pub fn checkpoint_key(&self) -> Option<&crate::checkpoint::CheckpointPublicKey> {
        self.checkpoint_key.as_deref()
    }

    /// Revoke the person's consent at the issuer after a hub MCP client revoke (M1 task 4.2).
    /// Without one that step is skipped.
    /// Keep `routes` open while a workspace hold stops `changes` ([`crate::holds`]): a paid
    /// build's own routes that lift a hold, such as paying an overdue bill.
    pub fn with_hold_exempt(
        mut self,
        routes: impl IntoIterator<Item = crate::holds::Exempt>,
    ) -> Self {
        self.holds = self.holds.exempting(routes);
        self
    }

    /// The workspace-hold check and its cache.
    pub fn hold_gate(&self) -> &crate::holds::HoldGate {
        &self.holds
    }

    /// Read `org_id`'s holds again on the next request, after placing or lifting one.
    pub fn forget_holds(&self, org_id: uuid::Uuid) {
        self.holds.forget(org_id);
    }

    /// The web console's origins (already validated by the configuration) that CORS allows.
    pub fn with_web_origins(mut self, origins: &[String]) -> Self {
        self.web_origins = origins
            .iter()
            .filter_map(|o| HeaderValue::from_str(o).ok())
            .collect();
        self
    }

    pub fn with_issuer_admin(mut self, admin: IssuerAdmin) -> Self {
        self.issuer_admin = Some(Arc::new(admin));
        self
    }

    /// The issuer admin client, if one is configured.
    pub fn issuer_admin(&self) -> Option<&IssuerAdmin> {
        self.issuer_admin.as_deref()
    }

    /// Remove the sign-in of an erased account with `remover` ([`crate::erasure`]) instead of the issuer admin client.
    pub fn with_sign_in_remover(mut self, remover: Arc<dyn crate::erasure::SignInRemover>) -> Self {
        self.sign_in_remover = Some(remover);
        self
    }

    /// What removes an erased account's sign-in, if this server can: the issuer admin client unless a build has its own.
    pub fn sign_in_remover(&self) -> Option<Arc<dyn crate::erasure::SignInRemover>> {
        self.sign_in_remover.clone().or_else(|| {
            let admin = self.issuer_admin.clone()?;
            Some(admin as Arc<dyn crate::erasure::SignInRemover>)
        })
    }

    /// Mint agent tokens with `signer` and publish its public key in the JWKS (S4). Without
    /// one, token requests answer `503` and the JWKS is empty.
    pub fn with_agent_signer(mut self, signer: AgentTokenSigner) -> Self {
        self.agent_signer = Some(Arc::new(signer));
        self
    }

    /// The agent-token signing key, if one is configured.
    pub(crate) fn agent_signer_arc(&self) -> Option<Arc<AgentTokenSigner>> {
        self.agent_signer.clone()
    }

    pub fn agent_signer(&self) -> Option<&AgentTokenSigner> {
        self.agent_signer.as_deref()
    }

    /// Verify human bearer tokens with `auth` (T1). Without it every bearer token is refused.
    pub fn with_human_auth(mut self, auth: HumanAuth) -> Self {
        self.human_auth = Some(Arc::new(auth));
        self
    }

    /// The human token verifier, if an issuer is configured.
    pub fn human_auth(&self) -> Option<&HumanAuth> {
        self.human_auth.as_deref()
    }

    /// Verify external workload tokens with `verifier` (D4). Without one, workload token
    /// exchanges answer `503` and policy creation skips the issuer host check.
    pub fn with_workload_verifier(mut self, verifier: ExternalVerifier) -> Self {
        self.workload_verifier = Some(Arc::new(verifier));
        self
    }

    /// Per-caller rate limits and HSTS on every answer ([`crate::http_guard`]). Off until set.
    pub fn with_http_guard(mut self, guard: crate::http_guard::HttpGuard) -> Self {
        self.http_guard = Some(Arc::new(guard));
        self
    }

    pub fn http_guard(&self) -> Option<&crate::http_guard::HttpGuard> {
        self.http_guard.as_deref()
    }

    /// Read the caller's address from this header, which the proxy in front sets itself on every request
    /// ([`crate::caller`]). Without one, the right-most `X-Forwarded-For` entry.
    pub fn with_client_ip_header(mut self, name: Option<HeaderName>) -> Self {
        self.client_ip_header = name;
        self
    }

    pub fn client_ip_header(&self) -> Option<&HeaderName> {
        self.client_ip_header.as_ref()
    }

    /// Replace the default workload exchange limits (`jti` replay cache, rate limits).
    pub fn with_workload_limits(mut self, limits: AbuseLimits) -> Self {
        self.workload_abuse = Arc::new(AbuseGuard::new(limits));
        self
    }

    /// The workload exchange replay cache and rate limiters.
    pub fn workload_abuse(&self) -> &AbuseGuard {
        &self.workload_abuse
    }

    /// The external workload token verifier, if one is configured.
    pub fn workload_verifier(&self) -> Option<&ExternalVerifier> {
        self.workload_verifier.as_deref()
    }

    /// Serve the hub `/mcp` route with `endpoint` (M1 task 2.1). Without one `/mcp` answers `401`.
    pub fn with_mcp(mut self, endpoint: McpEndpoint) -> Self {
        self.mcp = Some(Arc::new(endpoint));
        self
    }

    /// The hub MCP endpoint, if one is configured.
    pub fn mcp(&self) -> Option<&Arc<McpEndpoint>> {
        self.mcp.as_ref()
    }

    /// Accept `token` on the `/internal/v1` routes. Without one they answer `401` (fail closed).
    pub fn with_service_token(mut self, token: ServiceToken) -> Self {
        self.service_token = Some(Arc::new(token));
        self
    }

    /// The gateway service token, if one is configured.
    pub fn service_token(&self) -> Option<&ServiceToken> {
        self.service_token.as_deref()
    }

    /// Wrap secret-version DEKs with `kms` (S2 design decision 3).
    pub fn with_kms(mut self, kms: Arc<dyn DekWrapper>) -> Self {
        self.kms = Some(kms);
        self
    }

    /// The DEK wrapper, if one is configured.
    pub fn kms(&self) -> Option<&Arc<dyn DekWrapper>> {
        self.kms.as_ref()
    }

    pub fn dev_auth(&self) -> bool {
        self.dev_auth
    }

    /// Take project roles from `source` (a paid build's groups and project roles). Without one,
    /// every member is an admin of every project.
    pub fn with_project_access(mut self, source: Arc<dyn ProjectAccessSource>) -> Self {
        self.project_access = source;
        self
    }

    /// Take the roles members can hold beside the built-in ones, and the permissions the build adds, from `source`.
    /// Without one, only the built-in roles exist.
    ///
    /// # Panics
    /// When the source names a permission that exists already.
    pub fn with_role_source(mut self, source: Arc<dyn crate::authz::roles::RoleSource>) -> Self {
        self.roles = crate::authz::roles::Roles::new(source);
        self
    }

    /// The permissions there are, and what a member's role gives.
    pub fn roles(&self) -> &crate::authz::roles::Roles {
        &self.roles
    }

    /// Take paid sign-in rules (single sign-on connections) from `policy`. Without one, a workspace's own sign-in
    /// rules decide alone.
    pub fn with_sign_in_policy(
        mut self,
        policy: Arc<dyn crate::sign_in_policy::SignInPolicy>,
    ) -> Self {
        self.sign_in_policy = policy;
        self
    }

    /// The installed sign-in policy.
    pub fn sign_in_policy(&self) -> Arc<dyn crate::sign_in_policy::SignInPolicy> {
        Arc::clone(&self.sign_in_policy)
    }

    /// The project access seam, bound to this request's caller.
    pub fn access(&self, org: OrgBinding) -> Access {
        Access::new(Arc::clone(&self.project_access), org)
    }

    /// The installed project access source itself, for answers about someone other than the
    /// request's caller (a person's agent).
    pub fn project_access(&self) -> Arc<dyn ProjectAccessSource> {
        Arc::clone(&self.project_access)
    }

    /// Where environment seal keys are made (the core). Without one, `seal-key` answers `503`
    /// for an environment that has no key yet.
    pub fn with_seal_keys(mut self, source: Arc<dyn SealKeySource>) -> Self {
        self.seal_keys = Some(source);
        self
    }

    /// The seal key source, if configured.
    /// Where a saved secret's data key is sealed to a share link (the gateway). Without one, sharing a saved
    /// secret answers `503`; sharing a pasted value needs none.
    pub fn with_share_rewrap(mut self, source: Arc<dyn ShareRewrap>) -> Self {
        self.share_rewrap = Some(source);
        self
    }

    pub fn share_rewrap(&self) -> Option<&Arc<dyn ShareRewrap>> {
        self.share_rewrap.as_ref()
    }

    /// Where secret scanning finds out which stored secret a found key is (the gateway). Without one, a finding says
    /// only where the key is.
    pub fn with_scan_marks(mut self, source: Arc<dyn crate::scan_marks::ScanMarks>) -> Self {
        self.scan_marks = Some(source);
        self
    }

    pub fn scan_marks(&self) -> Option<&Arc<dyn crate::scan_marks::ScanMarks>> {
        self.scan_marks.as_ref()
    }

    /// Where data keys are sealed to a Kubernetes cluster (the gateway). Without one, adding a cluster answers `503`.
    pub fn with_cluster_rewrap(mut self, source: Arc<dyn ClusterRewrap>) -> Self {
        self.cluster_rewrap = Some(source);
        self
    }

    pub fn cluster_rewrap(&self) -> Option<&Arc<dyn ClusterRewrap>> {
        self.cluster_rewrap.as_ref()
    }

    /// Where the secrets a service account reads are sealed to its job (the gateway). Without one, a read answers `503`.
    pub fn with_read_rewrap(mut self, source: Arc<dyn crate::read_rewrap::ReadRewrap>) -> Self {
        self.read_rewrap = Some(source);
        self
    }

    pub fn read_rewrap(&self) -> Option<&Arc<dyn crate::read_rewrap::ReadRewrap>> {
        self.read_rewrap.as_ref()
    }

    /// Where "Restore this version" re-seals an older value as a new version (the gateway). Without one, restoring
    /// a version answers `503`.
    pub fn with_version_reseal(
        mut self,
        source: Arc<dyn crate::version_restore::VersionReseal>,
    ) -> Self {
        self.version_reseal = Some(source);
        self
    }

    pub fn version_reseal(&self) -> Option<&Arc<dyn crate::version_restore::VersionReseal>> {
        self.version_reseal.as_ref()
    }

    /// The gateway that tries an MCP server before it is saved (CV-1). Without one, no server can be connected.
    pub fn with_mcp_check(mut self, check: Arc<dyn McpCheck>) -> Self {
        self.mcp_check = Some(check);
        self
    }

    pub fn mcp_check(&self) -> Option<&Arc<dyn McpCheck>> {
        self.mcp_check.as_ref()
    }

    /// The gateway that says what a saved database's user can do. Without one, no database can be tested.
    pub fn with_database_check(mut self, check: Arc<dyn DatabaseCheck>) -> Self {
        self.database_check = Some(check);
        self
    }

    pub fn database_check(&self) -> Option<&Arc<dyn DatabaseCheck>> {
        self.database_check.as_ref()
    }

    /// Reads the MCP Registry live for Smith MCP's directory. Without it the directory lists the daily mirror only.
    pub fn with_mcp_registry(mut self, live: Arc<crate::mcp_registry_live::Live>) -> Self {
        self.mcp_registry = Some(live);
        self
    }

    pub fn mcp_registry(&self) -> Option<&Arc<crate::mcp_registry_live::Live>> {
        self.mcp_registry.as_ref()
    }

    /// The gateway that signs in with a connection before it is saved (CV-1). Without one, no connection can be made.
    pub fn with_integration_check(mut self, check: Arc<dyn IntegrationCheck>) -> Self {
        self.integration_check = Some(check);
        self
    }

    pub fn integration_check(&self) -> Option<&Arc<dyn IntegrationCheck>> {
        self.integration_check.as_ref()
    }

    /// The gateway's OAuth apps, for signing in to another system (S3). Without them, no OAuth sign-in starts.
    pub fn with_oauth_apps(mut self, apps: Arc<dyn crate::oauth_apps::OAuthApps>) -> Self {
        self.oauth_apps = Some(apps);
        self
    }

    pub fn oauth_apps(&self) -> Option<&Arc<dyn crate::oauth_apps::OAuthApps>> {
        self.oauth_apps.as_ref()
    }

    /// What a customer's AWS role trusts for an `aws-role` connection (S5b). Default: nothing, so no role sign-in.
    pub fn with_aws_trust(mut self, trust: crate::api::aws_role::AwsTrustSetup) -> Self {
        self.aws_trust = trust;
        self
    }

    /// The Google identity a customer's service account trusts for a `gcp-impersonation` connection. Default: none, so
    /// that sign-in is not offered.
    pub fn with_gcp_trust_principal(mut self, principal: Option<String>) -> Self {
        self.gcp_trust_principal = principal;
        self
    }

    pub fn gcp_trust_principal(&self) -> Option<&str> {
        self.gcp_trust_principal.as_deref()
    }

    pub fn aws_trust(&self) -> &crate::api::aws_role::AwsTrustSetup {
        &self.aws_trust
    }

    /// Where certificate authority keys are made (the core). Without one, making an authority answers `503`.
    pub fn with_ca_keys(mut self, source: Arc<dyn crate::pki::CaKeySource>) -> Self {
        self.ca_keys = Some(source);
        self
    }

    pub fn ca_keys(&self) -> Option<&Arc<dyn crate::pki::CaKeySource>> {
        self.ca_keys.as_ref()
    }

    /// Where certificate authorities sign after the root (the gateway). Without one, making an intermediate,
    /// issuing a certificate and signing a revocation list answer `503`.
    pub fn with_ca_signer(mut self, signer: Arc<dyn crate::pki::CaSigner>) -> Self {
        self.ca_signer = Some(signer);
        self
    }

    pub fn ca_signer(&self) -> Option<&Arc<dyn crate::pki::CaSigner>> {
        self.ca_signer.as_ref()
    }

    /// Where syncs to other systems run (the gateway). Without one, running a sync answers `503`.
    pub fn with_sync_runner(mut self, runner: Arc<dyn SyncRunner>) -> Self {
        self.sync_runner = Some(runner);
        self
    }

    pub fn sync_runner(&self) -> Option<&Arc<dyn SyncRunner>> {
        self.sync_runner.as_ref()
    }

    /// Where deliveries with a saved credential are sent from (the gateway, [`crate::delivery`]).
    pub fn with_deliverer(mut self, deliverer: Arc<dyn crate::delivery::Deliverer>) -> Self {
        self.deliverer = Some(deliverer);
        self
    }

    pub fn deliverer(&self) -> Option<&Arc<dyn crate::delivery::Deliverer>> {
        self.deliverer.as_ref()
    }

    pub fn seal_keys(&self) -> Option<&Arc<dyn SealKeySource>> {
        self.seal_keys.as_ref()
    }

    /// Serve the agent sign-in for MCP clients (c1-connect-agent). Without it the `/v1/oauth`
    /// routes answer `404`.
    pub fn with_agent_oauth(mut self, oauth: AgentOAuth) -> Self {
        self.agent_oauth = Some(Arc::new(oauth));
        self
    }

    /// Sign the console in with cookie sessions ([`crate::console_sessions::web`]). Without it the
    /// `/v1/auth/login` routes answer `404` and a session cookie is ignored.
    pub fn with_console_sessions(
        mut self,
        sessions: crate::console_sessions::web::ConsoleSessions,
    ) -> Self {
        self.console_sessions = Some(Arc::new(sessions));
        self
    }

    /// The console's cookie sessions, if configured.
    pub fn console_sessions(&self) -> Option<&crate::console_sessions::web::ConsoleSessions> {
        self.console_sessions.as_deref()
    }

    /// The console's OAuth client where the browser signs in by itself, without cookie sessions.
    pub fn with_console_client(mut self, client_id: &str) -> Self {
        self.console_client = Some(client_id.into());
        self
    }

    /// The OAuth client the console's tokens are issued to, if this install says which it is.
    pub fn console_client(&self) -> Option<&str> {
        self.console_sessions()
            .map(|c| c.client_id())
            .or(self.console_client.as_deref())
    }

    /// Keep 2FA codes, and the sends their limits count, in the shared session store instead of
    /// Postgres ([`crate::second_step`]).
    pub fn with_code_store(mut self, store: Arc<crate::console_sessions::RedisSessions>) -> Self {
        self.code_store = Some(store);
        self
    }

    /// The shared store 2FA codes are kept in, if any.
    pub fn code_store(&self) -> Option<&crate::console_sessions::RedisSessions> {
        self.code_store.as_deref()
    }

    /// The agent sign-in's addresses, if configured.
    pub fn agent_oauth(&self) -> Option<&AgentOAuth> {
        self.agent_oauth.as_deref()
    }

    /// Send notification email with `mailer` (N1). Without one there is no email channel: no
    /// email delivery is written and the console says email is not available.
    pub fn with_mailer(mut self, mailer: Arc<dyn Mailer>) -> Self {
        self.mailer = Some(mailer);
        self
    }

    /// Email a user who signs up on their own how to start. A self-hosted install does not: its people are invited.
    pub fn with_welcome_email(mut self) -> Self {
        self.welcomes = true;
        self
    }

    /// Whether a user who signs up gets the welcome email.
    pub fn welcomes(&self) -> bool {
        self.welcomes
    }

    /// Read release toggles from `flags` (a hosted build's store). Without one, every flag answers with the
    /// default written in the code.
    pub fn with_flags(mut self, flags: Arc<dyn ls_flags::FlagReader>) -> Self {
        self.flags = flags;
        self
    }

    /// The release toggles.
    pub fn flags(&self) -> &Arc<dyn ls_flags::FlagReader> {
        &self.flags
    }

    /// The mail transport, if one is configured.
    pub fn mailer(&self) -> Option<&Arc<dyn Mailer>> {
        self.mailer.as_ref()
    }

    /// The console's origin (`LOCKSMITH_CONSOLE_URL`), for the links in notification email.
    pub fn console_url(&self) -> Option<&str> {
        self.agent_oauth.as_deref().map(|o| o.console_url.as_str())
    }

    /// The console's origin for a link sent by email: [`Self::console_url`], unless it is a loopback address such as
    /// `http://localhost:8080`, which opens nothing on the reader's own computer. An install left on that default
    /// emails no links; links the console shows for copying use the address in the browser instead.
    pub fn emailed_console_url(&self) -> Option<&str> {
        self.console_url().filter(|u| !is_loopback_url(u))
    }

    /// Cap how many workspaces one person may own (`LOCKSMITH_MAX_OWNED_WORKSPACES`): `POST /v1/orgs` refuses one more.
    pub fn with_max_owned_workspaces(mut self, max: u32) -> Self {
        self.max_owned_workspaces = Some(max);
        self
    }

    /// The most workspaces one person may own, when capped.
    pub fn max_owned_workspaces(&self) -> Option<u32> {
        self.max_owned_workspaces
    }

    /// Run as a self-hosted install with one workspace ([`crate::install`]): setup link, invite-only sign-up, no
    /// other orgs.
    pub fn with_single_workspace(mut self, single: Arc<crate::install::SingleWorkspace>) -> Self {
        self.single = Some(single);
        self
    }

    /// Tell owners and admins about newer releases ([`crate::update_check`]); a self-hosted install only.
    pub fn with_update_check(mut self, check: crate::update_check::UpdateCheck) -> Self {
        self.update_check = Some(check);
        self
    }

    /// The update check, when this install runs one.
    pub fn update_check(&self) -> Option<&crate::update_check::UpdateCheck> {
        self.update_check.as_ref()
    }

    /// Serve this process's ring of recent log events to the workspace's owners and admins
    /// (`/v1/admin/diagnostics/logs`). Only a self-hosted install with one workspace sets it: the
    /// ring holds every request's events, so on a shared install it would show one workspace
    /// another's.
    pub fn with_diagnostics(mut self, ring: Arc<ls_service::telemetry::LogRing>) -> Self {
        self.diagnostics = Some(ring);
        self
    }

    /// The ring the diagnostics routes read, when this install serves them: only with one
    /// workspace, even if a ring was set.
    pub fn diagnostics(&self) -> Option<&Arc<ls_service::telemetry::LogRing>> {
        self.diagnostics
            .as_ref()
            .filter(|_| self.single_workspace().is_some())
    }

    /// The single-workspace state, when this is such an install.
    pub fn single_workspace(&self) -> Option<&Arc<crate::install::SingleWorkspace>> {
        self.single.as_ref()
    }

    /// How a new identity gets in ([`crate::users::resolve_with`]).
    pub fn admission(&self) -> crate::users::Admission {
        if self.single.is_some() {
            crate::users::Admission::Invited
        } else {
            crate::users::Admission::Open
        }
    }

    /// The database, reachable only through tenant transactions ([`Database::with_org`]).
    pub fn db(&self) -> &Database {
        &self.db
    }
}

/// The OpenAPI document and routes, declared once. Needs no state or database.
fn api_router() -> OpenApiRouter<AppState> {
    OpenApiRouter::with_openapi(ApiDoc::openapi())
        .routes(routes!(healthz))
        .routes(routes!(readyz))
        .merge(crate::api::router())
}

/// The OpenAPI 3.1 document for the whole service, built from the router definitions.
pub fn openapi() -> serde_json::Value {
    public_ids_in_spec(&api_router().split_for_parts().1)
}

/// The handlers declare uuids, but a client of a `/v1` route sends and gets public ids
/// ([`crate::public_id_layer`]): drop `format: uuid` from everything a non-internal path reaches. Schemas only
/// `/internal` routes use keep it.
fn public_ids_in_spec(api: &utoipa::openapi::OpenApi) -> serde_json::Value {
    use serde_json::Value;
    fn refs(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Object(m) => {
                if let Some(Value::String(r)) = m.get("$ref")
                    && let Some(name) = r.strip_prefix("#/components/schemas/")
                {
                    out.push(name.to_owned());
                }
                m.values().for_each(|x| refs(x, out));
            }
            Value::Array(a) => a.iter().for_each(|x| refs(x, out)),
            _ => {}
        }
    }
    fn strip(v: &mut Value) {
        match v {
            Value::Object(m) => {
                if m.get("format").and_then(Value::as_str) == Some("uuid") {
                    m.remove("format");
                }
                m.values_mut().for_each(strip);
            }
            Value::Array(a) => a.iter_mut().for_each(strip),
            _ => {}
        }
    }
    let mut doc = serde_json::to_value(api).unwrap_or(Value::Null);
    let mut todo = Vec::new();
    if let Some(Value::Object(paths)) = doc.get_mut("paths") {
        for (path, item) in paths.iter_mut() {
            if !path.starts_with("/internal") {
                refs(item, &mut todo);
                strip(item);
            }
        }
    }
    let mut seen = std::collections::BTreeSet::new();
    while let Some(name) = todo.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        if let Some(schema) = doc.pointer_mut(&format!("/components/schemas/{name}")) {
            refs(schema, &mut todo);
            strip(schema);
        }
    }
    doc
}

/// Routes without layers or state applied: the `/v1` API, health, and `/openapi.json`.
pub fn routes() -> Router<AppState> {
    let (router, api) = api_router().split_for_parts();
    let api = public_ids_in_spec(&api);
    let needs = crate::authz::routes::Table::of(&api);
    router
        .route("/openapi.json", get(move || async move { Json(api) }))
        // On the routes only: an unknown path stays a `404`.
        .route_layer(axum::middleware::from_fn(move |request, next| {
            crate::authz::routes::gate(needs.clone(), request, next)
        }))
        .fallback(fallback)
}

/// CORS for the desktop app's webview (Tauri origins) and the web console's configured origins
/// (`LOCKSMITH_WEB_ORIGINS`). Both call this API cross-origin with a bearer token or the dev
/// header, so the preflight must succeed; no other origin is allowed. No credentials mode: the
/// API reads no cookie.
fn cors(web: &[HeaderValue]) -> CorsLayer {
    let origins = [
        "tauri://localhost",
        "http://tauri.localhost",
        "https://tauri.localhost",
    ]
    .map(HeaderValue::from_static)
    .into_iter()
    .chain(web.iter().cloned());
    CorsLayer::new()
        .allow_origin(AllowOrigin::list(origins))
        .allow_methods([
            Method::GET,
            Method::POST,
            Method::PUT,
            Method::PATCH,
            Method::DELETE,
            Method::OPTIONS,
        ])
        .allow_headers([
            HeaderName::from_static("content-type"),
            HeaderName::from_static("authorization"),
            HeaderName::from_static("x-locksmith-dev-org"),
            HeaderName::from_static("x-locksmith-org"),
            // W3C trace context from the console, so a browser trace continues here
            // (`telemetry::continue_trace` keeps only the trace id and `ls.session_id`).
            HeaderName::from_static("traceparent"),
            HeaderName::from_static("tracestate"),
            HeaderName::from_static("baggage"),
            HeaderName::from_static("sentry-trace"),
        ])
}

/// Apply the standard layer stack and state to a router.
pub fn with_layers(router: Router<AppState>, state: AppState) -> Router {
    let id_header = HeaderName::from_static(REQUEST_ID_HEADER);
    let router = router.merge(mcp_endpoint::router(&state));
    let cors = cors(&state.web_origins);
    let edge = state.clone();
    // Under the time limit below, on the routes only.
    let router = router.route_layer(axum::middleware::from_fn_with_state(
        edge.clone(),
        crate::authz::refusals::record,
    ));
    let router = router.route_layer(axum::middleware::from_fn(crate::api_keys::remember));
    let inner = router.with_state(state).layer(
        ServiceBuilder::new()
            .layer(SetRequestIdLayer::new(id_header.clone(), MakeRequestUuid))
            .layer(
                TraceLayer::new_for_http()
                    .make_span_with(request_span)
                    .on_response(record_response)
                    // The closing line already carries a failure, at its own level.
                    .on_failure(()),
            )
            .layer(PropagateRequestIdLayer::new(id_header))
            .layer(axum::middleware::from_fn_with_state(
                edge.db().wait(),
                timeout,
            ))
            .layer(axum::middleware::from_fn_with_state(
                edge.clone(),
                crate::http_guard::guard,
            ))
            .layer(RequestBodyLimitLayer::new(BODY_LIMIT_BYTES))
            .layer(cors),
    );
    // Public ids are swapped before the inner router matches a route, so its path parameters are the uuids.
    let outer = Router::new()
        .fallback_service(inner)
        .layer(axum::middleware::from_fn_with_state(
            edge.clone(),
            crate::public_id_layer::translate,
        ))
        // A console session cookie becomes the request's bearer token before anything reads it.
        .layer(axum::middleware::from_fn_with_state(
            edge.clone(),
            crate::console_sessions::web::attach,
        ));
    #[cfg(feature = "test-uuid-responses")]
    let outer = outer.layer(axum::middleware::from_fn_with_state(
        edge,
        crate::public_id_layer::back_to_uuids,
    ));
    #[cfg(not(feature = "test-uuid-responses"))]
    drop(edge);
    // Outermost: on Lambda, push the request's metrics before the function is frozen (no-op elsewhere).
    outer.layer(axum::middleware::from_fn(
        ls_service::telemetry::flush_metrics_after,
    ))
}

/// The full application.
pub fn build(state: AppState) -> Router {
    with_layers(routes(), state)
}

async fn fallback() -> ApiError {
    ApiError::not_found()
}

/// Liveness: `200` whenever the process serves requests.
#[utoipa::path(get, path = "/healthz", operation_id = "get_healthz", tag = "health", summary = "Liveness probe",
    responses((status = 200, description = "The process is up")))]
async fn healthz() -> (axum::Extension<Probe>, StatusCode) {
    (axum::Extension(Probe), StatusCode::OK)
}

/// Readiness: `200` once migrations are applied and Postgres answers.
#[utoipa::path(get, path = "/readyz", operation_id = "get_readyz", tag = "health", summary = "Readiness probe",
    responses((status = 200, description = "Ready"), (status = 503, description = "Not ready")))]
async fn readyz(State(state): State<AppState>) -> (axum::Extension<Probe>, StatusCode) {
    let status = if state.readiness.is_ready() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (axum::Extension(Probe), status)
}

/// Marks a health probe's response: its "request finished" line is logged at debug, since a
/// container runtime asks every few seconds.
#[derive(Clone, Copy)]
struct Probe;

/// Server span named by route template (`GET /v1/projects/{id}`), never by the raw path.
/// Records only method, route and the request id; the status and who asked are filled in later. No headers or bodies,
/// apart from a UUID `x-request-id` and the W3C `traceparent` and `baggage` it continues (a valid `ls.session_id`
/// becomes `session_id`).
fn request_span(req: &Request) -> tracing::Span {
    let method = req.method().as_str();
    let route = req
        .extensions()
        .get::<MatchedPath>()
        .map_or("unmatched", MatchedPath::as_str);
    let span = tracing::info_span!(
        "http.request",
        otel.name = %format_args!("{method} {route}"),
        otel.kind = "server",
        http.request.method = method,
        http.route = route,
        http.response.status_code = tracing::field::Empty,
        request_id = ls_service::telemetry::requests::request_id(req.headers()),
        org_id = tracing::field::Empty,
        user_id = tracing::field::Empty,
        session_id = tracing::field::Empty,
    );
    ls_service::telemetry::continue_trace(&span, req.headers());
    span
}

fn record_response<B>(res: &Response<B>, latency: Duration, span: &tracing::Span) {
    let probe = res.extensions().get::<Probe>().is_some();
    ls_service::telemetry::request_finished(span, res, latency, probe);
}

/// Whether `url`'s host is `localhost` or a loopback address.
pub fn is_loopback_url(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if let Some(v6) = host.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        host.split(':').next().unwrap_or("")
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    host == "localhost"
        || host.ends_with(".localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
}

#[cfg(test)]
mod loopback_tests {
    #[test]
    fn localhost_addresses_are_loopback() {
        for u in [
            "http://localhost:8080",
            "http://LOCALHOST/",
            "http://127.0.0.1:8080/x",
            "http://[::1]:8080",
            "http://0.0.0.0:8080",
            "http://app.localhost",
        ] {
            assert!(super::is_loopback_url(u), "{u}");
        }
        for u in [
            "https://locksmith.corp.internal",
            "http://10.0.0.5:8080",
            "https://vault.acme.test/",
        ] {
            assert!(!super::is_loopback_url(u), "{u}");
        }
    }
}

#[cfg(test)]
mod timeout_tests {
    use super::*;
    use crate::db::PoolSettings;

    #[test]
    fn only_running_a_sync_waits_longer() {
        let usual = PoolSettings::default().acquire_timeout;
        let limit = |method: Method, path: &str| request_timeout(&method, path, usual);
        let id = "/v1/syncs/0190a0b0-0000-7000-8000-000000000000/run";
        assert_eq!(limit(Method::POST, id), SYNC_RUN_TIMEOUT);
        assert_eq!(limit(Method::GET, id), REQUEST_TIMEOUT);
        assert_eq!(limit(Method::POST, "/v1/syncs/x/run/more"), REQUEST_TIMEOUT);
        assert_eq!(limit(Method::POST, "/v1/syncs//run"), REQUEST_TIMEOUT);
        assert_eq!(limit(Method::POST, "/v1/syncs"), REQUEST_TIMEOUT);
    }

    #[test]
    fn a_request_outlasts_the_wait_for_a_paused_database() {
        let wait = PoolSettings::on_demand().acquire_timeout;
        let limit = request_timeout(&Method::GET, "/v1/projects", wait);
        assert!(limit > wait);
        // The gateway waits 50 s for this API and a CDN in front of it 60 s.
        assert!(limit < Duration::from_secs(50));
    }
}
