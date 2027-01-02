//! What every route can reach: the database, who may sign in, and the optional parts a build adds.

use std::sync::Arc;

use axum::http::{HeaderName, HeaderValue};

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
use crate::mcp_endpoint::McpEndpoint;
use crate::notify::mailer::Mailer;
use crate::project_access::{Access, OpenAccess, ProjectAccessSource};
use crate::readiness::Readiness;
use crate::seal_keys::SealKeySource;
use crate::share_rewrap::ShareRewrap;
use crate::sync_run::SyncRunner;

use super::{AgentOAuth, is_loopback_url};

mod services;

/// Shared, cheaply cloneable application state.
#[derive(Clone)]
pub struct AppState {
    dev_auth: bool,
    pub(super) readiness: Arc<dyn Readiness>,
    db: Database,
    kms: Option<Arc<dyn DekWrapper>>,
    service_token: Option<Arc<ServiceToken>>,
    agent_signer: Option<Arc<AgentTokenSigner>>,
    human_auth: Option<Arc<HumanAuth>>,
    workload_verifier: Option<Arc<ExternalVerifier>>,
    workload_abuse: Arc<AbuseGuard>,
    mcp: Option<Arc<McpEndpoint>>,
    issuer_admin: Option<Arc<IssuerAdmin>>,
    pub(super) web_origins: Vec<HeaderValue>,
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
