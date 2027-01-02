//! The parts of the state that do work for a route: the gateway and its checks, sync, certificates, delivery.

use std::sync::Arc;

use crate::cluster_rewrap::ClusterRewrap;
use crate::database_check::DatabaseCheck;
use crate::integration_check::IntegrationCheck;
use crate::mcp_check::McpCheck;
use crate::seal_keys::SealKeySource;
use crate::share_rewrap::ShareRewrap;
use crate::sync_run::SyncRunner;

use super::AppState;

impl AppState {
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
}
