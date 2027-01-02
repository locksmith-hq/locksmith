/**
 * Variables the self-hosted services read that this reference leaves out on purpose, with the reason. The check
 * fails on a variable that is in neither list, so a new one is either documented or explained here.
 */
export const notForSelfHosting = {
  LOCKSMITH_CLUSTER_URL:
    "Read by the Kubernetes operator in a cluster that pulls secrets; its Helm chart sets it (secrets/kubernetes-sync).",
  LOCKSMITH_CLUSTER_TOKEN:
    "Read by the Kubernetes operator in a cluster that pulls secrets; its Helm chart sets it (secrets/kubernetes-sync).",
  LOCKSMITH_KUBERNETES_SECRET:
    "Read by the Kubernetes operator in a cluster that pulls secrets; its Helm chart sets it (secrets/kubernetes-sync).",
  LOCKSMITH_KUBERNETES_INTERVAL:
    "Read by the Kubernetes operator in a cluster that pulls secrets; its Helm chart sets it (secrets/kubernetes-sync).",
  // Development only.
  LOCKSMITH_DEV_AUTH: "development sign-in without an issuer; refused by release builds",
  LOCKSMITH_ALLOW_DEV_AUTH: "development sign-in without an issuer; refused by release builds",
  LOCKSMITH_WORKLOAD_ALLOW_PRIVATE_ISSUERS: "local development with a stub workload issuer",
  LOCKSMITH_CORE_WORKLOAD_ALLOW_PRIVATE_ISSUERS: "local development with a stub workload issuer",
  LOCKSMITH_GATEWAY_AWS_STS_ENDPOINT: "tests against a local AWS emulator",
  LOCKSMITH_GATEWAY_SSM_ENDPOINT: "tests against a local AWS emulator",
  // Other key stores: a self-hosted install keeps its keys in the data volume.
  OPENBAO_ADDR: "OpenBao key store, used by the development stack",
  OPENBAO_CONTROL_PLANE_TOKEN: "OpenBao key store, used by the development stack",
  OPENBAO_GATEWAY_TOKEN: "OpenBao key store, used by the development stack",
  OPENBAO_TRANSIT_KEY: "OpenBao key store, used by the development stack",
  OPENBAO_TRANSIT_KEY_VERSION: "OpenBao key store, used by the development stack",
  OPENBAO_AUDIT_CHECKPOINT_TOKEN: "OpenBao key store, used by the development stack",
  OPENBAO_AUDIT_CHECKPOINT_KEY: "OpenBao key store, used by the development stack",
  LOCKSMITH_CORE_OPENBAO_ADDR: "OpenBao key store, used by the development stack",
  LOCKSMITH_CORE_OPENBAO_TOKEN: "OpenBao key store, used by the development stack",
  LOCKSMITH_CORE_OPENBAO_DEK_TOKEN: "OpenBao key store, used by the development stack",
  LOCKSMITH_CORE_DEK_KEY: "OpenBao key store, used by the development stack",
  LOCKSMITH_CORE_DEK_KEY_VERSION: "OpenBao key store, used by the development stack",
  LOCKSMITH_CORE_CHECKPOINT_KEY: "OpenBao key store, used by the development stack",
  LOCKSMITH_AWS_KMS_KEY_ARN: "AWS KMS key store of the hosted service",
  LOCKSMITH_AWS_KMS_KEY_NAME: "AWS KMS key store of the hosted service",
  LOCKSMITH_AWS_KMS_KEY_VERSION: "AWS KMS key store of the hosted service",
  LOCKSMITH_CORE_AWS_KMS_KEY_ARN: "AWS KMS key store of the hosted service",
  LOCKSMITH_CORE_AWS_KMS_KEY_NAME: "AWS KMS key store of the hosted service",
  LOCKSMITH_CORE_AWS_KMS_KEY_VERSION: "AWS KMS key store of the hosted service",
  LOCKSMITH_GATEWAY_AWS_KMS_KEY_ARN: "AWS KMS key store of the hosted service",
  LOCKSMITH_GATEWAY_AWS_KMS_KEY_NAME: "AWS KMS key store of the hosted service",
  // Hosted service plumbing.
  AWS_REGION: "AWS KMS and mail queue of the hosted service",
  AWS_ACCESS_KEY_ID: "AWS KMS and mail queue of the hosted service",
  AWS_SECRET_ACCESS_KEY: "AWS KMS and mail queue of the hosted service",
  AWS_SESSION_TOKEN: "AWS KMS and mail queue of the hosted service",
  LOCKSMITH_MAIL_QUEUE_URL: "mail queue of the hosted service; a self-hosted install uses SMTP",
  LOCKSMITH_GATEWAY_SSM_ENV: "the hosted gateway reads its settings from AWS SSM",
  LOCKSMITH_GATEWAY_CONTROL_PLANE_SIGV4: "the hosted server sits behind an AWS-signed endpoint",
  LOCKSMITH_GATEWAY_UPKEEP: "`request` is for hosts that freeze the process between requests",
  LOCKSMITH_GATEWAY_MCP_STATELESS: "for several gateway instances behind one address",
  LOCKSMITH_TERMS_VERSION: "the hosted service's terms of service, which its users accept in the console",
  LOCKSMITH_TERMS_URL: "the hosted service's terms of service, which its users accept in the console",
  // The core runs inside the server process and takes the server's settings.
  LOCKSMITH_CORE_BIND: "the core runs inside the server and needs no listener",
  LOCKSMITH_CORE_SERVICE_TOKEN: "the core runs inside the server and needs no listener",
  LOCKSMITH_CORE_DATABASE_URL: "the core in the server uses `DATABASE_URL`",
  LOCKSMITH_CORE_AGENT_SIGNING_KEY: "the core in the server uses `LOCKSMITH_AGENT_SIGNING_KEY`",
  LOCKSMITH_CORE_CHECKPOINT_ML_DSA_SEED: "only with the OpenBao key store",
  LOCKSMITH_CORE_URL: "for a core in its own process; the server runs it inside",
  // The gateway's fixed-workspace mode; the image runs it in token mode.
  LOCKSMITH_GATEWAY_BINDINGS: "only with `LOCKSMITH_GATEWAY_ORG_MODE=fixed`, which the image does not use",
  LOCKSMITH_GATEWAY_BINDINGS_TOML: "only with `LOCKSMITH_GATEWAY_ORG_MODE=fixed`, which the image does not use",
};
