// Docs links for the places where a user decides something: forms, side panels and settings that change how
// Locksmith behaves. Page headers stay without one, since a list page needs no reading up.
import { createElement } from "react";
import { DocsChip } from "@locksmith-hq/ui/docs-chip";

const BASE: string = import.meta.env.VITE_DOCS_URL ?? "https://docs.withlocksmith.com";

const TOPICS = {
  projects: "secrets/projects-and-environments",
  environments: "secrets/projects-and-environments",
  secrets: "secrets/add-and-edit-secrets",
  share: "secrets/share-links",
  integrations: "reference/integrations",
  kubernetes: "secrets/kubernetes-sync",
  grants: "agent-gateway/agent-policy",
  mcp: "agent-gateway/mcp-servers",
  connect: "get-started/connect-an-agent",
  "service-accounts": "secrets/run-with-secrets#in-a-ci-job-or-on-a-server",
  certificates: "self-hosting/certificates",
  "sign-in": "sign-in/two-factor-authentication",
  sso: "sign-in/single-sign-on",
  "ip-allowlist": "sign-in/ip-allowlist",
  scim: "sign-in/single-sign-on#scim-provisioning",
  audit: "self-hosting/audit-streaming",
} as const;

export type DocsTopic = keyof typeof TOPICS;

/** The docs page for a topic. */
export function docsUrl(topic: DocsTopic): string {
  const [page, anchor] = TOPICS[topic].split("#");
  return `${BASE.replace(/\/$/, "")}/${page}/${anchor ? `#${anchor}` : ""}`;
}

/** A Docs chip for a form or a decision: put it under the description of what it explains. */
export function DocsLink({ topic }: { topic: DocsTopic }) {
  return createElement(DocsChip, { href: docsUrl(topic), className: "w-fit" });
}
