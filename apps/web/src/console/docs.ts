// Where the docs explain each part of the console. A page whose address starts with a prefix here gets a Docs chip
// in its header (Head in kit.tsx); the longest prefix wins. Not every page needs one: only the ones worth reading up on.
import { useEffect, useState } from "react";

const BASE: string = import.meta.env.VITE_DOCS_URL ?? "https://docs.withlocksmith.com";

const DOCS: [prefix: string, page: string][] = [
  ["#/secrets", "secrets/add-and-edit-secrets"],
  ["#/projects", "secrets/projects-and-environments"],
  ["#/environments", "secrets/projects-and-environments"],
  ["#/sharing", "secrets/share-links"],
  ["#/integrations", "reference/integrations"],
  ["#/mcp", "get-started/connect-an-agent"],
  ["#/access", "agent-gateway/how-it-works"],
  ["#/access/sessions", "agent-gateway/sessions"],
  ["#/access/grants", "agent-gateway/agent-policy"],
  ["#/access/activity", "agent-gateway/audit-log"],
  ["#/access/mcp-servers", "agent-gateway/mcp-servers"],
  ["#/activity", "agent-gateway/audit-log"],
  ["#/settings/sign-in", "security/sign-in-codes"],
  ["#/settings/sso", "self-hosting/single-sign-on"],
  ["#/settings/scim", "self-hosting/single-sign-on#scim-provisioning"],
  ["#/settings/audit", "self-hosting/audit-streaming"],
  ["#/app/certs", "self-hosting/certificates"],
  ["#/app/keys", "self-hosting/kms"],
];

/** The docs page for an address, if it has one. */
export function docsFor(address: string): string | undefined {
  const hit = DOCS.filter(([p]) => address === p || address.startsWith(`${p}/`)).sort(
    (a, b) => b[0].length - a[0].length,
  )[0];
  if (!hit) return undefined;
  const [page, anchor] = hit[1].split("#");
  return `${BASE.replace(/\/$/, "")}/${page}/${anchor ? `#${anchor}` : ""}`;
}

/** The docs page for the page on screen. */
export function useDocs(): string | undefined {
  const [address, setAddress] = useState(() => location.hash);
  useEffect(() => {
    const on = () => setAddress(location.hash);
    addEventListener("hashchange", on);
    return () => removeEventListener("hashchange", on);
  }, []);
  return docsFor(address);
}
