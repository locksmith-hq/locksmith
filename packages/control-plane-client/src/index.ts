// Control-plane client for agents and grants. Types and transport come from @locksmith/sdk.
// Nothing here logs or persists a response body: the enrollment secret only ever lives in
// the object returned to the caller.
import { agentCalls, type AgentCalls } from "./calls/agent";
import { approvalCalls, type ApprovalCalls } from "./calls/approval";
import { type WorkspaceCalls, workspaceCalls } from "./calls/workspace";
import { memberCalls, type MemberCalls } from "./calls/member";
import { projectCalls, type ProjectCalls } from "./calls/project";
import { accessCalls, type AccessCalls } from "./calls/access";
import { secretCalls, type SecretCalls } from "./calls/secret";
import { serviceAccountCalls, type ServiceAccountCalls } from "./calls/service-account";
import { integrationCalls, type IntegrationCalls } from "./calls/integration";
import { kmsCalls, type KmsCalls } from "./calls/kms";
import { mcpServerCalls, type McpServerCalls } from "./calls/mcp-server";
import { scanCalls, type ScanCalls } from "./calls/scan";
import { connect, type CookieSession } from "./http";

export * from "./types";
export * from "./bindings";
export * from "./platforms";
export * from "./error";
export type { CookieSession } from "./http";

export interface Client
  extends
    AgentCalls,
    ApprovalCalls,
    WorkspaceCalls,
    MemberCalls,
    ProjectCalls,
    AccessCalls,
    SecretCalls,
    ServiceAccountCalls,
    IntegrationCalls,
    KmsCalls,
    McpServerCalls,
    ScanCalls {}

/**
 * `getToken` supplies the human bearer token (read per request, so a renewed token is used).
 * With a token the dev org header is not sent: the control plane takes the person from the token,
 * and `orgId`, when not empty, is sent as `X-Locksmith-Org` to choose one of their organizations.
 * `cookie` is the same for a console signed in by its session cookie (same origin only): the browser
 * sends the cookie, and no token or dev header goes with it.
 */
export function createClient(
  orgId: string,
  baseUrl = "",
  getToken?: () => string | undefined,
  cookie?: CookieSession,
): Client {
  const http = connect(orgId, baseUrl, getToken, cookie);
  return {
    ...agentCalls(http),
    ...approvalCalls(http),
    ...workspaceCalls(http),
    ...memberCalls(http),
    ...projectCalls(http),
    ...accessCalls(http),
    ...secretCalls(http),
    ...serviceAccountCalls(http),
    ...integrationCalls(http),
    ...kmsCalls(http),
    ...mcpServerCalls(http),
    ...scanCalls(http),
  };
}
