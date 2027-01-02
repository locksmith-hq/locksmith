// Shapes that the console's changes and lists share.
import type { Client } from "@locksmith/control-plane-client";

/** A workspace's sign-in rules as the API takes them. */
export interface SignInRules {
  allow_password: boolean;
  allow_google: boolean;
  allow_github: boolean;
  require_email_code: boolean;
}
export interface SignInRulesView extends SignInRules {
  can_send: boolean;
}

/** One export of every value in the workspace, as asked for by `smith export --workspace`. It holds no value. */
export interface WorkspaceExportView {
  id: string;
  code: string;
  state: "waiting" | "approved" | "denied" | "expired";
  item_count: number;
  created_at: string;
  expires_at: string;
}

export type ApiOf<K extends keyof Client> = Awaited<ReturnType<Extract<Client[K], (...a: never[]) => unknown>>>;
export type AgentProfileOf = ApiOf<"listAgentProfiles">["items"][number];
