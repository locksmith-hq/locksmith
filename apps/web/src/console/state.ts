// What the console's shell holds and hands to its pages.
import * as seed from "./data";
import type { Agent, Secret, Session } from "./data";
import type { PermissionKey } from "./permissions";
import type { BlockEnd } from "./AgentBlock";

export interface Acl {
  viewer: (typeof seed.members)[number];
  /** An owner or admin, by their built-in role: only for what follows the role itself. Else ask `can`. */
  isAdmin: boolean;
  /** Whether the viewer (or the member the sample previews) holds a workspace permission. */
  can: (permission: PermissionKey) => boolean;
  pm: typeof seed.projectMembers;
  setPm: React.Dispatch<React.SetStateAction<typeof seed.projectMembers>>;
  roleIn: (projectId: string) => seed.ProjectRole | undefined;
  /** Sample data only: look at the console as another member to see what they would see. */
  preview: (memberIndex: number) => void;
}

export interface Db {
  sessions: Session[];
  secrets: Secret[];
  agents: Agent[];
  paused: boolean;
  revoke: (ids: string[]) => void;
  block: (agent: string, d: BlockEnd) => void;
  unblock: (agent: string) => void;
  pause: () => void;
  resume: () => void;
  setSecrets: React.Dispatch<React.SetStateAction<Secret[]>>;
  setAgents: React.Dispatch<React.SetStateAction<Agent[]>>;
  say: (note: string) => void;
}
