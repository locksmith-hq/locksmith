import type { NotificationPayload, NotifyKind, NotifyLevel } from "./notifications.schemas.js";

export interface Described {
  title: string;
  body: string;
  level: NotifyLevel;
  product: string;
}

const who = (p: NotificationPayload) =>
  p.actor?.type === "service" ? "Locksmith" : p.actor ? p.actor.name : "Someone";
const agent = (p: NotificationPayload) => p.object_name ?? "an agent";

/**
 * The words of a notification, from its allow-listed payload only. Used for the inbox and every email, so both say
 * the same thing. Never reads anything but the payload: no lookup, no secret.
 */
const TEXT: Record<NotifyKind, (p: NotificationPayload) => Described> = {
  "agents.paused": (p) => ({
    title: "All agents are paused",
    body: `${who(p)} paused every agent in this workspace. Locksmith refuses all of their requests until someone resumes them.`,
    level: "urgent",
    product: "Agent Gateway",
  }),
  "agents.resumed": (p) => ({
    title: "Agents are running again",
    body: `${who(p)} resumed the agents in this workspace. Their grants apply again.`,
    level: "info",
    product: "Agent Gateway",
  }),
  "session.revoked": (p) =>
    p.object_name
      ? {
          title: `A session of ${agent(p)} was revoked`,
          body: `${who(p)} ended one live session of ${agent(p)}. Its token is refused from now on; the agent keeps its grants.`,
          level: "action",
          product: "Agent Gateway",
        }
      : {
          title: "Every live agent session was revoked",
          body: `${who(p)} ended ${p.count ?? 0} live ${p.count === 1 ? "session" : "sessions"}. Agents keep their grants and can start new sessions.`,
          level: "action",
          product: "Agent Gateway",
        },
  "agent.deleted": (p) => ({
    title: `${p.object_name ?? "An agent"} was deleted`,
    body: `${who(p)} deleted the agent. Its tokens and grants no longer work.`,
    level: "info",
    product: "Agent Gateway",
  }),
  "grant.revoked": (p) => ({
    title: `A grant of ${agent(p)} was revoked`,
    body: `${who(p)} revoked one of its grants. Requests that relied on it are refused from now on.`,
    level: "info",
    product: "Agent Gateway",
  }),
  "relay.denied": (p) => ({
    title: `A request from ${p.actor?.type === "agent" ? p.actor.name : "an agent"} was blocked`,
    body: "The gateway refused it, so no secret left Locksmith. Check the agent's grants if it should have worked.",
    level: "action",
    product: "Agent Gateway",
  }),
  "git.denied": (p) => ({
    title: `A git request from ${p.actor?.type === "agent" ? p.actor.name : "an agent"} was blocked`,
    body: "The gateway refused it, so no credential left Locksmith. Check the agent's grants if it should have worked.",
    level: "action",
    product: "Agent Gateway",
  }),
  "notification.test": () => ({
    title: "Email alerts work",
    body: "This is the test you asked for. Security alerts for this workspace will reach this address.",
    level: "info",
    product: "Organization",
  }),
  "honey.triggered": (p) => ({
    title: "A honey token was used",
    body: `${p.actor?.type === "agent" ? p.actor.name : "Someone"} used a decoy secret${p.object_name ? ` (${p.object_name})` : ""}. Treat it as a leak: whoever holds it should not.`,
    level: "urgent",
    product: "Security",
  }),
};

export function describe(p: NotificationPayload): Described {
  return TEXT[p.kind](p);
}
