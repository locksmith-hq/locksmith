import { z } from "zod";

/**
 * The closed set of notifiable events (N1 decision 2), named after the audit kinds they come from. Budget alerts
 * join when T9 records a budget event in the ledger; approvals when T4 does.
 */
export const NotifyKind = z.enum([
  "relay.denied",
  "git.denied",
  "grant.revoked",
  "agent.deleted",
  "honey.triggered",
  "agents.paused",
  "agents.resumed",
  "session.revoked",
  /** An owner's test email; no rule names it, so the fan-out never writes one. */
  "notification.test",
]);
export type NotifyKind = z.infer<typeof NotifyKind>;

export const NotifyChannel = z.enum(["inbox", "email", "slack"]);
export type NotifyChannel = z.infer<typeof NotifyChannel>;

/**
 * The allow-listed payload (N1 decision 6): built from typed ledger columns and names looked up by id, never a
 * copy of the event body, so no secret value can reach a notification. Adding a field is a reviewed act.
 */
export const NotificationPayload = z.strictObject({
  kind: NotifyKind,
  /** Who acted: a person (their email), an agent (its name) or Locksmith itself. */
  actor: z.object({ type: z.enum(["user", "agent", "service"]), id: z.string(), name: z.string() }).nullable(),
  /** What it acted on, by name (an agent's name) or null when the org itself was the target. */
  object_name: z.string().nullable(),
  /** How many sessions a revoke-all ended. */
  count: z.number().int().min(0).nullable(),
  occurred_at: z.string(),
  /** A console route (`#/...` without the hash), never an external URL. */
  link: z.string(),
});
export type NotificationPayload = z.infer<typeof NotificationPayload>;

/** How urgent an item reads: `urgent` needs someone now, `action` may need someone, `info` is for the record. */
export const NotifyLevel = z.enum(["info", "action", "urgent"]);
export type NotifyLevel = z.infer<typeof NotifyLevel>;

const Notification = z.object({
  id: z.string(),
  kind: NotifyKind,
  /** One line and a sentence, written from the payload when read (the same words as the email). */
  title: z.string(),
  body: z.string(),
  level: NotifyLevel,
  /** The product area it belongs to, for the console's icon. */
  product: z.string(),
  payload: NotificationPayload,
  created_at: z.string(),
  read_at: z.string().nullable(),
});

export const NotificationPage = z.object({
  items: z.array(Notification),
  unread_count: z.number().int().min(0),
});
export type NotificationPage = z.infer<typeof NotificationPage>;

export const NotificationQuery = z.object({ unread: z.enum(["true", "false"]).optional() });
export const NotificationParams = z.object({ id: z.string() });

export const NotificationRule = z.strictObject({
  kind: NotifyKind,
  channel: NotifyChannel,
  enabled: z.boolean(),
});
export type NotificationRule = z.infer<typeof NotificationRule>;
export const NotificationRules = z.strictObject({ rules: z.array(NotificationRule).max(100) });

/**
 * The channels this deployment can deliver. `available` is false when the server has no mail transport
 * configured; `delivery_failed` is true while the org's newest email delivery ended `failed` (N1 decision 7).
 * Slack waits for t7's sealed write path, so it is only ever `configured: false` here.
 */
export const NotificationChannels = z.object({
  email: z.object({ available: z.boolean(), enabled: z.boolean(), delivery_failed: z.boolean() }),
  slack: z.object({ configured: z.boolean() }),
});
export const NewNotificationChannels = z.strictObject({ email: z.strictObject({ enabled: z.boolean() }) });

export const NotificationTestResult = z.object({ state: z.enum(["queued", "unavailable"]) });
