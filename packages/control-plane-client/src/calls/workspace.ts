// The workspace itself: its audit log, holds, notifications and settings, and the user's own.
import type {
  AnnouncementList,
  AuditEventPage,
  AuditFilter,
  AuditStatus,
  DiagnosticExport,
  DiagnosticExportFormat,
  DiagnosticLogFilter,
  DiagnosticLogPage,
  Entitlements,
  Flags,
  InstallUpdate,
  Me,
  MyPermissions,
  NotificationChannels,
  NotificationPage,
  NotificationRule,
  Org,
  OrgMembership,
  WorkspaceHold,
} from "../types";
import { diagnosticQuery, type Http } from "../http";

export interface WorkspaceCalls {
  /** One page of audit events, newest first. Pass the previous page's `next` as `cursor`. */
  listAuditEvents(opts?: { cursor?: string | null; limit?: number; filter?: AuditFilter }): Promise<AuditEventPage>;
  auditStatus(): Promise<AuditStatus>;
  getOrg(id: string): Promise<Org>;
  /** A signed-in person creates a team org and becomes its owner. Works from a client with no org. */
  createOrg(name: string): Promise<Org>;
  /** Owner or admin. The request is bound to `orgId` itself, whichever org the client was created with. */
  renameOrg(orgId: string, name: string): Promise<Org>;
  /** Owner only; refused (409) while the org holds a secret. */
  deleteOrg(orgId: string): Promise<void>;
  /** The orgs the signed-in person belongs to. With the dev org header: that org alone, as owner. */
  listOrgs(): Promise<OrgMembership[]>;
  /**
   * A request to a route this client has no typed method for: the routes a paid build adds to the Rust API,
   * which the open contract does not describe. Same token, org header and error type as every other method.
   */
  send<T = unknown>(
    method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE",
    path: `/v1/${string}`,
    body?: unknown,
  ): Promise<T>;
  /**
   * Opens the stream that says what changed in the bound org (`GET /v1/live/stream`): the raw answer, whose body is
   * server-sent events for as long as `signal` is not aborted. Not one of the requests in flight: it does not end.
   */
  openLiveStream(signal: AbortSignal): Promise<Response>;
  /** What the caller may do in the bound workspace: their role, and each permission they hold. */
  myPermissions(): Promise<MyPermissions>;
  /** What the bound workspace's plan allows. Never gates reading or writing a secret. */
  entitlements(): Promise<Entitlements>;
  /** Release toggles. Empty on a build with no flag store: every flag uses its code default. */
  flags(): Promise<Flags>;
  listHolds(): Promise<WorkspaceHold[]>;
  /** Place or change an admin hold (`admin.*` keys only, owners and admins); returns the live holds. */
  placeHold(key: string, hold: { stops: string[]; reason: string }): Promise<WorkspaceHold[]>;
  /** Lift an admin hold (`admin.*` keys only, owners and admins). */
  liftHold(key: string): Promise<void>;
  /** Whether a newer Locksmith release is out, as a self-hosted server last read it (owners and admins). */
  getInstallUpdate(): Promise<InstallUpdate>;
  /**
   * One page of the API process's recent log events, newest first (`diagnostics.export`: owners and admins, on a
   * self-hosted install). Pass the previous page's `next` as `cursor`.
   */
  listDiagnosticLogs(opts?: {
    cursor?: string | null;
    limit?: number;
    filter?: DiagnosticLogFilter;
  }): Promise<DiagnosticLogPage>;
  /** Every recent log event the filter finds, oldest first, as a file; the server records the export in the ledger. */
  exportDiagnosticLogs(format: DiagnosticExportFormat, filter?: DiagnosticLogFilter): Promise<DiagnosticExport>;
  /** The caller's notifications, newest first (the server brings them up to date first). */
  listNotifications(opts?: { unread?: boolean }): Promise<NotificationPage>;
  /** Mark one of the caller's notifications read, or all of them when no id is given. */
  markNotificationsRead(id?: string): Promise<void>;
  /** The announcements the signed-in user sees in this workspace (by its plan), and how many are new to them. */
  listAnnouncements(): Promise<AnnouncementList>;
  /** Mark every announcement published until now as seen by the signed-in user; answers when. */
  markAnnouncementsSeen(): Promise<string>;
  /** The org's notification rules (owners and admins). */
  getNotificationRules(): Promise<NotificationRule[]>;
  /** Switch the listed rules; the rest keep their state. */
  setNotificationRules(rules: NotificationRule[]): Promise<NotificationRule[]>;
  getNotificationChannels(): Promise<NotificationChannels>;
  /** Email alerts on or off for the whole org. */
  setEmailAlerts(enabled: boolean): Promise<NotificationChannels>;
  /** Send the caller a test email: `unavailable` when this deployment sends no email. */
  sendTestEmail(): Promise<"queued" | "unavailable">;
  /** The organization's icon as an image data URL, or null when it has none. */
  getOrgIcon(): Promise<string | null>;
  /** Set the icon (owners and admins), or clear it with null. */
  setOrgIcon(icon: string | null): Promise<string | null>;
  /** The signed-in user's profile: email (read-only), display name, picture and how they signed in. */
  getMe(): Promise<Me>;
  /** Change the display name, or go back to the sign-in provider's with null. The email cannot be changed. */
  setDisplayName(name: string | null): Promise<Me>;
  /** Save the browser's IANA time zone (`Asia/Jerusalem`), which emails show times in, or go back to GMT with null. */
  setTimeZone(timeZone: string | null): Promise<Me>;
  /** Set the signed-in user's picture (an image data URL), or remove it with null. */
  setMyAvatar(avatar: string | null): Promise<Me>;
}

export const workspaceCalls = ({ all, c, inOrg, q, run, orgId, baseUrl, getToken, cookie }: Http): WorkspaceCalls => ({
  listAuditEvents: ({ cursor, limit, filter = {} } = {}) => {
    const f: Record<string, string> = {};
    for (const [k, v] of Object.entries(filter))
      if (Array.isArray(v) ? v.length : v) f[k] = Array.isArray(v) ? v.join(",") : String(v);
    return run(
      c.GET("/v1/audit/events", {
        params: {
          query: { ...f, ...(limit ? { limit } : {}), ...q(cursor ?? null) },
        },
      }),
    );
  },
  auditStatus: () => run(c.GET("/v1/audit/status")),
  getOrg: (org_id) => run(c.GET("/v1/orgs/{org_id}", { params: { path: { org_id } } })),
  createOrg: (name) => run(c.POST("/v1/orgs", { body: { name } })),
  renameOrg: (org_id, name) =>
    run(
      c.PATCH("/v1/orgs/{org_id}", {
        params: { path: { org_id } },
        body: { name },
        headers: inOrg(org_id),
      }),
    ),
  deleteOrg: (org_id) =>
    run(
      c.DELETE("/v1/orgs/{org_id}", {
        params: { path: { org_id } },
        headers: inOrg(org_id),
      }),
    ),
  listOrgs: () => all((cursor) => run(c.GET("/v1/orgs", { params: { query: q(cursor) } }))),
  send: <T>(method: "GET" | "POST" | "PUT" | "PATCH" | "DELETE", path: `/v1/${string}`, body?: unknown) => {
    // The paths are not in the generated types, so call openapi-fetch untyped; its middleware still applies.
    const call = c[method] as unknown as (
      p: string,
      init: { body?: unknown },
    ) => Promise<{ data?: T; error?: unknown; response: Response }>;
    return run<T>(call(path, body === undefined ? {} : { body }));
  },
  openLiveStream: async (signal) => {
    const headers: Record<string, string> = { accept: "text/event-stream" };
    const token = getToken?.();
    if (token) headers.authorization = `Bearer ${token}`;
    if (orgId) headers["x-locksmith-org"] = orgId;
    const res = await globalThis.fetch(`${baseUrl}/v1/live/stream`, {
      headers,
      signal,
      cache: "no-store",
    });
    if (cookie && res.status === 401) cookie.onUnauthorized?.();
    return res;
  },
  myPermissions: () => run(c.GET("/v1/orgs/current/permissions")),
  entitlements: () => run(c.GET("/v1/entitlements")),
  flags: () => run(c.GET("/v1/flags")),
  listHolds: async () => (await run(c.GET("/v1/orgs/current/holds"))).items,
  placeHold: async (key, hold) =>
    (
      await run(
        c.PUT("/v1/orgs/current/holds/{key}", {
          params: { path: { key } },
          body: hold,
        }),
      )
    ).items,
  liftHold: async (key) => {
    await run(c.DELETE("/v1/orgs/current/holds/{key}", { params: { path: { key } } }));
  },
  getInstallUpdate: () => run(c.GET("/v1/install/update")),
  listDiagnosticLogs: ({ cursor, limit, filter = {} } = {}) =>
    run(
      c.GET("/v1/admin/diagnostics/logs", {
        params: {
          query: {
            ...diagnosticQuery(filter),
            ...(limit ? { limit } : {}),
            ...q(cursor ?? null),
          },
        },
      }),
    ),
  exportDiagnosticLogs: async (format, filter = {}) => {
    const r = await c.GET("/v1/admin/diagnostics/logs/export", {
      params: { query: { ...diagnosticQuery(filter), format } },
      parseAs: "text",
    });
    const text = await run(Promise.resolve(r));
    const disposition = r.response.headers.get("content-disposition") ?? "";
    const name = /filename="([^"]+)"/.exec(disposition)?.[1] ?? `locksmith-logs.${format === "csv" ? "csv" : "json"}`;
    return {
      name,
      type: r.response.headers.get("content-type") ?? "text/plain",
      text: text ?? "",
    };
  },
  listNotifications: (opts) =>
    run(
      c.GET("/v1/notifications", {
        params: { query: opts?.unread ? { unread: "true" } : {} },
      }),
    ),
  markNotificationsRead: async (id) => {
    if (id) await run(c.POST("/v1/notifications/{id}/read", { params: { path: { id } } }));
    else await run(c.POST("/v1/notifications/read-all"));
  },
  listAnnouncements: () => run(c.GET("/v1/announcements")),
  markAnnouncementsSeen: async () => (await run(c.POST("/v1/announcements/seen"))).seen_at,
  getNotificationRules: async () => (await run(c.GET("/v1/notification-rules"))).rules,
  setNotificationRules: async (rules) => (await run(c.PUT("/v1/notification-rules", { body: { rules } }))).rules,
  getNotificationChannels: () => run(c.GET("/v1/notification-channels")),
  setEmailAlerts: (enabled) => run(c.PUT("/v1/notification-channels", { body: { email: { enabled } } })),
  sendTestEmail: async () => (await run(c.POST("/v1/notification-channels/test"))).state,
  getOrgIcon: async () => (await run(c.GET("/v1/orgs/current/icon"))).icon,
  setOrgIcon: async (icon) => (await run(c.PUT("/v1/orgs/current/icon", { body: { icon } }))).icon,
  getMe: () => run(c.GET("/v1/me")),
  setDisplayName: (display_name) => run(c.PATCH("/v1/me", { body: { display_name } })),
  setTimeZone: (time_zone) => run(c.PATCH("/v1/me", { body: { time_zone } })),
  setMyAvatar: (avatar) =>
    avatar === null ? run(c.DELETE("/v1/me/avatar")) : run(c.PUT("/v1/me/avatar", { body: { avatar } })),
});
