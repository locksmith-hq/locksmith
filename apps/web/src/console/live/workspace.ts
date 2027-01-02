// Changes to the workspace, its members and the user's own settings.
import { toEvent } from "./events";
import { api, id, ids, older, orgRole, secs, setOlder, type InviteProjectPick } from "./ids";
import { ORG_KEY, cap, currentOrg, makeDefault, rememberOrg, reopen } from "./orgs";
import { withFreshCode } from "../stepUp";
import type {
  AuditFilter,
  DiagnosticExportFormat,
  DiagnosticLogFilter,
  NotificationChannels,
  NotificationRule,
} from "@locksmith/control-plane-client";
import * as seed from "../data";
import { allAuditEvents } from "./audit";
import type { SignInRules, SignInRulesView, WorkspaceExportView } from "./types";
import { buildAuditExport } from "../audit-export";
import { refreshNotices } from "./notices";
import type { CodeStatus } from "../EmailCode";

export const workspaceChanges = {
  /** Creates a workspace owned by the signed-in user, and opens it. */
  async createOrg(name: string) {
    const { id } = await api!.createOrg(name);
    rememberOrg(id);
    makeDefault(id);
    reopen();
  },
  async renameOrg(name: string) {
    await api!.renameOrg(currentOrg, name);
  },
  /** The signed-in user's display name, or null to use the name from their sign-in again. Email cannot change. */
  async setDisplayName(name: string | null) {
    return (await api!.setDisplayName(name)).display_name;
  },
  /** The signed-in user's picture as an image data URL, or null to remove it. */
  async setMyAvatar(avatar: string | null) {
    return (await api!.setMyAvatar(avatar)).avatar;
  },
  /** The workspace's icon as an image data URL, or null to remove it (owners and admins). */
  async setIcon(icon: string | null) {
    await api!.setOrgIcon(icon);
  },
  /** Deletes the workspace the console is showing, then opens another. An owner can restore it for 30 days. */
  async deleteOrg() {
    await api!.deleteOrg(currentOrg);
    try {
      localStorage.removeItem(ORG_KEY);
    } catch {
      // Storage can be blocked; the deleted id then simply matches nothing next time.
    }
    reopen();
  },
  /**
   * Returns the invite's token, shown once in a link and kept nowhere else, and whether the server also emailed the
   * link (a self-hosted install that sends email).
   */
  async invite(email: string, role: string, access?: { groups: string[]; projects: InviteProjectPick[] }) {
    const body =
      access && (access.groups.length || access.projects.length)
        ? {
            groups: access.groups,
            projects: access.projects.map((p) => ({
              project_id: id("project", p.project),
              role: p.role.toLowerCase() as "admin" | "developer" | "viewer",
            })),
          }
        : undefined;
    const made = await withFreshCode(() =>
      body ? api!.createInvite(email, orgRole(role), body) : api!.createInvite(email, orgRole(role)),
    );
    ids.invite.set(email, made.invite.id);
    return { token: made.token, emailed: made.emailed };
  },
  /** Users to invite whose name or email contains `text`. */
  async findInviteCandidates(text: string) {
    return api!.findInviteCandidates(text);
  },
  async cancelInvite(email: string) {
    await api!.revokeInvite(id("invite", email));
    ids.invite.delete(email);
  },
  async setRole(email: string, role: string) {
    await withFreshCode(() => api!.setMemberRole(id("member", email), orgRole(role)));
  },
  /** Blocks every agent the person connected, and any they connect while it lasts; answers when the block ends. */
  async blockMemberAgents(email: string, end: { until: string } | { duration: "indefinite" }) {
    return api!.blockMemberAgents(id("member", email), end);
  },
  async unblockMemberAgents(email: string) {
    return api!.unblockMemberAgents(id("member", email));
  },
  async removeMember(email: string) {
    await api!.removeMember(id("member", email));
    ids.member.delete(email);
  },
  /** One page of the audit events that match `filter`, newest first, and where the next page starts. */
  async auditPage(filter: AuditFilter, cursor: string | null) {
    const page = await api!.listAuditEvents({ cursor, limit: 100, filter });
    return { events: page.items.map(toEvent), next: page.next ?? null };
  },
  /** One page of the server's recent log events (Diagnostics), newest first. */
  async diagnosticLogs(filter: DiagnosticLogFilter, cursor: string | null, limit = 50) {
    return api!.listDiagnosticLogs({ cursor, limit, filter });
  },
  /** The server's recent log events the filter finds, as a file to save; the server records the export. */
  async exportDiagnosticLogs(format: DiagnosticExportFormat, filter: DiagnosticLogFilter) {
    return api!.exportDiagnosticLogs(format, filter);
  },
  /** Appends the next page of older audit events to the list. */
  async olderEvents() {
    const page = await api!.listAuditEvents({ cursor: older, limit: 100 });
    seed.events.push(...page.items.map(toEvent));
    setOlder(page.next ?? null);
  },
  /** The whole ledger as an export file (every page, oldest first) with the newest signed checkpoint. */
  async exportAudit() {
    const [status, events] = await Promise.all([api!.auditStatus(), allAuditEvents()]);
    return buildAuditExport(currentOrg, events, status, new Date());
  },
  /**
   * One user's page: their groups and the projects they can open, with their role on each, as the API enforces it
   * for them. Owners and admins read anyone's; a member reads only their own (anyone else's is an error).
   */
  async member(userId: string): Promise<{ groups: string[]; projects: seed.UserProject[] }> {
    const m = await api!.getMember(userId);
    return {
      groups: m.groups.map((g) => g.name),
      projects: m.projects.map((p) => ({
        name: p.name,
        role: p.role ? cap(p.role) : null,
        granted: p.granted,
      })),
    };
  },
  /** Marks one notification read, or all of them; the store follows once the API agreed. */
  async readNotices(id?: string) {
    await api!.markNotificationsRead(id);
  },
  /** Whether a newer release is out, as this self-hosted server last read it (owners and admins). */
  async installUpdate() {
    return api!.getInstallUpdate();
  },
  /** Marks every announcement published until now as seen by the signed-in user. */
  async seeAnnouncements() {
    return secs(await api!.markAnnouncementsSeen());
  },
  /** The org's rules and channels, for Notifications > Rules (owners and admins). */
  async notificationSettings(): Promise<{
    rules: NotificationRule[];
    channels: NotificationChannels;
  }> {
    const [rules, channels] = await Promise.all([api!.getNotificationRules(), api!.getNotificationChannels()]);
    return { rules, channels };
  },
  async setNotificationRule(rule: NotificationRule): Promise<NotificationRule[]> {
    return api!.setNotificationRules([rule]);
  },
  async setEmailAlerts(enabled: boolean): Promise<NotificationChannels> {
    return api!.setEmailAlerts(enabled);
  },
  async sendTestEmail(): Promise<"queued" | "unavailable"> {
    const state = await api!.sendTestEmail();
    // The server sends what is due when the inbox is next read: read it now, so the email goes out at once.
    await refreshNotices();
    return state;
  },
  async workspaceExport(id: string) {
    return api!.send<WorkspaceExportView>("GET", `/v1/workspace-exports/${encodeURIComponent(id)}`);
  },
  /** Only the user who asked for the export, with a 2FA code entered in the last few minutes to approve it. */
  async decideWorkspaceExport(id: string, approve: boolean) {
    return api!.send<WorkspaceExportView>(
      "POST",
      `/v1/workspace-exports/${encodeURIComponent(id)}/${approve ? "approve" : "deny"}`,
      {},
    );
  },
  /** Owners and admins: the methods the workspace accepts and whether it requires a code by email. */
  async setSignInRules(rules: SignInRules) {
    return api!.send<SignInRulesView>("PUT", "/v1/orgs/current/sign-in-rules", rules);
  },
  /** Owners and admins: let a member who cannot reach their email in without a code for 24 hours. */
  async giveSignInPass(userId: string) {
    return api!.send<{ expires_at: string }>(
      "POST",
      `/v1/orgs/current/members/${encodeURIComponent(userId)}/sign-in-pass`,
      {},
    );
  },
  /** Owners and admins, self-hosted: a one-time link for a member to choose a new password (24 hours). */
  async makePasswordResetLink(userId: string) {
    return api!.send<{ token: string; expires_at: string }>(
      "POST",
      `/v1/orgs/current/members/${encodeURIComponent(userId)}/password-reset-link`,
      {},
    );
  },
  /** Ask for a code by email at every sign-in, or stop. Needs this sign-in proven first. */
  async setAskEverySignIn(on: boolean) {
    return api!.send<CodeStatus>("PUT", "/v1/me/sign-in-code/setting", {
      ask_every_sign_in: on,
    });
  },
  /** A new authenticator app secret, shown once. Counts for nothing until `confirmAuthenticator`. */
  async startAuthenticator() {
    return api!.send<{ setup_key: string; otpauth_uri: string }>("POST", "/v1/me/authenticator", {});
  },
  /** Turn the authenticator app on with its first code; answers the recovery codes, shown once. */
  async confirmAuthenticator(code: string) {
    return api!.send<{ recovery_codes: string[] }>("POST", "/v1/me/authenticator/confirm", { code });
  },
  async removeAuthenticator() {
    return api!.send<CodeStatus>("DELETE", "/v1/me/authenticator");
  },
};
