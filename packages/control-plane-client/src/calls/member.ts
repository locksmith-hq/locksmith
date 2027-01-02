// Members and invites.
import type {
  AcceptedInvite,
  AgentBlock,
  Invite,
  InviteAccess,
  InviteCandidate,
  InviteCreated,
  Member,
  MemberDetail,
  OrgRole,
} from "../types";
import type { Http } from "../http";

export interface MemberCalls {
  /** Members of the bound org. */
  listMembers(): Promise<Member[]>;
  /** One member, their groups and the projects they can open. A member reads only their own (403 otherwise). */
  getMember(userId: string): Promise<MemberDetail>;
  /** Owners and admins only; the last owner cannot be demoted (409). */
  setMemberRole(userId: string, role: OrgRole): Promise<Member>;
  /** Removes a member of the bound org; with the caller's own id it is "leave". The last owner stays (409). */
  removeMember(userId: string): Promise<void>;
  /**
   * Owners and admins: blocks every agent the person connected, and any they connect while it lasts (the Connect
   * page refuses them). An admin never blocks an owner.
   */
  blockMemberAgents(
    userId: string,
    end: { duration: "1h" | "24h" | "indefinite" } | { until: string },
  ): Promise<AgentBlock>;
  /** Ends the block on a person's agents. */
  unblockMemberAgents(userId: string): Promise<AgentBlock>;
  /**
   * Invites an address. Pass the returned `token` on yourself (it is shown this once) unless `emailed` says the server
   * sent it. `access` gives groups and project roles on accept, where the build and plan have them.
   */
  createInvite(email: string, role: OrgRole, access?: InviteAccess): Promise<InviteCreated>;
  listInvites(): Promise<Invite[]>;
  /** Users to invite whose name or email contains `q`: people the caller shares another workspace with, and lapsed invites. */
  findInviteCandidates(q: string): Promise<InviteCandidate[]>;
  revokeInvite(id: string): Promise<void>;
  /** Joins the inviting org. The token goes in the body; any failure is the same 404. */
  acceptInvite(token: string): Promise<AcceptedInvite>;
}

export const memberCalls = ({ all, c, q, run }: Http): MemberCalls => ({
  listMembers: () => all((cursor) => run(c.GET("/v1/orgs/current/members", { params: { query: q(cursor) } }))),
  getMember: (user_id) =>
    run(
      c.GET("/v1/orgs/current/members/{user_id}", {
        params: { path: { user_id } },
      }),
    ),
  setMemberRole: (user_id, role) =>
    run(
      c.PATCH("/v1/orgs/current/members/{user_id}", {
        params: { path: { user_id } },
        body: { role },
      }),
    ),
  removeMember: (user_id) =>
    run(
      c.DELETE("/v1/orgs/current/members/{user_id}", {
        params: { path: { user_id } },
      }),
    ),
  blockMemberAgents: (user_id, end) =>
    run(
      c.PUT("/v1/orgs/current/members/{user_id}/agent-block", {
        params: { path: { user_id } },
        body: end,
      }),
    ),
  unblockMemberAgents: (user_id) =>
    run(
      c.DELETE("/v1/orgs/current/members/{user_id}/agent-block", {
        params: { path: { user_id } },
      }),
    ),
  createInvite: (email, role, access) =>
    run(
      c.POST("/v1/orgs/current/invites", {
        body: { email, role, ...access },
      }),
    ),
  listInvites: () => all((cursor) => run(c.GET("/v1/orgs/current/invites", { params: { query: q(cursor) } }))),
  findInviteCandidates: (text) =>
    run(
      c.GET("/v1/orgs/current/invite-candidates", {
        params: { query: { q: text } },
      }),
    ),
  revokeInvite: (invite_id) =>
    run(
      c.DELETE("/v1/orgs/current/invites/{invite_id}", {
        params: { path: { invite_id } },
      }),
    ),
  acceptInvite: (token) => run(c.POST("/v1/invites/accept", { body: { token } })),
});
