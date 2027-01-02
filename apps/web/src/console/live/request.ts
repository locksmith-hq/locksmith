// Calls that wait for a yes, and requests for access.
import { api } from "./ids";
import type { AccessAnswer, NewAccessRequest } from "@locksmith/control-plane-client";

export const requestChanges = {
  /** Lets an agent's held call through, once, or calls to its method, host and path for a while. */
  async approveAgentApproval(
    id: string,
    choice: { scope: "call" } | { scope: "rule"; minutes: number },
    note?: string,
  ) {
    return api!.approveAgentApproval(id, choice, note);
  },
  /** Refuses an agent's held call. */
  async denyAgentApproval(id: string, note?: string) {
    return api!.denyAgentApproval(id, note);
  },
  /** Requests for access (Approvals): what the viewer asks for, sends on, answers, takes back and ends. */
  async getAccessRequest(id: string) {
    return api!.getAccessRequest(id);
  },
  async askForAccess(request: NewAccessRequest) {
    return api!.askForAccess(request);
  },
  async sendAccessRequest(id: string) {
    return api!.sendAccessRequest(id);
  },
  async answerAccessRequest(id: string, answer: AccessAnswer) {
    return api!.answerAccessRequest(id, answer);
  },
  async withdrawAccessRequest(id: string) {
    return api!.withdrawAccessRequest(id);
  },
  async askForMoreTime(id: string, more: { minutes: number; reason: string }) {
    return api!.askForMoreTime(id, more);
  },
  async endRequestedAccess(id: string) {
    return api!.endRequestedAccess(id);
  },
};
