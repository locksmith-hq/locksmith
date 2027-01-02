// What is wrong with a server, and who can fix it.
import type { McpServer } from "@locksmith/control-plane-client";
import { localDateTime } from "../../time";

/**
 * A server's status in the console's words. The API keeps its own codes; the console shows four that say what to do:
 * Connected, Reconnect required (it can't sign in), Needs attention (it fails for another reason) and Disabled (an admin
 * turned it off). A server nobody has checked yet says so.
 */
export const STATUS_LABEL: Record<
  McpServer["status"],
  [label: string, tone: "live" | "warning" | "danger" | undefined]
> = {
  active: ["Connected", "live"],
  needs_sign_in: ["Reconnect required", "warning"],
  failing: ["Needs attention", "danger"],
  paused: ["Disabled", undefined],
  not_checked: ["Not checked", undefined],
};

/** True when someone has to fix the server before agents get its tools again. */
export const needsFix = (s: Pick<McpServer, "status">) => s.status === "needs_sign_in" || s.status === "failing";

/** One thing wrong with a server, and what fixes it: a new credential in Settings, another check, or turning it on. */
export interface ServerIssue {
  id: "secret_deleted" | "sign_in" | "failing" | "disabled";
  text: string;
  fix: "settings" | "check";
  fixLabel: string;
}

/** "Disconnected since Dec 14, 2026, 9:05 AM.", in the viewer's time zone: agents with access kept failing to reach it. */
export const disconnectedSince = (iso: string) => `Disconnected since ${localDateTime(iso)}.`;

/** An API detail as a sentence: capital first letter, full stop. */
const asSentence = (text: string) => {
  const t = text.trim();
  if (!t) return t;
  const s = t.charAt(0).toUpperCase() + t.slice(1);
  return /[.!?]$/.test(s) ? s : `${s}.`;
};

/**
 * What is wrong with a server, each with its fix. Several can hold at once; the status stays one of the four, and the
 * server is Connected again by itself once a fix lands (a new secret or a check that answers).
 */
export function serverIssues(
  s: Pick<McpServer, "status" | "enabled" | "auth" | "secret_id" | "credential_hidden" | "check_problem"> &
    Partial<Pick<McpServer, "disconnected_at">>,
): ServerIssue[] {
  const out: ServerIssue[] = [];
  const lost = s.auth === "secret_header" && !s.credential_hidden && !s.secret_id;
  if (!s.enabled)
    out.push({
      id: "disabled",
      text: "It's turned off, so agents see none of its tools.",
      fix: "settings",
      fixLabel: "Turn on",
    });
  if (lost)
    out.push({
      id: "secret_deleted",
      text: "The secret it signed in with was deleted, so agents get none of its tools.",
      fix: "settings",
      fixLabel: "Pick a secret",
    });
  else if (s.enabled && s.status === "needs_sign_in")
    out.push({
      id: "sign_in",
      text: s.check_problem ? asSentence(s.check_problem) : "It refused Locksmith's sign-in.",
      fix: "settings",
      fixLabel: "Reconnect",
    });
  if (s.enabled && s.status === "failing")
    out.push({
      id: "failing",
      text: `${s.disconnected_at ? `${disconnectedSince(s.disconnected_at)} ` : ""}${
        s.check_problem ? asSentence(s.check_problem) : "The last check didn't get an answer."
      }`,
      fix: "check",
      fixLabel: "Check again",
    });
  return out;
}
