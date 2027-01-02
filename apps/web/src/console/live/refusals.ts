// What a refused change tells the user.
import { PLAN_LIMIT } from "../plans";
import { selfHosted } from "../runtimeSettings";
import { paid } from "../paid";

/**
 * Whether a refused change was kept and waits for approval (the environment asks for one): nothing
 * failed, and nothing changed yet.
 */
export const waitsForApproval = (e: unknown) =>
  (e as { problem?: { type?: string } } | null)?.problem?.type === "urn:locksmith:problem:approval-required";

/** What a failed change tells the user. A plan's limit says so, and where to go past it. */
export function failure(e: unknown): string {
  const problem = (e as { problem?: { type?: string } } | null)?.problem;
  const message = e instanceof Error ? e.message : String(e);
  if (problem?.type === PLAN_LIMIT) {
    const sentence = message.endsWith(".") ? message : `${message}.`;
    return selfHosted() || !paid.billing ? sentence : `${sentence} Upgrade to add more (Plan and billing).`;
  }
  // The workspace started asking for a code by email after this sign-in: the code page comes with a reload.
  if (problem?.type === "urn:locksmith:problem:second-step-required")
    return "This workspace now asks for a code by email. Reload the page to get one.";
  return message;
}
