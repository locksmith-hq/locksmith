// Real data for the console. `load` reads the control plane once, before the first render, and replaces the sample
// rows in ./data with what it returns; the pages keep reading ./data. Sample rows for things the API cannot serve
// yet (groups, sharing, integrations) are removed, so nothing invented sits next to real data.
// shortcut: read once per page load. Changes go through `write`; an action that is not wired to it yet still
// changes only the page's own copy.
import { projectChanges } from "./live/project";
import { agentChanges } from "./live/agent";
import { requestChanges } from "./live/request";
import { mcpChanges } from "./live/mcp";
import { scanChanges } from "./live/scan";
import { workspaceChanges } from "./live/workspace";
import { secretChanges } from "./live/secret";
import { connectionChanges } from "./live/connection";
import { kmsChanges } from "./live/kms";
import { accessChanges } from "./live/access";
import { codeApi, stepUpApi, type CodeApi } from "./EmailCode";
import { api } from "./live/ids";
import { failure } from "./live/refusals";

export * from "./live/types";
export * from "./live/audit";
export * from "./live/refusals";
export * from "./live/asks";

export * from "./live/project";
export * from "./live/agent";
export * from "./live/request";
export * from "./live/mcp";
export * from "./live/scan";
export * from "./live/workspace";
export * from "./live/secret";
export * from "./live/connection";
export * from "./live/kms";
export * from "./live/access";
export * from "./live/orgs";
export * from "./live/ids";
export * from "./live/events";
export * from "./live/seal";
export * from "./live/shares";
export * from "./live/notices";
export * from "./live/account";
export * from "./live/service-accounts";
export * from "./live/learn";
export * from "./live/load";

/** The changes the console can make through the API, by the names the pages use. */
export const remote = {
  ...projectChanges,
  ...agentChanges,
  ...requestChanges,
  ...mcpChanges,
  ...scanChanges,
  ...workspaceChanges,
  ...secretChanges,
  ...connectionChanges,
  ...kmsChanges,
  ...accessChanges,
  /** For an action no endpoint serves: it refuses, so the console never says it saved what it did not. */
  async unsupported(what: string): Promise<never> {
    throw new Error(`${what} is not connected to the control plane yet.`);
  },
};

/** The email code calls, for a change that needs this sign-in proven first. */
export const signInCodes = (): CodeApi => codeApi(sendCode);

/** The same for a change that wants a code from the last few minutes ([`withFreshCode`]). */
export const stepUpCodes = (): CodeApi => stepUpApi(sendCode);

function sendCode(method: "GET" | "POST", path: `/v1/${string}`, body?: unknown): Promise<unknown> {
  return api ? api.send(method, path, body) : Promise.reject(new Error("Sample data has no sign-in codes."));
}

/**
 * Make a change: with a control plane, `call` it and run `local` (the page's own update) only once it succeeded,
 * else tell the user through `fail` and change nothing. On sample data there is no call.
 */
export function write<T>(
  call: (r: typeof remote) => Promise<T>,
  local: (result?: T) => void,
  fail: (message: string) => void,
) {
  if (!api) return local();
  call(remote).then(local, (e: unknown) => fail(failure(e)));
}

/**
 * `write` as a promise, for a button that shows it is busy until the change is done: resolves with the API's answer
 * (undefined on sample data), rejects with the message to show.
 */
export function send<T>(call: (r: typeof remote) => Promise<T>): Promise<T | undefined> {
  if (!api) return Promise.resolve(undefined);
  return call(remote).catch((e: unknown) => {
    // The problem type and the HTTP status stay on the error, so a caller can tell "enter a code first" or a 403
    // from another failure.
    const { problem, status } = (e ?? {}) as {
      problem?: unknown;
      status?: unknown;
    };
    throw Object.assign(new Error(failure(e)), {
      problem,
      ...(typeof status === "number" ? { status } : {}),
    });
  });
}

/** True when the console talks to an API, false on sample data. */
export const isLive = () => api !== undefined;
