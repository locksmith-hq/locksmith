import { stringify as toml } from "smol-toml";
import type { Integration, Method, Rendered, Server } from "./types";

/** A string literal for TypeScript and Python code alike (both accept a JSON string). */
export const lit = (s: string): string => JSON.stringify(s);

/** The environment variables an agent's code reads: its id, and its enrollment secret (the console's access key). */
export const AGENT_ID_ENV = "LOCKSMITH_AGENT_ID";
export const AGENT_SECRET_ENV = "LOCKSMITH_ENROLLMENT_SECRET";

function one(m: Method, s: Server): Rendered | null {
  const note = typeof m.note === "function" ? m.note(s) : m.note;
  const base = { kind: m.kind, label: m.label, ...(note ? { note } : {}) };
  switch (m.kind) {
    case "marketplace":
    case "deeplink": {
      const href = m.href(s);
      return href === null ? null : { ...base, href };
    }
    case "steps": {
      const steps = m.steps(s);
      return steps === null ? null : { ...base, text: steps.map((x, i) => `${i + 1}. ${x}`).join("\n") };
    }
    case "cli": {
      const command = m.command(s);
      return command === null ? null : { ...base, text: command };
    }
    case "config": {
      const value = m.value(s);
      if (value === null) return null;
      const text = m.format === "json" ? JSON.stringify(value, null, 2) : toml(value).trimEnd();
      return { ...base, text, file: m.file, language: m.format };
    }
    case "code": {
      const code = m.code(s);
      return code === null ? null : { ...base, text: code, language: m.language };
    }
  }
}

/** Every method of `integration` that applies to `server`, best first. Empty when the client cannot use it. */
export function render(integration: Integration, server: Server): Rendered[] {
  // Only code signs in as an agent of its own: a tool with a user in front of it signs in as that user.
  if (server.transport === "http" && server.auth === "agent" && integration.kind !== "framework") return [];
  return integration.methods.map((m) => one(m, server)).filter((r): r is Rendered => r !== null);
}

/** Base64 of UTF-8 text, in the browser and in Node. */
export function base64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}
