// Reading many secrets at once from a pasted or uploaded .env, JSON or YAML file, in this browser only.
//
// Nothing here sends anything: the import panel seals each value to the environment's key and writes it the same way
// "Add secret" does. Problems name a line or a key, never a value.
import { parse as parseYaml } from "yaml";

export type Format = "env" | "json" | "yaml";

export interface Entry {
  /** The name as it was in the file. */
  source: string;
  value: string;
  line?: number;
}

export interface Parsed {
  format: Format;
  entries: Entry[];
  problems: string[];
}

/** Largest text the panel reads (a .env of a few thousand lines). */
export const MAX_IMPORT_BYTES = 1024 * 1024;

/** The console's secret name rule: upper case, letters, digits and `_` (the same as "Add secret"). */
export function secretName(source: string): string {
  return source
    .trim()
    .toUpperCase()
    .replace(/[^A-Z0-9_]/g, "_");
}

/** Which format a text is, from the file name when there is one, else from its first meaningful line. */
export function detectFormat(text: string, fileName?: string): Format {
  const ext = fileName?.toLowerCase().split(".").pop();
  if (ext === "json") return "json";
  if (ext === "yaml" || ext === "yml") return "yaml";
  if (fileName && (ext === "env" || fileName.toLowerCase().startsWith(".env"))) return "env";
  const t = text.trimStart();
  if (t.startsWith("{") || t.startsWith("[")) return "json";
  const first = t.split(/\r?\n/).find((l) => l.trim() && !l.trim().startsWith("#")) ?? "";
  if (/^(export\s+)?[A-Za-z_][\w.-]*\s*=/.test(first)) return "env";
  if (/^[A-Za-z_][\w.-]*\s*:(\s|$)/.test(first) || first.trim() === "---") return "yaml";
  return "env";
}

export function parseSecrets(text: string, fileName?: string): Parsed {
  const format = detectFormat(text, fileName);
  if (format === "env") return { format, ...parseDotenv(text) };
  return { format, ...parseObject(text, format) };
}

const ESCAPES: Record<string, string> = { n: "\n", r: "\r", t: "\t", '"': '"', "\\": "\\" };

/** dotenv: `KEY=value`, `export KEY=value`, quoted values (double quotes take escapes and may span lines). */
export function parseDotenv(text: string): { entries: Entry[]; problems: string[] } {
  const entries: Entry[] = [];
  const problems: string[] = [];
  const lines = text.replace(/^﻿/, "").split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const start = i + 1;
    const raw = lines[i]!;
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const m = /^(?:export\s+)?([A-Za-z_][\w.-]*)\s*=\s?(.*)$/.exec(line);
    if (!m) {
      problems.push(`Line ${start} is not KEY=value, so it was skipped.`);
      continue;
    }
    const source = m[1]!;
    let rest = m[2]!.trimStart();
    const quote = rest[0];
    if (quote === '"' || quote === "'" || quote === "`") {
      // Read to the closing quote, across lines if needed.
      let body = rest.slice(1);
      let value = "";
      let closed = false;
      for (;;) {
        let j = 0;
        for (; j < body.length; j++) {
          const c = body[j]!;
          if (quote === '"' && c === "\\" && j + 1 < body.length) {
            value += ESCAPES[body[j + 1]!] ?? body[j + 1]!;
            j++;
          } else if (c === quote) {
            closed = true;
            break;
          } else {
            value += c;
          }
        }
        if (closed || i + 1 >= lines.length) break;
        value += "\n";
        body = lines[++i]!;
      }
      if (!closed) {
        // Go back to the line after the opening one, so one stray quote does not swallow the rest of the file.
        problems.push(`${source} (line ${start}) has no closing quote, so it was skipped.`);
        i = start - 1;
        continue;
      }
      entries.push({ source, value, line: start });
      continue;
    }
    // Unquoted: a ` #` starts a comment.
    const hash = rest.search(/\s#/);
    if (hash >= 0) rest = rest.slice(0, hash);
    entries.push({ source, value: rest.trimEnd(), line: start });
  }
  return { entries, problems };
}

/** A JSON number as its source text (`1.10`, long ids), so a secret is never rewritten by float parsing. */
function keepNumberText(_key: string, v: unknown, context?: { source?: string }): unknown {
  if (typeof v !== "number") return v;
  if (context?.source !== undefined) return context.source;
  // Without source access, only numbers that survive the round trip are safe to keep.
  if (Number.isSafeInteger(v)) return String(v);
  throw new UnsafeNumber();
}

class UnsafeNumber extends Error {}

/** JSON or YAML: a flat object of names to values. Nested objects and lists are kept as JSON text. */
function parseObject(text: string, format: "json" | "yaml"): { entries: Entry[]; problems: string[] } {
  let data: unknown;
  try {
    // Values stay as written: YAML's failsafe schema keeps every scalar a string (`012` stays `012`, `1.10` stays
    // `1.10`), and JSON numbers keep their source text where the browser gives it.
    data = format === "json" ? JSON.parse(text, keepNumberText) : parseYaml(text, { schema: "failsafe" });
  } catch (e) {
    if (e instanceof UnsafeNumber)
      return { entries: [], problems: ["A number in this file is too long to read exactly. Put it in quotes."] };
    return { entries: [], problems: [`This is not valid ${format === "json" ? "JSON" : "YAML"}.`] };
  }
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    return { entries: [], problems: ["The file must hold an object of names to values."] };
  }
  const entries: Entry[] = [];
  const problems: string[] = [];
  for (const [source, v] of Object.entries(data as Record<string, unknown>)) {
    if (v === null || v === undefined) {
      problems.push(`${source} has no value, so it was skipped.`);
      continue;
    }
    entries.push({ source, value: typeof v === "string" ? v : JSON.stringify(v) });
  }
  return { entries, problems };
}

type RowStatus = "new" | "exists" | "empty" | "duplicate";

export interface Row {
  /** Name in Locksmith. */
  name: string;
  /** Name in the file, when it differs. */
  renamedFrom?: string;
  status: RowStatus;
  /** Index into `entries`. */
  entry: number;
}

/**
 * What the import will do with each entry: a new secret, a new version of an existing one (only when the person
 * chooses to replace), or nothing (no value, or a later line has the same name).
 */
export function planImport(entries: Entry[], existing: ReadonlySet<string>): Row[] {
  const last = new Map<string, number>();
  entries.forEach((e, i) => last.set(secretName(e.source), i));
  return entries.map((e, i) => {
    const name = secretName(e.source);
    const renamedFrom = name === e.source ? undefined : e.source;
    const status: RowStatus = !name
      ? "empty"
      : last.get(name) !== i
        ? "duplicate"
        : e.value === ""
          ? "empty"
          : existing.has(name)
            ? "exists"
            : "new";
    return { name, renamedFrom, status, entry: i };
  });
}
