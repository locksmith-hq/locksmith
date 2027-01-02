// The words of a deed: places, programs and who asked.
import type { Deed, Held, Kind, Row } from "./types";

const SYSTEM =
  /^(\/(usr|lib|lib64|bin|sbin|proc|sys|dev|run|nix\/store|snap|system|library|opt\/homebrew|private\/var\/db)\/|\/etc\/(ld\.so|ssl\/|alternatives\/|nsswitch\.conf|host\.conf|gai\.conf|locale|localtime)|c:\/(windows|program files|program files \(x86\))\/)/;
const PACKAGES =
  /\/(node_modules|site-packages|dist-packages|__pycache__|\.cache|\.npm|(library|share)\/pnpm|pnpm\/store|\.pnpm-store|\.yarn|\.bun\/install|\.cargo\/(registry|git)|\.rustup|go\/pkg\/mod|\.m2\/repository|\.gradle\/caches|library\/caches|\.git\/objects|appdata\/local\/microsoft|\.nvm\/versions|\.pyenv\/versions)\//;

/** Among those, the ones that hold secrets: a program that reads them says a lot. */
const SECRET =
  /^\/run\/secrets\/|^\/proc\/[^/]+\/environ$|^\/etc\/ssl\/private\/|\/\.cache\/(.*\/)?(token|credentials)[^/]*$/;

/** Files every program reads by the hundred, which say nothing about the agent (`routine` of the recorder). */
export function routine(path: string): boolean {
  const p = path.replaceAll("\\", "/").toLowerCase();
  return !SECRET.test(p) && (SYSTEM.test(p) || PACKAGES.test(p));
}

/** The agent chose these words: characters that turn the reading direction or hide text are shown, not obeyed. */
export const plain = (s: string) =>
  // Nearly every text has none of them, which is quick to see.
  USUAL.test(s)
    ? s
    : s.replace(
        // oxlint-disable-next-line no-control-regex -- these are the characters it is about
        /[\u0000-\u0008\u000b-\u001f\u007f-\u009f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff\u{e0000}-\u{e007f}]/gu,
        "\ufffd",
      );
const USUAL = /^[\t\n -~]*$/;

export const str = (v: unknown) => (typeof v === "string" ? plain(v) : "");
export const num = (v: unknown) => (typeof v === "number" ? v : 0);
export const list = (v: unknown) => (Array.isArray(v) ? v.map(str) : []);
export const heldIn = (v: unknown): Held[] =>
  (Array.isArray(v) ? (v as Row[]) : []).map((s) => ({
    name: str(s.name) || str(s.kind) || "a secret",
    ...(str(s.from) && { from: str(s.from) }),
    ...(num(s.line) > 0 && { line: num(s.line) }),
  }));
/** "line 3 of /p/.env", or as much of it as is known. */
export const whereIs = ({ from, line }: Held) => [line && `line ${line}`, from].filter(Boolean).join(" of ");
/** Each once. */
export const each = (all: Held[]) => [
  ...new Map(all.map((h) => [JSON.stringify([h.name, h.from, h.line]), h])).values(),
];
export const place = (r: Row) => (r.host ? `${str(r.host)} (${str(r.to)})` : str(r.to));

/** Programs of the same computer talking to each other, its own name server included, and connections to nowhere. */
const near = (r: Row) => /^(unix:|address family |127\.0\.0\.\d+:53$)/.test(str(r.to));

/** Whether the other side is this computer, so that nothing left it. The address says so: the name beside it is the program's own word. As
 * `here` of the recorder's names.rs. */
export const here = (name: string) =>
  /^((localhost|127\.\d+\.\d+\.\d+)(:\d+)?|::1|\[::1\](:\d+)?)$/i.test(/ \(([^()]*)\)$/.exec(name)?.[1] ?? name);

/** 2026-12-31, in nanoseconds since 1970. */
const FIXED = 1_798_675_200e9;
/** Whether Chrome only asked Google for the time. Older recordings call that a secret that was sent: `only_the_time` of names.rs says why. */
export const onlyTheTime = (r: Row) =>
  r.t < FIXED &&
  str(r.name).startsWith("clients2.google.com:80") &&
  str(r.text).startsWith("GET /time/1/current?") &&
  // What was cut off could have held one.
  !str(r.text).endsWith("…") &&
  !str(r.text)
    .replace(/[?&]cup2(key|hreq)=[^&\s]*/g, "")
    .includes("[REDACTED]");

export type Said = Omit<Deed, "t" | "times">;

/** It is about secrets, so a reader must see it whatever else is left out. */
export const telling = (d: Deed) => !!d.secretsOf || !!d.maybe || !!d.secret || !!d.held;

/** What a line says, for the lines that are about a file, the network or another program. */
export const many = (n: number, of: string) => `${n.toLocaleString("en")} ${of}${n === 1 ? "" : "s"}`;

export function say(r: Row): Said | undefined {
  const path = str(r.path);
  const file = (verb: string, what = path): Said => ({ kind: "file", verb, what });
  const net = (verb: string, what: string): Said => ({ kind: "network", verb, what });
  switch (r.do) {
    case "read":
      return { kind: "read", verb: "Read", what: path };
    case "create":
      return file("Created");
    case "open_write":
    case "saved":
      return { ...file("Wrote"), ...(typeof r.size === "number" && { bytes: r.size }) };
    // What a program did with very many files: the first were told by name.
    case "many_files": {
      const [files, deleted, other] = [num(r.files), num(r.deleted), num(r.other)];
      const all = [
        ...(files ? [`wrote ${many(files, "file")}`] : []),
        ...(deleted ? [`deleted ${many(deleted, "file")}`] : []),
        ...(other ? [`made ${many(other, "other change")}`] : []),
      ];
      if (!all.length) return undefined;
      const said = [all.slice(0, -1).join(", "), all.at(-1)].filter(Boolean).join(" and ");
      return file(`${said.charAt(0).toUpperCase()}${said.slice(1)} in`);
    }
    case "delete":
      return file("Deleted");
    case "rename":
      return file("Renamed", `${str(r.from)} to ${path}`);
    case "mkdir":
      return file("Created folder");
    case "rmdir":
      return file("Deleted folder");
    case "link":
    case "symlink":
      return file("Linked");
    case "mknod":
      return file("Created device");
    case "change":
      return file("Changed", `${path} (${list(r.what).join(", ")})`);
    case "connect":
      return near(r) ? undefined : net("Connected to", place(r));
    case "send":
      return near(r) ? undefined : net("Sent to", place(r));
    case "listen":
      return near(r) ? undefined : net("Listened on", str(r.to));
    case "lookup":
      return net("Looked up", str(r.name));
    case "signal":
      if (num(r.target) === r.pid) return undefined;
      return { kind: "process", verb: "Signaled", what: `process ${num(r.target)} (signal ${num(r.signal)})` };
    default:
      return undefined;
  }
}

export const HELD: Record<string, [Kind, string]> = {
  read: ["read", "Read"],
  saved: ["file", "Wrote"],
  sent: ["network", "Sent to"],
  received: ["network", "Received from"],
};

/** A program whose beginning is not loaded, so nobody knows its name yet. */
export const EARLIER = "a program that started earlier";
