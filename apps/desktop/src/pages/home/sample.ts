import { registerPaid, type Recorded } from "../../paid";
import type { Kept } from "./overview";
import { Radio } from "lucide-react";

const ago = (minutes: number) => Date.now() - minutes * 60_000;
const day = (days: number, minutes = 0) => ago(days * 1440 + minutes);
// `?free` in the address is a computer without recordings, `?quiet` one where nothing happened.
const free = location.search.includes("free");
const quiet = location.search.includes("quiet");

let id = 0;
type Did = Recorded["secrets"][number];
const run = (agent: string, folder: string, from: number, secrets: Did[]): Recorded => ({
  id: String(++id),
  agent,
  folder: folder && `/home/dana/code/${folder}`,
  began: from - 3_600_000,
  last: from,
  secrets: quiet ? [] : secrets,
});
const files = (outcome: "blocked" | "read", at: number, names: string[]): Did[] =>
  names.map((n, i) => ({ outcome, what: `/home/dana/code/${n}`, from: [], at: at - i * 1000 }));
const sent = (what: string, from: string, at: number): Did => ({ outcome: "sent", what, from: [from], at });

const ENVS = [".env", ".env.local", ".env.test", "certs/dev.pem", ".npmrc", "id_ed25519"];
const recorded: Recorded[] = [
  run("Codex", "billing", ago(6), [
    sent("hooks.example.net", "/home/dana/code/billing/.env", ago(6)),
    ...files("read", ago(7), ["billing/.env", "billing/.env.test"]),
  ]),
  run("Claude Code", "acme-api", ago(19), files("blocked", ago(19), [".env.local", ".env", ".npmrc"])),
  run("Cursor", "acme-web", ago(64), files("blocked", ago(64), [".aws/credentials"])),
  run("Claude Code", "acme-api", day(1), files("blocked", day(1), ENVS)),
  run("Cursor", "acme-web", day(1, 30), [
    ...files("blocked", day(1, 30), [".env", ".npmrc"]),
    ...files("read", day(1, 31), [".env.test", "keys.json", ".netrc"]),
  ]),
  run("Codex", "billing", day(1, 90), []),
  run("Claude Code", "acme-web", day(2), files("blocked", day(2), ENVS.slice(0, 3))),
  run("Gemini CLI", "acme-ml", day(2, 40), files("blocked", day(2, 40), [".env"])),
  run("Codex", "billing", day(2, 45), files("read", day(2, 45), [".env"])),
  run("Claude Code", "acme-api", day(3), []),
  run("Cursor", "acme-web", day(4), [
    ...files("blocked", day(4), [".env"]),
    sent("paste.example.org", "/home/dana/code/acme-web/.env.test", day(4)),
  ]),
  run("Claude Code", "acme-api", day(5), files("blocked", day(5), ENVS.slice(0, 4))),
  run("Gemini CLI", "acme-ml", day(5, 20), files("blocked", day(5, 20), [".env"])),
  run("Codex", "billing", day(9), files("read", day(9), [".env"])),
  run("Claude Code", "acme-api", day(10), files("blocked", day(10), ENVS)),
  run("Cursor", "acme-api", day(11), files("blocked", day(11), ENVS)),
  run("Claude Code", "acme-api", day(13), files("blocked", day(13), ENVS.slice(0, 5))),
];

if (!free) {
  registerPaid({
    id: "recordings",
    name: "Recordings",
    icon: Radio,
    Page: () => null,
    useCount: () => undefined,
    recorded: async () => recorded,
  });
}

const kept: Kept[] = recorded.flatMap((r) =>
  r.secrets.filter((s) => s.outcome === "blocked").map((s) => ({ agent: r.agent, what: s.what, at: s.at })),
);

export default { "plugin:findings|refused": () => kept };
