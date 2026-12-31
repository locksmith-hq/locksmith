const now = Date.now(),
  iso = (m: number) => new Date(now - m * 60000).toISOString();
const base = {
  agent: "Claude Code",
  computer: "Dana's MacBook Pro",
  computer_id: "rcc_1",
  name: "a",
  lines: 5,
  ended: false,
  open: true,
  working: null as boolean | null,
  changed_at: null,
  cut_at: null,
  secret_reads: [],
  secret_tries: [],
  secret_blocks: [],
  secret_sent_to: [],
  commands: 26,
  files: 3,
  files_read: 48,
  sites: 1,
  account: "",
  user_email: null,
};
/** What the agent calls a conversation. The others have none, as with an agent that does not write it down. */
const titles = [
  "Fix the rounding of invoice totals",
  "Add a health check to the API",
  "Why does the nightly backup fail when the disk is almost full?",
  null,
];
// One run that stayed open, its conversations oldest first, as the recorder's file has them.
const rows = Array.from({ length: 25 }, (_, i) => {
  const ago = (24 - i) * 170 + 1;
  return {
    ...base,
    id: "rec_1",
    folder: ["/home/dana/code/acme-api", "/home/dana/invoices", "/home/dana/site"][i % 3],
    conversation: { body: `c${i}`, count: 25 },
    title: titles[i % titles.length],
    began_at: iso(ago + 6),
    last_at: iso(ago),
    calls: 4,
    // The agent went on from each of them to the next.
    ended: i < 24,
    ...(i === 24 && {
      working: true,
      secret_reads: [
        "/home/dana/code/acme-api/.env.local",
        "/home/dana/code/acme-api/.env",
        "/private/var/folders/7g/6z_x0000gn/T/tmp.k3Jx81/backend/tests/rotation.rs",
        "/private/tmp/claude-501/s/877408335478/scratchpad/cloud/backend/crates/control-plane-ee/src/desktop_app.rs",
        "/home/dana/code/acme-api/deploy/production-eu-west-1-payment-service-credentials.env.local",
        "/home/dana/.aws/credentials",
      ],
      secret_temporary: [
        "/private/var/folders/7g/6z_x0000gn/T/tmp.k3Jx81/backend/tests/rotation.rs",
        "/private/var/folders/7g/6z_x0000gn/T/tmp.k3Jx81/packages/seal/src/index.test.ts",
        "/private/var/folders/7g/6z_x0000gn/T/tmp.k3Jx81/apps/web/src/console/sampleProviders.ts",
      ],
      secret_others: [
        {
          by: "Shop",
          reads: ["app", "app-latest", "app-main"].map((p) => `/home/dana/work/${p}/services/api/.env`),
          tries: [],
          blocks: [],
        },
      ],
    }),
  };
});
// Agents that were only opened.
for (const i of [1, 2, 3])
  rows.push({
    ...base,
    ...rows[0]!,
    id: `rec_idle${i}`,
    conversation: { body: `idle${i}`, count: 1 },
    title: null,
    ended: true,
    files: 0,
    calls: 0,
    began_at: iso(i * 60),
    last_at: iso(i * 60 - 0.05),
  });
// What the list says of secrets.
Object.assign(rows[22]!, {
  secret_reads: Array.from({ length: 7 }, (_, i) => `/home/dana/code/app-${i}/.env`),
  secret_blocks: ["/home/dana/.aws/credentials", "/home/dana/.ssh/id_ed25519"],
  secret_sent: [
    { from: "/home/dana/code/app-1/.env", to: ["paste.example"] },
    { from: "/home/dana/code/app-2/.env", to: ["paste.example", "hooks.example.com"] },
  ],
  secret_sent_to: ["paste.example", "hooks.example.com"],
  secret_temporary: ["/home/dana/code/app-6/.env"],
});
Object.assign(rows[20]!, { secret_blocks: ["/home/dana/.aws/credentials"] });
// One that waits for its user.
rows.push({
  ...base,
  ...rows[0]!,
  id: "rec_waits",
  agent: "Codex",
  folder: "/home/dana/billing",
  conversation: { body: "waits", count: 1 },
  title: "Move billing to the new API",
  ended: false,
  working: false,
  began_at: iso(28),
  last_at: iso(12),
});
const long =
  "cd /private/tmp/scratch; date; gh api repos/acme/shop/check-runs/1625/annotations --jq '.[].message' | cut -c1-200; " +
  "aws logs filter-log-events --region us-east-1 --log-group-name /aws/lambda/shop-api --output text | tail -3; ".repeat(
    9,
  );
const SITES = [
  "api.github.com",
  "registry.npmjs.org",
  "objects.githubusercontent.com",
  "pypi.org",
  "files.pythonhosted.org",
  "docs.rs",
  "static.crates.io",
  "index.crates.io",
  "hooks.slack.com",
  "logs.us-east-1.amazonaws.com",
  "sts.amazonaws.com",
  "auth.docker.io",
  "registry-1.docker.io",
  "198.51.100.24:8443",
];
const page = (at: number) => {
  const r = [
    {
      t: 1,
      pid: 1,
      do: "recording",
      agent: "Claude Code",
      platform: "macos",
      version: "0",
      folder: "/home/dana/code/acme-api",
    },
  ] as object[];
  let t = (at - 310000) * 1e6;
  for (let i = 0; i < 40; i++) {
    t += 6e9;
    const id = 10 + i;
    r.push(
      { t, pid: 1, do: "start", child: id },
      {
        t,
        pid: id,
        do: "args",
        args:
          i % 4 === 0
            ? ["bash", "-c", long]
            : i % 4 === 1
              ? ["make", `build${i}`]
              : i % 4 === 2
                ? ["git", "push"]
                : ["npm", "test"],
      },
      { t, pid: id, do: "open_write", path: `/home/dana/code/acme-api/f${i}.ts` },
      { t: t + 1e9, pid: id, do: "end", code: 0, signal: 0 },
    );
    if (i % 4 < 2)
      r.push(
        {
          t: t + 2e9,
          pid: 90,
          do: "call",
          agent: "claude",
          session: "s",
          id: `x${i}`,
          tool: i % 4 ? "Read" : "Bash",
          asks: [i % 4 ? "/home/dana/code/acme-api/README.md" : long],
        },
        { t: t + 3e9, pid: 91, do: "answer", agent: "claude", session: "s", id: `x${i}`, tool: "" },
      );
  }
  // A step that led to a bit of everything, to see how it opens.
  const did = (at: number, more: object) => r.push({ t: t + at * 1e9, pid: 70, ...more });
  const root = "/home/dana/code/acme-api";
  r.push({ t: t + 4e9, pid: 1, do: "start", child: 70 });
  did(4, {
    do: "args",
    args: [
      "bash",
      "-c",
      `cd ${root}; export DOCKER_HOST=unix://$HOME/.rd/docker.sock; T=$(mktemp -d); git archive HEAD backend | tar -x -C $T && cd $T/backend; M=origin/HEAD; git show "\${M}:src/server.ts" | grep -n -A62 'listen'; cargo test --test rotation`,
    ],
  });
  for (const file of [".env", ".env.local"]) did(4, { do: "secret_read", path: `${root}/${file}`, program: "git" });
  for (let i = 0; i < 6; i++) did(4, { do: "read", path: `${root}/src/routes/r${i}.ts` });
  did(5, { do: "open_write", path: "/private/tmp/agent-501/-home-dana-code-acme-api/tasks/b3134j4a0.output" });
  did(5, { do: "create", path: `${root}/src/server.patch` });
  did(5, { do: "connect", to: "192.0.2.1:443", proto: "tcp", host: "api.github.com" });
  for (const [i, host] of SITES.entries())
    for (let n = 0; n <= (i < 3 ? 3 - i : 0); n++)
      did(5, { do: "connect", to: `192.0.2.${i + 2}:443`, proto: "tcp", host });
  // A copy of the secrets, read and thrown away.
  did(5, {
    do: "secret_read",
    path: "/private/var/folders/7g/6z_x0000gn/T/tmp.k3Jx81/backend/tests/rotation.rs",
    program: "grep",
    temporary: true,
  });
  did(6, { do: "delete", path: "/private/var/folders/7g/6z_x0000gn/T/tmp.k3Jx81/backend/tests/rotation.rs" });
  did(6, { do: "end", code: 0, signal: 0 });
  return { body: r.map((x) => JSON.stringify(x)).join("\n"), next: null };
};
/** An answer to a window that has none yet. */
export const told = <T extends { id: string }>(rows: T[]) => {
  const keys = rows.map((_, i) => String(i));
  return { token: "1", order: keys, rows: Object.fromEntries(rows.map((r, i) => [String(i), r])) };
};
let marks: string[] = [];
let afterQuit = true;
/** From a time when the setting was off. */
const pauses = [{ from: now - 100 * 60_000, to: now - 70 * 60_000 }];
export default {
  "GET /v1/entitlements": { features: ["security_watch"] },
  "plugin:recordings|recordings_list": () => told(rows),
  "plugin:recordings|working_here": () => rows.filter((r) => !r.ended),
  "plugin:recordings|recorder_here": () => ({ state: "on", current: true, id: "rcc_1", sends: true, blocks: null }),
  "plugin:recordings|recorder_after_quit": ({ always }: { always?: boolean }) =>
    always ? { on: true, locked: true } : { on: afterQuit, locked: false },
  "plugin:recordings|recorder_after_quit_set": ({ on }: { on: boolean }) => void (afterQuit = on),
  "plugin:recordings|recorder_pauses": () => pauses,
  "plugin:recordings|recorder_late": () => Number(new URLSearchParams(location.search).get("late")),
  "plugin:recordings|recordings_looked": () => marks,
  "plugin:recordings|recordings_look": (args: { marks: string[] }) => {
    marks = [...args.marks, ...marks];
  },
  "plugin:recordings|recording_page": () => page(now),
  // The pages of the Findings sample.
  "plugin:findings|states": ({ of }: { of: { what: string }[] }) =>
    of.map(({ what }) => {
      const pages = what.endsWith("acme-api/.env") ? [4] : what.endsWith("acme-api/.env.local") ? [6, 7, 8] : [];
      return pages.length ? { now: "exposed", pages } : null;
    }),
};
