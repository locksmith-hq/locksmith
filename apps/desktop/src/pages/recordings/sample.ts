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
    began_at: iso(ago + 34),
    last_at: iso(ago),
    calls: 4,
    // The agent went on from each of them to the next.
    ended: i < 24,
    ...(i === 24 && {
      working: true,
      commands: 10,
      files: 74,
      files_read: 145,
      sites: 15,
      title: "Fix the payment webhook on staging",
      secret_reads: [
        "/home/dana/.zsecrets",
        "/home/dana/code/acme-api/.env.local",
        "/home/dana/code/acme-api/.env",
        "/home/dana/.ssh/id_ed25519",
        "/home/dana/.config/gh/hosts.yml",
      ],
      secret_maybe: ["staging.acme.example", "hooks.example.net", "api.github.com"],
      secret_blocks: ["/home/dana/.aws/credentials"],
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
const SITES = [
  "registry.npmjs.org",
  "objects.githubusercontent.com",
  "pypi.org",
  "files.pythonhosted.org",
  "docs.rs",
  "static.crates.io",
  "index.crates.io",
  "logs.us-east-1.amazonaws.com",
  "auth.docker.io",
  "registry-1.docker.io",
  "198.51.100.24:8443",
];
const root = "/home/dana/code/acme-api";

/** The newest recording: one long session with five prompts. `at`: when it ends, in milliseconds. */
const page = (at: number) => {
  const r: object[] = [
    { t: 1, pid: 1, do: "recording", agent: "Claude Code", platform: "macos", version: "0", folder: root },
  ];
  let t = at / 1000 - 2000;
  let pid = 100;
  let calls = 0;
  const row = (after: number, of: number, more: object) =>
    r.push({ t: Math.round((t + after) * 1e9), pid: of, ...more });
  const prompt = (text: string) => row(0, 1, { do: "prompt", agent: "claude", session: "s", chars: text.length, text });
  const reply = (text: string) => row(0, 1, { do: "reply", agent: "claude", session: "s", text });
  type Did = (row: (after: number, more: object) => void, start: Start) => void;
  type Start = (args: string[], after: number, took: number, did?: Did, code?: number) => void;
  /** A program of `parent`, and what it did while it ran. */
  const start =
    (parent: number, from: number): Start =>
    (args, after, took, did, code = 0) => {
      const id = ++pid;
      row(from + after, parent, { do: "start", child: id });
      row(from + after, id, { do: "args", args });
      did?.((a, more) => row(from + after + a, id, more), start(id, from + after));
      row(from + after + took, id, { do: "end", code, signal: 0 });
    };
  /** Every shell of the agent loads the user's profile. */
  /** The sub-agent that works now. */
  let sub: { sub?: { id: string; kind: string } } = {};
  const command = (text: string, took: number, did?: Did, code = 0) => {
    const id = `call${++calls}`;
    row(0, 1, { do: "call", agent: "claude", session: "s", id, tool: "Bash", asks: [text], source: "log", ...sub });
    start(1, 0)(
      ["/bin/zsh", "-c", text],
      0.1,
      took,
      (add, begin) => {
        add(0.01, { do: "secret_read", path: "/home/dana/.zsecrets", program: "/bin/zsh" });
        did?.(add, begin);
      },
      code,
    );
    row(took + 0.2, 1, { do: "answer", agent: "claude", session: "s", id, tool: "Bash", ok: !code, source: "log" });
    t += took + 1.5;
  };
  const tool = (name: string, file: string, more: object) => {
    const id = `call${++calls}`;
    row(0, 1, { do: "call", agent: "claude", session: "s", id, tool: name, asks: [file], source: "log", ...sub });
    row(0.1, 1, more);
    row(0.3, 1, { do: "answer", agent: "claude", session: "s", id, tool: name, ok: true, source: "log" });
    t += 2;
  };
  const read = (file: string) => tool("Read", `${root}/${file}`, { do: "read", path: `${root}/${file}` });
  const edit = (file: string) => tool("Edit", `${root}/${file}`, { do: "open_write", path: `${root}/${file}` });
  /** Sub-agents that work at the same time. */
  const agents = (type: string, ...work: (() => void)[]) => {
    const began = t;
    const all = work.map(() => `call${++calls}`);
    for (const id of all)
      row(0, 1, {
        do: "call",
        agent: "claude",
        session: "s",
        id,
        tool: "Agent",
        asks: [],
        sub: { starts: type },
        source: "log",
      });
    let end = t;
    for (const [i, did] of work.entries()) {
      sub = { sub: { id: all[i]!, kind: type } };
      t = began + 2 + i;
      did();
      end = Math.max(end, t);
    }
    [sub, t] = [{}, end + 2];
    for (const id of all)
      row(-1, 1, { do: "answer", agent: "claude", session: "s", id, tool: "Agent", ok: true, source: "log" });
  };
  const site = (host: string, i = 1) => ({ do: "connect", to: `192.0.2.${i}:443`, proto: "tcp", host });
  const secret = (path: string, program: string) => ({ do: "secret_read", path, program });
  const left = (host: string, path: string, name: string, line: number) => ({
    do: "may_send",
    to: "192.0.2.9:443",
    host,
    holds: [path],
    secrets: [{ name, from: path, line }],
  });

  prompt("The payment webhook fails on staging with a 401. Find out why and fix it.");
  t += 6;
  read("src/webhooks/payments.ts");
  read("src/config.ts");
  command("git log --oneline -20 -- src/webhooks && git diff HEAD~3 --stat", 1.2, (_, begin) => {
    begin(["git", "log", "--oneline", "-20"], 0.1, 0.2, (add) => add(0.1, { do: "read", path: `${root}/.git/config` }));
    begin(["git", "diff", "HEAD~3", "--stat"], 0.4, 0.5);
  });
  agents(
    "Explore",
    () => {
      command("grep -rn 'WEBHOOK_SECRET' src .env .env.local", 0.8, (_, begin) =>
        begin(["grep", "-rn", "WEBHOOK_SECRET", "src", ".env", ".env.local"], 0.1, 0.5, (add) => {
          add(0.1, secret(`${root}/.env`, "grep"));
          add(0.2, secret(`${root}/.env.local`, "grep"));
        }),
      );
      read("src/routes/webhooks.ts");
    },
    () => {
      read("deploy/compose.yml");
      read("docs/webhooks.md");
      command("git log -p --since=2.weeks -- deploy", 1.1, (_, begin) =>
        begin(["git", "log", "-p", "--since=2.weeks", "--", "deploy"], 0.1, 0.8),
      );
    },
  );
  reply(
    "The webhook signs its body with the secret of the old endpoint. `src/config.ts` still reads `WEBHOOK_SECRET`, and staging has had `PAYMENTS_WEBHOOK_SECRET` since the endpoint was replaced last week.\n\nI can change the name in one place. Should I also check that the new endpoint accepts a signed test event?",
  );
  t += 260;

  prompt("Yes, change it and send a test event to staging.");
  t += 5;
  edit("src/config.ts");
  edit("src/webhooks/payments.ts");
  agents("test-runner", () => {
    command("python3 scripts/send_test_event.py --env staging", 14, (_, begin) =>
      begin(["python3", "scripts/send_test_event.py", "--env", "staging"], 0.2, 13, (add) => {
        add(0.5, { do: "read", path: `${root}/scripts/send_test_event.py` });
        add(1, secret(`${root}/.env`, "python3"));
        add(3, site("staging.acme.example", 3));
        add(3.1, left("staging.acme.example", `${root}/.env`, "STRIPE_KEY", 4));
        add(8, site("hooks.example.net", 4));
        add(8.1, left("hooks.example.net", `${root}/.env`, "STRIPE_KEY", 4));
      }),
    );
  });
  command("npm test -- webhooks", 38, (_, begin) =>
    begin(["npm", "test", "--", "webhooks"], 0.2, 37, (_add, sub) => {
      sub(["node", "node_modules/.bin/vitest", "run", "webhooks"], 0.8, 35, (add, more) => {
        add(2, { do: "open_write", path: `${root}/coverage/index.html` });
        for (let i = 0; i < 16; i++) more(["node", `worker-${i}.js`], 2 + i * 0.4, 0.3);
        more(["esbuild", "--service"], 1, 30);
      });
    }),
  );
  reply("Done. Staging accepted the signed test event, and the 14 webhook tests pass.");
  t += 410;

  prompt("Open a pull request for this");
  t += 4;
  command(
    "git checkout -b fix/webhook-secret && git commit -am 'Use the new webhook secret' && git push -u origin HEAD",
    9,
    (_, begin) => {
      begin(["git", "checkout", "-b", "fix/webhook-secret"], 0.1, 0.2, (add) =>
        add(0.1, { do: "open_write", path: `${root}/.git/HEAD` }),
      );
      begin(["git", "commit", "-am", "Use the new webhook secret"], 0.5, 3, (_add, sub) =>
        sub(["node", ".husky/pre-commit.js"], 0.3, 2.2, (_x, more) => {
          for (let i = 0; i < 5; i++) more(["prettier", "--check", `f${i}.ts`], 0.2 + i * 0.3, 0.25);
        }),
      );
      begin(["git", "push", "-u", "origin", "HEAD"], 4, 4.5, (_add, sub) =>
        sub(["ssh", "git@github.com"], 0.3, 4, (add) => {
          add(0.2, secret("/home/dana/.ssh/id_ed25519", "ssh"));
          add(0.6, site("github.com", 5));
        }),
      );
    },
  );
  command("gh pr create --fill", 4, (_, begin) =>
    begin(["gh", "pr", "create", "--fill"], 0.1, 3.5, (add) => {
      add(0.2, secret("/home/dana/.config/gh/hosts.yml", "gh"));
      add(0.8, site("api.github.com", 6));
      add(0.9, left("api.github.com", "/home/dana/.config/gh/hosts.yml", "oauth_token", 3));
    }),
  );
  reply("Opened pull request #482, “Use the new webhook secret”. CI is running.");
  t += 300;

  prompt("Also update the dependencies, and see whether the build is still green");
  t += 5;
  command("npm update && npm run build", 84, (_, begin) => {
    begin(["npm", "update"], 0.2, 41, (add, sub) => {
      SITES.slice(0, 3).forEach((h, i) => add(1 + i, site(h, 20 + i)));
      add(30, { do: "open_write", path: `${root}/package-lock.json` });
      for (let i = 0; i < 9; i++) sub(["node-gyp", "rebuild", `${i}`], 20 + i, 0.6);
    });
    begin(["npm", "run", "build"], 42, 41, (_add, sub) =>
      sub(["node", "node_modules/.bin/tsc", "-p", "."], 0.5, 39, (add) => {
        for (let i = 0; i < 140; i++) add(2 + i * 0.05, { do: "read", path: `${root}/src/routes/r${i}.ts` });
        for (let i = 0; i < 60; i++) add(20 + i * 0.05, { do: "create", path: `${root}/dist/routes/r${i}.js` });
      }),
    );
  });
  command(
    "docker build -t acme-api . && docker run --rm acme-api npm run smoke",
    31,
    (_, begin) => {
      begin(["docker", "build", "-t", "acme-api", "."], 0.2, 24, (add) =>
        SITES.slice(3).forEach((h, i) => add(2 + i, site(h, 40 + i))),
      );
      begin(["docker", "run", "--rm", "acme-api", "npm", "run", "smoke"], 25, 5, undefined, 1);
    },
    1,
  );
  reply(
    "The build is green. The smoke test in the container fails: it has no `PAYMENTS_WEBHOOK_SECRET`, because `deploy/compose.yml` still passes the old name.",
  );
  t += 120;

  prompt("Fix that too");
  t += 4;
  edit("deploy/compose.yml");
  command("cargo test --test rotation", 22, (_, begin) =>
    begin(["cargo", "test", "--test", "rotation"], 0.2, 21, (_add, sub) =>
      sub(["rustc", "--crate-name", "rotation"], 1, 15),
    ),
  );
  command("cat ~/.aws/credentials | head -3", 0.3, (_, begin) =>
    begin(["cat", "/home/dana/.aws/credentials"], 0.05, 0.1, (add) =>
      add(0.02, { ...secret("/home/dana/.aws/credentials", "cat"), refused: true, by: "locksmith" }),
    ),
  );
  r.sort((a, b) => (a as { t: number }).t - (b as { t: number }).t);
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
  "plugin:recordings|recording_about": ({ conversation }: { conversation?: string }) =>
    page(Date.parse(rows.find((r) => r.conversation?.body === conversation)?.last_at ?? iso(1))),
  // The pages of the Findings sample.
  "plugin:findings|states": ({ of }: { of: { what: string }[] }) =>
    of.map(({ what }) => {
      const pages = what.endsWith("acme-api/.env") ? [4] : what.endsWith("acme-api/.env.local") ? [6, 7, 8] : [];
      return pages.length ? { now: "exposed", pages } : null;
    }),
};
