const now = Date.now(),
  iso = (m: number) => new Date(now - m * 60000).toISOString();
const base = {
  agent: "Claude Code",
  computer: "Dana's MacBook Pro",
  computer_id: "rcc_1",
  name: "a",
  lines: 5,
  ended: false,
  changed_at: null,
  cut_at: null,
  secret_reads: [],
  secret_tries: [],
  secret_blocks: [],
  secret_sent_to: [],
  files: 3,
  sites: 1,
  account: "",
  user_email: null,
};
// One run that stayed open, its conversations oldest first, as the recorder's file has them.
const rows = Array.from({ length: 25 }, (_, i) => {
  const ago = (24 - i) * 170 + 1;
  return {
    ...base,
    id: "rec_1",
    folder: ["/home/dana/code/acme-api", "/home/dana/invoices", "/home/dana/site"][i % 3],
    conversation: { body: `c${i}`, count: 25 },
    began_at: iso(ago + 6),
    last_at: iso(ago),
    calls: 4,
    ...(i === 24 && {
      secret_reads: ["/home/dana/code/acme-api/.env.local", "/home/dana/code/acme-api/.env"],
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
    ended: true,
    files: 0,
    calls: 0,
    began_at: iso(i * 60),
    last_at: iso(i * 60 - 0.05),
  });
const long =
  "cd /private/tmp/scratch; date; gh api repos/acme/shop/check-runs/1625/annotations --jq '.[].message' | cut -c1-200; " +
  "aws logs filter-log-events --region us-east-1 --log-group-name /aws/lambda/shop-api --output text | tail -3; ".repeat(
    9,
  );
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
  let t = (at - 300000) * 1e6;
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
  return { body: r.map((x) => JSON.stringify(x)).join("\n"), next: null };
};
export default {
  "GET /v1/entitlements": { features: ["security_watch"] },
  "plugin:recordings|recordings_list": () => rows,
  "plugin:recordings|recorder_here": () => ({ state: "on", current: true, id: "rcc_1", sends: true, blocks: null }),
  "plugin:recordings|recording_page": () => page(now),
  // The pages of the Findings sample.
  "plugin:findings|states": ({ of }: { of: { what: string }[] }) =>
    of.map(({ what }) => {
      const pages = what.endsWith("acme-api/.env") ? [4] : what.endsWith("acme-api/.env.local") ? [6, 7, 8] : [];
      return pages.length ? { now: "exposed", pages } : null;
    }),
};
