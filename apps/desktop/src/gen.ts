// A made-up busy session: tool calls with a hook, shells, reads, edits with text, network. Deterministic.
export function gen(chars: number, t0 = 1_798_700_000e9, seed = 1, startCall = 0) {
  let s = seed;
  const rnd = () => (s = (s * 48271) % 2147483647) / 2147483647;
  const pick = <T>(a: T[]) => a[Math.floor(rnd() * a.length)]!;
  const root = "/Users/dana/code/shop";
  const dirs = ["src/api", "src/web/pages", "src/web/components", "tests", "scripts", "packages/core/src"];
  const file = () =>
    `${root}/${pick(dirs)}/${pick(["order", "invoice", "user", "cart", "price", "mail"])}-${Math.floor(rnd() * 400)}.ts`;
  const text = (n: number) => {
    let o = "";
    while (o.length < n)
      o += `export const ${pick(["total", "rate", "name"])}${Math.floor(rnd() * 1e6)} = round(${Math.floor(rnd() * 1e4)}, "${pick(["eur", "usd"])}");\n`;
    return o.slice(0, n);
  };
  const chain = () => {
    let o = "";
    while (o.length < 64) o += Math.floor(rnd() * 2 ** 31).toString(16);
    return o.slice(0, 64);
  };
  let t = t0,
    size = 0,
    call = startCall,
    pid = 1000 + startCall * 12;
  const lines: string[] = [];
  const put = (r: object) => {
    const l = JSON.stringify({ ...r, chain: chain() });
    lines.push(l);
    size += l.length + 1;
  };
  const tick = (ms: number) => (t += Math.round(ms * 1e6 * (0.5 + rnd())));
  if (!startCall) {
    put({
      t,
      pid: 500,
      ppid: 1,
      do: "recording",
      agent: "Claude Code",
      platform: "macos",
      version: "0",
      folder: root,
      user: "dana",
    });
    put({ t: tick(5), pid: 500, ppid: 1, do: "args", args: ["claude"] });
    put({ t: tick(5), pid: 500, ppid: 1, do: "session", session: "c1", agent: "claude" });
  }
  while (size < chars) {
    const id = `toolu_${++call}`,
      kind = rnd();
    const hook = () => {
      const p = pid++;
      put({ t: tick(3), pid: 500, ppid: 1, do: "start", child: p });
      put({
        t: tick(1),
        pid: p,
        ppid: 500,
        do: "args",
        args: ["/Library/Locksmith/locksmith-agent-audit", "hook", "claude"],
      });
      return p;
    };
    const done = (p: number) => put({ t: tick(2), pid: p, ppid: 500, do: "end", code: 0, signal: 0 });
    if (kind < 0.45) {
      const cmd = pick([
        `npm test -- ${pick(["order", "cart"])}-${call}`,
        `git diff HEAD~${call % 9} -- src`,
        `grep -rn "round${call}" src | head -20`,
        `cat src/api/order-${call}.ts`,
        `cargo test --test rotation${call}`,
      ]);
      const h = hook();
      put({ t: tick(2), pid: h, ppid: 500, do: "call", agent: "claude", session: "c1", id, tool: "Bash", asks: [cmd] });
      done(h);
      const sh = pid++;
      put({ t: tick(4), pid: 500, ppid: 1, do: "start", child: sh });
      put({
        t: tick(1),
        pid: sh,
        ppid: 500,
        do: "args",
        args: [
          "/bin/zsh",
          "-c",
          `source /Users/dana/.claude/shell-snapshots/snapshot-zsh-1.sh 2>/dev/null || true && eval '${cmd}' < /dev/null && pwd -P >| /tmp/claude-ab12-cwd`,
        ],
      });
      for (let i = 0; i < 3 + rnd() * 6; i++) {
        const c = pid++;
        put({ t: tick(4), pid: sh, ppid: 500, do: "start", child: c });
        put({ t: tick(1), pid: c, ppid: sh, do: "program", path: "/opt/homebrew/bin/node" });
        put({
          t: tick(1),
          pid: c,
          ppid: sh,
          do: "args",
          args: ["node", `${root}/node_modules/.bin/vitest`, `--run`, `w${i}`],
        });
        for (let k = 0; k < rnd() * 14; k++) put({ t: tick(1), pid: c, ppid: sh, do: "read", path: file() });
        for (let k = 0; k < rnd() * 3; k++) {
          const f = file();
          put({ t: tick(1), pid: c, ppid: sh, do: "open_write", path: f });
          put({ t, pid: c, ppid: sh, do: "content", of: "saved", name: f, bytes: 900, text: text(300 + rnd() * 1700) });
        }
        if (rnd() < 0.2)
          put({
            t: tick(1),
            pid: c,
            ppid: sh,
            do: "connect",
            to: "140.82.121.4:443",
            proto: "tcp",
            host: pick(["api.github.com", "registry.npmjs.org", "pypi.org"]),
          });
        put({ t: tick(30), pid: c, ppid: sh, do: "end", code: 0, signal: 0 });
      }
      put({ t: tick(4), pid: sh, ppid: 500, do: "end", code: rnd() < 0.1 ? 2 : 0, signal: 0 });
    } else {
      const f = file(),
        edit = kind > 0.75;
      const h = hook();
      put({
        t: tick(2),
        pid: h,
        ppid: 500,
        do: "call",
        agent: "claude",
        session: "c1",
        id,
        tool: edit ? "Edit" : "Read",
        asks: [f],
      });
      done(h);
      put({ t: tick(3), pid: 500, ppid: 1, do: edit ? "open_write" : "read", path: f });
      put({
        t,
        pid: 500,
        ppid: 1,
        do: "content",
        of: edit ? "saved" : "read",
        name: f,
        bytes: 1500,
        text: text(400 + rnd() * 1600),
      });
    }
    const h = hook();
    put({ t: tick(2), pid: h, ppid: 500, do: "answer", agent: "claude", session: "c1", id, tool: "Bash", ok: true });
    done(h);
    tick(kind < 0.4 ? 3000 : 1500);
  }
  return { body: lines.join("\n") + "\n", lines: lines.length, t, call };
}
