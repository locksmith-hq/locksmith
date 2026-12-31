// Temporary: how long the window is held up by one live update, before and after. Never merged.
import { createRoot } from "react-dom/client";
import { emit } from "@tauri-apps/api/event";
import { mockIPC } from "@tauri-apps/api/mocks";
import { gen } from "./gen";
import * as After from "./pages/recordings";
import * as Before from "./pages/recordings-old";
import "./index.css";

const asked = new URLSearchParams(location.search);
const { Item, Page } = asked.get("dir") === "old" ? (Before as unknown as typeof After) : After;
const mb = Number(asked.get("mb") ?? 9);
const list = asked.get("page") === "list";
const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

const PAGE = 1e6;
// The page reads 6 MB of a long recording, and keeps up to 9 MB while the agent goes on.
const first = gen(list ? 1000 : Math.min(mb, 6) * 1e6 + (mb > 6 ? PAGE : 0));
const pages: string[] = [""];
for (const line of first.body.split("\n")) {
  if (line && pages.at(-1)!.length > PAGE) pages.push("");
  if (line) pages[pages.length - 1] += `${line}\n`;
}
const parts: { text: string }[] = [];
let { t, call } = first;
let seed = 7;
const more = (chars: number) => {
  const g = gen(chars, t + 1e9, seed++, call);
  ({ t, call } = g);
  parts.push({ text: g.body });
};
let version = 1;
const now = Date.now();
const iso = (ms: number) => new Date(ms).toISOString();
const row = (i: number) => ({
  id: `rec_${i}`,
  name: `a${i}.jsonl`,
  agent: "Claude Code",
  computer: "mac",
  computer_id: "rcc_1",
  folder: `/Users/dana/code/shop${i % 7}`,
  lines: 5 + (i ? 0 : version),
  files: 3 + version,
  files_read: 40,
  commands: 20,
  sites: 1,
  ended: i > 0,
  open: i === 0,
  working: i === 0 ? true : null,
  changed_at: null,
  cut_at: null,
  secret_reads: [],
  secret_tries: [],
  secret_blocks: [],
  secret_sent_to: [],
  account: "",
  user_email: null,
  calls: 9,
  conversation: { body: `c${i}`, count: 1 },
  title: `Fix the rounding of totals ${i}`,
  began_at: iso(now - i * 3.6e6 - 6e5),
  last_at: iso(now - i * 3.6e6 + (i ? 0 : version)),
});
const COUNT = 200;
let touched = 1;
let lists = 0;
let reads = 0;
const at = { sent: 0 };
mockIPC(
  (command, args) => {
    const a = args as Record<string, unknown>;
    if (command === "plugin:recordings|recordings_list") {
      lists++;
      const order = Array.from({ length: COUNT }, (_, i) => `k${i}`);
      const n = a.had ? touched : COUNT;
      return { token: `t${version}`, order, rows: Object.fromEntries(order.slice(0, n).map((k, i) => [k, row(i)])) };
    }
    if (command === "plugin:recordings|recording_page") {
      if (a.after !== undefined) {
        reads++;
        const body = parts
          .slice(at.sent)
          .map((p) => p.text)
          .join("");
        at.sent = parts.length;
        return { body, next: null, end: 1000 + parts.length };
      }
      const i = Math.min((a.before as number | undefined) ?? pages.length, pages.length) - 1;
      const start = { body: pages[0]!.split("\n").slice(0, 3).join("\n") };
      return { body: pages[i], next: i || null, end: 1000, ...(a.before === undefined && i > 0 && { start }) };
    }
    if (command === "plugin:recordings|recorder_here")
      return { state: "on", current: true, id: null, sends: false, blocks: null };
    if (command === "plugin:recordings|recorder_late") return 0;
    if (command === "plugin:recordings|recordings_looked") return [];
    if (command === "plugin:findings|states") return (a.of as unknown[]).map(() => null);
    if (command === "api") {
      const path = a.path as string;
      if (path.startsWith("/v1/entitlements")) return { status: 200, body: JSON.stringify({ features: [] }) };
      return { status: 204, body: "" };
    }
    return undefined;
  },
  { shouldMockEvents: true },
);

/** The longest time in which nothing else could run, and all that was longer than a moment. */
let last = 0,
  longest = 0,
  busy = 0;
const { port1, port2 } = new MessageChannel();
port1.onmessage = () => {
  const n = performance.now();
  const gap = n - last;
  last = n;
  if (gap > longest) longest = gap;
  if (gap > 1.5) busy += gap;
  port2.postMessage(0);
};
const memory = () => {
  const m = (performance as unknown as { memory?: { usedJSHeapSize: number } }).memory;
  return m ? Math.round(m.usedJSHeapSize / 1e6) : undefined;
};

async function measured(times: number, chars: number, rows: number, rest: number) {
  const out: number[][] = [];
  for (let i = 0; i < times; i++) {
    if (!list) more(chars);
    version++;
    touched = rows;
    await wait(200);
    longest = busy = 0;
    last = performance.now();
    await emit("live", ["recordings"]);
    await wait(rest);
    out.push([Math.round(longest * 10) / 10, Math.round(busy * 10) / 10]);
  }
  const mid = (k: number) => out.map((o) => o[k]!).sort((x, y) => x - y)[Math.floor(out.length / 2)];
  return { longest: mid(0), worst: Math.max(...out.map((o) => o[0]!)), busy: mid(1) };
}

createRoot(document.getElementById("root")!).render(
  <main className="p-6">{list ? <Page go={() => {}} /> : <Item item="rec_0" go={() => {}} />}</main>,
);
export const done = (async () => {
  const start = performance.now();
  while (!document.querySelector(list ? "tbody tr" : "li")) await wait(50);
  await wait(2500);
  if (mb > 6) {
    more((mb - 6) * 1e6 - 1e5);
    version++;
    await emit("live", ["recordings"]);
    await wait(1500);
  }
  last = performance.now();
  port2.postMessage(0);
  await wait(300);
  longest = busy = 0;
  await wait(1000);
  const idle = { longest: Math.round(longest * 10) / 10, busy: Math.round(busy) };
  const text = document.body.innerText ?? document.body.textContent;
  const small = await measured(7, 3000, 1, 700);
  const bulk = await measured(3, 2.5e6, COUNT, 1800);
  const result = {
    dir: asked.get("dir"),
    page: list ? "list" : "open",
    mb: list ? undefined : mb,
    idle,
    small,
    bulk,
    lists,
    reads,
    changed: text !== (document.body.innerText ?? document.body.textContent),
    items: document.querySelectorAll("li").length,
    nodes: document.querySelectorAll("*").length,
    heap: memory(),
    took: Math.round(performance.now() - start),
  };
  (window as unknown as { result: unknown }).result = result;
  return result;
})();
