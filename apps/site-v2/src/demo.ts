// The demo session's screen: buttons for what the agent tries, a transcript of what it sees, and the audit
// ledger the gateway keeps. The rules are in session.ts.
import { append, attempt, verify, type Attempt, type Entry, type Line, type Row } from "./session";
import { reducedMotion } from "./motion";

const TTL = 15 * 60;
const short = (hash: string) => hash.slice(0, 6);

export function demo(root: HTMLElement | null) {
  const out = root?.querySelector<HTMLElement>("[data-session-out]");
  const rows = root?.querySelector<HTMLElement>("[data-ledger-rows]");
  const state = root?.querySelector<HTMLElement>("[data-session-state]");
  const ttl = root?.querySelector<HTMLElement>("[data-session-ttl]");
  const check = root?.querySelector<HTMLElement>("[data-ledger-check]");
  const revoke = root?.querySelector<HTMLButtonElement>("[data-session-revoke]");
  const reset = root?.querySelector<HTMLButtonElement>("[data-session-reset]");
  const verifyButton = root?.querySelector<HTMLButtonElement>("[data-ledger-verify]");
  if (!root || !out || !rows || !state || !ttl || !check || !revoke || !reset || !verifyButton) return;

  let ledger: Row[] = [];
  let revoked = false;
  let left = TTL;
  let queue = Promise.resolve();
  const opening = out.innerHTML;

  const print = (lines: Line[]) => {
    lines.forEach((line, i) => {
      const p = document.createElement("p");
      p.className = `term__line term__line--${line.tone}`;
      p.textContent = line.text;
      if (!reducedMotion()) p.style.animationDelay = `${i * 70}ms`;
      out.append(p);
    });
    out.scrollTop = out.scrollHeight;
  };

  const record = (entries: Entry[]) => {
    // One at a time, so two quick clicks cannot chain to the same record.
    queue = queue.then(async () => {
      for (const entry of entries) {
        ledger = await append(ledger, entry);
        const r = ledger.at(-1);
        if (!r) continue;
        rows.querySelector(".ledger__empty")?.remove();
        const row = document.createElement("div");
        row.className = "ledger__row";
        row.dataset.verdict = r.verdict;
        const cells: [string, string][] = [
          ["ledger__seq", String(r.seq).padStart(2, "0")],
          ["ledger__code", r.code],
          ["ledger__detail", r.detail],
          ["ledger__hash", `${short(r.prev)} → ${short(r.hash)}`],
        ];
        for (const [cls, text] of cells) {
          const cell = document.createElement("span");
          cell.className = cls;
          cell.textContent = text;
          row.append(cell);
        }
        rows.append(row);
        rows.scrollTop = rows.scrollHeight;
      }
      check.textContent = "";
    });
  };

  const start = () => {
    ledger = [];
    revoked = false;
    left = TTL;
    out.innerHTML = opening;
    rows.textContent = "";
    state.dataset.state = "active";
    state.textContent = "Active";
    revoke.hidden = false;
    reset.hidden = true;
    record([{ code: "grant.created", detail: "http, 15 min, 2 hosts", verdict: "allowed" }]);
    // The first attempt is already on screen, so the transcript shows what it is for.
    print(attempt("env-file", false).lines);
  };

  const end = (word: "Revoked" | "Expired") => {
    revoked = true;
    state.dataset.state = "revoked";
    state.textContent = word;
    revoke.hidden = true;
    reset.hidden = false;
    record([
      { code: "grant.revoked", detail: word === "Revoked" ? "by you" : "time limit reached", verdict: "revoked" },
    ]);
    print([
      {
        text: `${word === "Revoked" ? "You revoked the session" : "The session expired"}. The agent's token now opens nothing.`,
        tone: "note",
      },
    ]);
  };

  root.querySelectorAll<HTMLButtonElement>("[data-try]").forEach((button) =>
    button.addEventListener("click", () => {
      const answer = attempt(button.dataset.try as Attempt, revoked);
      print(answer.lines);
      record(answer.entries);
    }),
  );
  revoke.addEventListener("click", () => {
    end("Revoked");
    reset.focus();
  });
  reset.addEventListener("click", () => {
    start();
    revoke.focus();
  });
  verifyButton.addEventListener("click", () => {
    queue = queue.then(async () => {
      const broken = await verify(ledger);
      check.dataset.ok = String(broken === 0);
      check.textContent =
        broken === 0
          ? `Chain verified: ${ledger.length} of ${ledger.length} records`
          : `Record ${broken} does not match`;
    });
  });

  window.setInterval(() => {
    if (revoked || document.hidden) return;
    left -= 1;
    ttl.textContent = `${String(Math.floor(left / 60)).padStart(2, "0")}:${String(left % 60).padStart(2, "0")}`;
    if (left <= 0) end("Expired");
  }, 1000);

  start();
}
