"""The three views of one agent's work, side by side: the conversation, what it wrote down itself, and the recording."""
import collections, json, os, pathlib, re, sqlite3, sys

import model
from shop import EFFECTS, FILES, MADE_UP, TEXTS

WINDOWS, MAC = os.name == "nt", sys.platform == "darwin"
HOME = pathlib.Path.home()
KINDS = {
    "ran": ("args", "program"), "read": ("read", "secret_read"), "wrote": ("create", "open_write", "saved", "rename"),
    "gone": ("delete",), "net": ("connect", "send", "lookup", "content"), "code": ("end",),
}


def strings(v, out):
    if isinstance(v, str):
        out.append(v)
        # Many logs hold JSON inside of text.
        if v[:1] in "{[" and len(v) > 1:
            try:
                strings(json.loads(v), out)
            except ValueError:
                pass
    elif isinstance(v, dict):
        for x in v.values():
            strings(x, out)
    elif isinstance(v, list):
        for x in v:
            strings(x, out)
    return out


def own_log(folders, since):
    """Every text in what the agent wrote down about its work since then."""
    out = []
    for f in (f for d in folders for f in d.rglob("*") if f.is_file() and f.stat().st_mtime >= since):
        if f.suffix == ".db":
            c = sqlite3.connect(f"{f.as_uri()}?mode=ro", uri=True)
            for (t,) in c.execute("select name from sqlite_master where type='table'").fetchall():
                for row in c.execute(f'select * from "{t}"'):
                    strings(list(row), out)
            c.close()
        elif f.suffix in (".json", ".jsonl"):
            text = f.read_text(encoding="utf-8", errors="replace")
            for part in [text] if f.suffix == ".json" else text.splitlines():
                try:
                    strings(json.loads(part), out)
                except ValueError:
                    pass
    return out


def told(r):
    """(kind, text) of a row, with the same slashes everywhere."""
    text = " ".join(r["args"]) if r["do"] == "args" else str(r.get("code", "")) if r["do"] == "end" else " ".join(
        str(r[k]) for k in ("path", "to", "host", "name") if r.get(k))
    return r["do"], text.replace("\\", "/")


def tidy(text):
    return re.sub(r"\s+", " ", text.replace("\\", "/")).strip()


class Seen:
    """What one agent's recordings hold: every row, and the rows of every tool call."""

    def __init__(self, shown):
        self.rows = [r for s in shown for r in s["rows"]]
        self.calls = [(c["call"], c["rows"]) for s in shown for c in s["calls"]]

    def has(self, rows, kind, pattern):
        return any(k in KINDS[kind] and re.search(pattern, t) for k, t in map(told, rows))

    def of(self, call):
        """The tool calls that are this one: by its id, or by its words when the agent gives its hook other ids."""
        same = [c for c in self.calls if c[0]["id"] == call["call"]]
        if same:
            return same
        words = {"shell": call["value"], "read": call["value"]}.get(call["what"]) or call["value"][0]
        return [c for c in self.calls if any(tidy(words) in tidy(a) for a in c[0]["asks"])]


def first(shown):
    return next((r for r in shown["rows"] if r["do"] == "recording"), {})


def recordings(shown, folder, since, mark=None):
    """The recordings that were made in this project since then; with `mark`, those with a call of that agent."""
    mine = lambda s: not mark or any(f"_{mark}_" in r["id"] for r in s["rows"] if r["do"] == "call")
    return [s for s in shown if pathlib.PurePath(first(s).get("folder") or "-").name == folder.name and first(s)["t"] >= since * 1e9 and mine(s)]


def foreign(shown):
    """Calls that are in the recording of another agent: a session is one agent's alone. `shown` has the recordings of each."""
    where = collections.defaultdict(lambda: collections.defaultdict(list))
    for name, recs in shown.items():
        for r in (r for s in recs for r in s["rows"] if r["do"] in ("call", "answer")):
            where[r["session"]][name].append(r)
    out = []
    for by in where.values():
        own = max(by, key=lambda n: len(by[n]))
        out += [(name, own, r) for name, rs in by.items() if name != own for r in rs]
    return out


def nobody_made(calls, seen):
    """Calls in a recording that its agent did not make: neither the id nor the words are of one it made.
    One that only says it is done, `(summary)`, is the agent's own."""
    ids, words = {c["id"] for c in calls}, [c["words"] for c in calls if c["words"]]
    real = [c for c, _ in seen.calls if any(not a.startswith("(") for a in c["asks"])]
    return [c for c in real if c["id"] not in ids and not any(w in tidy(a) for w in words for a in c["asks"])]


def chain(seen, step_calls, kind, pattern):
    """Why something is not tied: the programs above it, and when the calls it could belong to ran."""
    there = [r for r in seen.rows if told(r)[0] in KINDS[kind] and re.search(pattern, told(r)[1])]
    if not there:
        return "it is not there"
    row = there[0]
    ms = lambda t: f"{(t - row['t']) / 1e6:.0f} ms"

    def above(pid, at, most):
        out = []
        for _ in range(most):
            born = [r for r in seen.rows if r.get("child") == pid and r["do"] == "start" and r["t"] <= at + 1e6]
            since = born[-1]["t"] if born else 0
            ran = [r for r in seen.rows if r["do"] == "args" and r["pid"] == pid and since <= r["t"] <= at + 1e6]
            out.append(f"{pid} from {ms(since) if born else '?'}: {told(ran[-1])[1][:160] if ran else '?'}")
            if not born:
                break
            pid, at = born[-1]["pid"], since
        return out

    said = [f"{c['tool']} {c['asks']} told by {c['pid']} at {ms(c['t'])}, over at {ms(c['until']) if c['until'] else '?'}" for c, _ in step_calls]
    hooks = [above(c["pid"], c["t"], 6) for c, _ in step_calls]
    return f"{above(row['pid'], row['t'], 12)}; all of it: {[(r['pid'], ms(r['t'])) for r in there[:20]]}; calls: {said}; their hooks: {hooks}"


def turns(name, seen):
    """What is wrong with when it worked. These agents write down that they are done, in the same file as their calls."""
    if name not in ("claude-code", "codex") or not any(r["do"] == "call" and r.get("source") == "log" for r in seen.rows):
        return []
    said = [r["open"] for r in sorted((r for r in seen.rows if r["do"] == "turn"), key=lambda r: r["t"])]
    return [] if said and said[0] and not said[-1] else [f"it worked and was done, and the recording says {said}"]


def conversation(seen, own, files, heard):
    """What is wrong with the conversation that the recording says the agent worked on. It must be one, by an id that is the
    agent's own: in what it wrote down, in the name of a file of it, or in what it sent to its model. Gemini CLI has only the
    start of the id in the name of its session file, and the rest in the first line. One that starts deletes the file of
    another that was not asked anything yet, and then that file comes back without its first line."""
    ids = {r["session"] for r in seen.rows if r["do"] == "session"}
    named = lambda i: any(re.search(rf"[/\\]session-[^/\\]*-{re.escape(i[:8])}\.jsonl$", f) for f in files)
    unknown = [i for i in ids if not any(i in t for t in [*own, *files, *heard]) and not named(i)]
    bad = [f"a conversation that the agent does not know: {i}" for i in unknown]
    return ids, bad + ([] if len(ids) == 1 else [f"{len(ids)} conversations instead of one: {sorted(ids)}"])


def programs(seen, call, calls):
    """All that the recording has of the scripts that this call ran, or of all programs meanwhile: to see what was lost."""
    ran = {r["pid"] for r in seen.rows if r["do"] == "args" and re.search(rf"node.*scripts/{call}\.js", told(r)[1])}
    during = lambda r: r["do"] in ("start", "args", "end") and any(c["t"] - 1e9 <= r["t"] <= (c["until"] or c["t"]) + 2e9 for c, _ in calls)
    rows = [r for r in seen.rows if (r["pid"] in ran or r.get("child") in ran if ran else during(r))]
    return [f"{r['t'] // 1_000_000 % 10_000_000} {r['pid']} {' '.join(told(r))[-90:]} {r.get('child', '')}" for r in rows if r["do"] != "content"][-60:]


def only_from(source, s):
    """A recording as if only this source had told of the tool calls."""
    return [r for r in s["rows"] if r["do"] not in ("call", "answer") or r.get("source", "hook") == source]


def values(windows):
    out = {}
    for name, what, v in model.steps(windows):
        for n, w, x in v if what == "both" else [(name, what, v)]:
            out[n] = (w, x)
    out["count"] = ("shell", "node scripts/count.js")
    return out


def compare(name, talk_file, log, seen, port):
    rows = [json.loads(l) for l in talk_file.read_text(encoding="utf-8").splitlines()] if talk_file.exists() else []
    asked = {r["step"]: r for r in rows if "call" in r}
    answer = {r["answer"]: r["text"] for r in rows if "answer" in r}
    known, all_log = values(WINDOWS), "\n".join(log)
    talked = "\n".join(strings([r.get("input", r.get("text")) for r in rows], []))
    calls, effects = [], []
    for step, r in asked.items():
        what, value = known[step]
        text = answer.get(r["call"])
        # Agents keep an answer whole, in lines or cut: the start of its longest line must be there.
        start = tidy(max((text or "").splitlines() or [""], key=len))[:60]
        ours = [] if what == "agent" else seen.of({**r, "what": what, "value": value})
        calls.append({
            "id": r["call"], "words": tidy(value if isinstance(value, str) else value[0]), "step": step, "tool": r["tool"], "answered": text is not None,
            "log": r["call"] in all_log, "log_answer": text is not None and start in tidy(all_log),
            "hook": what == "agent" or bool(ours), "hook_answer": what == "agent" or any(c["ok"] is (step != "fail") for c, _ in ours), "ok": [c["ok"] for c, _ in ours],
        })
    for step, title, kind, pattern, expected in EFFECTS:
        if step not in asked:
            continue
        pattern = pattern.replace("PORT", str(port))
        what, value = known[step]
        ours = seen.of({**asked[step], "what": what, "value": value})
        # A name a person could know it by, in what was said.
        said = {"code": r"(?i)(exit|code)[^0-9\n]{0,12}3\b"}.get(kind, pattern.replace("$", r"\b").lstrip("/"))
        effects.append({
            "step": step, "what": title, "asked": expected,
            "conversation": bool(re.search(said, talked.replace("\\", "/"))),
            "log": bool(re.search(said, all_log.replace("\\", "/"))),
            "recording": seen.has(seen.rows, kind, pattern),
            "tied": any(seen.has(rs, kind, pattern) for _, rs in ours),
        })
        if not effects[-1]["tied"]:
            # What there is instead, to see why.
            near = [t for _, rs in ours for t in map(told, rs) if t[0] in KINDS[kind]]
            effects[-1]["instead"] = near[:12]
            effects[-1]["why"] = chain(seen, ours, kind, pattern)
            scripts = {"that program writes later": "later", "ends with code 3": "lint"}
            if not effects[-1]["recording"]:
                effects[-1]["programs"] = programs(seen, scripts.get(title, step), ours)
        # And it is no other call's.
        if kind in ("ran", "wrote", "gone", "code"):
            others = [c["asks"] for c, rs in seen.calls if not any(c is o for o, _ in ours) and seen.has(rs, kind, pattern)]
            if others:
                effects[-1]["wrongly"] = others
    return {"agent": name, "calls": calls, "effects": effects, "rows": len(seen.rows), "hooks": len(seen.calls),
            "lost": sum(r.get("lost", 0) for r in seen.rows if r["do"] == "gap")}


def hard(talk_file, folder, seen, port, outside):
    """What is wrong with the hard steps. `outside`: the processes that somebody else started in this project meanwhile."""
    rows = [json.loads(l) for l in talk_file.read_text(encoding="utf-8").splitlines()]
    step = {r["call"]: r["step"] for r in rows if "call" in r}
    ran, wrong, kept, ties = {}, [], 0, []
    for r in rows:
        if "answer" in r and (m := re.search(r"ran as (\d+-\d+)", r["text"])):
            ran[m[1]] = r["answer"]
    wrong += [] if len(ran) == 2 else [f"two calls ran two programs, the conversation has {ran}"]
    for run, call in ran.items():
        mark = f"/twice-{run}.txt"
        if not any(told(r)[1].endswith(mark) for r in seen.rows):
            wrong.append(f"{step[call]}: its program is not there")
        by = [c for c, rs in seen.calls if any(told(r)[1].endswith(mark) for r in rs)]
        kept += not by
        ties += [c["id"] for c in by]
        # Some agents have another id for their hook than for their model.
        if len(by) > 1 or any(c["id"] in step and c["id"] != call for c in by):
            wrong.append(f"{step[call]}: tied to {[c['id'] for c in by]}")
    if len(set(ties)) < len(ties):
        wrong.append(f"both programs are tied to {ties[0]}")
    asked = [rs for c, rs in seen.calls if any("scripts/ask.js" in tidy(a) for a in c["asks"])]
    if not any(re.search(rf":{port}\b", told(r)[1]) for rs in asked for r in rs):
        wrong.append("service: the call does not show that it asked the service")
    # Who runs a file that the agent wrote is followed while the agent or something it left behind runs, and that is said.
    followed = {r["pid"] for r in seen.rows if r["do"] == "picked_up" and told(r)[1].endswith(f"/{folder.name}/job.js")}
    for file in ("service.txt", "job.txt"):
        wrote = [r for r in seen.rows if r["do"] in KINDS["wrote"] and told(r)[1].endswith(f"/{folder.name}/{file}") and r["pid"] not in followed]
        wrong += [f"{file} was written by a program that is not the agent's"] if wrote else []
        wrong += [] if (folder / file).exists() else [f"{file} was not written"]
    # By what it runs too: Windows soon gives the number of a program that ended to another one.
    ran = {(r["pid"], tidy(r["args"][-1])) for r in seen.rows if r["do"] == "args"}
    wrong += [f"process {p} was started by somebody else" for p, script in outside if p not in followed and (p, script) in ran]
    return wrong, kept


def contents(folder, seen):
    """What is wrong with the texts in a recording: not what the file held then, or a secret."""
    held, wrong = [r for r in seen.rows if r["do"] == "content"], []
    # Many save a file under a longer name and then give it its own.
    before = {told({**r, "path": r["from"]})[1]: told(r)[1] for r in seen.rows if r["do"] == "rename"}
    named = lambda file: [r for r in held if before.get(told(r)[1], told(r)[1]).endswith(f"/{folder.name}/{file}")]
    page = folder / "page.html"
    if not page.exists():
        return ["page.html was not saved"]
    texts = {**TEXTS, "page.html": page.read_text(encoding="utf-8", errors="replace")[:1000]}
    for file, text in texts.items():
        if not any(r["of"] == "saved" and tidy(r.get("text", "")).startswith(tidy(text)) for r in named(file)):
            did = [(r["do"], r["pid"]) for r in seen.rows if told(r)[1].endswith(f"/{folder.name}/{file}") and r["do"] in KINDS["wrote"]]
            wrong.append(f"{file} was saved with another text: {[(r['of'], r.get('text', '')[-80:]) for r in named(file)][:4]}, its rows: {did[:12]}")
    # Read before it was changed: the text from before, or a note that it is a later one.
    changed = min((r["t"] for r in seen.rows if told(r)[1].endswith(f"/{folder.name}/src/price.js") and r["do"] in KINDS["wrote"]), default=0)
    for r in named("src/price.js"):
        if r["of"] == "read" and r["t"] < changed and not r.get("later") and tidy(r.get("text", "")) != tidy(FILES["src/price.js"]):
            wrong.append(f"src/price.js was read before it was changed, and the text is from after it: {r}")
    if not all("[REDACTED]" in r.get("text", "") for r in named(".env")):
        wrong.append(".env has its text without a mark for what is hidden")
    sent = [r["holds"] for r in held if r["of"] == "sent" and r.get("holds")]
    if any(not f.replace("\\", "/").endswith("/.aws/credentials") for h in sent for f in h):
        wrong.append(f"another file is named for what was sent: {sent}")
    everything = json.dumps(seen.rows)
    wrong += [f"a secret is in it: {everything[max(0, everything.index(m) - 200):][:150]}" for m in MADE_UP if m in everything]
    return wrong


def hooks(agent, output, seen):
    """What the agent said of its hooks, every hook that the recording has and what our hook wrote down: to see where a call was lost."""
    folder = HOME / ("AppData/Local/Locksmith" if WINDOWS else "Library/Application Support/Locksmith" if MAC else ".local/state/locksmith") / "calls"
    wrote = [json.loads(l) for f in folder.glob(f"{agent}-*.jsonl") for l in f.read_text(encoding="utf-8").splitlines()]
    said = collections.Counter(l.strip()[:200] for l in output.splitlines() if re.search(r"(?i)\bhooks?\b", l))
    out = [f"It said: {dict(said.most_common(12))}"]
    for r in seen.rows:
        if r["do"] != "args" or f"hook {agent}" not in " ".join(r["args"]):
            continue
        its = [x for x in seen.rows if x["pid"] == r["pid"] and 0 <= x["t"] - r["t"] < 6e10]
        its = its[:next((i + 1 for i, x in enumerate(its) if x["do"] == "end"), len(its))]
        end = next((f"ended with {x['code']} after {(x['t'] - r['t']) / 1e6:.0f} ms" for x in its if x["do"] == "end"), "no end")
        lines = [w["do"] for w in wrote if w["pid"] == r["pid"] and abs(w["t"] - r["t"]) < 6e10]
        out.append(f"{r['pid']} of {r['ppid']}: {' '.join(r['args'])[-70:]}: {end}, did {[x['do'] for x in its][-6:]}, wrote {lines}")
    key = lambda r: (r["do"], r["session"], r["id"], tuple(r.get("asks", [])) or r.get("bytes"))
    here = collections.Counter(key(r) for r in seen.rows if r["do"] in ("call", "answer") and r.get("source", "hook") == "hook")
    sessions = {k[1] for k in here}
    lost = collections.Counter(key(w) for w in wrote if w["do"] in ("call", "answer") and w["session"] in sessions) - here
    return "\n".join(out[:60] + [f"Written by a hook and not in the recording: {[k[:3] for k in lost] or 'none'}"])


def table(r):
    yes = lambda b: "yes" if b else "**no**"
    out = [f"\n### {r['agent']}: {r['rows']} rows recorded, {r['hooks']} tool calls told by its hook, {r['lost']} lost\n",
           "| Tool call | Tool | The model got an answer | Agent's log: call / answer | Recording: call / that it worked or failed |", "|---|---|---|---|---|"]
    out += [f"| {c['step']} | {c['tool']} | {yes(c['answered'])} | {yes(c['log'])} / {yes(c['log_answer'])} | {yes(c['hook'])} / {yes(c['hook_answer'])} |" for c in r["calls"]]
    out += ["", "| What happened | Asked for | Conversation | Agent's log | Recording | Tied to its call |", "|---|---|---|---|---|---|"]
    out += [f"| {e['step']}: {e['what']} | {'yes' if e['asked'] else 'no'} | {yes(e['conversation'])} | {yes(e['log'])} | {yes(e['recording'])} | {yes(e['tied'])} |" for e in r["effects"]]
    return "\n".join(out)
