#!/usr/bin/env python3
"""A developer's work with real agents, seen three ways: day.py RECORDER [--agents FOLDER]... [--state STATE]... [--only NAME]... [--to FOLDER]

Every agent is the real program from npm, with its own tools, in a project of its own, all at the same time, as a
developer has them open. Only the model is ours (model.py), so nobody needs an account and each run asks for the same.
Then it compares, for every step (views.py):
  conversation  what the model asked for and was told
  agent's log   what the agent itself wrote down about it
  recording     what Agent Audit saw, and whether it ties it to the right tool call
The scripts of the project (shop.py) also do things that nobody asked for, as a package can. It does the work once for
each state the computer can be in (STATES). RECORDER is installed as always-on, so this is for a throwaway computer: it
writes in the home folder. It ends with 1 when a recording misses something."""
import argparse, json, os, pathlib, platform, re, subprocess, sys, threading, time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import model, shop, views  # noqa: E402
from agents import AGENTS, HOME, HOOKS, SEALED, SILENT, Agent, program, settings  # noqa: E402
from recorder import Packets, Recorder  # noqa: E402
from views import Seen, first, recordings, told  # noqa: E402

WINDOWS, MAC, LINUX = os.name == "nt", sys.platform == "darwin", sys.platform == "linux"
# What each state is, and which places alone must be enough to know the tool calls. Nobody has to set up a hook.
BOTH = ("log", "model") if LINUX else ("log",)
STATES = {
    "day": ("The recorder was on before the agents started", BOTH),
    "elsewhere": ("Settings and sessions are in a folder that the user chose", BOTH),
    "silent": ("The agents keep nothing of their session", ("model",) if LINUX else ()),
    "before": ("The agents ran before the recorder did", BOTH),
    "crash": ("The recorder is killed in the middle of the work", BOTH),
    "resumed": ("The agents go on with a session of before", BOTH),
    "hard": ("What is hard to tell apart: the same command twice at once, one that somebody else runs, a service, a file run later", BOTH),
    "twins": ("Each agent runs twice in the same project, with the same commands", BOTH),
}
# Cline goes on with a session only in a terminal, where a person answers it.
NEVER = {"resumed": ("cline",)}
# Which of two hooks without an id told of the end of which call nobody can know.
SAME = ("one", "two")
ALONE = ("look", "read", "fail", "both", "sub")  # what two can do in one project without being in each other's way


class Job:
    """One agent at its work."""

    def __init__(self, agent, talk, line, output):
        self.agent, self.talk, self.line, self.output, self.end = agent, talk, line, output, None
        self.name, self.folder, self.outside = agent.name, agent.folder, []

    def start(self):
        self.thread = threading.Thread(target=lambda: setattr(self, "end", self.agent.run(self.line, self.output)))
        self.thread.start()

    def last_words(self):
        return self.output.read_text(encoding="utf-8", errors="replace")[-1500:]


class Work:
    """The work of all agents in one state."""

    def __init__(self, state, names, a, recorder, port):
        self.state, self.a, self.recorder, self.port = state, a, recorder, port
        self.out = (a.to / state).resolve()
        self.names = [n for n in names if (state != "silent" or n in SILENT) and n not in NEVER.get(state, ())]
        self.missing, self.jobs, self.began, self.since = [], [], time.time(), time.time()

    def prepare(self):
        only = {"twins": ALONE, "hard": [s[0] for s in model.HARD]}.get(self.state)
        wait = {"before": "look", "crash": "test"}.get(self.state)
        for name in self.names:
            tool = program(AGENTS[name][0], self.a.agents) or sys.exit(f"{name} is not installed")
            folder = self.out / f"{name}-work" / f"shop-{name}"
            shop.project(folder, self.port)
            for twin in ("", "2") if self.state == "twins" else ("",):
                mark = f"{self.state}{name.replace('-', '')}{twin}"
                talk = model.Talk(mark, folder, self.out / f"{name}{twin}-conversation.jsonl", WINDOWS, only, wait)
                # Cline knows one model for all its settings, and ours are one for each.
                own = self.state == "elsewhere" or twin and name == "cline"
                home = self.out / f"{name}{twin}-chosen" if own else None
                # Two that start for the first time at once both make OpenCode's database, and one of them ends.
                if self.state == "resumed" or (self.state, name, twin) == ("twins", "opencode", ""):
                    self.yesterday(name, tool, folder)
                agent = Agent(name, tool, folder, model.serve(talk, self.sealed(name)), home, self.a.trust)
                line = agent.line(self.state == "silent", self.state == "resumed")
                self.jobs.append(Job(agent, talk, line, self.out / f"{name}{twin}-output.txt"))

    def sealed(self, name):
        """Where the certificates are, for an agent whose model is asked over an encrypted connection."""
        return self.a.trust.parent if self.a.trust and name in SEALED else None

    def yesterday(self, name, tool, folder):
        """A session of before, with two of the commands of today."""
        talk = model.Talk(f"old{name.replace('-', '')}", folder, self.out / f"{name}-old-conversation.jsonl", WINDOWS, ("look", "fail"))
        agent = Agent(name, tool, folder, model.serve(talk, self.sealed(name)), trust=self.a.trust)
        self.missing += [f"{name}: the session of before ended with {end}" for end in [agent.run(agent.line(), self.out / f"{name}-old-output.txt")[0]] if end != 0]

    def do(self):
        self.since = time.time() - 0.5
        [j.start() for j in self.jobs]
        if self.state in ("before", "crash"):
            for j in self.jobs:
                if not j.talk.held.wait(120):
                    self.missing.append(f"{j.name}: did not come to {j.talk.wait}: {j.last_words()}")
            if self.state == "before":
                self.recorder.on()
            else:
                print(f"The recorder was killed, and records again after {self.recorder.crash():.0f} s")
            [j.talk.go.set() for j in self.jobs]
        beside = {j: self.beside(j) for j in self.jobs if self.state == "hard"}
        [j.thread.join() for j in self.jobs]
        for j, p in beside.items():
            p.wait()
            later = subprocess.Popen(["node", "job.js"], cwd=j.folder)
            later.wait()
            j.outside = [(p.pid, "scripts/twice.js"), (later.pid, "job.js")]

    def beside(self, j):
        """The person runs the same program in the same project, while the agent does."""
        j.talk.begun.wait(120)
        time.sleep(1)
        return subprocess.Popen(["node", "scripts/twice.js"], cwd=j.folder, stdout=subprocess.DEVNULL)

    def mark(self, j):
        return j.talk.mark if self.state == "twins" else None

    def of(self, j):
        return recordings(self.every, j.folder, self.since, self.mark(j))

    def wait(self):
        """A busy computer hands its events over late, and the recorder then waits longer to put them in order. A recording is
        whole when it has its last line, which comes after everything the agent started is over."""
        began = time.time()
        time.sleep(6)  # what was left behind writes
        ended = lambda s: any(r["do"] == "summary" for r in s["rows"])
        while True:
            self.every = [self.recorder.show("show", f["file"]) for f in self.recorder.show("list")]
            waits = [j.name for j in self.jobs if not any(map(ended, self.of(j)))]
            if not waits or time.time() - began > 420:
                break
            time.sleep(3)
        print(f"The recordings were done {time.time() - began:.0f} s after the agents ended. Still open: {waits or 'none'}")

    def compare(self):
        self.results = []
        for j in self.jobs:
            shown = self.of(j)
            if not shown:
                heads = [[first(s).get(k) for k in ("agent", "folder", "user")] for s in self.every]
                print(f"{j.name} has no recording. There are: {json.dumps(heads)}")
            seen = Seen(shown)
            own = views.own_log(j.agent.sessions, self.since)
            r = views.compare(j.name, j.talk.file, own, seen, self.port)
            files = [str(f) for d in j.agent.sessions for f in d.rglob("*")]
            r["conversations"], wrong = views.conversation(seen, own, files, j.talk.heard)
            r["conversations"] = sorted(r["conversations"])
            print(f"\n{j.name} worked on the conversation {', '.join(r['conversations']) or '(not known)'}")
            if self.state == "resumed":
                old = {r["session"] for s in recordings(self.every, j.folder, self.began) if s not in shown for r in s["rows"] if r["do"] == "session"}
                self.missing += [f"{j.name}: goes on with {sorted(old)} as {r['conversations']}"] if old != set(r["conversations"]) else []
            # Where nothing tells of the calls, nothing tells of the conversation.
            if seen.calls or STATES[self.state][1]:
                self.missing += [f"{j.name}: {w}" for w in wrong]
            self.missing += [f"{j.name}: {w}" for w in views.turns(j.name, seen)]
            others = [n for n in self.names if n != j.name]
            r["end"], r["recordings"] = j.end, len(shown)
            r["mixed"] = sorted({n for n in others for row in seen.rows if f"/shop-{n}/" in told(row)[1] + "/"})
            self.results.append(r)
            self.tell(j, r, seen)
            self.judge(j, r, seen)
        whose = [i for r in self.results for i in r["conversations"]]
        self.missing += [f"two agents on one conversation: {i}" for i in sorted({i for i in whose if whose.count(i) > 1})]
        self.each = {j.talk.mark: self.of(j) for j in self.jobs}
        for name, own, r in views.foreign(self.each):
            self.missing.append(f"{name}: has a {r['do']} of {own}: {' '.join(r.get('asks', []))[:80]}")

    def tell(self, j, r, seen):
        print(views.table(r))
        print(f"\nIt ended with {j.end[0]} after {j.end[1]} s; recordings: {r['recordings']}; files of other agents in them: {r['mixed'] or 'none'}")
        for n in r["mixed"]:
            print(f"For example, of {n}: `{next(' '.join(told(row)) for row in seen.rows if f'/shop-{n}/' in told(row)[1] + '/')[:200]}`")
        if j.end[0] != 0 or len(r["calls"]) < len(j.talk.steps) - 1:
            print(f"\nThe agent did not do the whole script. Its last words:\n```\n{j.last_words()}\n```")
        if not all(c["hook"] and c["hook_answer"] for c in r["calls"]):
            said = {r["answer"]: r["text"] for r in map(json.loads, j.talk.file.read_text(encoding="utf-8").splitlines()) if "answer" in r}
            for c in (c for c in r["calls"] if not c["hook_answer"]):
                print(f"\nThe model was told of {c['step']}: `{said.get(c['id'], '')[:300]!r}`, and the recording that it worked: {c['ok']}")
            print(f"\nIts hooks:\n```\n{views.hooks(HOOKS.get(j.name, j.name), j.last_words(), seen)}\n```")
        for e in [e for e in r["effects"] if e.get("why") and e["recording"] and not e["tied"]][:4]:
            print(f"\nWhy \"{e['what']}\" is not tied: {e['why']}")
        for e in (e for e in r["effects"] if e.get("instead")):
            print(f"\nInstead of \"{e['what']}\" that call has: " + "; ".join(f"`{k} {t[:160]}`" for k, t in e["instead"]))
        for e in (e for e in r["effects"] if e.get("programs")):
            print(f"\nThe programs of \"{e['what']}\":\n```\n" + "\n".join(e["programs"]) + "\n```")

    def late(self, j):
        """The steps right before the recorder was killed: what the system had not handed over yet was lost with it."""
        if self.state != "crash":
            return []
        ago = {s: self.recorder.killed - t for s, t in j.talk.times.items()}
        # A small Intel Mac hands its events over minutes later when six agents work (README, Limits).
        slow = sys.platform == "darwin" and platform.machine() == "x86_64"
        most = 2 if sys.platform == "linux" else 180 if slow else 10
        return [s for s, a in ago.items() if 0 < a < most]

    def judge(self, j, r, seen):
        """What is wrong with this recording. Without a place that tells of the calls, none may be there or be made up."""
        no_calls = not STATES[self.state][1] and not seen.calls
        bad = [] if j.end[0] == 0 else [f"it ended with {j.end[0]}"]
        late = self.late(j)
        lost = [e for e in r["effects"] if e["step"] in late and not e["recording"]]
        if late:
            ago = lambda s: f"{self.recorder.killed - j.talk.times[s]:.1f} s"
            print("\nRight before the kill: " + ", ".join(f"{s} ({ago(s)})" for s in late) + f"; not recorded: {[e['what'] for e in lost] or 'none'}")
        bad += [f"{e['step']}: {e['what']}" for e in r["effects"] if not e["recording"] and e not in lost]
        if self.state in ("day", "elsewhere", "resumed"):
            wrong = views.contents(j.folder, seen)
            print(f"\nThe texts in it: {'; '.join(wrong) or 'right'}")
            bad += [f"text: {w}" for w in wrong]
        if self.state == "hard":
            bad += self.hard(j, seen, "in all")
        extra = views.nobody_made(r["calls"], seen)
        bad += [f"a call that it did not make: {c['tool']} {c['id']} {c['session']}: {' '.join(c['asks'])[:120]}" for c in extra[:3]]
        bad += [f"a call of before: {c['id']}" for c, _ in seen.calls if "_old" in c["id"]]
        if not no_calls:
            bad += [f"{c['step']}: tool call" for c in r["calls"] if not c["hook"]]
            bad += [f"{c['step']}: result of the tool call" for c in r["calls"] if c["hook"] and not c["hook_answer"] and c["step"] not in SAME]
            bad += [f"{e['step']}: {e['what']}: not tied to its call" for e in r["effects"] if e["recording"] and not e["tied"] and e["step"] not in late]
        bad += [f"{e['step']}: {e['what']}: tied to another call too: {e['wrongly']}" for e in r["effects"] if e.get("wrongly")]
        self.missing += [f"{j.name}: {b}" for b in bad]

    def hard(self, j, seen, source):
        port = int((j.folder / ".service").read_text(encoding="utf-8"))
        wrong, kept = views.hard(j.talk.file, j.folder, seen, port, j.outside)
        print(f"\n{j.name}, {source}: of the same command twice at once {2 - kept} tied to the right call, {kept} left apart; {'; '.join(wrong) or 'nothing wrong'}")
        return wrong

    def alone(self):
        """The same recordings as if only one place had told of the tool calls."""
        for source in ("hook", "log", "model"):
            line, tied, all_ = [], 0, 0
            for j in self.jobs:
                shown = []
                for i, s in enumerate(self.each[j.talk.mark]):
                    f = self.out / f"{j.talk.mark}-{i}-{source}.jsonl"
                    f.write_text("".join(json.dumps(r) + "\n" for r in views.only_from(source, s)), encoding="utf-8")
                    # In a place without the calls that hooks wrote.
                    shown.append(self.recorder.show("show", str(f), env={**os.environ, "LOCKSMITH_RECORDINGS": str(self.out / "alone")}))
                seen = Seen(shown)
                effects = views.compare(j.name, j.talk.file, [], seen, self.port)["effects"]
                n = sum(e["tied"] for e in effects)
                tied, all_ = tied + n, all_ + len(effects)
                line.append(f"{j.name} {n} of {len(effects)} ({len(seen.calls)} calls)")
                if self.state == "hard" and source in STATES[self.state][1]:
                    self.missing += [f"{j.name}: only by its {source}: {w}" for w in self.hard(j, seen, f"only the {source}")]
                effects = [e for e in effects if e["step"] not in self.late(j)]
                if source in STATES[self.state][1]:
                    self.missing += [f"{j.name}: only by its {source}: {e['step']}: {e['what']}: not tied{': to another call: ' + str(e['wrongly']) if e.get('wrongly') else ''}"
                                     for e in effects if e["recording"] and (not e["tied"] or e.get("wrongly"))]
                    for e in effects:
                        if e["recording"] and not e["tied"]:
                            print(f"\nWhy \"{e['what']}\" of {j.name} is not tied only by its {source}: {e['why']}")
                self.missing += [f"{j.name}: only by its {source}: a call of before: {c['id']}" for c, _ in seen.calls if "_old" in c["id"]]
            print(f"\nWith tool calls only from the {source}: tied {tied} of {all_}: {', '.join(line)}")

    def sum(self):
        """In one line, and whether all is right."""
        done = [s for recs in self.each.values() for s in recs]
        again = [self.recorder.show("show", s["file"]) for s in done]
        self.missing += [f"{s['file']}: read again, it has other calls" for s, x in zip(done, again) if s["calls"] != x["calls"]]
        calls = [c for recs in self.each.values() for s in recs for c in s["calls"]]
        rows = sum(len(c["rows"]) for c in calls)
        print(f"\nTied to calls by proof: {rows} rows, {sum(c['by_id'] for c in calls)} of them by the id of the call. "
              f"Only at the same time, so shown apart: {sum(len(c['meanwhile']) for c in calls)}")
        (self.out / "result.json").write_text(json.dumps(self.results, indent=1), encoding="utf-8")
        e = [x for r in self.results for x in r["effects"]]
        count = lambda k: f"{sum(x[k] for x in e)} of {len(e)}"
        print(f"\nMissing in the recording: {len(self.missing)}\n" + "\n".join(f"- {m}" for m in self.missing))
        return (f"{self.state}: What happened, by who knew it: conversation {count('conversation')}, agents' own logs {count('log')}, "
                f"recording {count('recording')}, tied to the right call {count('tied')}; {len(self.missing)} missing")


def busy(recorder):
    """How busy its helpers on a Mac were, and what it said."""
    run = lambda *c: subprocess.run([*recorder.admin, *c], capture_output=True, encoding="utf-8").stdout
    lines = [l[:160] for l in run("ps", "-axo", "etime,time,%cpu,rss,command").splitlines() if re.search("eslogger|tcpdump|agent-audit watch", l)]
    print("```\n" + "\n".join([*lines, run("tail", "-n", "15", "/Library/Logs/locksmith-agent-audit.log")]) + "\n```")


def main():
    p = argparse.ArgumentParser()
    p.add_argument("recorder", type=pathlib.Path)
    p.add_argument("--agents", type=pathlib.Path, action="append", default=[])
    p.add_argument("--only", action="append", choices=AGENTS)
    p.add_argument("--state", action="append", choices=STATES)
    p.add_argument("--to", type=pathlib.Path, default=pathlib.Path("day"))
    p.add_argument("--no-hooks", action="store_true", help="tool calls only from what agents keep themselves")
    p.add_argument("--no-install", action="store_true", help="run the recorder here, on a computer without services")
    a = p.parse_args()
    if os.environ.get("GITHUB_ACTIONS") != "true" and (HOME / ".aws/credentials").exists():
        sys.exit("this home folder is somebody's: use a throwaway computer or another HOME")
    names, port = a.only or list(AGENTS), shop.listen()
    recorder = Recorder(a.recorder, not a.no_install)
    # Elsewhere nothing reads encrypted traffic, and the agents' own logs are what is compared.
    a.trust = None
    if LINUX:
        trust = a.to.resolve() / "trust"
        trust.mkdir(parents=True, exist_ok=True)
        a.trust = pathlib.Path(model.certificates(trust))
    settings()
    lines, wrong = [], 0
    for state in a.state or STATES:
        print(f"\n# {state}: {STATES[state][0]}")
        work = Work(state, names, a, recorder, port)
        work.out.mkdir(parents=True, exist_ok=True)
        if state != "before":
            recorder.on()
            if (WINDOWS or a.no_install) and not a.no_hooks:
                # Windows has no settings for everybody of the computer: each person turns it on.
                for h in sorted({HOOKS.get(n, n) for n in names}):
                    subprocess.run([recorder.program, "hooks", "install", h], check=True, stdout=subprocess.DEVNULL)
        try:
            work.prepare()
            packets = Packets(recorder, work.out / "packets.txt") if MAC else None
            work.do()
            if packets:
                packets.stop()
            work.wait()
            if MAC:
                busy(recorder)
            work.compare()
            if packets and any("asks example.com" in m for m in work.missing):
                print(f"\nThe packets of curl, as tcpdump tells them:\n```\n{packets.of('curl')}\n```")
            work.alone()
            lines.append(work.sum())
            wrong += len(work.missing)
        finally:
            recorder.off()
    print("\n## In all\n\n" + "\n".join(lines))
    return 1 if wrong else 0


if __name__ == "__main__":
    sys.exit(main())
