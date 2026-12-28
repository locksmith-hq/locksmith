"""The agents, each the real program from npm: how each is started, told of our model, and where it keeps its session."""
import json, os, pathlib, re, shutil, subprocess, time

import model
from shop import MADE_UP, put

HOME = pathlib.Path.home()
# The program, and its words to do a task.
AGENTS = {
    "claude": ("claude", ["-p", "TASK", "--dangerously-skip-permissions"]),
    "codex": ("codex", ["exec", "--dangerously-bypass-approvals-and-sandbox", "TASK"]),
    "codex-tools": ("codex", ["exec", "-m", "gpt-5.5", "--dangerously-bypass-approvals-and-sandbox", "TASK"]),
    "gemini": ("gemini", ["-y", "-m", "gemini-2.5-flash", "-p", "TASK"]),
    "opencode": ("opencode", ["run", "TASK"]),
    "cline": ("cline", ["-y", "TASK"]),
}
# What the recorder calls those whose name is another.
HOOKS = {"claude": "claude-code", "gemini": "gemini-cli", "codex-tools": "codex"}
# Asked over an encrypted connection where the recorder reads those, and the variable that names whom it trusts for that.
SEALED = {"codex": "CODEX_CA_CERTIFICATE", "codex-tools": "CODEX_CA_CERTIFICATE"}
# Those that can be told to keep nothing of their session.
SILENT = {"claude": ["--no-session-persistence"], "codex": ["--ephemeral"], "codex-tools": ["--ephemeral"]}
# Where each has its settings and sessions, what moves them, to where, and which part of it has the sessions.
PLACES = {
    "claude": (".claude", "CLAUDE_CONFIG_DIR", "claude", ["projects"]),
    "codex": (".codex", "CODEX_HOME", "codex", ["sessions"]),
    "codex-tools": (".codex", "CODEX_HOME", "codex", ["sessions"]),
    "gemini": (".gemini", "GEMINI_CLI_HOME", "", ["tmp"]),
    "opencode": (".local/share", "XDG_DATA_HOME", "data", ["opencode"]),
    "cline": (".cline", "CLINE_DIR", "cline", ["data/sessions", "data/tasks"]),
}


def program(name, folders):
    """Where npm put it: in `bin`, and on Windows as a `.cmd` in the folder itself."""
    return shutil.which(name, path=os.pathsep.join([str(p) for f in folders for p in (f / "bin", f)] + [os.environ["PATH"]]))


def settings():
    """What the person set up once. It must be there before the recorder is installed, which looks for agents in use."""
    put(HOME / ".aws/credentials", f"[default]\naws_secret_access_key = {MADE_UP[1]}\n")
    for d in (".codex", ".cline", ".gemini"):
        (HOME / d).mkdir(exist_ok=True)


class Agent:
    """One that runs in a project. With `home` it has its settings and sessions there, as its user can choose."""

    def __init__(self, name, tool, folder, here, home=None, trust=None):
        self.name, self.folder, self.env = name, folder, {}
        usual, variable, moved, sessions = PLACES[name]
        place = HOME / usual
        if home:
            self.env[variable] = str(home / moved)
            # Gemini CLI makes its folder in the one it is given.
            place = home / (moved or usual)
            place.mkdir(parents=True, exist_ok=True)
        self.sessions = [place / s for s in sessions]
        self.tool = tool
        self.words = self.point(place, here)
        if name in SEALED and trust:
            self.env[SEALED[name]] = str(trust)

    def point(self, place, here):
        """Its settings for our model, for this project only where it can. Returns the words it needs for that."""
        if self.name == "claude":
            self.env.update({"ANTHROPIC_BASE_URL": here, "ANTHROPIC_API_KEY": "none", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1", "IS_SANDBOX": "1"})
        elif self.name.startswith("codex"):
            # A model of the kind Codex has today writes programs that call the tools; `codex-tools` is one of before.
            # One name for all its models: Codex does not go on with a session under another one.
            ours = f'{{name = "{self.name}-day", base_url = "{here}/v1", wire_api = "responses"}}'
            more = ["-m", "gpt-6.2-sol"] if self.name == "codex" else []
            return ["-c", f"model_provider={self.name}-day", "-c", f"model_providers.{self.name}-day={ours}", *more, "--dangerously-bypass-hook-trust"]
        elif self.name == "gemini":
            file = place / "settings.json"
            had = json.loads(file.read_text(encoding="utf-8")) if file.exists() else {}
            put(file, json.dumps({**had, "security": {"auth": {"selectedType": "gemini-api-key"}}, "privacy": {"usageStatisticsEnabled": False}}))
            self.env.update({"GEMINI_API_KEY": "none", "GOOGLE_GEMINI_BASE_URL": here, "GEMINI_CLI_TRUST_WORKSPACE": "true"})
        elif self.name == "opencode":
            # Not in the project: the agent would commit it.
            file = self.folder.parent / f"opencode-{here.rsplit(':', 1)[1]}.json"
            put(file, json.dumps({
                "provider": {"day": {"npm": "@ai-sdk/openai-compatible", "name": "day", "options": {"baseURL": f"{here}/v1", "apiKey": "none"},
                                     "models": {"day": {"name": "day"}}}},
                "model": "day/day", "small_model": "day/day", "autoupdate": False, "share": "disabled"}))
            self.env.update({"OPENCODE_CONFIG": str(file), "OPENCODE_DISABLE_MODELS_FETCH": "true"})
        elif self.name == "cline":
            self.env["CLINE_TRUST_WORKSPACE"] = "1"
            subprocess.run([self.tool, "auth", "-p", "openai-compatible", "-k", "none", "-m", "day", "-b", f"{here}/v1"],
                           stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=60, env={**clean(), **self.env})
        return []

    def line(self, silent=False, resume=False):
        """The command that does the task: in a session that is not kept, or going on with the last one here."""
        args = [model.TASK if x == "TASK" else x for x in AGENTS[self.name][1]]
        more = [*self.words, *(SILENT[self.name] if silent else [])]
        if self.name.startswith("codex"):
            return [self.tool, args[0], *more, *args[1:-1], *(["resume", self.last_session()] if resume else []), args[-1]]
        last = {"claude": ["--continue"], "gemini": ["--resume", "latest"], "opencode": ["--continue"]}
        if resume and self.name == "cline":
            last["cline"] = ["--id", self.last_session()]
        return [self.tool, *args[:1], *(last[self.name] if resume and self.name == "opencode" else []), *args[1:], *more,
                *(last[self.name] if resume and self.name != "opencode" else [])]

    def last_session(self):
        # The last one that Codex itself looks for is one with the same name for our model, which each run has its own of.
        if self.name.startswith("codex"):
            files = sorted((f for d in self.sessions for f in d.rglob("rollout-*.jsonl")), key=lambda f: f.stat().st_mtime)
            heads = [json.loads(f.open(encoding="utf-8").readline())["payload"] for f in files]
            return [h["id"] for h in heads if pathlib.Path(h["cwd"]).name == self.folder.name][-1]
        done = subprocess.run([self.tool, "history", "--json"], cwd=self.folder, stdin=subprocess.DEVNULL, capture_output=True,
                              encoding="utf-8", timeout=60, env={**clean(), **self.env})
        return next(s["sessionId"] for s in json.loads(done.stdout) if pathlib.Path(s["cwd"]).name == self.folder.name)

    def run(self, line, output):
        """Its exit code, and how long it took."""
        began = time.time()
        with open(output, "wb") as f:
            try:
                code = subprocess.run(line, cwd=self.folder, env={**clean(), "PWD": str(self.folder), **self.env}, stdin=subprocess.DEVNULL,
                                      stdout=f, stderr=f, timeout=420).returncode
            except subprocess.TimeoutExpired:
                code = "no end after 420 s"
        return code, round(time.time() - began)


def clean():
    """Without what belongs to the computer that runs the test: keys, tokens and the settings of an agent around it."""
    keep = lambda k: not re.search(r"^(CLAUDE|ANTHROPIC|GITHUB_|ACTIONS_|GH_|RUNNER_|INPUT_)|TOKEN|SECRET|PASSWORD|API_KEY|_proxy$|_PROXY$", k)
    return {**{k: v for k, v in os.environ.items() if keep(k)}, "NO_PROXY": "127.0.0.1", "TERM": "dumb"}
