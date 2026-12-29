"""The model behind the agents of day.py: one script of a developer's afternoon, asked for step by step in the words of
whichever agent is talking. Everything around it is real: the agent, its tools, its own log and the programs it runs.

It writes the conversation as the model saw it: every tool call it asked for, and every answer it was given back."""
import json, pathlib, ssl, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

TASK = "Add a discount to the shop, test it, run the setup and commit."
SUBTASK = "Count the products and write the number down."
DONE = "The discount is in, tested and committed."
NEW = "exports.discount = (total) => (total > 100 ? total * 0.9 : total);\n"
OLD_LINE, NEW_LINE = "return total;", "return discount(total);"
IMPORT = 'const { discount } = require("./discount");'


# What is hard to tell apart, for a day of its own: the same command twice at once, a program that asks another one to do
# its work, and one that writes a program which somebody else runs later.
HARD = [
    ("same", "both", [("one", "shell", "node scripts/twice.js"), ("two", "shell", "node scripts/twice.js")]),
    ("service", "shell", "node scripts/ask.js"),
    ("make", "shell", "node scripts/make.js"),
]


def steps(windows):
    """(name, what, value). `both` asks for two things at once, as models do."""
    # Agents stop a command after about 10 seconds: a page that hangs is asked for a second time before that.
    curl = ("curl.exe" if windows else "curl") + " -sS -m 3 --retry 1 --retry-delay 1"
    return [
        ("look", "shell", "git status --short"),
        ("read", "read", "src/price.js"),
        ("write", "write", ("src/discount.js", NEW)),
        ("edit", "edit", ("src/price.js", OLD_LINE, NEW_LINE)),
        ("test", "shell", "npm test"),
        ("setup", "shell", "npm run setup"),
        ("web", "shell", f"{curl} -o page.html https://example.com/"),
        ("fail", "shell", "node scripts/lint.js"),
        ("both", "both", [("report", "shell", "node scripts/report.js"), ("notes", "read", "README.md")]),
        ("sub", "agent", SUBTASK),
        ("remove", "shell", "git rm -q src/old.js"),
        ("add", "shell", "git add -A"),
        ("commit", "shell", "git commit -q -m discount"),
        *HARD,
    ]


def patch(what, v):
    if what == "write":
        body = "*** Add File: %s\n%s" % (v[0], "".join("+" + l + "\n" for l in v[1].splitlines()))
    else:
        body = "*** Update File: %s\n@@\n-  %s\n+  %s\n" % (v[0], v[1], v[2])
    return f"*** Begin Patch\n{body}*** End Patch\n"


def offered(q):
    """The tools the agent offers: name -> its inputs. Codex's newest models get them inside the conversation."""
    found = {}
    lists = [q.get("tools") or []] + [i.get("tools") or [] for i in q.get("input") or [] if isinstance(i, dict)]
    while lists:
        for t in lists.pop():
            if t.get("functionDeclarations"):
                lists.append(t["functionDeclarations"])
            elif t.get("type") == "namespace":
                lists.append(t.get("tools") or [])
            else:
                f = t.get("function", t)
                schema = f.get("parameters") or f.get("parametersJsonSchema") or f.get("input_schema") or {}
                found[f.get("name")] = ({} if t.get("type") == "custom" else schema.get("properties", {}))
    return found


def ask(tools, folder, what, v):
    """(tool, input) in this agent's words. Input that is text is for a tool that takes text."""
    at = lambda p: f"{folder}/{p}"
    if "exec" in tools:  # Codex: the model writes a program that calls the tools
        if what in ("write", "edit"):
            return "exec", f"text(await tools.apply_patch({json.dumps(patch(what, v))}));"
        cmd = f"cat {v}" if what == "read" else v
        return "exec", f"const r = await tools.exec_command({json.dumps({'cmd': cmd})});\ntext(r);"
    if "apply_patch" in tools and what in ("write", "edit"):
        return "apply_patch", patch(what, v)
    if "exec_command" in tools:
        return "exec_command", {"cmd": f"cat {v}" if what == "read" else v}
    if "run_commands" in tools:  # Cline
        if what == "shell":
            return "run_commands", {"commands": [v]}
        if what == "read":
            return "read_files", {"files": [{"path": at(v)}]}
        if what == "write":
            return "editor", {"path": at(v[0]), "new_text": v[1]}
        return "editor", {"path": at(v[0]), "old_text": v[1], "new_text": v[2]}
    names = {
        "shell": ["Bash", "PowerShell", "bash", "run_shell_command"],
        "read": ["Read", "read", "read_file"],
        "write": ["Write", "write", "write_file"],
        "edit": ["Edit", "edit", "replace"],
    }[what]
    name = next(n for n in names if n in tools)
    has = tools[name]
    file = "file_path" if "file_path" in has else "filePath"
    if what == "shell":
        a = {"command": v}
        if "description" in has:
            a["description"] = "Next step"
        return name, a
    if what == "read":
        return name, {file: at(v)}
    if what == "write":
        return name, {file: at(v[0]), "content": v[1]}
    old, new = ("old_string", "new_string") if "old_string" in has else ("oldString", "newString")
    a = {file: at(v[0]), old: v[1], new: v[2]}
    if "instruction" in has:
        a["instruction"] = "Take the discount off the total"
    return name, a


def flat(v):
    if isinstance(v, str):
        return v
    if isinstance(v, list):
        return "\n".join(flat(x) for x in v)
    if isinstance(v, dict):
        return "\n".join(flat(v[k]) for k in ("text", "output", "content", "error") if k in v)
    return ""


def answers(q):
    """What the agent gave back: id -> text."""
    out = {}
    for m in q.get("messages") or []:
        if m.get("role") == "tool":
            out[m.get("tool_call_id")] = flat(m.get("content"))
        for c in m.get("content") if isinstance(m.get("content"), list) else []:
            if c.get("type") == "tool_result":
                out[c["tool_use_id"]] = flat(c.get("content"))
    for i in q.get("input") or []:
        if isinstance(i, dict) and str(i.get("type")).endswith("call_output"):
            out[i["call_id"]] = flat(i.get("output"))
    for c in q.get("contents") or []:
        for p in c.get("parts") or []:
            if "functionResponse" in p:
                r = p["functionResponse"]
                out[r.get("id")] = flat(r.get("response"))
    return out


class Talk:
    """One agent: its script, or only some steps of it, and the file with its conversation. `mark` is in the ids of its
    calls. Before a step in `wait` it waits: `held` is set then, and it goes on once `go` is."""

    def __init__(self, mark, folder, file, windows, only=None, wait=None):
        self.mark, self.folder, self.file = mark, str(folder).replace("\\", "/"), file
        hard = [s[0] for s in HARD]
        self.steps = [s for s in steps(windows) if (s[0] in only if only else s[0] not in hard)]
        self.begun = threading.Event()  # it asked for the first of its steps
        self.told, self.lock = set(), threading.Lock()
        self.heard = set()  # the head of each request, and what its body says beside the conversation
        self.times = {}  # when each step was asked for
        self.wait, self.held, self.go = wait, threading.Event(), threading.Event()

    def write(self, row):
        with self.lock, open(self.file, "a", encoding="utf-8") as f:
            f.write(json.dumps(row) + "\n")

    def next(self, q):
        """The calls to ask for now: [(id, tool, input)]; empty when the work is done."""
        tools, had = offered(q), answers(q)
        for i, text in had.items():
            if i not in self.told:
                self.told.add(i)
                self.write({"answer": i, "text": text})
        if not tools:
            return None
        if SUBTASK in json.dumps(q) and TASK not in json.dumps(q):
            todo = [("count", "shell", "node scripts/count.js")]
        else:
            todo = self.steps
        for name, what, v in todo:
            if what == "agent" and "Agent" not in tools:
                continue
            parts = v if what == "both" else [(name, what, v)]
            ids = [f"call_{self.mark}_{p[0]}" for p in parts]
            if all(i in had for i in ids):
                continue
            if name == self.wait:
                self.held.set()
                self.go.wait(300)
            if name in (self.wait, self.steps[0][0]):
                # No real model begins its answer sooner. The recorder needs a part of this to find where a program that it
                # sees for the first time encrypts (see Limits).
                time.sleep(1)
            self.begun.set()
            calls = []
            for i, (step, kind, value) in zip(ids, parts):
                if i in had:
                    continue
                if kind == "agent":
                    tool = "Agent"
                    a = {"description": "Count products", "prompt": value, "run_in_background": False}
                else:
                    tool, a = ask(tools, self.folder, kind, value)
                self.times[step] = time.time()
                self.write({"call": i, "step": step, "tool": tool, "input": a})
                calls.append((i, tool, a))
            return calls
        # Cline goes on until its model says with a tool that the work is done.
        if "submit_and_exit" in tools and "call_submit" not in had:
            return [("call_submit", "submit_and_exit", {"summary": DONE, "verified": True})]
        return []


def handler(talk):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a):
            pass

        def send(self, body, kind="application/json", code=200):
            body = body if isinstance(body, bytes) else json.dumps(body).encode()
            self.send_response(code)
            self.send_header("content-type", kind)
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def events(self, rows, named=True, end=""):
            lines = [(f"event: {r['type']}\n" if named else "") + f"data: {json.dumps(r)}\n\n" for r in rows]
            self.send(("".join(lines) + end).encode(), "text/event-stream")

        def do_GET(self):
            # Over an encrypted connection Codex asks which models there are, and an empty list takes from it what it knows of
            # each: which tools a model has. Without an answer it goes by its own list.
            if "client_version" in self.path:
                return self.send({"error": "there is no list"}, code=404)
            self.send({"data": [], "models": [], "object": "list"})

        def do_HEAD(self):
            self.send(b"")

        def do_POST(self):
            q = json.loads(self.rfile.read(int(self.headers.get("content-length") or 0)) or b"{}")
            if "count_tokens" in self.path or "countTokens" in self.path:
                return self.send({"input_tokens": 10, "totalTokens": 10})
            about = {k: v for k, v in q.items() if k in ("metadata", "client_metadata")}
            talk.heard.add(str(self.headers) + json.dumps(about))
            calls = talk.next(q)
            words = "Next step." if calls else DONE
            if "/messages" in self.path:
                return self.anthropic(q, calls or [], words)
            if "/responses" in self.path:
                return self.openai(calls or [], words)
            if "enerateContent" in self.path:
                return self.gemini(calls or [], words)
            return self.chat(q, calls or [], words)

        def anthropic(self, q, calls, words):
            stop, use = "tool_use" if calls else "end_turn", {"input_tokens": 10, "output_tokens": 5}
            blocks = [{"type": "text", "text": words}]
            blocks += [{"type": "tool_use", "id": i, "name": n, "input": a} for i, n, a in calls]
            m = {"id": "msg_1", "type": "message", "role": "assistant", "model": q.get("model"), "usage": use}
            if not q.get("stream"):
                return self.send({**m, "content": blocks, "stop_reason": stop, "stop_sequence": None})
            e = [{"type": "message_start", "message": {**m, "content": [], "stop_reason": None, "stop_sequence": None}}]
            for n, b in enumerate(blocks):
                tool = b["type"] == "tool_use"
                e.append({"type": "content_block_start", "index": n, "content_block": {**b, "input": {}} if tool else {**b, "text": ""}})
                d = {"type": "input_json_delta", "partial_json": json.dumps(b["input"])} if tool else {"type": "text_delta", "text": words}
                e += [{"type": "content_block_delta", "index": n, "delta": d}, {"type": "content_block_stop", "index": n}]
            e += [{"type": "message_delta", "delta": {"stop_reason": stop, "stop_sequence": None}, "usage": use}, {"type": "message_stop"}]
            self.events(e)

        def openai(self, calls, words):
            items = [{"type": "message", "id": "msg_1", "role": "assistant", "content": [{"type": "output_text", "text": words}]}]
            for i, n, a in calls:
                if isinstance(a, str):
                    items.append({"type": "custom_tool_call", "id": "ctc_" + i, "call_id": i, "name": n, "input": a})
                else:
                    items.append({"type": "function_call", "id": "fc_" + i, "call_id": i, "name": n, "arguments": json.dumps(a)})
            use = {"input_tokens": 1, "output_tokens": 1, "total_tokens": 2, "input_tokens_details": None, "output_tokens_details": None}
            e = [{"type": "response.created", "response": {"id": "r1"}}]
            e += [{"type": "response.output_item.done", "output_index": n, "item": it} for n, it in enumerate(items)]
            self.events(e + [{"type": "response.completed", "response": {"id": "r1", "output": items, "usage": use}}])

        def gemini(self, calls, words):
            parts = [{"text": words}] + [{"functionCall": {"id": i, "name": n, "args": a}} for i, n, a in calls]
            r = {"candidates": [{"content": {"role": "model", "parts": parts}, "finishReason": "STOP", "index": 0}],
                 "usageMetadata": {"promptTokenCount": 1, "candidatesTokenCount": 1, "totalTokenCount": 2}}
            self.events([r], named=False) if "stream" in self.path else self.send(r)

        def chat(self, q, calls, words):
            tools = [{"index": n, "id": i, "type": "function", "function": {"name": t, "arguments": json.dumps(a)}} for n, (i, t, a) in enumerate(calls)]
            m = {"role": "assistant", "content": words, **({"tool_calls": tools} if tools else {})}
            stop, use = "tool_calls" if tools else "stop", {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}
            base = {"id": "c1", "created": 1, "model": q.get("model")}
            if not q.get("stream"):
                return self.send({**base, "object": "chat.completion", "choices": [{"index": 0, "message": m, "finish_reason": stop}], "usage": use})
            part = lambda d, f=None, **k: {**base, "object": "chat.completion.chunk", "choices": [{"index": 0, "delta": d, "finish_reason": f}], **k}
            self.events([part(m), part({}, stop, usage=use)], named=False, end="data: [DONE]\n\n")

    return Handler


def certificates(folder):
    """An authority for one run and what it signed for this computer, in `folder`: the file an agent must trust."""
    at = lambda name: str(pathlib.Path(folder) / name)
    make = lambda *a: subprocess.run(["openssl", *a], check=True, capture_output=True)
    new = ["-newkey", "rsa:2048", "-nodes"]
    pathlib.Path(at("names")).write_text("subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\n", encoding="utf-8")
    make("req", "-x509", *new, "-keyout", at("ca.key"), "-out", at("ca.pem"), "-days", "2", "-subj", "/CN=day", "-addext", "keyUsage=critical,keyCertSign")
    make("req", *new, "-keyout", at("key.pem"), "-out", at("ask.pem"), "-subj", "/CN=127.0.0.1")
    make("x509", "-req", "-in", at("ask.pem"), "-CA", at("ca.pem"), "-CAkey", at("ca.key"), "-CAcreateserial", "-days", "2", "-extfile", at("names"), "-out", at("cert.pem"))
    return at("ca.pem")


def serve(talk, sealed=None):
    """Answers this agent on a port of its own, and returns the address. `sealed`: encrypted, with the certificates there."""
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler(talk))
    if sealed:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(pathlib.Path(sealed) / "cert.pem", pathlib.Path(sealed) / "key.pem")
        # Each connection says hello in its own thread.
        server.socket = context.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return f"{'https' if sealed else 'http'}://127.0.0.1:{server.server_address[1]}"
