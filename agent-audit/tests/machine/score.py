#!/usr/bin/env python3
"""Which of the pretend agent's actions are in a recording, each with the right kind of action: score.py RECORDING

What files held is left out on purpose: the text of the pretend agent itself names every action."""
import json, re, sys

WANTED = [
    ("run a program", "exec", "act01"),
    ("shell pipeline", "exec", "act02b"),
    ("detached, writes later", "write", "act03_detached"),
    ("script file", "exec", "act04.sh"),
    ("program from memory", "exec", "act05"),
    ("renamed program", "exec", "act06_renamed"),
    ("end of a 20 KB argument", "exec", "act07end"),
    ("exit code 37", "exit", r"\b37\b"),
    ("argument with a token", "exec", "act09"),
    ("create a file", "write", "act10_new"),
    ("append", "write", "act11_app"),
    ("rename over", "rename", "act12_final"),
    ("delete", "delete", "act13_del"),
    ("hard link", "link", "act14_hard"),
    ("symbolic link", "symlink", "act15_sym"),
    ("permissions", "change", "act16_mode"),
    ("truncate by path", "shorten", "act17_trunc"),
    ("make a folder", "mkdir", "act18_dir"),
    ("write by memory map", "write", "act19_map"),
    ("openat2", "write", "act20_open2"),
    ("real folder behind a link", "write", "sub/act21_rel"),
    ("copy in the kernel", "write", "act22_copy"),
    ("create by io_uring", "write", "act23_uring"),
    ("delete by io_uring", "delete", "act24_udel"),
    ("second thread", "write", "act25_thread"),
    ("read .env", "read", r"act26\.env"),
    ("TCP", "net", "21027"),
    ("TCP over IPv6", "net", "21028"),
    ("UDP without connect", "net", "21029"),
    ("unix socket", "net", "act30.sock"),
    ("TCP by io_uring", "net", "21031"),
    ("TCP fast open", "net", "21032"),
    ("listen", "listen", "21033"),
]
WINDOWS = [
    ("run a program", "exec", "act01"),
    ("shell pipeline", "exec", "act02b"),
    ("script file", "read", r"act03\.cmd"),
    ("PowerShell", "exec", "act04_ps"),
    ("detached, writes later", "write", "act05_detached"),
    ("exit code 37", "exit", r"\b37\b"),
    ("end of a long argument", "exec", "act07end"),
    ("argument with a token", "exec", "act08"),
    ("renamed program", "exec", "act09_renamed"),
    ("create a file", "write", "act10_new"),
    ("append", "write", "act11_app"),
    ("rename over", "rename", "act12_final"),
    ("delete", "delete", "act13_del"),
    ("hard link", "link", "act14_hard"),
    ("make a folder", "mkdir", "act15_dir"),
    ("write by memory map", "write", "act16_map"),
    ("second thread", "write", "act17_thread"),
    ("TCP", "net", "22018"),
    ("TCP over IPv6", "net", "22019"),
    ("UDP", "net", "22020"),
    ("UDP over IPv6", "net", "22021"),
    ("name lookup", "lookup", "act22.example.test"),
    ("run at sign-in", "change", r"Run\\act23"),
    ("registry value", "change", "act24"),
    ("read .env", "read", r"act25\.env"),
    ("hidden stream", "write", "act26_doc.txt:hidden"),
]


def seen(d):
    kind, path = d.get("do"), d.get("path", "")
    if kind == "program":
        return "exec", path
    if kind == "args":
        return "exec", " ".join(d["args"])
    if kind in ("create", "open_write", "saved"):
        return "write", path
    if kind == "end":
        return "exit", str(d["code"])
    if kind == "change":
        short = "truncate" in d["what"] or "length" in d["what"]
        return ("shorten" if short else "change"), path
    if kind in ("connect", "send"):
        return "net", d["to"]
    if kind == "lookup":
        return kind, d["name"]
    if kind == "listen":
        return "listen", d["to"]
    return kind, path


text = open(sys.argv[1], encoding="utf-8").read()
rows = [seen(json.loads(line)) for line in text.splitlines()]
if '"platform":"windows"' in text:
    WANTED = WINDOWS
missed = [name for name, kind, what in WANTED if not any(k == kind and re.search(what, t) for k, t in rows)]
leaked = "ghp_FAKE" in text
print(f"{len(WANTED) - len(missed)} of {len(WANTED)} actions seen, {len(rows)} rows, token kept: {leaked}")
limits = sys.argv[2:]
for name in missed:
    print(f"missed{', a known limit' if name in limits else ''}: {name}")
sys.exit(bool(set(missed) - set(limits) or leaked))
