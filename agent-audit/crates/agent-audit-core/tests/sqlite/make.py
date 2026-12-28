"""Makes a.db and a.db-wal, which src/sqlite.rs is tested with: a log that was not put in the file yet. And opencode.db."""
import json, pathlib, shutil, sqlite3, tempfile

here = pathlib.Path(__file__).parent
with tempfile.TemporaryDirectory() as d:
    f = pathlib.Path(d, "a.db")
    c = sqlite3.connect(f, isolation_level=None)
    c.execute("pragma page_size=1024")
    c.execute("pragma journal_mode=wal")
    c.execute("pragma wal_autocheckpoint=0")
    c.execute("create table other (a text primary key)")
    c.execute("create table part (id text primary key, made integer, data text, none text, less integer)")
    c.execute("begin")
    for n in range(300):
        c.execute("insert into part values (?, ?, ?, null, ?)", (f"prt_{n}", 1798449803461 + n, "x" * (9000 if n % 50 == 0 else 10), -n))
    c.execute("commit")
    c.execute("pragma wal_checkpoint(truncate)")
    c.execute("begin")
    c.execute("update part set data = 'changed' where id = 'prt_299'")
    c.execute("insert into part values ('new', 1, '', null, 0)")
    c.execute("commit")
    for name in ("a.db", "a.db-wal"):
        shutil.copy(pathlib.Path(d, name), here / name)

    # A session of OpenCode, for src/logs.rs: the row of a call is made before the call is said to start.
    f = pathlib.Path(d, "opencode.db")
    c = sqlite3.connect(f, isolation_level=None)
    c.execute("pragma page_size=1024")
    c.execute("create table part (id text primary key, message_id text, session_id text, time_created integer, time_updated integer, data text)")
    state = {"status": "completed", "input": {"filePath": "/a/README.md"}, "output": "a", "time": {"start": 1798449741100, "end": 1798449741120}}
    part = json.dumps({"type": "tool", "callID": "1", "tool": "read", "state": state})
    c.execute("insert into part values ('prt_1', 'msg_1', 'ses_1', 1798449741080, 1798449741121, ?)", (part,))
    c.close()
    shutil.copy(f, here / "opencode.db")
