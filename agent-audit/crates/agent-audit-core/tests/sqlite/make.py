"""Makes a.db and a.db-wal, which src/sqlite.rs is tested with: a log that was not put in the file yet."""
import pathlib, shutil, sqlite3, tempfile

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
