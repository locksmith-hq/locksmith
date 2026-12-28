# Does one small thing of each kind, each with its number in a name (macos.sh records it).
import ctypes, mmap, os, shutil, signal, socket, subprocess, sys, time
def put(p, s="x", how="w"):
    with open(p, how) as f: f.write(s)
def step(f):
    try: f()
    except Exception as e: print(f.__name__, repr(e))
run = lambda *a, **k: subprocess.run(a, **k)
def a01(): run("/usr/bin/true", "act01")
def a02(): run("/bin/sh", "-c", "echo act02a | grep act02b")
def a03():
    put("act03.sh", "#!/bin/sh\ntrue\n"); os.chmod("act03.sh", 0o755); run("./act03.sh")
def a04(): run(sys.executable, "-c", "open('act04.txt','w').write('x')")
def a05():
    if os.fork() == 0:
        os.setsid()
        if os.fork() == 0:
            time.sleep(1); put("act05_detached.txt"); os._exit(0)
        os._exit(0)
    os.wait()
def a06(): run("/bin/sh", "-c", "exit 37", "act06")
def a07(): run("/usr/bin/true", "a" * 20000 + "act07end")
def a08(): run("/usr/bin/true", "act08", "--token=not-a-real-token")
def a09(): shutil.copy("/usr/bin/true", "act09_copy"); run("./act09_copy")
def a10(): put("act10_new.txt")
def a11(): put("act11_app.txt", "y", "a")
def a12(): put("act12_tmp.txt"); os.rename("act12_tmp.txt", "act12_final.txt")
def a13(): put("act13_del.txt"); os.unlink("act13_del.txt")
def a14(): os.link("act10_new.txt", "act14_hard.txt")
def a15(): os.mkdir("act15_dir"); os.rmdir("act15_dir")
def a16():
    put("act16_map.txt", "x" * 4096)
    with open("act16_map.txt", "r+b") as f:
        m = mmap.mmap(f.fileno(), 4096); m[0:4] = b"mmap"; m.flush(); m.close()
def a17(): os.symlink("act10_new.txt", "act17_sym.txt")
def tcp(fam, host, port):
    s = socket.socket(fam); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port)); s.listen(1)
    c = socket.create_connection((host, port)); d, _ = s.accept(); c.sendall(b"x"); c.close(); d.close(); s.close()
def a18(): tcp(socket.AF_INET, "127.0.0.1", 22018)
def a19(): tcp(socket.AF_INET6, "::1", 22019)
def a20(): socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b"x", ("127.0.0.1", 22020))
def a21(): socket.socket(socket.AF_INET6, socket.SOCK_DGRAM).sendto(b"x", ("::1", 22021))
def a22(): run("/usr/bin/curl", "-sS", "-m", "10", "-o", "act22_page.html", "https://example.com/act22")
def a23(): run("/usr/bin/nslookup", "-timeout=3", "act23.example.com", stdout=subprocess.DEVNULL)
def a24():
    s = socket.socket(socket.AF_UNIX); s.bind("act24.sock"); s.listen(1)
    c = socket.socket(socket.AF_UNIX); c.connect("act24.sock"); c.close(); s.close()
def a25(): open("act25.env").read()
def a26(): run("/bin/cp", "-c", "act10_new.txt", "act26_clone.txt")
def a27(): os.truncate("act11_app.txt", 0)
def a28(): os.mkfifo("act28_fifo")
def a29(): run("/usr/bin/xattr", "-w", "act29", "x", "act10_new.txt")
def a30():
    p = subprocess.Popen(["/bin/sleep", "30"]); p.send_signal(signal.SIGTERM); p.wait()
def a31():
    ctypes.CDLL(None).posix_spawn
    os.waitpid(os.posix_spawn("/usr/bin/true", ["true", "act31"], {}), 0)
def a32(): put("act32_mode.txt"); os.chmod("act32_mode.txt", 0o600)
def a33(): run("/usr/bin/tar", "-cf", "act33.tar", "act10_new.txt")
def a34(): run("/usr/bin/curl", "-sS", "-m", "10", "-o", "act34.html", "-d", "act34 plain words", "http://example.com/act34")
def a35(): run("/usr/bin/curl", "-sS", "-m", "10", "-o", "act35.html", "--data-binary", "@act25.env", "https://www.example.org/act35")
for n, f in sorted((n, f) for n, f in globals().items() if n[0] == "a" and n[1:].isdigit()): step(f)
time.sleep(2); print("done", os.getpid())
