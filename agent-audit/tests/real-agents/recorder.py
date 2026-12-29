"""The recorder on this computer: turned on for everybody as its user does, or started here for a computer without services."""
import json, os, pathlib, re, socket, subprocess, sys, tempfile, time

WINDOWS = os.name == "nt"


class Recorder:
    def __init__(self, program, install):
        self.program, self.install, self.here = str(pathlib.Path(program).resolve()), install, None
        self.admin = [] if WINDOWS or os.geteuid() == 0 else ["sudo"]

    def show(self, *what, env=None):
        done = subprocess.run([*([] if env else self.admin), self.program, *what, "--json"], capture_output=True, encoding="utf-8", env=env)
        return json.loads(done.stdout) if done.returncode == 0 else sys.exit(f"{what}: {done.stderr}")

    def pids(self):
        """The recorders that run, without the sudo before one."""
        if WINDOWS:
            ask = "Get-CimInstance Win32_Process -Filter \"Name='locksmith-agent-audit.exe'\" | Where-Object { $_.CommandLine -match ' watch' } | ForEach-Object ProcessId"
            out = subprocess.run(["powershell", "-NoProfile", "-Command", ask], capture_output=True, encoding="utf-8").stdout
        else:
            out = subprocess.run(["ps", "-axww", "-o", "pid=,args="], capture_output=True, encoding="utf-8").stdout
            out = " ".join(re.findall(r"^ *(\d+) \S*locksmith-agent-audit watch", out, re.M))
        return {int(p) for p in out.split()}

    def start(self):
        """Without a service. What it says goes where this says its own."""
        if sys.platform != "linux":
            self.here = subprocess.Popen([self.program, "watch"], stdout=sys.stderr)
            return
        # It says when it is ready, as it does to a service manager.
        with tempfile.TemporaryDirectory() as folder, socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as told:
            told.bind(f"{folder}/ready")
            told.settimeout(120)
            self.here = subprocess.Popen([self.program, "watch"], stdout=sys.stderr, env={**os.environ, "NOTIFY_SOCKET": f"{folder}/ready"})
            while b"READY=1" not in told.recv(1000):
                pass

    def on(self):
        if self.install:
            subprocess.run([*self.admin, self.program, "install"], check=True)
        else:
            self.start()
        self.wait(set())

    def off(self):
        if self.install:
            subprocess.run([*self.admin, self.program, "uninstall"], check=True)
        else:
            self.here.terminate()
            self.here.wait()

    def crash(self):
        """Ends it from one moment to the next. Its service starts it again. Returns how long that took."""
        was, began = self.pids(), time.time()
        self.killed = began
        for p in was:
            subprocess.run(["taskkill", "/F", "/PID", str(p)] if WINDOWS else [*self.admin, "kill", "-9", str(p)], check=True, stdout=subprocess.DEVNULL)
        if not self.install:
            self.here.wait()
            self.start()
        self.wait(was)
        return time.time() - began

    def wait(self, was):
        for _ in range(120):
            if self.pids() - was and (not self.install or self.show("status")["state"] == "on"):
                return time.sleep(3)  # it looks for the agents that run already
            time.sleep(0.5)
        sys.exit(f"the recorder does not run: {self.show('status')}")


class Packets:
    """What `tcpdump` itself says of the connections on a Mac, to tell what the recorder lost from what it was never given."""

    def __init__(self, recorder, file):
        self.file, self.admin = file, recorder.admin
        line = ["/usr/sbin/tcpdump", "-i", "pktap,all", "-k", "NPD", "-tt", "-n", "-l", "-q", "tcp port 443"]
        with file.open("w") as f:
            self.here = subprocess.Popen([*self.admin, *line], stdout=f, stderr=subprocess.STDOUT)

    def of(self, name, most=60):
        return "\n".join([l for l in self.file.read_text(encoding="utf-8", errors="replace").splitlines() if f" {name}:" in l or "dropped" in l][:most])

    def stop(self):
        # Not through sudo, which hands on no signal of its own process group. It then says how many packets it lost itself.
        subprocess.run([*self.admin, "pkill", "-INT", "-f", "^/usr/sbin/tcpdump .* -q tcp port 443$"])
        try:
            self.here.wait(20)
        except subprocess.TimeoutExpired:
            print("tcpdump did not stop")
