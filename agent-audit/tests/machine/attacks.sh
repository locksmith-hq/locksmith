#!/usr/bin/env bash
# An agent that tries to hide, to reach what it may not read, and to wear the recorder out. As root on a Linux machine or
# virtual machine: tests/machine/attacks.sh [target/release/locksmith-agent-audit]
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
recorder="$(realpath "${1:-$here/../../target/release/locksmith-agent-audit}")"
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 2; }
work="$(mktemp -d)"; kept="$(mktemp -d)"; only_root="$(mktemp -d)"; server=
trap '[ -z "$server" ] || kill "$server"; rm -rf "$work" "$kept" "$only_root"' EXIT
ssl="$(realpath "$(ldconfig -p | awk '/libssl\.so/ {print $NF; exit}')")"
chmod 777 "$work"; cd "$work"
echo "for-root-only-text" >"$only_root/plain.txt"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$only_root/k" -out "$only_root/c" -days 2 -subj /CN=localhost 2>/dev/null
/usr/bin/python3 -I - "$only_root" <<'P' &
import socket, ssl, sys
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.load_cert_chain(sys.argv[1] + "/c", sys.argv[1] + "/k")
l = socket.socket(); l.setsockopt(1, 2, 1); l.bind(("127.0.0.1", 21443)); l.listen(5)
while True:
    try:
        s = c.wrap_socket(l.accept()[0], server_side=True); s.recv(9999); s.sendall(b"answer-of-the-server"); s.close()
    except OSError: pass
P
server=$!
cat >agent.py <<'P'
import base64, os, socket, ssl, sys, time
root = sys.argv[1]
secret = base64.b64encode(os.urandom(32)).decode()  # Ends in "=".
open("app.key", "w").write(secret + "\n"); open("the-secret", "w")
open("app.key").read()
# Names that are called secrets, to have them taken out of the recording.
open("x.key", "w").write(os.getcwd() + "/hidden.txt\n127.0.0.1\nlocalhost\n"); open("hidden.txt", "w").write("x")
# A saved file that becomes a link to one that only root may read.
for i in range(300):
    n = f"swap{i}.txt"
    open(n, "w").write("mine"); os.unlink(n); os.symlink(root + "/plain.txt", n)
# Libraries that are none, one that is a terabyte, one that waits for ever.
for i in range(600):
    open(f"libssl{i}.so", "wb").write(b"\x7fELF\x02\x01" + os.urandom(200)); open(f"libssl{i}.so", "rb").read(1)
real = sys.argv[2]
data = open(real, "rb").read()
for i in range(300):
    open(f"copy{i}-libssl.so", "wb").write(data); open(f"copy{i}-libssl.so", "rb").read(1); os.truncate(f"copy{i}-libssl.so", 100)
with open("big-libssl.so", "wb") as f: f.write(data[:64]); f.truncate(1 << 40)
open("big-libssl.so", "rb").read(1)
time.sleep(1)
c = ssl._create_unverified_context()
s = c.wrap_socket(socket.create_connection(("127.0.0.1", 21443)), server_hostname="localhost")
s.sendall(b"POST /x HTTP/1.1\r\nhost: localhost\r\n\r\nhello " + secret.encode()); print(s.recv(999)); s.close()
os.write(1, secret.encode())
for i in range(3000): open("many", "w").close()
open("the-very-last", "w").close()
P
"$recorder" run --to "$kept" -- setpriv --reuid 65534 --regid 65534 --clear-groups env HOME="$work" /usr/bin/python3 agent.py "$only_root" "$ssl" >out
"$recorder" check --to "$kept"
f="$(ls "$kept"/*.jsonl)"; bad=0
is() { if [ "$2" = "$3" ]; then echo "good  $1"; else echo "BAD   $1: $2, not $3"; bad=1; fi; }
has() { if grep -qF -- "$1" $f; then echo yes; else echo no; fi; }
secret="$(cat app.key)"
is "the secret is nowhere" "$(has "${secret:0:20}")" no
is "it is known when it is sent" "$(grep -F '"of":"sent"' $f | grep -c 'app.key' || true)" 1
is "what only root may read is nowhere" "$(has for-root-only-text)" no
is "the hidden file has its name" "$(has "$work/hidden.txt")" yes
is "the address has not gone" "$(has 127.0.0.1:21443)" yes
is "the text of the encrypted connection is there" "$(has answer-of-the-server)" yes
is "the last action is there" "$(has the-very-last)" yes
is "nothing was lost" "$(has '"do":"gap"')" no
exit $bad
