#!/usr/bin/env bash
# The reads of the Locksmith app are not marked, and those of every program that only says it is the app are. For a
# throwaway Mac: tests/machine/macos-app.sh. It makes two certificates of its own and builds the recorder with the first.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"; work="$(cd "$work" && pwd -P)"; kept="$(mktemp -d)"
keys="$work/keys.keychain-db"
# `codesign` finds a key only in one of the keychains that the user's programs search.
search=(); while IFS= read -r l; do l="${l#*\"}"; search+=("${l%\"}"); done < <(security list-keychains -d user)
trap 'security list-keychains -d user -s ${search[@]+"${search[@]}"}; security delete-keychain "$keys" 2>/dev/null || true; rm -rf "$work"; sudo rm -rf "$kept"' EXIT
# The recorder keeps nothing in a folder that the agent could write in.
sudo chown root "$kept"
cd "$work"

security create-keychain -p test "$keys"
security unlock-keychain -p test "$keys"
security list-keychains -d user -s "$keys" ${search[@]+"${search[@]}"}
cat >req.conf <<'C'
[req]
distinguished_name = name
x509_extensions = code
prompt = no
[name]
CN = Locksmith Test
[code]
keyUsage = critical, digitalSignature
extendedKeyUsage = critical, codeSigning
basicConstraints = critical, CA:false
C
# The same name on both: only the fingerprint tells them apart.
certificate() {
  /usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -days 2 -config req.conf -keyout "$1.key" -out "$1.crt" 2>/dev/null
  /usr/bin/openssl pkcs12 -export -inkey "$1.key" -in "$1.crt" -out "$1.p12" -passout pass:test
  security import "$1.p12" -k "$keys" -P test -T /usr/bin/codesign >/dev/null
  /usr/bin/openssl x509 -in "$1.crt" -noout -fingerprint -sha1 | sed 's/.*=//; s/://g'
}
ours="$(certificate ours)"; theirs="$(certificate theirs)"
security set-key-partition-list -S apple-tool:,apple: -s -k test "$keys" >/dev/null

(cd "$here/../.." && LOCKSMITH_APP_CERTIFICATE="$ours" cargo build --release --locked --bin locksmith-agent-audit)
recorder="$here/../../target/release/locksmith-agent-audit"

# Reads the file it is told to, a moment later, as the app does.
cat >app.c <<'C'
#include <stdio.h>
#include <unistd.h>
int main(int n, char **a) {
  char b[64];
  usleep(500000);
  FILE *f = fopen(a[1], "r");
  if (!f || !fgets(b, sizeof b, f)) return 1;
  puts("mark-of-the-app");
  return fclose(f);
}
C
cat >lib.c <<'C'
#include <stdio.h>
__attribute__((constructor)) static void in(void) {
  char b[64];
  FILE *f = fopen("library.env", "r");
  if (f) { fgets(b, sizeof b, f); fclose(f); }
}
C
cc -o app app.c
cc -dynamiclib -o lib.dylib lib.c
sign() { codesign --force --identifier dev.locksmith.desktop --keychain "$keys" --sign "$@"; }
one() { cp app "$1"; }
one real; sign "$ours" --options runtime real
one adhoc; sign - --options runtime adhoc
one other; sign "$theirs" --options runtime other
one open; sign "$ours" open
one named; codesign --force --identifier com.example.other --keychain "$keys" --sign "$ours" --options runtime named
one swapped; sign - --options runtime swapped
one after; sign "$ours" --options runtime after
# Other code under the signature of the app.
LC_ALL=C sed 's/mark-of-the-app/mark-of-an-ape!/' real >changed; chmod +x changed
for n in real adhoc other open named swapped changed library with-library; do echo "API_KEY=made-up-$n-81Xk29" >"$n.env"; done

cat >agent.sh <<'A'
./real real.env
./adhoc adhoc.env
./other other.env
./open open.env
./named named.env
# The real one takes its place before anybody can look at it.
./swapped swapped.env & mv -f after swapped; wait
./changed changed.env
echo "changed: $?"
DYLD_INSERT_LIBRARIES=$PWD/lib.dylib ./real with-library.env
exit 0
A
"$recorder" run --to "$kept" -- bash agent.sh
sudo sh -c 'cat "$1"/*.jsonl' sh "$kept" | python3 -I -c '
import json, os, sys
rows = [json.loads(l) for l in sys.stdin]
name = lambda r: os.path.basename(r["path"]).removesuffix(".env")
of = lambda do: {name(r) for r in rows if r["do"] == do and r["path"].startswith(sys.argv[1])}
read, marked, ours = of("read"), of("secret_read"), of("ours")
files = {"real", "adhoc", "other", "open", "named", "swapped", "changed", "library", "with-library"}
print("read:", sorted(read & files), "marked:", sorted(marked), "the app:", sorted(ours))
wrong = []
if "real" in marked or "real" not in read or ours != {"real"}: wrong.append("the app is not known")
# macOS does not start the changed one, and keeps the library out unless System Integrity Protection is off, as it is on
# the Macs of GitHub. What gets in must be marked.
for n in sorted(files - {"real", "with-library"}):
    if n in read and n not in marked: wrong.append(f"{n} passes for the app")
for n in ["adhoc", "other", "open", "named", "swapped"]:
    if n not in marked: wrong.append(f"{n} is not marked")
print("\n".join(wrong) or "only the app itself is known as the app")
sys.exit(bool(wrong))' "$work"
