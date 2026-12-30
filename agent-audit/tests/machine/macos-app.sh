#!/usr/bin/env bash
# The reads of the Locksmith app are not marked, and those of every program that only says it is the app are. For a
# throwaway Mac: tests/machine/macos-app.sh. It makes two certificates of its own and builds the recorder with the first.
# Then the always-on recorder puts a newer version of itself in place, and none that is older, changed or signed by others.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
work="$(mktemp -d)"; work="$(cd "$work" && pwd -P)"; kept="$(mktemp -d)"
keys="$work/keys.keychain-db"
# `codesign` finds a key only in one of the keychains that the user's programs search.
search=(); while IFS= read -r l; do l="${l#*\"}"; search+=("${l%\"}"); done < <(security list-keychains -d user)
trap 'security list-keychains -d user -s ${search[@]+"${search[@]}"}; security delete-keychain "$keys" 2>/dev/null || true; [ -z "${recorder:-}" ] || sudo "$recorder" uninstall >/dev/null 2>&1 || true; rm -rf "$work"; sudo rm -rf "$kept"' EXIT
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


# A new version of the app brings a new recorder. No `sudo` from the first one on.
installed=/Library/PrivilegedHelperTools/Locksmith.app/Contents
log=/Library/Logs/locksmith-agent-audit.log
app="$work/big/Locksmith.app"
helper=Contents/Helpers/Locksmith.app
says() { "$app/$helper/Contents/MacOS/locksmith-agent-audit" status --json | python3 -I -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
# release <build number> <certificate>: the app with a recorder of this build, ready beside the one in use.
release() {
  rm -rf next.app
  mkdir -p "next.app/$helper/Contents/MacOS" "next.app/$helper/Contents/Resources"
  cp "$recorder" "next.app/$helper/Contents/MacOS/"
  echo icon >"next.app/$helper/Contents/Resources/icon.icns"
  cat >"next.app/$helper/Contents/Info.plist" <<P
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>com.withlocksmith.agent-audit</string>
<key>CFBundleExecutable</key><string>locksmith-agent-audit</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleVersion</key><string>$1</string>
</dict></plist>
P
  codesign --force --options runtime --keychain "$keys" --sign "$2" "next.app/$helper"
}
put() { rm -rf "$app"; mkdir -p "$(dirname "$app")"; mv next.app "$app"; }
number() { sed -n 's/.*CFBundleVersion<.key><string>\(.*\)<.string>.*/\1/p' "$installed/Info.plist"; }
refusals() { sudo grep -c "does not take over by itself" "$log" || true; }
is_on() { for _ in $(seq 40); do [ "$(says state)" = on ] && return; sleep 1; done; echo "the recorder is $(says state)"; return 1; }

release 2026.1231.9 "$ours"; put
sudo "$app/$helper/Contents/MacOS/locksmith-agent-audit" install
if ! is_on; then
  [ "${GITHUB_ACTIONS:-}" = true ] || exit 1
  sudo sqlite3 "/Library/Application Support/com.apple.TCC/TCC.db" \
    "INSERT OR REPLACE INTO access (service, client, client_type, auth_value, auth_reason, auth_version, flags)
     VALUES ('kTCCServiceSystemPolicyAllFiles', '$installed/MacOS/locksmith-agent-audit', 1, 2, 4, 1, 0),
            ('kTCCServiceSystemPolicyAllFiles', 'com.withlocksmith.agent-audit', 0, 2, 4, 1, 0);"
  sudo launchctl kickstart -k system/com.withlocksmith.agent-audit || true
  is_on
fi
# refused <what it is>: it says so, and the one from before stays and records.
refused() {
  local before; before="$(refusals)"
  put
  for _ in $(seq 40); do [ "$(refusals)" -gt "$before" ] && break; sleep 1; done
  [ "$(refusals)" -gt "$before" ] || { echo "nothing was said about one that is $1"; exit 1; }
  [ "$(number)" = 2026.1231.9 ] || { echo "one that is $1 took over"; exit 1; }
  is_on
}
release 2026.1231.10 "$theirs"; refused "signed by others"
release 2026.1231.10 -; refused "signed by nobody"
release 2026.1231.8 "$ours"; refused "older"
release 2026.1231.8 "$ours"
sed -i '' 's/2026.1231.8/2026.1231.10/' "next.app/$helper/Contents/Info.plist"; refused "changed after it was signed"
# It cannot be put in place: the one from before was not even stopped.
runs() { sudo launchctl print system/com.withlocksmith.agent-audit | sed -n 's/^[[:space:]]*pid = //p'; }
was="$(runs)"; blocked=/Library/PrivilegedHelperTools/Locksmith.new
sudo mkdir "$blocked"; sudo chflags uchg "$blocked"
release 2026.1231.10 "$ours"; refused "kept from its place"
sudo chflags nouchg "$blocked"; sudo rmdir "$blocked"
[ -n "$was" ] && [ "$(runs)" = "$was" ] || { echo "an update that failed stopped the recorder"; exit 1; }
# Newer as a number, not as a text.
release 2026.1231.10 "$ours"; put
[ "$(says renewing)" = True ] || { echo "the app would ask for the password"; exit 1; }
for _ in $(seq 60); do [ "$(number)" = 2026.1231.10 ] && [ "$(says current)" = True ] && break; sleep 1; done
[ "$(number)" = 2026.1231.10 ] || { echo "the newer one did not take over"; sudo tail -5 "$log"; exit 1; }
is_on
[ "$(says current)" = True ] || { echo "it is not the one of the app"; exit 1; }
# It still knows its app: the next one takes over too.
release 2027.101.1 "$ours"; put
for _ in $(seq 60); do [ "$(number)" = 2027.101.1 ] && break; sleep 1; done
[ "$(number)" = 2027.101.1 ] || { echo "the one after it did not take over"; sudo tail -5 "$log"; exit 1; }
is_on
# The new recorder can say that it is on before the update that started it has ended, which takes its copy away last.
copy="/Library/Application Support/Locksmith/update"
for _ in $(seq 30); do sudo test -e "$copy" || break; sleep 1; done
if sudo test -e "$copy"; then echo "the copy is still there"; exit 1; fi
# The one from before can have answered above. The update has ended now, so this is the new one.
is_on
echo "the recorder updated itself twice, and took none that is older, changed or signed by others"
