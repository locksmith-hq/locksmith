#!/usr/bin/env bash
# Encrypted web requests of programs that bring their own encryption, and in the binary form of HTTP/2: the recording
# must have their text and no secret. As root on a Linux machine or virtual machine, with Go to build the programs or
# with a folder where they are built: tests/machine/encrypted.sh [target/release/locksmith-agent-audit] [folder]
# A program named `bun` in that folder is tried too: many agents are made with it.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
recorder="$(realpath "${1:-$here/../../target/release/locksmith-agent-audit}")"
work="$(mktemp -d)"; server=
trap '[ -z "$server" ] || kill "$server"; rm -rf "$work"' EXIT
built="${2:-$work/built}"
if [ ! -d "$built" ]; then
  mkdir -p "$built"
  go build -o "$built/plain" "$here/web.go"
  go build -ldflags="-s -w" -o "$built/stripped" "$here/web.go"
  go build -buildmode=pie -ldflags="-s -w" -o "$built/moved" "$here/web.go"
  go build -buildmode=pie -ldflags="-linkmode=external -s -w" -o "$built/with-c" "$here/web.go"
fi
[ "$(id -u)" = 0 ] || { echo "run this as root" >&2; exit 2; }
# Anybody may start them there.
[ "$built" = "$work/built" ] || cp -r "$built" "$work/built"; built="$work/built"
chmod -R a+rX "$work"; mkdir "$work/agent"; chmod 777 "$work/agent"; cd "$work/agent"
"$built/plain" >"$work/url" & server=$!
until [ -s "$work/url" ]; do sleep 0.1; done
url="$(cat "$work/url")"; bad=0
is() { if [ "$2" = "$3" ]; then echo "good  $1"; else echo "BAD   $1: $2, not $3"; bad=1; fi; }
cat >"$work/web.js" <<'END'
const [url, secret] = process.argv.slice(2);
for (let i = 0; i < 20; i++) {
  const n = String(i).padStart(2, "0");
  const headers = i === 7 ? { "x-token": secret } : {};
  const a = await fetch(`${url}/path-${n}`, { method: "POST", body: `body-${n}`, headers, tls: { rejectUnauthorized: false } });
  if ((await a.text()) !== `answer to /path-${n} of 7 bytes`) throw new Error("another answer");
}
// What an agent asks a model is long, and what is new comes last.
const messages = [{ role: "user", content: "old ".repeat(50000) }, { role: "assistant", content: "yes" }, { role: "user", content: "the-new-question" }];
await (await fetch(`${url}/v1/chat/completions`, { method: "POST", body: JSON.stringify({ model: "a-model", messages }), tls: { rejectUnauthorized: false } })).text();
END
for p in ${ONLY:-plain stripped moved with-c bun curl}; do
  [ "$p" != bun ] || [ -e "$built/bun" ] || continue
  secret="$(head -c 24 /dev/urandom | base64 | tr +/ ab)"; kept="$work/$p"; mkdir "$kept"
  echo "API_KEY=$secret" >.env
  if [ "$p" = curl ]; then
    run='read -r _ <.env; for i in $(seq -w 0 19); do curl -sk --http2 -H "x-token: '"$secret"'" -d "body-$i" "$0/path-$i"; done'
  elif [ "$p" = bun ]; then
    # A program is looked through when it first starts, which takes longer than this short script does on a slow machine.
    run='cat .env >/dev/null; "'"$built/bun"'" --version; sleep 8; "'"$built/bun"'" "'"$work/web.js"'" "$0" "$(cut -d= -f2 .env)"'
  else
    run='cat .env >/dev/null; "'"$built/$p"'" "$0" "$(cut -d= -f2 .env)"'
  fi
  "$recorder" run --to "$kept" -- setpriv --reuid 65534 --regid 65534 --clear-groups bash -c "$run" "$url" >/dev/null
  f="$(ls "$kept"/*.jsonl)"
  n() { { grep -F "\"of\":\"$1\"" "$f" | grep -oE "$2" || true; } | sort -u | wc -l; }
  is "$p: every request" "$(n sent 'POST /path-[0-9][0-9] HTTP/[12]')" 20
  is "$p: what each one sent" "$(n sent 'body-[0-9][0-9]')" 20
  is "$p: every answer" "$(n received 'answer to /path-[0-9][0-9] of 7 bytes')" 20
  is "$p: the secret has a name and is not there" "$(n sent '"holds":\[[^]]*\.env"')$(grep -cF "$secret" "$f" || true)" 10
  [ "$p" != bun ] || is "$p: what is new in a long question" "$(n sent 'To a-model, message 3 [^"]*the-new-question')" 1
  is "$p: nothing was lost" "$(grep -c '"do":"gap"' "$f" || true)" 0
done
exit $bad
