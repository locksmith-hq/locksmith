#!/usr/bin/env bash
# Tests scripts/verify-release.sh against a dist/ built the way release.yml's sign job builds it
# (stub binaries, make-manifest, throwaway minisign key, formula, compose bundle, Helm chart, image and chart digests)
# and a stub cosign.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$here/.."
if ! command -v minisign >/dev/null 2>&1 || ! command -v jq >/dev/null 2>&1; then
  echo "SKIP verify-release.test: minisign and jq are required (not a pass)"; exit 0
fi
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
fail() { echo "FAIL: $*" >&2; exit 1; }
T="aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu"
V=1.2.3
digest() { printf 'sha256:%s' "$(printf '%s' "$1" | sha256sum | awk '{print $1}')"; }

minisign -G -W -p "$tmp/pub" -s "$tmp/sec" >/dev/null 2>&1
sed -n 2p "$tmp/pub" > "$tmp/pubkey.txt"

mkdir "$tmp/bin"
cat > "$tmp/bin/cosign" <<'STUB'
#!/usr/bin/env bash
# Test identity: accepts only the identity regexp given by COSIGN_STUB_WANT.
id=""; while [ $# -gt 0 ]; do [ "$1" = "--certificate-identity-regexp" ] && id="$2"; shift; done
[ "$id" = "${COSIGN_STUB_WANT:-}" ]
STUB
chmod +x "$tmp/bin/cosign"

# A chart packaged as `helm package --version V --app-version A` writes it (only Chart.yaml is read).
chart() {
  local c="$tmp/chart-src"; rm -rf "$c"; mkdir -p "$c/locksmith"
  printf 'apiVersion: v2\nappVersion: %s\nname: locksmith\nversion: %s\n' "$3" "$2" > "$c/locksmith/Chart.yaml"
  tar -czf "$1/locksmith-$V.tgz" -C "$c" locksmith
}
sign() { minisign -S -s "$tmp/sec" -m "$1/manifest.json" -x "$1/manifest.json.minisig" </dev/null >/dev/null 2>&1; }
# Mirrors the sign job: build manifest (with SBOM and images), minisign, cosign bundle, formula, bundle.
mk() {
  local d="$1"; rm -rf "$d"; mkdir -p "$d"
  C=()
  for t in $T; do
    echo "bin $t" > "$d/smith-$t"
    for b in locksmithd locksmith-mcp; do echo "$b $t" > "$d/$b-$t"; C+=(--file "$b-$t"); done
  done
  echo '{"bomFormat":"CycloneDX","specVersion":"1.5"}' > "$tmp/sbom.json"
  printf 'ghcr.io/locksmith-hq/locksmith@%s\nghcr.io/locksmith-hq/locksmith-keycloak@%s\nghcr.io/locksmith-hq/charts/locksmith@%s\n' \
    "$(digest a)" "$(digest b)" "$(digest c)" > "$tmp/images.txt"
  chart "$d" "$V" "$V"
  "$here/make-manifest.sh" "$V" "$d" --sbom "$tmp/sbom.json" --images "$tmp/images.txt" "${C[@]}" >/dev/null
  "$here/gen-formula.sh" "$d" > "$d/smith.rb"
  sed "s/__LOCKSMITH_VERSION__/$V/g" "$root/infra/docker/compose.yaml" > "$d/compose.yaml"
  cp "$root/infra/docker/.env.example" "$d/env.example"
  "$here/make-manifest.sh" "$V" "$d" --file compose.yaml --file env.example --file smith.rb --file sbom.cdx.json \
    --file images.txt --file "locksmith-$V.tgz" "${C[@]}" >/dev/null
  sign "$d"
  echo bundle > "$d/manifest.json.bundle"
}
run() { PATH="$tmp/bin:$PATH" COSIGN_STUB_WANT='^want$' "$here/verify-release.sh" "$@"; }
rejects() { # label dir [extra args]
  local label="$1" d="$2"; shift 2
  if run "$d" --pubkey "$tmp/pubkey.txt" --identity-regexp '^want$' "$@" >"$tmp/out" 2>&1; then
    fail "$label accepted"
  fi
  grep -q '^FAIL' "$tmp/out" || fail "$label: no FAIL line"
}

mk "$tmp/good"
out="$(run "$tmp/good" --pubkey "$tmp/pubkey.txt" --identity-regexp '^want$')" || fail "good release rejected: $out"
grep -q '^FAIL' <<< "$out" && fail "FAIL line on a good release: $out"
[ "$(grep -c '^OK' <<< "$out")" -eq 30 ] || fail "expected 30 OK lines: $out"

# full minisign .pub file works as --pubkey too
run "$tmp/good" --pubkey "$tmp/pub" --identity-regexp '^want$' >/dev/null || fail "full .pub file rejected"

mk "$tmp/t1"; printf 'X' >> "$tmp/t1/smith-x86_64-apple-darwin"; rejects "tampered asset" "$tmp/t1"
mk "$tmp/t1c"; printf '# x\n' >> "$tmp/t1c/compose.yaml"; rejects "tampered compose.yaml" "$tmp/t1c"
mk "$tmp/t2"; sed -i 's/1.2.3/9.9.9/' "$tmp/t2/manifest.json"; rejects "tampered manifest" "$tmp/t2"
minisign -G -W -p "$tmp/pub2" -s "$tmp/sec2" >/dev/null 2>&1; sed -n 2p "$tmp/pub2" > "$tmp/pubkey2.txt"
if run "$tmp/good" --pubkey "$tmp/pubkey2.txt" --identity-regexp '^want$' >/dev/null 2>&1; then fail "wrong key accepted"; fi
if run "$tmp/good" --pubkey "$tmp/pubkey.txt" --identity-regexp '^other$' >/dev/null 2>&1; then fail "wrong identity accepted"; fi
mk "$tmp/t3"; rm "$tmp/t3/sbom.cdx.json"; rejects "missing SBOM" "$tmp/t3"
mk "$tmp/t4"; rm "$tmp/t4/smith-aarch64-apple-darwin"; rejects "missing asset" "$tmp/t4"
mk "$tmp/t5"; echo '{"version":"1.2.3","targets":{}}' > "$tmp/t5/manifest.json"; sign "$tmp/t5"; rejects "empty manifest" "$tmp/t5"
mk "$tmp/t6"; jq 'del(.targets["x86_64-apple-darwin"])' "$tmp/t6/manifest.json" > "$tmp/m" && mv "$tmp/m" "$tmp/t6/manifest.json"
sign "$tmp/t6"; rejects "manifest without a triple" "$tmp/t6"
mk "$tmp/t7"; cp "$root/infra/docker/compose.yaml" "$tmp/t7/compose.yaml"; rejects "unpinned compose.yaml" "$tmp/t7"
mk "$tmp/t8"; sed -i 's/:-1\.2\.3}/:-1.2.2}/' "$tmp/t8/compose.yaml"; rejects "compose.yaml pinned to another version" "$tmp/t8"
mk "$tmp/t9"; rm "$tmp/t9/env.example"; rejects "missing env.example" "$tmp/t9"
mk "$tmp/t10"; sed -i '/locksmith-keycloak/d' "$tmp/t10/images.txt"; rejects "images.txt without keycloak" "$tmp/t10"
mk "$tmp/t11"; rm "$tmp/t11/images.txt"; rejects "missing images.txt" "$tmp/t11"
run "$tmp/t11" --pubkey "$tmp/pubkey.txt" --identity-regexp '^want$' --no-images >/dev/null || fail "--no-images dry run rejected"
mk "$tmp/t12"; sed -i 's/sha256 "[0-9a-f]*"/sha256 "00"/' "$tmp/t12/smith.rb"; rejects "stale formula" "$tmp/t12"
mk "$tmp/t13"; sed -i '/charts\/locksmith/d' "$tmp/t13/images.txt"; rejects "images.txt without the chart" "$tmp/t13"
mk "$tmp/t14"; rm "$tmp/t14/locksmith-$V.tgz"; rejects "missing chart" "$tmp/t14"
mk "$tmp/t15"; chart "$tmp/t15" "$V" latest
"$here/make-manifest.sh" "$V" "$tmp/t15" --file compose.yaml --file env.example --file smith.rb --file sbom.cdx.json \
  --file images.txt --file "locksmith-$V.tgz" "${C[@]}" >/dev/null
sign "$tmp/t15"; rejects "chart with another appVersion" "$tmp/t15"
mk "$tmp/t16"; rm "$tmp/t16/locksmithd-x86_64-unknown-linux-gnu"; rejects "missing locksmithd" "$tmp/t16"
mk "$tmp/t17"; printf 'X' >> "$tmp/t17/locksmith-mcp-aarch64-apple-darwin"; rejects "tampered locksmith-mcp" "$tmp/t17"
mk "$tmp/t18"; jq 'del(.files["locksmith-mcp-x86_64-apple-darwin"])' "$tmp/t18/manifest.json" > "$tmp/m" && mv "$tmp/m" "$tmp/t18/manifest.json"
sign "$tmp/t18"; rejects "manifest without locksmith-mcp for a triple" "$tmp/t18"
rejects "missing directory" "$tmp/nope"

# no cosign: fails unless --skip-cosign (and that prints SKIP)
if ! command -v cosign >/dev/null 2>&1; then
  if "$here/verify-release.sh" "$tmp/good" --pubkey "$tmp/pubkey.txt" >/dev/null 2>&1; then fail "missing cosign accepted"; fi
fi
out="$("$here/verify-release.sh" "$tmp/good" --pubkey "$tmp/pubkey.txt" --skip-cosign)" || fail "--skip-cosign failed: $out"
grep -q '^SKIP' <<< "$out" || fail "no SKIP line"

echo "verify-release.test: ok"
