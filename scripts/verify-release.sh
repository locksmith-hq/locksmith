#!/usr/bin/env bash
# Usage: verify-release.sh DIR [--pubkey FILE] [--identity-regexp RE] [--no-images] [--skip-cosign]
#
# Verifies a release directory as .github/workflows/release.yml builds it (the `sign` job's dist/):
#   1. manifest.json.minisig verifies manifest.json with the minisign public key
#      (default crates/ls-update/update-pubkey.txt, the key smith self-update and install.sh trust);
#   2. every asset listed in manifest.json exists and matches its SHA-256, and all four smith triples are listed, each
#      with the locksmithd-<triple> and locksmith-mcp-<triple> binaries smith runs beside it (under `files`);
#      compose.yaml, env.example, images.txt, smith.rb, sbom.cdx.json and the Helm chart (locksmith-VERSION.tgz) are
#      listed under `files` and match too, as does every other file listed there (locksmithd, locksmith-mcp and locksmith-audit);
#   3. manifest.json.bundle is a cosign keyless signature by the release workflow (identity regexp, GitHub OIDC issuer);
#   4. sbom.cdx.json is CycloneDX JSON;
#   5. smith.rb (Homebrew formula) names every asset's SHA-256;
#   6. compose.yaml has no __LOCKSMITH_VERSION__ left and pins both images to the manifest version; env.example exists;
#   7. images.txt lists a digest for both images and the chart (skipped with --no-images: dry runs push nothing);
#   8. the chart is version VERSION and its appVersion is VERSION.
# Prints one OK/FAIL line per check and exits non-zero when any check fails.
# --skip-cosign is for local dry runs only and prints a SKIP line.
set -euo pipefail

USAGE="usage: verify-release.sh DIR [--pubkey FILE] [--identity-regexp RE] [--no-images] [--skip-cosign]"
[ $# -ge 1 ] || { echo "$USAGE" >&2; exit 2; }
DIR="$1"
shift
here="$(cd "$(dirname "$0")" && pwd)"
PUBKEY="$here/../crates/ls-update/update-pubkey.txt"
IDENTITY='^https://github.com/locksmith-hq/locksmith/\.github/workflows/release\.yml@refs/tags/v.+$'
ISSUER="https://token.actions.githubusercontent.com"
REGISTRY="ghcr.io/locksmith-hq"
IMAGES=(locksmith locksmith-keycloak)
TRIPLES=(aarch64-apple-darwin x86_64-apple-darwin aarch64-unknown-linux-gnu x86_64-unknown-linux-gnu)
SKIP_COSIGN=0
CHECK_IMAGES=1
while [ $# -gt 0 ]; do
  case "$1" in
    --pubkey) [ $# -ge 2 ] || { echo "$USAGE" >&2; exit 2; }; PUBKEY="$2"; shift 2 ;;
    --identity-regexp) [ $# -ge 2 ] || { echo "$USAGE" >&2; exit 2; }; IDENTITY="$2"; shift 2 ;;
    --no-images) CHECK_IMAGES=0; shift ;;
    --skip-cosign) SKIP_COSIGN=1; shift ;;
    *) echo "verify-release: unknown option: $1" >&2; echo "$USAGE" >&2; exit 2 ;;
  esac
done

if command -v sha256sum >/dev/null 2>&1; then
  sha256() { sha256sum "$1" | awk '{print $1}'; }
else
  sha256() { shasum -a 256 "$1" | awk '{print $1}'; }
fi

failed=0
ok() { echo "OK   $*"; }
bad() { echo "FAIL $*"; failed=1; }
die() { echo "FAIL $*"; exit 1; }

[ -d "$DIR" ] || die "release directory not found: $DIR"
MANIFEST="$DIR/manifest.json"
[ -f "$MANIFEST" ] || die "manifest.json missing in $DIR"
command -v jq >/dev/null 2>&1 || die "jq is required"
command -v minisign >/dev/null 2>&1 || die "minisign is required (apt-get install minisign)"
[ -f "$PUBKEY" ] || die "minisign public key not found: $PUBKEY"
jq -e 'type == "object" and (.targets | type == "object")' "$MANIFEST" >/dev/null 2>&1 \
  || die "manifest.json is not JSON with a targets object"
VERSION="$(jq -r '.version // empty' "$MANIFEST")"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-+][A-Za-z0-9.+-]+)?$ ]] || die "manifest.json version is missing or not semver: '$VERSION'"
echo "verify-release: $DIR, version $VERSION"

# 1. minisign signature over the manifest. Accepts a bare base64 key line or a full minisign .pub file.
key="$(grep -v '^untrusted comment:' "$PUBKEY" | tr -d '[:space:]')"
if [ ! -f "$MANIFEST.minisig" ]; then
  bad "manifest.json.minisig missing"
elif minisign -V -P "$key" -m "$MANIFEST" -x "$MANIFEST.minisig" >/dev/null 2>&1; then
  ok "manifest.json minisign signature ($PUBKEY)"
else
  bad "manifest.json minisign signature does not verify with $PUBKEY"
fi

# 2. every asset against the manifest (also reject listed names that are unsafe), and every triple listed.
checked=0
while IFS=$'\t' read -r name want; do
  [ -n "$name" ] || continue
  if ! [[ "$name" =~ ^[A-Za-z0-9._+-]+$ ]]; then bad "$name: unsafe asset name in manifest"; continue; fi
  if [ ! -f "$DIR/$name" ]; then bad "$name: listed in manifest.json but missing"; continue; fi
  checked=$((checked + 1))
  got="$(sha256 "$DIR/$name")"
  if [ "$got" = "$want" ]; then ok "$name sha256"; else bad "$name sha256 mismatch (manifest $want, file $got)"; fi
done < <(jq -r '.targets | to_entries[] | [.value.name, .value.sha256] | @tsv' "$MANIFEST")
[ "$checked" -gt 0 ] || bad "manifest.json lists no verifiable assets"
for t in "${TRIPLES[@]}"; do
  jq -e --arg t "$t" '.targets[$t].name // empty' "$MANIFEST" >/dev/null || bad "manifest.json lacks target $t"
  for b in locksmithd locksmith-mcp; do
    jq -e --arg n "$b-$t" '.files[$n].sha256 // empty' "$MANIFEST" >/dev/null || bad "manifest.json lacks $b-$t"
  done
done
# 2b. the other release files a customer runs or reads are in the signed manifest too, and match it.
for name in compose.yaml env.example images.txt smith.rb sbom.cdx.json "locksmith-$VERSION.tgz"; do
  # images.txt exists only in a real (not dry-run) release.
  [ "$name" = images.txt ] && [ "$CHECK_IMAGES" -eq 0 ] && continue
  want="$(jq -r --arg n "$name" '.files[$n].sha256 // empty' "$MANIFEST")"
  if [ -z "$want" ]; then
    bad "manifest.json lacks the SHA-256 of $name"
  elif [ ! -f "$DIR/$name" ]; then
    bad "$name: listed in manifest.json files but missing"
  elif [ "$(sha256 "$DIR/$name")" = "$want" ]; then
    ok "$name sha256"
  else
    bad "$name sha256 mismatch"
  fi
done
# 2c. every other file the manifest lists (locksmithd, locksmith-mcp and locksmith-audit binaries) is there and matches.
while IFS=$'\t' read -r name want; do
  [ -n "$name" ] || continue
  case "$name" in compose.yaml|env.example|images.txt|smith.rb|sbom.cdx.json|"locksmith-$VERSION.tgz") continue ;; esac
  if ! [[ "$name" =~ ^[A-Za-z0-9._+-]+$ ]]; then bad "$name: unsafe file name in manifest"; continue; fi
  if [ ! -f "$DIR/$name" ]; then bad "$name: listed in manifest.json files but missing"; continue; fi
  if [ "$(sha256 "$DIR/$name")" = "$want" ]; then ok "$name sha256"; else bad "$name sha256 mismatch"; fi
done < <(jq -r '.files // {} | to_entries[] | [.key, .value.sha256] | @tsv' "$MANIFEST")

# 3. cosign keyless bundle over the manifest, expected workflow identity.
if [ "$SKIP_COSIGN" -eq 1 ]; then
  echo "SKIP manifest.json cosign (--skip-cosign, not for releases)"
elif ! command -v cosign >/dev/null 2>&1; then
  bad "manifest.json cosign: cosign not installed (--skip-cosign only for local dry runs)"
elif [ ! -f "$MANIFEST.bundle" ]; then
  bad "manifest.json.bundle missing"
elif cosign verify-blob --bundle "$MANIFEST.bundle" \
    --certificate-identity-regexp "$IDENTITY" \
    --certificate-oidc-issuer "$ISSUER" "$MANIFEST" >/dev/null 2>&1; then
  ok "manifest.json cosign identity"
else
  bad "manifest.json cosign bundle does not verify for identity $IDENTITY"
fi

# 4. SBOM present and parseable.
if jq -e '.bomFormat == "CycloneDX"' "$DIR/sbom.cdx.json" >/dev/null 2>&1; then
  ok "sbom.cdx.json parses"
else
  bad "sbom.cdx.json missing or not CycloneDX JSON"
fi

# 5. Homebrew formula names every asset's digest.
if [ ! -f "$DIR/smith.rb" ]; then
  bad "smith.rb missing"
else
  missing=0
  while read -r want; do
    grep -qF "sha256 \"$want\"" "$DIR/smith.rb" || { bad "smith.rb lacks sha256 $want"; missing=1; }
  done < <(jq -r '.targets[].sha256' "$MANIFEST")
  grep -qF "version \"$VERSION\"" "$DIR/smith.rb" || { bad "smith.rb is not version $VERSION"; missing=1; }
  [ "$missing" -eq 1 ] || ok "smith.rb matches manifest.json"
fi

# 6. Self-hosted bundle: compose.yaml pinned to this release, env.example beside it.
COMPOSE="$DIR/compose.yaml"
if [ ! -f "$COMPOSE" ]; then
  bad "compose.yaml missing"
else
  if grep -q '__LOCKSMITH_VERSION__' "$COMPOSE"; then
    bad "compose.yaml still has __LOCKSMITH_VERSION__ placeholders"
  else
    ok "compose.yaml has no version placeholder"
  fi
  for img in "${IMAGES[@]}"; do
    pin="image: $REGISTRY/$img:\${LOCKSMITH_VERSION:-$VERSION}"
    if grep -qF "$pin" "$COMPOSE"; then
      ok "compose.yaml pins $img to $VERSION"
    else
      bad "compose.yaml does not pin $REGISTRY/$img to $VERSION (want '$pin')"
    fi
  done
  # Any other reference to our images must carry the same version (no stray :latest or old tag).
  stray="$(grep -oE "$REGISTRY/[a-z0-9-]+:[^[:space:]\"']+" "$COMPOSE" | grep -vF ":\${LOCKSMITH_VERSION:-$VERSION}" || true)"
  [ -z "$stray" ] || bad "compose.yaml has image references not pinned to $VERSION: $(tr '\n' ' ' <<<"$stray")"
fi
if [ -s "$DIR/env.example" ] && grep -q '^POSTGRES_PASSWORD=' "$DIR/env.example"; then
  ok "env.example present"
else
  bad "env.example missing, empty or without POSTGRES_PASSWORD="
fi

# 7. Image digests (real releases push both images; the sign job records name@sha256 per image).
if [ "$CHECK_IMAGES" -eq 0 ]; then
  echo "SKIP images.txt (--no-images)"
elif [ ! -s "$DIR/images.txt" ]; then
  bad "images.txt missing or empty"
else
  for img in "${IMAGES[@]}" charts/locksmith; do
    if grep -qE "^$REGISTRY/$img@sha256:[0-9a-f]{64}\$" "$DIR/images.txt"; then
      ok "images.txt has $img digest"
    else
      bad "images.txt has no $REGISTRY/$img@sha256:<digest> line"
    fi
  done
fi

# 8. The Helm chart names this release as its version and as the image tag it runs.
CHART="$DIR/locksmith-$VERSION.tgz"
if [ -f "$CHART" ]; then
  meta="$(tar -xzOf "$CHART" locksmith/Chart.yaml 2>/dev/null || true)"
  if grep -qxF "version: $VERSION" <<<"$meta" && grep -qE "^appVersion: \"?$VERSION\"?\$" <<<"$meta"; then
    ok "chart is version $VERSION with appVersion $VERSION"
  else
    bad "chart Chart.yaml does not name version and appVersion $VERSION"
  fi
fi

if [ "$failed" -ne 0 ]; then
  echo "verify-release: FAILED" >&2
  exit 1
fi
echo "verify-release: all checks passed"
