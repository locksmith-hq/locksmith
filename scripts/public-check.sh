#!/usr/bin/env bash
# Public-readiness check (g1-go-public). Seconds-long hygiene, no network.
# Usage: public-check.sh [all|licenses|docs|links|denylist|accounts|canary]
# ROOT overrides the repo root (used by the test script).
set -uo pipefail
ROOT="${ROOT:-$(cd "$(dirname "$0")/.." && pwd)}"
cd "$ROOT" || exit 2
fail=0
bad() { echo "public-check FAIL: $*" >&2; fail=1; }

list_files() {
  if git -C "$ROOT" rev-parse --git-dir >/dev/null 2>&1 && [ -z "${NO_GIT:-}" ]; then
    git -C "$ROOT" ls-files -co --exclude-standard
  else
    find . -type f -not -path './node_modules/*' -not -path './target/*' -not -path './.git/*' | sed 's#^\./##'
  fi
}

check_licenses() {
  [ -s LICENSE ] || bad "LICENSE missing"
  [ -s LICENSE-APACHE ] || bad "LICENSE-APACHE missing"
  [ -s THIRD_PARTY.md ] || bad "THIRD_PARTY.md missing"
  local f
  while IFS= read -r f; do
    case "$f" in
      Cargo.toml|*/Cargo.toml|package.json|*/package.json) ;;
      *) continue ;;
    esac
    case "$f" in node_modules/*|*/node_modules/*|target/*|*/target/*) continue ;; esac
    if grep -q 'UNLICENSED' "$f"; then bad "$f declares UNLICENSED"; fi
    case "$f" in
      Cargo.toml) continue ;; # workspace root has [workspace.package].license
    esac
    if [ "${f##*/}" = Cargo.toml ]; then
      grep -qE '^\[package\]' "$f" || continue
      grep -qE '^license(\.workspace)? *=' "$f" || bad "$f has no license"
    else
      grep -q '"license"' "$f" || bad "$f has no license field"
    fi
  done < <(list_files)
}

check_docs() {
  local d
  for d in README.md CONTRIBUTING.md CODE_OF_CONDUCT.md SECURITY.md LICENSE LICENSE-APACHE THIRD_PARTY.md; do
    [ -s "$d" ] || bad "$d missing"
  done
  if grep -qE 'M0.M16' README.md 2>/dev/null; then bad "README.md still mentions M0-M16"; fi
}

check_links() {
  local f link target
  for f in README.md CONTRIBUTING.md CODE_OF_CONDUCT.md SECURITY.md THIRD_PARTY.md; do
    [ -f "$f" ] || continue
    while IFS= read -r link; do
      target="${link%%#*}"
      [ -z "$target" ] && continue
      case "$target" in http://*|https://*|mailto:*) continue ;; esac
      [ -e "$(dirname "$f")/$target" ] || bad "$f: broken link $link"
    done < <(grep -oE '\]\([^)]+\)' "$f" | sed -E 's/^\]\(//; s/\)$//')
  done
}

check_denylist() {
  # One extended regex per line; '#' starts a comment. Files may be exempted in the allow file.
  local deny=scripts/public-denylist.txt allow=scripts/public-denylist.allow
  [ -f "$deny" ] || { bad "$deny missing"; return; }
  # Optional git-ignored file of real private values (account IDs, hostnames), one literal per line.
  local local_deny=scripts/public-denylist.local
  local files pat hit
  files="$(mktemp)"
  [ -f "$allow" ] || allow=/dev/null
  list_files | grep -vE '^(node_modules|target)/|/(node_modules|target)/|^(scripts/public-denylist\.(txt|local)|scripts/public-check\.test\.sh|package-lock\.json|Cargo\.lock)$' \
    | { grep -vxFf "$allow" || true; } | while IFS= read -r f; do [ -f "$f" ] && printf '%s\0' "$f"; done > "$files"
  while IFS= read -r pat; do
    case "$pat" in ''|'#'*) continue ;; esac
    while IFS= read -r hit; do
      [ -n "$hit" ] && bad "denylisted pattern '$pat' in $hit"
    done < <(xargs -0 grep -IEl -e "$pat" -- < "$files" 2>/dev/null)
  done < <(cat "$deny"; [ -f "$local_deny" ] && sed -E 's/[][\\.^$*+?(){}|]/\\&/g' "$local_deny")
  rm -f "$files"
}

# AWS account IDs: a real one never belongs here (docs/public-private-boundary.md). The denylist cannot know every real
# ID, so this finds any 12-digit number written as an account (in an ARN, an ECR host, `account_id: ...`, `<id>:role/`)
# and fails unless it is one of the documented fake IDs in scripts/public-aws-fake-ids.txt. Only the file is printed.
check_accounts() {
  local fakes=scripts/public-aws-fake-ids.txt files f hit id
  [ -f "$fakes" ] || { bad "$fakes missing"; return; }
  files="$(mktemp)"
  list_files | grep -vE '^(node_modules|target)/|/(node_modules|target)/|(^|/)(package-lock\.json|Cargo\.lock)$|^scripts/(public-aws-fake-ids\.txt|public-check\.test\.sh)$' \
    | while IFS= read -r f; do [ -f "$f" ] && printf '%s\0' "$f"; done > "$files"
  local re='arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:[0-9]{12}:|[Aa][Cc][Cc][Oo][Uu][Nn][Tt][-_ ]?[Ii][Dd][^0-9A-Za-z]{1,4}[0-9]{12}([^0-9]|$)|[0-9]{12}\.dkr\.ecr|[0-9]{12}:(role|user|root)\b'
  while IFS= read -r hit; do
    f="${hit%%:*}"
    id="$(printf '%s' "${hit#*:}" | grep -oE '[0-9]{12}' | head -n1)"
    grep -qxF "$id" "$fakes" || bad "AWS account ID that is not a documented fake in $f (use 123456789012, or keep the real one in locksmith-cloud)"
  done < <(xargs -0 grep -IEo -H -e "$re" -- < "$files" 2>/dev/null | sort -u)
  rm -f "$files"
}

check_canary() {
  command -v gitleaks >/dev/null 2>&1 || { echo "public-check: gitleaks not installed, canary scan skipped" >&2; return; }
  # Scan a copy of the tracked/untracked-but-not-ignored files, so build output (target/, node_modules/) is skipped.
  local tmp f
  tmp="$(mktemp -d)"
  while IFS= read -r f; do
    [ -f "$f" ] || continue
    mkdir -p "$tmp/$(dirname "$f")"
    cp -p "$f" "$tmp/$f"
  done < <(list_files | grep -vE '^(node_modules|target)/|/(node_modules|target)/')
  [ -f .gitleaksignore ] && cp .gitleaksignore "$tmp/.gitleaksignore"
  local out
  if ! out="$(cd "$tmp" && gitleaks detect --no-git --source . --no-banner --redact -v 2>&1)"; then
    bad "gitleaks found a secret in the working tree"
    echo "$out" | grep -E '^(RuleID|File|Line):' >&2
  fi
  rm -rf "$tmp"
}

mode="${1:-all}"
case "$mode" in
  licenses) check_licenses ;;
  docs) check_docs ;;
  links) check_links ;;
  denylist) check_denylist ;;
  accounts) check_accounts ;;
  push) check_denylist; check_accounts ;;
  canary) check_canary ;;
  all) check_licenses; check_docs; check_links; check_denylist; check_accounts; check_canary ;;
  *) echo "usage: $0 [all|licenses|docs|links|denylist|accounts|push|canary]" >&2; exit 2 ;;
esac
[ "$fail" = 0 ] && echo "public-check: OK"
exit "$fail"
