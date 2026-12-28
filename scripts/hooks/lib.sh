# Shared helpers for the local checks (git hooks and Claude Code hooks). Source it; do not run it.
# Every check here is also run by CI; these only bring the same errors forward, before a commit or a PR.

repo_root() { git rev-parse --show-toplevel; }

# need_node: TypeScript checks need the workspace's node_modules. Fail with the fix rather than skip the check.
need_node() {
  if [ ! -x node_modules/.bin/oxlint ] || [ ! -x node_modules/.bin/turbo ]; then
    echo "checks: node_modules is missing or stale; run 'npm ci' at the repo root, then try again" >&2
    return 1
  fi
}

# ts_files / rs_files: filter a newline-separated file list (stdin) to files these tools check.
ts_files() { grep -E '\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$' | grep -vE '(^|/)(node_modules|dist|target)/|schema\.d\.ts$' || true; }
rs_files() { grep -E '\.rs$' | grep -vE '(^|/)target/' || true; }

# turbo_filters FILE...: one --filter=...<package> per npm workspace that owns a file. The leading "..." adds every
# package that depends on it, so a change in packages/sdk also typechecks apps/web and apps/desktop.
turbo_filters() {
  local f d name
  for f in "$@"; do
    d=$(dirname "$f")
    while [ "$d" != . ] && [ "$d" != / ] && [ ! -f "$d/package.json" ]; do d=$(dirname "$d"); done
    [ -f "$d/package.json" ] && [ "$d" != . ] || continue
    name=$(node -p "require('./$d/package.json').name" 2>/dev/null) || continue
    echo "--filter=...$name"
  done | sort -u
}

# rust_packages FILE...: cargo arguments for the crates that own the files (-p name, or --manifest-path for the
# desktop crate and Agent Audit, which are outside the workspace).
rust_packages() {
  local f d
  for f in "$@"; do
    d=$(dirname "$f")
    until [ -f "$d/Cargo.toml" ] || [ "$d" = . ]; do d=$(dirname "$d"); done
    case "$d" in
      apps/desktop/*) echo "--manifest-path $d/Cargo.toml" ;;
      agent-audit | agent-audit/*) echo "--manifest-path agent-audit/Cargo.toml" ;;
      .) echo "--workspace" ;;
      *) echo "-p $(sed -n 's/^name *= *"\(.*\)"/\1/p' "$d/Cargo.toml" | head -1)" ;;
    esac
  done | sort -u
}
