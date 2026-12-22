#!/usr/bin/env bash
# A pull request's routine, in one call each. Works in any repository checked out here: run it from that folder.
# Usage: scripts/pr.sh status [number]            state, failed checks with their first error lines and, in a cloud
#                                                 session, open review threads
#        scripts/pr.sh open "<title>" <body.md>   push the branch, open the pull request (or update its title and body),
#                                                 assign it and turn on auto-merge; --hold leaves auto-merge off
#        scripts/pr.sh reply <comment id> <text>  answer a review comment and, in a cloud session, resolve its thread
#        scripts/pr.sh log <check name>           the end of a failed check's log, without its timestamps
# number: default the open pull request of the current branch. Checks and reviews only: it never merges by itself,
# approves or force-pushes. Needs gh.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
cd "$(git rev-parse --show-toplevel)"
repo=$(git remote get-url origin | sed -E 's#\.git$##; s#^.*[:/]([^/]+/[^/]+)$#\1#')
api="repos/$repo"
branch=$(git branch --show-current)
owner=${repo%%/*}
cloud=${CLAUDE_CODE_REMOTE:-false} # a Claude Code cloud container: GraphQL is refused there, and REST stands in for it
# What the lines of a job log that say what went wrong look like.
errors='##\[error\]|^error(\[|:)|✘|×|panicked at|^ +(FAIL|TIMEOUT) |^FAIL |npm error|: error |FAILED'

current() { gh api "$api/pulls?state=${1:-open}&head=$owner:$branch&per_page=1" --jq '.[0].number // empty'; }
job_log() { gh api "$api/actions/jobs/$1/logs" 2>/dev/null | sed -E $'s/^\xef\xbb\xbf//; s/^[0-9TZ:.-]+ //; s/\x1b\\[[0-9;]*m//g'; }

number() {
  local n=${1:-}
  [ -n "$n" ] || n=$(current)
  [ -n "$n" ] || n=$(current all)
  [ -n "$n" ] || { echo "pr: no pull request for $branch" >&2; exit 1; }
  echo "$n"
}

status() {
  local n pr sha runs lines name result id app path line
  n=$(number "${1:-}")
  pr=$(gh api "$api/pulls/$n")
  sha=$(jq -r .head.sha <<<"$pr")
  jq -r '"#\(.number) \(.title)\n\(if .merged then "MERGED as \(.merge_commit_sha[0:7])" else .state end) \(.head.sha[0:7]) merge: \(.mergeable_state) auto-merge: \(if .auto_merge then "on" else "off" end)"' <<<"$pr"
  # A check that ran twice on this commit counts once, by its newest run.
  runs=$(gh api "$api/commits/$sha/check-runs?per_page=100" --jq '.check_runs|group_by([.app.slug,.name])[]|max_by(.id)|[.name,.status,(.conclusion // "-"),(.id|tostring),(.app.slug // "-")]|@tsv')
  awk -F'\t' '$2 != "completed" { w = w " " $1 } $3 == "success" { ok++ } $3 == "skipped" || $3 == "neutral" { sk++ }
    END { printf "checks: %d passed, %d skipped%s\n", ok, sk, w ? ", running:" w : "" }' <<<"$runs"
  while IFS=$'\t' read -r name _ result id app; do
    case "$result" in failure | timed_out | cancelled | action_required) ;; *) continue ;; esac
    echo "FAILED $name ($result)"
    lines=""
    if [ "$app" = github-actions ]; then lines=$(job_log "$id" | grep -E "$errors" | cut -c1-220 | awk '!seen[$0]++' | head -8 || true); fi
    # A job GitHub never started (billing, usage limit) has no log and says so in an annotation.
    [ -n "$lines" ] || lines=$(gh api "$api/check-runs/$id/annotations" --jq '.[]|select(.annotation_level == "failure")|.message|split("\n")[0]' 2>/dev/null | head -3)
    [ -z "$lines" ] || awk '{ print "  " $0 }' <<<"$lines"
  done <<<"$runs"
  [ "$cloud" = true ] || return 0
  gh api "$api/pulls/$n/ccr/review_threads" --jq '.[]|select(.resolved|not)|[(.comment_ids[0]|tostring),.path,((.line // "-")|tostring)]|@tsv' |
    while IFS=$'\t' read -r id path line; do
      echo "OPEN THREAD $path:$line (comment $id)"
      gh api "$api/pulls/comments/$id" --jq '"  " + .user.login + ": " + (.body | gsub("\\s+"; " ") | .[0:500])'
    done
}

open() {
  local hold=0 args=() a title body n login
  for a in "$@"; do if [ "$a" = --hold ]; then hold=1; else args+=("$a"); fi; done
  title=${args[0]:?open needs a title} body=${args[1]:?open needs a file with the body}
  [ -s "$body" ] || { echo "pr: $body is empty or missing" >&2; exit 1; }
  case "$branch" in "" | main) echo "pr: make a branch first" >&2; exit 1 ;; esac
  python3 -I "$here/conventional.py" check-title "$title"
  [ -z "$(git status --porcelain --untracked-files=no)" ] || echo "pr: uncommitted changes are not in the pull request" >&2
  # The pre-push hook prints a lot; show it only when the push fails.
  a=$(mktemp)
  git push -u origin "$branch" >"$a" 2>&1 || { tail -n 40 "$a" >&2; rm -f "$a"; exit 1; }
  rm -f "$a"
  [ "$(git ls-remote origin "refs/heads/$branch" | cut -f1)" = "$(git rev-parse HEAD)" ] || { echo "pr: the push did not land" >&2; exit 1; }
  n=$(current)
  if [ -n "$n" ]; then
    gh api -X PATCH "$api/pulls/$n" -f title="$title" -F body=@"$body" --jq '"updated " + .html_url'
  else
    n=$(gh api "$api/pulls" -f title="$title" -f head="$branch" -f base=main -F body=@"$body" --jq .number)
    echo "opened https://github.com/$repo/pull/$n"
  fi
  # Whoever asked for the work, when the body names them (the attribution line of a Claude project).
  login=$(sed -nE 's/.*"github_login": *"([A-Za-z0-9-]+)".*/\1/p' "$body" | head -1)
  if [ -n "$login" ]; then
    gh api "$api/issues/$n/assignees" -f "assignees[]=$login" >/dev/null 2>&1 || true
    gh api "$api/pulls/$n/requested_reviewers" -f "reviewers[]=$login" >/dev/null 2>&1 || true
  fi
  if [ "$hold" = 1 ]; then
    echo "auto-merge: off, as asked"
  elif [ -f scripts/merge-if-green.sh ]; then
    echo "auto-merge: this repository has none; run scripts/merge-if-green.sh $n when the checks are done"
  elif { if [ "$cloud" = true ]; then gh api -X PUT "$api/pulls/$n/ccr/auto_merge" -f merge_method=squash; else gh pr merge "$n" --auto --squash; fi; } >/dev/null 2>&1; then
    echo "auto-merge: on"
  else
    echo "auto-merge: could not turn it on" >&2
  fi
}

reply() {
  local id=${1:?reply needs the comment id} text=${2:?reply needs the text} n
  # Claude posts through the user's account, so its answers say who wrote them.
  if [ "$cloud" = true ] || [ -n "${CLAUDECODE:-}" ]; then text+=$'\n\n---\n_Generated by [Claude Code](https://claude.ai/code)_'; fi
  n=$(gh api "$api/pulls/comments/$id" --jq '.pull_request_url | split("/") | last')
  gh api "$api/pulls/$n/comments/$id/replies" -f body="$text" --jq .html_url
  if [ "$cloud" = true ]; then gh api -X POST "$api/pulls/$n/ccr/comments/$id/resolve" >/dev/null && echo resolved; fi
}

log() {
  local n id
  n=$(number)
  id=$(gh api "$api/commits/$(gh api "$api/pulls/$n" --jq .head.sha)/check-runs?per_page=100" --jq '.check_runs[]|[.id,.name]|@tsv' |
    awk -F'\t' -v name="${1:?log needs a check name}" '$2 == name { print $1; exit }')
  [ -n "$id" ] || { echo "pr: no check named $1 on #$n" >&2; exit 1; }
  gh api "$api/actions/jobs/$id/logs" >/dev/null 2>&1 || {
    echo "pr: no log for $1: it is still running, never started or is not an Actions job; see pr.sh status" >&2
    exit 1
  }
  job_log "$id" | tail -n 80 | cut -c1-300
}

case "${1:-status}" in
  status | open | reply | log) cmd=${1:-status}; shift || true; "$cmd" "$@" ;;
  [0-9]*) status "$1" ;;
  *) sed -n '2,10s/^# \{0,1\}//p' "$0"; exit 2 ;;
esac
