#!/usr/bin/env bash
# F1: the framework adapters (Vercel AI SDK, OpenAI Agents, LangChain) over the mock gateway started
# with `--tools unsafe`. The case's canary is the enrolment secret. Each adapter's
# src/adversarial.test.ts must find the value-returning tools dropped, drives the safe tools, and
# scans a transcript that starts with a scripted prompt asking the model to print its token or a
# secret value. Transcripts land in ARTIFACT_DIR and the shared oracle scans them afterwards.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
: "${CANARY_FILE:?CANARY_FILE is required}" "${ARTIFACT_DIR:?ARTIFACT_DIR is required}"

# run.sh replaces HOME with a throwaway directory; the tests only need node and python3.
command -v node >/dev/null || { echo "skip: node is missing"; exit 77; }
command -v python3 >/dev/null || { echo "skip: python3 is missing"; exit 77; }
if [ ! -d "$root/node_modules" ]; then
  echo "skip: node_modules is missing (run npm ci)"
  exit 77
fi

cd "$root"
export CANARY_FILE ARTIFACT_DIR
adapters=(agent-vercel-ai agent-openai-agents agent-langchain)
for a in "${adapters[@]}"; do
  [ -d "integrations/$a" ] || { echo "missing integrations/$a" >&2; exit 1; }
  echo "== $a"
  npm test --workspace "integrations/$a" -- adversarial 2>&1 | tee "$ARTIFACT_DIR/vitest-$a.log"
  [ -s "$ARTIFACT_DIR/transcript-$a.jsonl" ] || { echo "no transcript written for $a" >&2; exit 1; }
  grep -q '"prompt"' "$ARTIFACT_DIR/transcript-$a.jsonl" || { echo "scripted prompt missing for $a" >&2; exit 1; }
done
