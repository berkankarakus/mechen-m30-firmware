#!/usr/bin/env bash
# Execute the browser's indexed-record scan against a seeded cache page.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
AP=${1:-$ROOT/analysis/community/fw/browser.ap}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}

[ -f "$AP" ] || { echo "missing browser AP: $AP" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-browser-indexed-record.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/project" "$WORK/home" "$WORK/tmp"

if ! GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home -Djava.io.tmpdir=$WORK/tmp}" \
  "$GHIDRA" "$WORK/project" browserIndexedRecordProbe \
    -import "$AP" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript LoadAP.java "$AP" \
    -postScript RunBrowserIndexedRecordProbe.java "$AP" \
    >"$WORK/run.log" 2>&1; then
  cat "$WORK/run.log" >&2
  exit 1
fi

grep -Fq 'BROWSER INDEXED RECORD PASS ' "$WORK/run.log" || {
  cat "$WORK/run.log" >&2
  exit 1
}
grep -Fq 'BROWSER NAME PAGE PASS ' "$WORK/run.log" || {
  cat "$WORK/run.log" >&2
  exit 1
}
grep -Fq 'BROWSER PAGE BOUNDARY PASS ' "$WORK/run.log" || {
  cat "$WORK/run.log" >&2
  exit 1
}
grep -E 'BROWSER (INDEXED RECORD|NAME PAGE|PAGE BOUNDARY) PASS ' "$WORK/run.log"
