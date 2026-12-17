#!/usr/bin/env bash
# Execute the shared M30 event decoder against browser key maps.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
BROWSER=${1:-$ROOT/analysis/community/fw/browser.ap}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
EXPECTED_SHA256=10b0e5d8ed725a76ebce0bfa6e843427115d55b59216fd461a22703e3fed34b3

[ -f "$BROWSER" ] || { echo "missing browser.ap: $BROWSER" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
ACTUAL_SHA256=$(shasum -a 256 "$BROWSER" | awk '{print $1}')
[ "$ACTUAL_SHA256" = "$EXPECTED_SHA256" ] || {
  echo "unexpected browser.ap SHA-256: $ACTUAL_SHA256" >&2
  exit 1
}

if [ -z "${JAVA_HOME:-}" ] && [ -x /opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home/bin/java ]; then
  export JAVA_HOME=/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home
fi

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-browser-key-map.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

HOME="$WORK/home" GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" m30-browser-key-map \
    -import "$BROWSER" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript LoadAP.java "$BROWSER" \
    -postScript RunBrowserKeyMapProbe.java "$BROWSER" \
    >"$WORK/ghidra.log" 2>&1 || { cat "$WORK/ghidra.log"; exit 1; }

grep -Fq 'BROWSER KEY MAP P-CODE PASS' "$WORK/ghidra.log" || {
  cat "$WORK/ghidra.log"
  exit 1
}
grep -E 'BROWSER KEY MAP (CASE|P-CODE PASS)' "$WORK/ghidra.log"
