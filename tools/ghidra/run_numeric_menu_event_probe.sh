#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
MAINMENU=${1:-$ROOT/analysis/community/fw/mainmenu.ap}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
EXPECTED_SHA256=1ef9b7a466a0f3a6bec8ce8654422c372fd68105ff94739077bfe34b435a1105

[ -f "$MAINMENU" ] || { echo "missing mainmenu.ap: $MAINMENU" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
ACTUAL_SHA256=$(shasum -a 256 "$MAINMENU" | awk '{print $1}')
[ "$ACTUAL_SHA256" = "$EXPECTED_SHA256" ] || {
  echo "unexpected mainmenu.ap SHA-256: $ACTUAL_SHA256" >&2
  exit 1
}

if [ -z "${JAVA_HOME:-}" ] && [ -x /opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home/bin/java ]; then
  export JAVA_HOME=/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home
fi

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-numeric-menu-event.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" m30-numeric-menu-event \
    -import "$MAINMENU" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript LoadAP.java "$MAINMENU" \
    -postScript RunNumericMenuEventProbe.java "$MAINMENU" \
    >"$WORK/ghidra.log" 2>&1 || { cat "$WORK/ghidra.log"; exit 1; }

grep -F 'NUMERIC MENU EVENT P-CODE PASS' "$WORK/ghidra.log"
