#!/usr/bin/env bash
# Runs stock browser.ap key lookup FUN_485547ec with the stock folder-list key table and with a copy that adds
# menu key long press -> 0x2707 (copy exists in emulator memory only). No image, device or SD card is touched.
set -euo pipefail

ROOT=${M30_REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA_HOME=${JAVA_HOME:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}
export JAVA_HOME
AP=$ROOT/analysis/stock/fw/browser.ap
EXPECTED_SHA=b6e25204d0844b3731292016936b327d70c958e8f2ba46c59216c7633eb8f2f4

[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
actual=$(shasum -a 256 "$AP" | awk '{print $1}')
[ "$actual" = "$EXPECTED_SHA" ] || { echo "browser.ap SHA-256 $actual != $EXPECTED_SHA" >&2; exit 1; }

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-letter-keys.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project" "$WORK/scripts"
cp "$ROOT/tools/ghidra/LoadAP.java" "$ROOT/tools/ghidra/RunLetterJumpKeyTableProbe.java" "$WORK/scripts/"

GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" letterkeys \
    -import "$AP" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis \
    -scriptPath "$WORK/scripts" -postScript LoadAP.java "$AP" \
    -postScript RunLetterJumpKeyTableProbe.java >"$WORK/run.log" 2>&1 || { cat "$WORK/run.log" >&2; exit 1; }

expect() {
  grep -Eq "$1" "$WORK/run.log" || { echo "missing: $1" >&2; cat "$WORK/run.log" >&2; exit 1; }
}
expect 'KEYTABLE pool 0x40cd5168 holds 0x48554644'
expect 'KEYTABLE compared=5632 different=3 \[key=0x80 type=0x1000 stock=1/0x108 new=1/0x2707\] \[key=0x80 type=0x1800 stock=1/0x108 new=1/0x2707\] \[key=0x80 type=0x1004 stock=1/0x108 new=1/0x2707\]'
expect 'KEYTABLE menu long press new=0x2707, menu short release new=0x2705'
echo "LETTER JUMP KEY TABLE PROBE PASS"
