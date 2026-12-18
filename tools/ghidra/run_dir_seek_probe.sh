#!/usr/bin/env bash
# Runs stock browser.ap FUN_780db49c on real MIPS16 p-code with the resident file-system stub recorded.
# Nothing here touches a device, an image or the SD card.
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

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-dir-seek.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project" "$WORK/scripts"
cp "$ROOT/tools/ghidra/LoadAP.java" "$ROOT/tools/ghidra/RunDirSeekProbe.java" "$WORK/scripts/"

GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" dirseek \
    -import "$AP" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis \
    -scriptPath "$WORK/scripts" -postScript LoadAP.java "$AP" \
    -postScript RunDirSeekProbe.java >"$WORK/run.log" 2>&1 || { cat "$WORK/run.log" >&2; exit 1; }

expect() {
  grep -Eq "$1" "$WORK/run.log" || { echo "missing: $1" >&2; cat "$WORK/run.log" >&2; exit 1; }
}
expect 'DIR-SEEK handle=1 n=1 failAt=0 ret=1 calls=1 \[\(h=0,a=82,c=0,h2=1,fn=1\)\]'
expect 'DIR-SEEK handle=1 n=2 failAt=0 ret=1 calls=2 \[\(h=0,a=82,c=0,h2=1,fn=1\), \(h=0,a=80,c=0,h2=1,fn=1\)\]'
expect 'DIR-SEEK handle=1 n=10 failAt=0 ret=1 calls=10 '
expect 'DIR-SEEK handle=5 n=3 failAt=0 ret=1 calls=3 \[\(h=0,a=82,c=0,h2=5,fn=1\)'
expect 'DIR-SEEK handle=1 n=0 failAt=0 ret=0 calls=0 \[\]'
expect 'DIR-SEEK handle=1 n=10 failAt=4 ret=0 calls=4 '
echo "DIR SEEK PROBE PASS"
