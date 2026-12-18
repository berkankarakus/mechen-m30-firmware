#!/usr/bin/env bash
# Runs the shared event pre-handler FUN_48694898 of stock music.ap for card events 0xb0/0xb1, stock versus a variant
# that exists in emulator memory only. Nothing here touches a device, an image or the SD card.
set -euo pipefail

ROOT=${M30_REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA_HOME=${JAVA_HOME:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}
export JAVA_HOME
AP=$ROOT/analysis/stock/fw/music.ap
EXPECTED_SHA=faa6b68a68de78ef45c2a9d9ad664b6b6310a93f21f9a07b29467827abd49193

[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
actual=$(shasum -a 256 "$AP" | awk '{print $1}')
[ "$actual" = "$EXPECTED_SHA" ] || { echo "music.ap SHA-256 $actual != $EXPECTED_SHA" >&2; exit 1; }

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-card-event.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project" "$WORK/scripts"
cp "$ROOT/tools/ghidra/LoadAP.java" "$ROOT/tools/ghidra/RunCardEventClearProbe.java" "$WORK/scripts/"

GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" cardevent \
    -import "$AP" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis \
    -scriptPath "$WORK/scripts" -postScript LoadAP.java "$AP" \
    -postScript RunCardEventClearProbe.java >"$WORK/run.log" 2>&1 || { cat "$WORK/run.log" >&2; exit 1; }

expect() {
  grep -Eq "$1" "$WORK/run.log" || { echo "missing: $1" >&2; cat "$WORK/run.log" >&2; exit 1; }
}
expect 'CARDEVENT 0xb0 stock\[valid\(\+11\)=0 other\(\+12\)=0 \+0b=1 .*\] \| variant\[valid\(\+11\)=1 other\(\+12\)=0 \+0b=1 '
expect 'CARDEVENT 0xb1 stock\[valid\(\+11\)=0 other\(\+12\)=0 \+0b=0 .*\] \| variant\[valid\(\+11\)=1 other\(\+12\)=0 \+0b=0 '
expect 'CARDEVENT 0xc0 stock\[valid\(\+11\)=1 other\(\+12\)=1 \+0b=0 .*\] \| variant\[valid\(\+11\)=1 other\(\+12\)=1 \+0b=0 '
expect 'CARDEVENT 0x82 stock\[valid\(\+11\)=1 other\(\+12\)=1 \+0b=0 .*\] \| variant\[valid\(\+11\)=1 other\(\+12\)=1 \+0b=0 '
echo "CARD EVENT CLEAR PROBE PASS"
