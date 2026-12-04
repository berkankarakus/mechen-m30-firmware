#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
AP="$ROOT/analysis/community/fw/music.ap"
WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-music-eof-queue.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
mkdir -p "$WORK/home" "$WORK/project" "$WORK/scripts"
cp "$ROOT/tools/ghidra/LoadAP.java" \
  "$ROOT/tools/ghidra/RunMusicEofQueueConditionProbe.java" "$WORK/scripts/"

EXPECTED_SHA=662e379602707a9c4b0dcd6b94b591dd77c2b5f7a557fcb03b8c2a5c9b1baac3
ACTUAL_SHA=$(shasum -a 256 "$AP" | awk '{print $1}')
[ "$ACTUAL_SHA" = "$EXPECTED_SHA" ] || {
  echo "community music.ap SHA-256 mismatch: $ACTUAL_SHA" >&2
  exit 1
}

GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" music-eof-queue-condition \
  -import "$AP" \
  -loader BinaryLoader \
  -processor 'MIPS:LE:32:default' \
  -noanalysis \
  -scriptPath "$WORK/scripts" \
  -postScript LoadAP.java "$AP" \
  -postScript RunMusicEofQueueConditionProbe.java "$AP" \
  >"$WORK/probe.log" 2>&1 || { cat "$WORK/probe.log"; exit 1; }

if grep -Eq 'ERROR REPORT SCRIPT ERROR|ERROR Emulation failure' "$WORK/probe.log"; then
  cat "$WORK/probe.log"
  exit 1
fi

grep 'MUSIC EOF LOOP CASE PASS ' "$WORK/probe.log"
grep -F 'MUSIC EOF QUEUE P-CODE PASS event=0x200 condition=status4-and-counter<11-and-progress-equal' \
  "$WORK/probe.log"
grep -F 'MUSIC EOF EVENT DISPATCH CHAIN PASS event=0x200 handler=0x400d4edc mode4=0x40494e94' \
  "$WORK/probe.log"
grep -F 'SYNTHETIC cycle-check=return1 event-poll=return1 event-dispatch=forced-return0x8616-to-exit-loop playback-handler=synthetic-on-control-case-real-on-chain-case ram=initialized' \
  "$WORK/probe.log"
