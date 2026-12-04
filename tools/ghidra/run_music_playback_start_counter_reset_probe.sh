#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
AP="$ROOT/analysis/community/fw/music.ap"
WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-music-playback-reset.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
mkdir -p "$WORK/home" "$WORK/project" "$WORK/scripts"
cp "$ROOT/tools/ghidra/LoadAP.java" \
  "$ROOT/tools/ghidra/RunMusicPlaybackStartCounterResetProbe.java" "$WORK/scripts/"

EXPECTED_SHA=662e379602707a9c4b0dcd6b94b591dd77c2b5f7a557fcb03b8c2a5c9b1baac3
ACTUAL_SHA=$(shasum -a 256 "$AP" | awk '{print $1}')
[ "$ACTUAL_SHA" = "$EXPECTED_SHA" ] || {
  echo "community music.ap SHA-256 mismatch: $ACTUAL_SHA" >&2
  exit 1
}

GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" music-playback-reset \
  -import "$AP" \
  -loader BinaryLoader \
  -processor 'MIPS:LE:32:default' \
  -noanalysis \
  -scriptPath "$WORK/scripts" \
  -postScript LoadAP.java "$AP" \
  -postScript RunMusicPlaybackStartCounterResetProbe.java "$AP" \
  >"$WORK/probe.log" 2>&1 || { cat "$WORK/probe.log"; exit 1; }

if grep -Eq 'ERROR REPORT SCRIPT ERROR|ERROR Emulation failure' "$WORK/probe.log"; then
  cat "$WORK/probe.log"
  exit 1
fi

grep -F 'MUSIC PLAYBACK START COUNTER PASS ' "$WORK/probe.log"
grep -F 'SYNTHETIC file-setup-result=forced state-update-helper=stubbed' \
  "$WORK/probe.log"
