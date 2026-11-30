#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
AP="$ROOT/analysis/community/fw/music.ap"
WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-music-eq-presets.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
mkdir -p "$WORK/home" "$WORK/project"

GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" music-eq-presets \
    -import "$AP" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript LoadAP.java "$AP" \
    -postScript RunMusicEqPresetWriterProbe.java "$AP" \
    >"$WORK/probe.log" 2>&1 || { cat "$WORK/probe.log"; exit 1; }

if grep -Eq 'ERROR REPORT SCRIPT ERROR|ERROR Emulation failure' "$WORK/probe.log"; then
  cat "$WORK/probe.log"
  exit 1
fi

actual_count=$(grep -c -F 'MUSIC EQ PRESET PASS' "$WORK/probe.log" || true)
if [ "$actual_count" -ne 7 ]; then
  cat "$WORK/probe.log"
  echo "expected 7 preset results, got $actual_count" >&2
  exit 1
fi

grep -F 'MUSIC EQ PRESET PASS' "$WORK/probe.log"
grep -F 'MUSIC EQ PRESET WRITER P-CODE PASS' "$WORK/probe.log"
