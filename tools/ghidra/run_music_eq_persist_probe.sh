#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
AP="$ROOT/analysis/community/fw/music.ap"
WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-music-eq-persist.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
mkdir -p "$WORK/home" "$WORK/project"

GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" music-eq-persist \
    -import "$AP" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript LoadAP.java "$AP" \
    -postScript RunMusicEqPersistProbe.java "$AP" \
    >"$WORK/probe.log" 2>&1 || { cat "$WORK/probe.log"; exit 1; }

if grep -Eq 'ERROR REPORT SCRIPT ERROR|ERROR Emulation failure' "$WORK/probe.log"; then
  cat "$WORK/probe.log"
  exit 1
fi

if ! grep -Fq 'MUSIC EQ PERSIST P-CODE PASS record=0 base=0x9fc156f4 size=0x38 selector-offset=0x19' "$WORK/probe.log"; then
  cat "$WORK/probe.log"
  echo "music EQ persistent-state probe did not report PASS" >&2
  exit 1
fi

grep -F 'MUSIC EQ PERSIST P-CODE PASS' "$WORK/probe.log"
grep -F 'SYNTHETIC flash-service=' "$WORK/probe.log"
