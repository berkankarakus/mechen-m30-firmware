#!/usr/bin/env bash
# Execute the real music.ap time formatter with only its UI dispatch stubbed.
set -euo pipefail

ROOT=${M30_REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
SCRIPT_DIR=${M30_GHIDRA_SCRIPT_DIR:-$ROOT/tools/ghidra}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-ghidra-counter-format.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
mkdir -p "$WORK/scripts" "$WORK/project" "$WORK/home"
cp "$SCRIPT_DIR/LoadAP.java" "$SCRIPT_DIR/RunMusicCounterFormatProbe.java" "$WORK/scripts/"

AP="$ROOT/analysis/community/fw/music.ap"
EXPECTED_SHA=662e379602707a9c4b0dcd6b94b591dd77c2b5f7a557fcb03b8c2a5c9b1baac3
ACTUAL_SHA=$(shasum -a 256 "$AP" | awk '{print $1}')
[ "$ACTUAL_SHA" = "$EXPECTED_SHA" ] || {
  echo "community music.ap SHA-256 mismatch: $ACTUAL_SHA" >&2
  exit 1
}

if ! GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" "$GHIDRA" \
  "$WORK/project" music-counter-format \
  -import "$AP" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis \
  -scriptPath "$WORK/scripts" -postScript LoadAP.java "$AP" \
  -postScript RunMusicCounterFormatProbe.java >"$WORK/probe.log" 2>&1; then
  cat "$WORK/probe.log" >&2
  exit 1
fi

grep -F 'MUSIC COUNTER FORMAT PASS ' "$WORK/probe.log" || {
  cat "$WORK/probe.log" >&2
  exit 1
}
