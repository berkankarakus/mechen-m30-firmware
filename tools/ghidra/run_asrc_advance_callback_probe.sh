#!/usr/bin/env bash
set -euo pipefail

ROOT=${M30_REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
SCRIPT_DIR=${M30_GHIDRA_SCRIPT_DIR:-$ROOT/tools/ghidra}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-ghidra-asrc-advance.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

AP="$ROOT/analysis/community/fw/music.ap"
EXPECTED_SHA=662e379602707a9c4b0dcd6b94b591dd77c2b5f7a557fcb03b8c2a5c9b1baac3

[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
actual_sha=$(shasum -a 256 "$AP" | awk '{print $1}')
[ "$actual_sha" = "$EXPECTED_SHA" ] || { echo "community music.ap SHA-256 mismatch: $actual_sha" >&2; exit 1; }

mkdir -p "$WORK/project" "$WORK/home" "$WORK/scripts"
cp "$SCRIPT_DIR/LoadAP.java" "$SCRIPT_DIR/RunAsrcMode4DynamicProbe.java" "$WORK/scripts/"
log="$WORK/probe.log"
if ! GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" "$GHIDRA" "$WORK/project" m30asrc-advance \
  -import "$AP" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis \
  -scriptPath "$WORK/scripts" -postScript LoadAP.java "$AP" \
  -postScript RunAsrcMode4DynamicProbe.java execute-advance >"$log" 2>&1; then
  cat "$log" >&2
  exit 1
fi

grep -Fq 'ASRC ADVANCE CALLBACK ENTER label=mode4-community-execute-callback' "$log" || { cat "$log" >&2; exit 1; }
grep -Fq 'ASRC ADVANCE CALLBACK RESULT state-flags=4000 callback-flags=cec messages=[args=9fc17e20,00000000,00000304,00000001 payload0=44]' "$log" || { cat "$log" >&2; exit 1; }
grep -Fq 'ASRC MODE4 EXECUTE-ADVANCE PASS; AP literals untouched; resident/UI message boundary stubbed' "$log" || { cat "$log" >&2; exit 1; }
rg 'ASRC ADVANCE CALLBACK|ASRC MODE CASE|ASRC MODE4 EXECUTE-ADVANCE PASS' "$log"
