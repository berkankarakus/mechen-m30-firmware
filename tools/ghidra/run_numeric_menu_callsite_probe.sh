#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}

[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
if [ -z "${JAVA_HOME:-}" ] && [ -x /opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home/bin/java ]; then
  export JAVA_HOME=/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home
fi

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-numeric-menu-calls.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

run_probe() {
  local ap_path=$1
  shift
  local output_name=$1
  shift

  GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
    "$GHIDRA" "$WORK/project" m30-numeric-calls \
      -import "$ap_path" \
      -loader BinaryLoader \
      -processor 'MIPS:LE:32:default' \
      -noanalysis \
      -scriptPath "$ROOT/tools/ghidra" \
      -postScript LoadAP.java "$ap_path" \
      -postScript RunNumericMenuCallsiteProbe.java "$ap_path" "$@" \
      >"$WORK/$output_name.log" 2>&1 || { cat "$WORK/$output_name.log"; exit 1; }

  if grep -Eq 'ERROR REPORT SCRIPT ERROR|ERROR Emulation failure' "$WORK/$output_name.log"; then
    cat "$WORK/$output_name.log"
    exit 1
  fi

  local expected_count=$(($# / 2))
  local actual_count=$(grep -c -F 'NUMERIC EDITOR CALLSITE PASS' "$WORK/$output_name.log" || true)
  if [ "$actual_count" -ne "$expected_count" ]; then
    cat "$WORK/$output_name.log"
    echo "expected $expected_count probe results, got $actual_count" >&2
    exit 1
  fi

  grep -F 'NUMERIC EDITOR CALLSITE PASS' "$WORK/$output_name.log"
}

run_probe "$ROOT/analysis/community/fw/music.ap" music 0x40414c00 1
run_probe "$ROOT/analysis/community/fw/setting.ap" setting \
  0x40214c00 1
