#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
AP=${1:-$ROOT/analysis/community/fw/manager.ap}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA_HOME_OVERRIDE=${JAVA_HOME_OVERRIDE:-${JAVA_HOME:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}}
WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-ghidra-manager-module40-op3.XXXXXX")

[ -f "$AP" ] || { echo "missing manager.ap: $AP" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }

mkdir -p "$WORK/project" "$WORK/home"
JAVA_HOME="$JAVA_HOME_OVERRIDE" \
JAVA_TOOL_OPTIONS="-Duser.home=$WORK/home" \
  "$GHIDRA" "$WORK/project" managermodule40op3 \
  -import "$AP" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis \
  -scriptPath "$ROOT/tools/ghidra" \
  -postScript LoadAP.java "$AP" \
  -postScript RunManagerModule40Op3Probe.java "$AP" \
  >"$WORK/run.log" 2>&1

if rg -q 'ERROR REPORT SCRIPT ERROR' "$WORK/run.log"; then
  cat "$WORK/run.log" >&2
  echo 'probe script error; result is not a pass' >&2
  exit 1
fi

rg 'MANAGER MODULE-0x40 SELECTOR-3 P-CODE PASS|synthetic import=' "$WORK/run.log"
printf 'WORKDIR=%s\n' "$WORK"
