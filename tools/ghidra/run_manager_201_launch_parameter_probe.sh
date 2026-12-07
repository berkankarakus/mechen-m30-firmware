#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
MANAGER=${1:-$ROOT/analysis/community/fw/manager.ap}
PARAMETER=${2:-0x7e}
APP_ID=${3:-11}
CURRENT_APP_ID=${4:-0}
EXPECTED_SHA256=d94d2406d5e88efee1ffacff2d399ce7d865410ac7458efdb9f185eae359af7a
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA_HOME_OVERRIDE=${JAVA_HOME_OVERRIDE:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}

[ -f "$MANAGER" ] || { echo "missing manager.ap: $MANAGER" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
actual_sha256=$(shasum -a 256 "$MANAGER" | awk '{print $1}')
[ "$actual_sha256" = "$EXPECTED_SHA256" ] || {
  echo "manager.ap SHA-256 $actual_sha256 != $EXPECTED_SHA256" >&2
  exit 1
}

WORK=$(mktemp -d "${M30_TMPDIR:-/private/tmp}/m30-manager-201-launch.XXXXXX")
trap 'if [ "${M30_KEEP_WORK:-0}" != 1 ]; then rm -rf "$WORK"; fi' EXIT
mkdir -p "$WORK/home" "$WORK/project"

JAVA_HOME="$JAVA_HOME_OVERRIDE" JAVA_TOOL_OPTIONS="-Duser.home=$WORK/home" \
  "$GHIDRA" "$WORK/project" manager201launch \
    -import "$MANAGER" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript LoadAP.java "$MANAGER" \
    -postScript RunManager201LaunchParameterProbe.java \
      "$MANAGER" "$PARAMETER" "$APP_ID" "$CURRENT_APP_ID" \
    >"$WORK/run.log" 2>&1 || { cat "$WORK/run.log" >&2; exit 1; }

grep -Fq 'MANAGER 0x201 LAUNCH PARAMETER P-CODE PASS' "$WORK/run.log" || {
  cat "$WORK/run.log" >&2
  echo "manager launch parameter probe did not report PASS" >&2
  exit 1
}
grep -E 'MANAGER APP START|pc=bfc13de[0-9a-f] module=|MANAGER 0x201 LAUNCH PARAMETER P-CODE PASS' "$WORK/run.log"
if [ "${M30_KEEP_WORK:-0}" = 1 ]; then echo "PRESERVED_WORK=$WORK"; fi
