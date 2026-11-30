#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA_HOME_OVERRIDE=${JAVA_HOME_OVERRIDE:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}
WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-peripheral-task-registration.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
mkdir -p "$WORK/home" "$WORK/cache" "$WORK/tmp"

run_member() {
  local member=$1
  local expected_sha256=$2
  local ap="$ROOT/analysis/community/fw/$member.ap"
  local project="$WORK/project-$member"
  local log="$WORK/$member.log"

  [ -f "$ap" ] || { echo "missing $member.ap: $ap" >&2; exit 1; }
  local actual_sha256
  actual_sha256=$(shasum -a 256 "$ap" | awk '{print $1}')
  [ "$actual_sha256" = "$expected_sha256" ] || {
    echo "$member.ap SHA-256 $actual_sha256 != $expected_sha256" >&2
    exit 1
  }

  mkdir -p "$project"
  if ! JAVA_HOME="$JAVA_HOME_OVERRIDE" \
    JAVA_TOOL_OPTIONS="-Duser.home=$WORK/home -Dapplication.cachedir=$WORK/cache -Dapplication.tempdir=$WORK/tmp" \
    "$GHIDRA" "$project" "$member-task-registration" \
      -import "$ap" \
      -loader BinaryLoader \
      -processor 'MIPS:LE:32:default' \
      -noanalysis \
      -scriptPath "$ROOT/tools/ghidra" \
      -postScript LoadAP.java "$ap" \
      -postScript RunPeripheralTaskRegistrationProbe.java "$ap" "$member" \
      >"$log" 2>&1; then
    cat "$log" >&2
    exit 1
  fi

  local pass_count
  pass_count=$(grep -c "PERIPHERAL TASK P-CODE PASS entry=" "$log" || true)
  [ "$pass_count" -eq 4 ] || {
    cat "$log" >&2
    echo "$member task-registration probe passed $pass_count cases, expected 4" >&2
    exit 1
  }
  grep 'PERIPHERAL TASK P-CODE PASS entry=' "$log"
}

run_member usound e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf
run_member udisk a7c5a1fe9b73601bfad849fc71cff7f5c919b39f740e92d5e1864435f0c1cae4
