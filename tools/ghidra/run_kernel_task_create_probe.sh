#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KERNEL=${1:-$ROOT/analysis/community/fw/kernel.drv}
LOOKUP_SLOT=${2:-2}
TASK_ID=${3:-3}
ENTRY_A3=${4:-0}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
EXPECTED=58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6
[ -f "$KERNEL" ] || { echo "missing kernel.drv: $KERNEL" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
ACTUAL=$(shasum -a 256 "$KERNEL" | awk '{print $1}')
[ "$ACTUAL" = "$EXPECTED" ] || { echo "kernel.drv SHA-256 mismatch: $ACTUAL" >&2; exit 1; }
if [ -z "${JAVA_HOME:-}" ] && command -v brew >/dev/null 2>&1; then
  JAVA_PREFIX=$(brew --prefix openjdk@25 2>/dev/null || true)
  JAVA_HOME="$JAVA_PREFIX/libexec/openjdk.jdk/Contents/Home"
fi
if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/java" ]; then export JAVA_HOME; fi
WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-task-create.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"
JAVA_TOOL_OPTIONS="-Duser.home=$WORK/home" "$GHIDRA" "$WORK/project" taskcreate   -import "$KERNEL" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis   -scriptPath "$ROOT/tools/ghidra"   -postScript RunKernelTaskCreateProbe.java "$KERNEL" "$LOOKUP_SLOT" "$TASK_ID" "$ENTRY_A3"   >"$WORK/run.log" 2>&1 || { cat "$WORK/run.log" >&2; exit 1; }
grep -E 'KERNEL TASK OP4A EDGE|KERNEL TASK OP4A PCODE PASS' "$WORK/run.log"
