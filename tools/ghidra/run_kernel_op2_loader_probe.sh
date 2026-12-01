#!/usr/bin/env bash
# Execute the real kernel.drv bank-B0 operation-2 loader with hash-pinned AL bytes.
# Optional OPEN_NAME=stub.al creates only a temporary filename alias for branch probing.
# Filesystem and ROM helpers are synthetic; loaded module code is not executed.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KERNEL=${1:-$ROOT/analysis/community/fw/kernel.drv}
AL=${2:-$ROOT/analysis/community/fw/mmm_mp.al}
OPEN_NAME=${3:-}
VALIDATOR_RESULT=${4:-0}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
[ -f "$KERNEL" ] || { echo "missing kernel.drv: $KERNEL" >&2; exit 1; }
[ -f "$AL" ] || { echo "missing AL file: $AL" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-ghidra-op2-loader.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"
PROBE_AL=$AL
if [ -n "$OPEN_NAME" ]; then
  [ "$OPEN_NAME" = "stub.al" ] || { echo "only stub.al alias probing is supported" >&2; exit 1; }
  cp "$AL" "$WORK/stub.al"
  PROBE_AL=$WORK/stub.al
fi
if ! GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" op2-loader \
    -import "$KERNEL" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" -postScript RunKernelOp2LoaderProbe.java \
    "$KERNEL" "$PROBE_AL" "$VALIDATOR_RESULT" >"$WORK/run.log" 2>&1; then
  cat "$WORK/run.log" >&2
  exit 1
fi
grep -E 'KERNEL OP2 LOADER EDGE|KERNEL OP2 LOADER PCODE PASS' "$WORK/run.log"
