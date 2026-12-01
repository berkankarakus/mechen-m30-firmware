#!/usr/bin/env bash
# Execute the real kernel.drv bank-B0 operation-1 loader against hash-pinned AL inputs.
# Optional third argument injects a synthetic ROM signature-validator return value.
# Filesystem/ROM effects are synthetic; loaded module code is not executed.
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KERNEL=${1:-$ROOT/analysis/community/fw/kernel.drv}
AL=${2:-$ROOT/analysis/community/fw/adhifi.al}
VALIDATOR_RESULT=${3:-0}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
[ -f "$KERNEL" ] || { echo "missing kernel.drv: $KERNEL" >&2; exit 1; }
[ -f "$AL" ] || { echo "missing adhifi.al: $AL" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-ghidra-op1-loader.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"
if ! GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" op1-loader \
    -import "$KERNEL" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" -postScript RunKernelOp1LoaderProbe.java "$KERNEL" "$AL" "$VALIDATOR_RESULT" \
    >"$WORK/run.log" 2>&1; then
  cat "$WORK/run.log" >&2
  exit 1
fi
grep -E 'KERNEL OP1 LOADER EDGE|KERNEL OP1 LOADER PCODE PASS' "$WORK/run.log"
