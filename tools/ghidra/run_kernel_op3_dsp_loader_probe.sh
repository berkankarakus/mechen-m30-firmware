#!/usr/bin/env bash
# Execute kernel.drv bank-B0 operation 3 against a hash-pinned DSP image.
# Filesystem, ROM validation, and slot-zero state fills are synthetic.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KERNEL=${1:-$ROOT/analysis/community/fw/kernel.drv}
DSP=${2:-$ROOT/analysis/community/fw/adwma.dsp}
SLOT=${3:-0}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}

[ -f "$KERNEL" ] || { echo "missing kernel.drv: $KERNEL" >&2; exit 1; }
[ -f "$DSP" ] || { echo "missing DSP image: $DSP" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }

WORK=$(mktemp -d "${TMPDIR:-/tmp}/m30-ghidra-op3-dsp.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

if ! GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" op3-dsp-loader \
    -import "$KERNEL" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" -postScript RunKernelOp3DspLoaderProbe.java \
    "$KERNEL" "$DSP" "$SLOT" >"$WORK/run.log" 2>&1; then
  cat "$WORK/run.log" >&2
  exit 1
fi

grep -E 'KERNEL OP3 DSP EDGE|KERNEL OP3 DSP LOADER PCODE PASS' "$WORK/run.log"
