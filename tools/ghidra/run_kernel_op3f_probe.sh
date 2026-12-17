#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KERNEL=${1:?usage: run_kernel_op3f_probe.sh KERNEL.DRV}
EXPECTED_SHA256=58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}

[ -f "$KERNEL" ] || { echo "missing kernel.drv: $KERNEL" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }

actual_sha256=$(shasum -a 256 "$KERNEL" | awk '{print $1}')
[ "$actual_sha256" = "$EXPECTED_SHA256" ] || {
  echo "kernel.drv SHA-256 $actual_sha256 != $EXPECTED_SHA256" >&2
  exit 1
}

kernel_size=$(wc -c < "$KERNEL" | tr -d '[:space:]')
kernel_payload=$((kernel_size - 0x200))
[ "$kernel_payload" -gt 0 ] || { echo "kernel.drv is shorter than its header" >&2; exit 1; }

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-kernel-op3f.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" kernelop3f \
    -import "$KERNEL" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript MapSegments.java 1 \
      "$KERNEL" 0xbfc07e00 0x200 "$kernel_payload" 0 \
    -postScript RunKernelOp3fProbe.java "$KERNEL" \
    >"$WORK/run.log" 2>&1 || {
      cat "$WORK/run.log" >&2
      exit 1
    }

grep -Fq 'KERNEL OP 0x3f PROBE PASS' "$WORK/run.log" || {
  cat "$WORK/run.log" >&2
  exit 1
}
grep 'OP3F\|KERNEL OP 0x3f PROBE PASS' "$WORK/run.log"
