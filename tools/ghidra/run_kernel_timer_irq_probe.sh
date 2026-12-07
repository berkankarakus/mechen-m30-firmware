#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KERNEL=${1:-$ROOT/analysis/community/fw/kernel.drv}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA_HOME_OVERRIDE=${JAVA_HOME_OVERRIDE:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}
EXPECTED_SHA256=58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6

[ -f "$KERNEL" ] || { echo "missing kernel driver: $KERNEL" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }

actual_sha256=$(shasum -a 256 "$KERNEL" | awk '{print $1}')
[ "$actual_sha256" = "$EXPECTED_SHA256" ] || {
  echo "kernel.drv SHA-256 $actual_sha256 != $EXPECTED_SHA256" >&2
  exit 1
}

PROBE_DIR=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-kernel-timer-irq.XXXXXX")
trap 'rm -rf "$PROBE_DIR"' EXIT
mkdir -p "$PROBE_DIR/home" "$PROBE_DIR/project"

if ! JAVA_HOME="$JAVA_HOME_OVERRIDE" \
  JAVA_TOOL_OPTIONS="-Duser.home=$PROBE_DIR/home" \
  "$GHIDRA" "$PROBE_DIR/project" timerirq \
    -import "$KERNEL" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript MapSegments.java 2 \
      "$KERNEL" 0x7c00 0x1400 0x400 1 \
      "$KERNEL" 0x4b00 0x4900 0x300 1 \
    -postScript RunKernelTimerIrqProbe.java "$KERNEL" \
    >"$PROBE_DIR/run.log" 2>&1; then
  cat "$PROBE_DIR/run.log" >&2
  exit 1
fi

if ! grep -Fq 'KERNEL TIMER IRQ P-CODE PASS' "$PROBE_DIR/run.log"; then
  cat "$PROBE_DIR/run.log" >&2
  exit 1
fi

grep -E 'KERNEL_CALLBACK_HOOK|TIMER_IRQ_REQUEST|KERNEL TIMER IRQ P-CODE PASS' "$PROBE_DIR/run.log"
