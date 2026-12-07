#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KERNEL=${1:-$ROOT/analysis/community/fw/kernel.drv}
USOUND=${2:-$ROOT/analysis/community/fw/usound.drv}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA_HOME_OVERRIDE=${JAVA_HOME_OVERRIDE:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}
EXPECTED_KERNEL_SHA256=58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6
EXPECTED_USOUND_SHA256=e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc

[ -f "$KERNEL" ] || { echo "missing kernel driver: $KERNEL" >&2; exit 1; }
[ -f "$USOUND" ] || { echo "missing USB Audio driver: $USOUND" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }

kernel_sha256=$(shasum -a 256 "$KERNEL" | awk '{print $1}')
[ "$kernel_sha256" = "$EXPECTED_KERNEL_SHA256" ] || {
  echo "kernel.drv SHA-256 $kernel_sha256 != $EXPECTED_KERNEL_SHA256" >&2
  exit 1
}

usound_sha256=$(shasum -a 256 "$USOUND" | awk '{print $1}')
[ "$usound_sha256" = "$EXPECTED_USOUND_SHA256" ] || {
  echo "usound.drv SHA-256 $usound_sha256 != $EXPECTED_USOUND_SHA256" >&2
  exit 1
}

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-usound-kernel-irq.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

JAVA_HOME="$JAVA_HOME_OVERRIDE" \
JAVA_TOOL_OPTIONS="-Duser.home=$WORK/home" \
  "$GHIDRA" "$WORK/project" usoundkernelirq \
    -import "$KERNEL" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript MapSegments.java 1 "$KERNEL" 0x7c00 0x1400 0x400 1 \
    -postScript RunUsoundKernelIrqRegistrationProbe.java "$KERNEL" "$USOUND" \
    >"$WORK/run.log" 2>&1 || {
      cat "$WORK/run.log" >&2
      exit 1
    }

if ! grep -Fq 'USOUND_KERNEL_IRQ_REGISTRATION PASS' "$WORK/run.log"; then
  cat "$WORK/run.log" >&2
  exit 1
fi

grep -E 'USOUND_IRQ_REQUEST|USOUND_KERNEL_IRQ_REGISTRATION PASS' "$WORK/run.log"
