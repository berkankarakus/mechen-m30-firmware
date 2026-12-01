#!/usr/bin/env bash
# Execute drv_dac.drv operations 1, 2 and 3 (volume and gain writes) in MIPS16 p-code.
# The I2C write helper is recorded, not executed; no hardware access.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DRIVER=${1:-$ROOT/analysis/community/fw/drv_dac.drv}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
EXPECTED_SHA256=a3d21100a8fd324a77c08aaecf444ddc4f66ace56bd9dfbdc228e508ef956a33

[ -f "$DRIVER" ] || { echo "missing DAC driver: $DRIVER" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
actual=$(shasum -a 256 "$DRIVER" | awk '{print $1}')
[ "$actual" = "$EXPECTED_SHA256" ] || {
  echo "drv_dac.drv SHA-256 $actual != $EXPECTED_SHA256" >&2
  exit 1
}

if [ -z "${JAVA_HOME:-}" ] && command -v brew >/dev/null 2>&1; then
  JAVA_PREFIX=$(brew --prefix openjdk@25 2>/dev/null || true)
  JAVA_HOME="$JAVA_PREFIX/libexec/openjdk.jdk/Contents/Home"
fi
if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/java" ]; then
  export JAVA_HOME
fi

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-dac-volume.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

# Segments: resident file 0x200 -> 0xbfc18d00; data file 0xa00 -> 0x9fc16000; bank A0 file 0xb00 -> 0x9000.
if ! GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" dacvolume \
    -import "$DRIVER" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript MapSegments.java 3 \
      "$DRIVER" 0xbfc18b00 0x200 0x800 1 \
      "$DRIVER" 0x9fc15600 0xa00 0x90 0 \
      "$DRIVER" 0x8500 0xb00 0x400 1 \
    -postScript RunDacVolumeOpsProbe.java \
    >"$WORK/run.log" 2>&1; then
  cat "$WORK/run.log" >&2
  exit 1
fi

if ! grep -Fq 'DAC VOLUME OPS P-CODE PASS' "$WORK/run.log"; then
  cat "$WORK/run.log" >&2
  exit 1
fi

grep -E 'DAC OP|DAC VOLUME' "$WORK/run.log" | sed -E 's/ \(GhidraScript\)//; s/^INFO  [A-Za-z.]+> //'
