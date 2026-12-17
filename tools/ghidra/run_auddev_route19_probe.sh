#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DRIVER=${1:-$ROOT/analysis/community/fw/aud_dev.drv}
EXPECTED_SHA256=3349287198faaa90a503353673674d5628e85711db9ee16217db5a803484f09c
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}

[ -f "$DRIVER" ] || { echo "missing aud_dev.drv: $DRIVER" >&2; exit 1; }
actual_sha256=$(shasum -a 256 "$DRIVER" | awk '{print $1}')
[ "$actual_sha256" = "$EXPECTED_SHA256" ] || {
  echo "aud_dev.drv SHA-256 $actual_sha256 != $EXPECTED_SHA256" >&2
  exit 1
}
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-auddev-route19.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

if ! GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" auddevroute19 \
    -import "$DRIVER" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript MapSegments.java 3 \
      "$DRIVER" 0x2c107d00 0x1700 0x800 1 \
      "$DRIVER" 0x2c186f00 0x2500 0x400 1 \
      "$DRIVER" 0x2c008f00 0x500 0x300 1 \
    -postScript RunAuddevRoute19Probe.java "$DRIVER" \
    >"$WORK/run.log" 2>&1; then
  cat "$WORK/run.log" >&2
  exit 1
fi

if ! grep -Fq 'AUDDEV_ROUTE19 ret=' "$WORK/run.log"; then
  cat "$WORK/run.log" >&2
  exit 1
fi

grep -E 'ROM_HELPER|MMIO_ROUTE|AUDDEV_ROUTE19|ROUTE19_CONTROL|SYNTHETIC:' "$WORK/run.log"
