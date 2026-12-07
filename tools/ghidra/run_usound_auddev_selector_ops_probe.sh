#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DRIVER=${1:-$ROOT/analysis/community/fw/aud_dev.drv}
EXPECTED_SHA256=3349287198faaa90a503353673674d5628e85711db9ee16217db5a803484f09c
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}

if [ ! -f "$DRIVER" ]; then
  echo "missing aud_dev.drv: $DRIVER" >&2
  exit 1
fi

actual_sha256=$(shasum -a 256 "$DRIVER" | awk '{print $1}')
if [ "$actual_sha256" != "$EXPECTED_SHA256" ]; then
  echo "aud_dev.drv SHA-256 $actual_sha256 != $EXPECTED_SHA256" >&2
  exit 1
fi

if [ ! -x "$GHIDRA" ]; then
  echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2
  exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-usound-auddev-selector.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

if ! GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" usoundauddevselector \
    -import "$DRIVER" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript MapSegments.java 2 \
      "$DRIVER" 0x7e00 0x1600 0x100 1 \
      "$DRIVER" 0x9fc09d00 0x200 0x54 0 \
    -postScript RunUsoundAuddevSelectorOpsProbe.java "$DRIVER" \
    >"$WORK/run.log" 2>&1; then
  cat "$WORK/run.log" >&2
  exit 1
fi

if ! grep -Fq 'USOUND AUDDEV SELECTOR OPS P-CODE PASS' "$WORK/run.log"; then
  cat "$WORK/run.log" >&2
  exit 1
fi

grep -E 'USOUND AUDDEV OP|USOUND AUDDEV SELECTOR' "$WORK/run.log"
