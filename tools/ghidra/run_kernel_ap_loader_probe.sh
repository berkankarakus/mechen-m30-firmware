#!/usr/bin/env bash
# Execute the real kernel.drv bank-B0 AP loader against hash-pinned manager.ap.
# Filesystem/ROM boundaries are synthetic; the AP entry is not executed.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KERNEL=${1:-$ROOT/analysis/community/fw/kernel.drv}
AP=${2:-$ROOT/analysis/community/fw/manager.ap}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}

[ -f "$KERNEL" ] || { echo "missing kernel.drv: $KERNEL" >&2; exit 1; }
[ -f "$AP" ] || { echo "missing manager.ap: $AP" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-ghidra-ap-loader.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

if ! GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" ap-loader \
    -import "$KERNEL" -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript RunKernelApLoaderProbe.java "$KERNEL" "$AP" \
    >"$WORK/run.log" 2>&1; then
  cat "$WORK/run.log" >&2
  exit 1
fi

if ! grep -Fq 'KERNEL AP LOADER PCODE PASS' "$WORK/run.log"; then
  cat "$WORK/run.log" >&2
  exit 1
fi
grep -E 'AP LOADER EDGE|KERNEL AP LOADER PCODE PASS' "$WORK/run.log"
