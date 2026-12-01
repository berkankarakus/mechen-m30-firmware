#!/usr/bin/env bash
# Execute drv_ui FUN_30009070 (UTF-16 marquee name preparation) on synthetic 50-byte name slots.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DRIVER=${1:-$ROOT/analysis/community/fw/drv_ui.drv}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
EXPECTED_SHA256=011f4e6a50738026ac641370f493c5df2e59adc435871d8a213e717604d2576a

[ -f "$DRIVER" ] || { echo "missing drv_ui.drv: $DRIVER" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
actual=$(shasum -a 256 "$DRIVER" | awk '{print $1}')
[ "$actual" = "$EXPECTED_SHA256" ] || {
  echo "drv_ui.drv SHA-256 $actual != $EXPECTED_SHA256" >&2
  exit 1
}

if [ -z "${JAVA_HOME:-}" ] && command -v brew >/dev/null 2>&1; then
  JAVA_PREFIX=$(brew --prefix openjdk@25 2>/dev/null || true)
  JAVA_HOME="$JAVA_PREFIX/libexec/openjdk.jdk/Contents/Home"
fi
if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/java" ]; then
  export JAVA_HOME
fi

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-drvui-name-prep.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

if ! GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" drvuinameprep \
    -import "$DRIVER" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript FlatLoad.java "$DRIVER" 0x30000000 0 0xa000 \
    -postScript RunDrvUiNamePrepOverrunProbe.java \
    >"$WORK/run.log" 2>&1; then
  cat "$WORK/run.log" >&2
  exit 1
fi

if ! grep -Fq 'DRV_UI NAME PREP OVERRUN P-CODE PASS' "$WORK/run.log"; then
  cat "$WORK/run.log" >&2
  exit 1
fi

grep -E 'CASE|terminator at|changed bytes|slot tail|slot overrun|DRV_UI' "$WORK/run.log" | sed -E 's/ \(GhidraScript\)//; s/^INFO  [A-Za-z.]+> //'
