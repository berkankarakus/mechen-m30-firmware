#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DRIVER=${1:-$ROOT/analysis/community/fw/usound.drv}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA_HOME=${JAVA_HOME:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}
export JAVA_HOME
EXPECTED_SHA256=e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc

[ -f "$DRIVER" ] || { echo "missing usound.drv: $DRIVER" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
actual=$(shasum -a 256 "$DRIVER" | awk '{print $1}')
[ "$actual" = "$EXPECTED_SHA256" ] || { echo "usound.drv SHA-256 $actual != $EXPECTED_SHA256" >&2; exit 1; }

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-usound-dma-start.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" usounddmastart \
    -import "$DRIVER" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript FlatLoad.java "$DRIVER" 0xbfc2fe00 0x200 0x26b0 \
    -postScript RunUsoundDmaStartProbe.java "$DRIVER" \
    >"$WORK/run.log" 2>&1 || { cat "$WORK/run.log" >&2; exit 1; }

assert_ordered_trace() {
  local label=$1
  shift
  local previous=0
  local marker line

  for marker in "$@"; do
    line=$(grep -nF "DMASTART $label $marker" "$WORK/run.log" | head -n 1 | cut -d: -f1)
    if [ -z "$line" ] || [ "$line" -le "$previous" ]; then
      echo "missing or out-of-order trace entry: DMASTART $label $marker" >&2
      cat "$WORK/run.log" >&2
      exit 1
    fi
    previous=$line
  done
}

assert_ordered_trace flag16bit \
  'write#1 pc=0xbfc31398 reg=0xc0000110 0x00000000->0x00000010' \
  'write#2 pc=0xbfc313e6 reg=0xc000100c 0x00000007->0x00000001' \
  'write#3 pc=0xbfc313f2 reg=0xc0000110 0x00000010->0x00000016' \
  'write#4 pc=0xbfc312ee reg=0xc0000000 0x00000000->0x00000001' \
  'write#5 pc=0xbfc312fa reg=0xc0001004 0x00000000->0x00000001' \
  'write#6 pc=0xbfc31308 reg=0xc00c0040 0xffffffff->0xfffffffe' \
  'write#7 pc=0xbfc31316 reg=0xc00c0004 0x00000000->0x00000404' \
  'write#8 pc=0xbfc31324 reg=0xc00c0008 0x00000000->0x00000404' \
  'write#9 pc=0xbfc3132a reg=0xc00c0044 0x00000000->0x9fc24000' \
  'write#10 pc=0xbfc31350 reg=0xc00c0054 0x00000000->0x00003720' \
  'write#11 pc=0xbfc31358 reg=0xc00c0040 0xfffffffe->0x00004b02' \
  'write#12 pc=0xbfc31364 reg=0xc00c0040 0x00004b02->0x00004b03' \
  'write#13 pc=0xbfc31406 reg=0xc0050024 0x0000003f->0x00000000' \
  'write#14 pc=0xbfc31412 reg=0xc0050024 0x00000000->0x00000028' \
  'write#15 pc=0xbfc31420 reg=0xc0000000 0x00000001->0x00000801' \
  'write#16 pc=0xbfc3142c reg=0xc0050000 0x00000000->0x00000001' \
  'write#17 pc=0xbfc3143a reg=0xc005001c 0x00000080->0x00000000' \
  'write#18 pc=0xbfc31454 reg=0xc0050004 0x00000000->0x00000010' \
  'write#19 pc=0xbfc31460 reg=0xc0050004 0x00000010->0x00000012' \
  'write#20 pc=0xbfc3147a reg=0xc0050004 0x00000012->0x00000013' \
  'write#21 pc=0xbfc31486 reg=0xc0050000 0x00000001->0x00000011' \
  'write#22 pc=0xbfc3149a reg=0xc0050014 0x00000000->0x000000bf' \
  'write#23 pc=0xbfc314ae reg=0xc0050018 0x00000000->0x000000bf'
grep -Fq 'DMASTART flag16bit done writes=23' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }

assert_ordered_trace flag24bit \
  'write#1 pc=0xbfc31398 reg=0xc0000110 0x00000000->0x00000010' \
  'write#2 pc=0xbfc313b6 reg=0xc0000110 0x00000010->0x00000016' \
  'write#3 pc=0xbfc313c4 reg=0xc000100c 0x00000007->0x00000000' \
  'write#4 pc=0xbfc312ee reg=0xc0000000 0x00000000->0x00000001' \
  'write#5 pc=0xbfc312fa reg=0xc0001004 0x00000000->0x00000001' \
  'write#6 pc=0xbfc31308 reg=0xc00c0040 0xffffffff->0xfffffffe' \
  'write#7 pc=0xbfc31316 reg=0xc00c0004 0x00000000->0x00000404' \
  'write#8 pc=0xbfc31324 reg=0xc00c0008 0x00000000->0x00000404' \
  'write#9 pc=0xbfc3132a reg=0xc00c0044 0x00000000->0x9fc24000' \
  'write#10 pc=0xbfc3133e reg=0xc00c0054 0x00000000->0x00001b90' \
  'write#11 pc=0xbfc31346 reg=0xc00c0040 0xfffffffe->0x00008b02' \
  'write#12 pc=0xbfc31364 reg=0xc00c0040 0x00008b02->0x00008b03' \
  'write#13 pc=0xbfc31406 reg=0xc0050024 0x0000003f->0x00000000' \
  'write#14 pc=0xbfc31412 reg=0xc0050024 0x00000000->0x00000028' \
  'write#15 pc=0xbfc31420 reg=0xc0000000 0x00000001->0x00000801' \
  'write#16 pc=0xbfc3142c reg=0xc0050000 0x00000000->0x00000001' \
  'write#17 pc=0xbfc3143a reg=0xc005001c 0x00000080->0x00000000' \
  'write#18 pc=0xbfc31454 reg=0xc0050004 0x00000000->0x00000010' \
  'write#19 pc=0xbfc31460 reg=0xc0050004 0x00000010->0x00000012' \
  'write#20 pc=0xbfc3147a reg=0xc0050004 0x00000012->0x00000013' \
  'write#21 pc=0xbfc31486 reg=0xc0050000 0x00000001->0x00000011' \
  'write#22 pc=0xbfc3149a reg=0xc0050014 0x00000000->0x000000bf' \
  'write#23 pc=0xbfc314ae reg=0xc0050018 0x00000000->0x000000bf'
grep -Fq 'DMASTART flag24bit done writes=23' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -Fq 'USOUND DMA START PROBE COMPLETE' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -E 'DMASTART|USOUND DMA' "$WORK/run.log" | sed 's/^INFO  RunUsoundDmaStartProbe.java> //; s/ (GhidraScript)$//'
