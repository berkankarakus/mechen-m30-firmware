#!/usr/bin/env bash
# Trace the real USOUND format-flag path with synthetic copy, FIFO, and MMIO boundaries.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
DRIVER=${1:-$ROOT/analysis/community/fw/usound.drv}
EXPECTED_SHA256=e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA_HOME=${JAVA_HOME:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}

[ -f "$DRIVER" ] || { echo "missing USB Audio driver: $DRIVER" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }

actual_sha256=$(shasum -a 256 "$DRIVER" | awk '{print $1}')
[ "$actual_sha256" = "$EXPECTED_SHA256" ] || {
  echo "usound.drv SHA-256 $actual_sha256 != $EXPECTED_SHA256" >&2
  exit 1
}

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-ghidra-usound-format-flag.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

JAVA_HOME="$JAVA_HOME" \
JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" m30usoundformatflag \
    -import "$DRIVER" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript FlatLoad.java "$DRIVER" 0xbfc2fe00 0x200 0x26b0 \
    -postScript RunUsoundFormatFlagChainProbe.java "$DRIVER" \
    >"$WORK/run.log" 2>&1 || {
      cat "$WORK/run.log" >&2
      exit 1
    }

for marker in \
  'FlatLoad: bytes=9904 functions=46' \
  'FLAG flag0 2 setup+descriptor: interfaces=1 subframe=2 resolution=16 max-packet=200 endpoint-attributes=0x09 class-endpoint-attributes=0x01 short-packets=allowed' \
  'FLAG flag0 2b GET_CUR: returned-rate=48000 descriptor-rate=48000' \
  'FLAG flag0 5 DMA: packet-number=74 conversion=16-bit control=0x4b03 address=0x9fc24000 size=0x3720' \
  'FLAG flag1 2 setup+descriptor: interfaces=1 subframe=3 resolution=24 max-packet=800 endpoint-attributes=0x09 class-endpoint-attributes=0x01 short-packets=allowed' \
  'FLAG flag1 2b GET_CUR: returned-rate=96000 descriptor-rate=96000' \
  'FLAG flag1 5 DMA: packet-number=19 conversion=24-bit control=0x8b03 address=0x9fc24000 size=0x1b90' \
  'FLAG flag1-264 5b packet-tail: requested=264 fifo-bytes=264 source-tail=050607 expanded-tail=00050607 stage-clear=synthetic' \
  'FLAG flag1-264 5 DMA: packet-number=21 conversion=24-bit control=0x8b03 address=0x9fc24000 size=0x1b90' \
  'FLAG flag1-270 5b packet-tail: requested=270 fifo-bytes=268 source-tail=0b0000 expanded-tail=000b0000 stage-clear=synthetic' \
  'FLAG flag1-270 5 DMA: packet-number=20 conversion=24-bit control=0x8b03 address=0x9fc24000 size=0x1b90' \
  'FLAG flag1-576 5b packet-tail: requested=576 fifo-bytes=576 source-tail=3d3e3f expanded-tail=003d3e3f stage-clear=synthetic' \
  'FLAG flag1-576 5 DMA: packet-number=10 conversion=24-bit control=0x8b03 address=0x9fc24000 size=0x1b90' \
  'FLAG late-flag1 2c late writer after setup: format-flag=0x01 descriptor-subframe=2 descriptor-resolution=16 descriptor-max-packet=200' \
  'FLAG late-flag1 3 SET_CONFIGURATION: ep regs 0xc00801e2=0x20 0xc00801e3=0x03 (max packet 0x320)' \
  'FLAG late-flag1 late-write coherence: descriptor-max-packet=200 endpoint-max-packet=800 coherent=false' \
  'USOUND FORMAT FLAG CHAIN PROBE PASS driver-sha256=e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc cases=6 aligned-and-unaligned-24bit-packets=probed late-flag-order=probed memcpy-memset-kernel-returns-fifo-mmio=synthetic'; do
  if ! grep -Fq "$marker" "$WORK/run.log"; then
    echo "missing Ghidra log marker: $marker" >&2
    cat "$WORK/run.log" >&2
    exit 1
  fi
done

grep -E 'FLAG (flag[01]|late-flag1) (1 writer|2 setup|2b GET_CUR|2c late writer|3 SET_CONFIGURATION|late-write coherence|4 SET_INTERFACE|5 DMA:)|FLAG flag1-(264|270|576) (5b packet-tail|5 DMA:)|FLAG flag1-(264|270|576).*trap' "$WORK/run.log"
echo "USOUND FORMAT FLAG CHAIN PASS cases=6 real-mips16=1 synthetic-copy-fifo-mmio=1"
