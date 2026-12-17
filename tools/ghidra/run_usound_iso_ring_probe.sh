#!/usr/bin/env bash
# Execute the real USOUND producer against synthetic FIFO and MMIO boundaries.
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

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-ghidra-usound-iso-ring.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

JAVA_HOME="$JAVA_HOME" \
JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" m30usoundisorings \
    -import "$DRIVER" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript FlatLoad.java "$DRIVER" 0xbfc2fe00 0x200 0x26b0 \
    -postScript RunUsoundIsoRingProbe.java "$DRIVER" \
    >"$WORK/run.log" 2>&1 || {
      cat "$WORK/run.log" >&2
      exit 1
    }

for marker in \
  'FlatLoad: bytes=9904 functions=46' \
  'ISO 16bit-len192 result: packets=150 pktLen=192 ring-advance/pkt=192 dma-at=73 wraps=1 byte-mismatch-packets=0' \
  'ISO 16bit-len200 result: packets=150 pktLen=200 ring-advance/pkt=200 dma-at=70 wraps=1 byte-mismatch-packets=0' \
  'ISO 16bit-48000Hz-len192 SET_CUR retained=48000Hz' \
  'ISO 16bit-48000Hz-len192 result: packets=150 pktLen=192 ring-advance/pkt=192 dma-at=73 wraps=1 byte-mismatch-packets=0' \
  'ISO forced-16bit-96000Hz-len384 SET_CUR retained=96000Hz' \
  'ISO forced-16bit-96000Hz-len384 result: packets=74 pktLen=384 ring-advance/pkt=384 dma-at=36 wraps=1 byte-mismatch-packets=0' \
  'ISO forced-16bit-44100Hz-10ms-packet-pattern result: packets=160 pktLen=[176, 180] ring-advance/pkt=176 dma-at=79 wraps=1 byte-mismatch-packets=0' \
  'ISO forced-24bit-48000Hz-len288 SET_CUR retained=48000Hz' \
  'ISO forced-24bit-48000Hz-len288 result: packets=80 pktLen=288 ring-advance/pkt=384 dma-at=18 wraps=1 byte-mismatch-packets=0' \
  'ISO 24bit-96000Hz-len576 SET_CUR retained=96000Hz' \
  'ISO 24bit-96000Hz-len576 result: packets=50 pktLen=576 ring-advance/pkt=768 dma-at=9 wraps=1 byte-mismatch-packets=0' \
  'ISO forced-24bit-len270 result: packets=90 pktLen=270 ring-advance/pkt=360 dma-at=19 wraps=1 byte-mismatch-packets=0' \
  'ISO forced-24bit-len270-fill-a5 packet=0 final-group=00 0b a5 a5 source-fill=synthetic-0xa5' \
  'ISO forced-24bit-len270-fill-a5 result: packets=90 pktLen=270 ring-advance/pkt=360 dma-at=19 wraps=1 byte-mismatch-packets=0' \
  'ISO forced-24bit-44100Hz-10ms-packet-pattern packet=9 final-group=00 53 00 00 source-fill=module-argument' \
  'ISO forced-24bit-44100Hz-10ms-packet-pattern result: packets=80 pktLen=[264, 270] ring-advance/pkt=352 dma-at=19 wraps=1 byte-mismatch-packets=0' \
  'ISO forced-24bit-95frames-len570 packet=0 final-group=00 37 00 00 source-fill=module-argument' \
  'ISO forced-24bit-95frames-len570 result: packets=38 pktLen=570 ring-advance/pkt=760 dma-at=9 wraps=1 byte-mismatch-packets=0' \
  'ISO forced-24bit-97frames-len582 packet=0 final-group=00 43 00 00 source-fill=module-argument' \
  'ISO forced-24bit-97frames-len582 result: packets=37 pktLen=582 ring-advance/pkt=776 dma-at=9 wraps=1 byte-mismatch-packets=0' \
  'USOUND ISO RING PROBE PASS driver-sha256=e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc cases=12 real-mips16=1 fifo-mmio-kernel-services=synthetic'; do
  if ! grep -Fq "$marker" "$WORK/run.log"; then
    echo "missing Ghidra log marker: $marker" >&2
    cat "$WORK/run.log" >&2
    exit 1
  fi
done

grep -E 'ISO .* (DMA start|wrap at|final-group|result:)|USOUND ISO RING PROBE PASS' "$WORK/run.log"
