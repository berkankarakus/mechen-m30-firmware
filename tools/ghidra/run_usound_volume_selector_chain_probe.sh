#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
AP=${1:-$ROOT/analysis/community/fw/usound.ap}
CONFIG=${2:-$ROOT/analysis/community/fw/config.bin}
DAC=${3:-$ROOT/analysis/community/fw/drv_dac.drv}
EXPECTED_AP=e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf
EXPECTED_CONFIG=900f814711f50446802ee36bcc2d1560df55b9d2fb4e2d964bb35004517b6d19
EXPECTED_DAC=a3d21100a8fd324a77c08aaecf444ddc4f66ace56bd9dfbdc228e508ef956a33
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}

if [ ! -f "$AP" ] || [ ! -f "$CONFIG" ] || [ ! -f "$DAC" ]; then
  echo "missing USOUND AP, config.bin, or drv_dac.drv" >&2
  exit 1
fi

actual_ap=$(shasum -a 256 "$AP" | awk '{print $1}')
actual_config=$(shasum -a 256 "$CONFIG" | awk '{print $1}')
actual_dac=$(shasum -a 256 "$DAC" | awk '{print $1}')
if [ "$actual_ap" != "$EXPECTED_AP" ] || [ "$actual_config" != "$EXPECTED_CONFIG" ] || [ "$actual_dac" != "$EXPECTED_DAC" ]; then
  echo "input SHA-256 mismatch: usound=$actual_ap config=$actual_config drv_dac=$actual_dac" >&2
  exit 1
fi

if [ ! -x "$GHIDRA" ]; then
  echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2
  exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-usound-selector-chain.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

if ! GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" usoundselectorchain \
    -import "$AP" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript LoadAP.java "$AP" \
    -postScript RunUsoundVolumeSelectorChainProbe.java "$AP" "$CONFIG" "$DAC" \
    >"$WORK/run.log" 2>&1; then
  cat "$WORK/run.log" >&2
  exit 1
fi

for selector in 0 1 2 3 4; do
  if ! grep -Fq "USOUND CONFIG VOLUME SELECTOR selector=$selector " "$WORK/run.log"; then
    echo "missing Ghidra output for selector $selector" >&2
    cat "$WORK/run.log" >&2
    exit 1
  fi
done

if ! grep -Fq 'USOUND CONFIG VOLUME SELECTOR CHAIN P-CODE PASS' "$WORK/run.log"; then
  cat "$WORK/run.log" >&2
  exit 1
fi

grep -E 'USOUND CONFIG VOLUME SELECTOR' "$WORK/run.log"
