#!/usr/bin/env bash
# Run the recovered USOUND volume poll through the DAC-driver import boundary.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
AP=${1:-$ROOT/analysis/community/fw/usound.ap}
USOUND_DRV=${2:-$ROOT/analysis/community/fw/usound.drv}
DRV_DAC=${3:-$ROOT/analysis/community/fw/drv_dac.drv}
EXPECTED_SHA256=e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf
EXPECTED_USOUND_DRV_SHA256=e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc
EXPECTED_DAC_SHA256=a3d21100a8fd324a77c08aaecf444ddc4f66ace56bd9dfbdc228e508ef956a33
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA_HOME_OVERRIDE=${JAVA_HOME_OVERRIDE:-/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home}

[ -f "$AP" ] || { echo "missing USOUND AP: $AP" >&2; exit 1; }
[ -f "$USOUND_DRV" ] || { echo "missing USOUND driver: $USOUND_DRV" >&2; exit 1; }
[ -f "$DRV_DAC" ] || { echo "missing DAC driver: $DRV_DAC" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }

actual_sha256=$(shasum -a 256 "$AP" | awk '{print $1}')
[ "$actual_sha256" = "$EXPECTED_SHA256" ] || {
  echo "usound.ap SHA-256 $actual_sha256 != $EXPECTED_SHA256" >&2
  exit 1
}
actual_usound_drv_sha256=$(shasum -a 256 "$USOUND_DRV" | awk '{print $1}')
[ "$actual_usound_drv_sha256" = "$EXPECTED_USOUND_DRV_SHA256" ] || {
  echo "usound.drv SHA-256 $actual_usound_drv_sha256 != $EXPECTED_USOUND_DRV_SHA256" >&2
  exit 1
}
actual_dac_sha256=$(shasum -a 256 "$DRV_DAC" | awk '{print $1}')
[ "$actual_dac_sha256" = "$EXPECTED_DAC_SHA256" ] || {
  echo "drv_dac.drv SHA-256 $actual_dac_sha256 != $EXPECTED_DAC_SHA256" >&2
  exit 1
}

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-ghidra-usound-volume.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

JAVA_HOME_OVERRIDE="$JAVA_HOME_OVERRIDE" \
GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" m30usoundvolume \
    -import "$AP" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript LoadAP.java "$AP" \
    -postScript RunUsoundVolumeToDacProbe.java "$AP" "$USOUND_DRV" "$DRV_DAC" \
    >"$WORK/run.log" 2>&1 || {
      cat "$WORK/run.log" >&2
      exit 1
    }

for marker in \
  'USOUND VOLUME ROUTE raw=0xe3a0 changed=0' \
  'USOUND VOLUME ROUTE raw=0xe3a0 changed=1' \
  'USOUND VOLUME ROUTE raw=0xf1c8 changed=1' \
  'USOUND VOLUME ROUTE raw=0xfff0 changed=1' \
  'USOUND VOLUME ROUTE raw=0xfff1 changed=1' \
  'USOUND VOLUME ROUTE raw=0xf1c8 changed=1 mode=0' \
  'USOUND VOLUME ROUTE raw=0xf1c8 changed=1 mode=1 state-source=candidate-op0-real-code' \
  'USOUND VOLUME DAC I2C WRITES' \
  'USOUND VOLUME ROUTE P-CODE PASS baseline-cases=6 total-cases=7' \
  'driver-join=candidate-op0-real-code dac-code=real-drv_dac-op1 i2c-helper=synthetic'; do
  if ! grep -q "$marker" "$WORK/run.log"; then
    echo "missing Ghidra output marker: $marker" >&2
    cat "$WORK/run.log" >&2
    exit 1
  fi
done

grep 'USOUND VOLUME ROUTE' "$WORK/run.log"
