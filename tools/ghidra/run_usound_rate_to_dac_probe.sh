#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
AP=${1:-$ROOT/analysis/community/fw/usound.ap}
DRIVER=${2:-$ROOT/analysis/community/fw/usound.drv}
EXPECTED_AP_SHA256=e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf
EXPECTED_DRIVER_SHA256=e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA_HOME_OVERRIDE=${JAVA_HOME_OVERRIDE:-/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home}

[ -f "$AP" ] || { echo "missing USOUND AP: $AP" >&2; exit 1; }
[ -f "$DRIVER" ] || { echo "missing USB Audio driver: $DRIVER" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }

actual_ap_sha256=$(shasum -a 256 "$AP" | awk '{print $1}')
[ "$actual_ap_sha256" = "$EXPECTED_AP_SHA256" ] || {
  echo "usound.ap SHA-256 $actual_ap_sha256 != $EXPECTED_AP_SHA256" >&2
  exit 1
}
actual_driver_sha256=$(shasum -a 256 "$DRIVER" | awk '{print $1}')
[ "$actual_driver_sha256" = "$EXPECTED_DRIVER_SHA256" ] || {
  echo "usound.drv SHA-256 $actual_driver_sha256 != $EXPECTED_DRIVER_SHA256" >&2
  exit 1
}

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-ghidra-usound-rate-dac.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

JAVA_HOME_OVERRIDE="$JAVA_HOME_OVERRIDE" \
GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" m30usoundratedac \
    -import "$AP" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript LoadAP.java "$AP" \
    -postScript RunUsoundRateToDacProbe.java "$AP" "$DRIVER" \
    >"$WORK/run.log" 2>&1 || {
      cat "$WORK/run.log" >&2
      exit 1
    }

for marker in \
  'USOUND RATE-TO-DAC P-CODE PASS rate=44100' \
  'USOUND RATE-TO-DAC P-CODE PASS rate=48000' \
  'USOUND RATE-TO-DAC P-CODE PASS rate=96000' \
  'volume-changed=1 raw-volume=0x0000f1c8' \
  'clear-calls=1' \
  'auxiliary-module-calls=0' \
  'dac-return=synthetic:0' \
  'dac-calls=[op=1 args=00000074,00000000,00000000,00000001]' \
  'USOUND RATE-TO-DAC PROBE PASS cases=44100,48000,96000,48000-zero-volume,baseline-no-setcur'; do
  if ! grep -Fq "$marker" "$WORK/run.log"; then
    echo "missing Ghidra output marker: $marker" >&2
    cat "$WORK/run.log" >&2
    exit 1
  fi
done

grep 'USOUND RATE-TO-DAC' "$WORK/run.log"
