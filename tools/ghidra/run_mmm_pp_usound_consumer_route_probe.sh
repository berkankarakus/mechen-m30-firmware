#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
AL=${1:-$ROOT/analysis/community/fw/mmm_pp.al}
DRIVER=${2:-$ROOT/analysis/community/fw/usound.drv}
UDISK=${3:-$ROOT/analysis/community/fw/udisk.drv}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
EXPECTED_AL_SHA256=9a7a6c2215b2594e2ef816b8a3e592968921afff7747f3cadbd6e71bf74047d6
EXPECTED_DRIVER_SHA256=e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc
EXPECTED_UDISK_SHA256=afc02a4dcb383d6677eedf243448de848a534f8af67fde1508aec6dd672a14a4

[ -f "$AL" ] || { echo "missing mmm_pp.al: $AL" >&2; exit 1; }
[ -f "$DRIVER" ] || { echo "missing usound.drv: $DRIVER" >&2; exit 1; }
[ -f "$UDISK" ] || { echo "missing udisk.drv: $UDISK" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }

actual_al_sha256=$(shasum -a 256 "$AL" | awk '{print $1}')
actual_driver_sha256=$(shasum -a 256 "$DRIVER" | awk '{print $1}')
actual_udisk_sha256=$(shasum -a 256 "$UDISK" | awk '{print $1}')
[ "$actual_al_sha256" = "$EXPECTED_AL_SHA256" ] || {
  echo "mmm_pp.al SHA-256 $actual_al_sha256 != $EXPECTED_AL_SHA256" >&2
  exit 1
}
[ "$actual_udisk_sha256" = "$EXPECTED_UDISK_SHA256" ] || {
  echo "udisk.drv SHA-256 $actual_udisk_sha256 != $EXPECTED_UDISK_SHA256" >&2
  exit 1
}
[ "$actual_driver_sha256" = "$EXPECTED_DRIVER_SHA256" ] || {
  echo "usound.drv SHA-256 $actual_driver_sha256 != $EXPECTED_DRIVER_SHA256" >&2
  exit 1
}

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-mmm-pp-usound-consumer.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

if ! GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" mmmppusoundconsumer \
    -import "$AL" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript LoadAP.java "$AL" \
    -postScript VerifyMmmPpUsoundConsumerRoute.java "$AL" "$DRIVER" "$UDISK" \
    >"$WORK/run.log" 2>&1; then
  cat "$WORK/run.log" >&2
  exit 1
fi

if ! grep -Fq 'MMM_PP SLOT-5 OP-4 ROUTE STATIC PASS' "$WORK/run.log"; then
  cat "$WORK/run.log" >&2
  exit 1
fi

grep -F 'MMM_PP SLOT-5 OP-4 ROUTE STATIC PASS' "$WORK/run.log"
