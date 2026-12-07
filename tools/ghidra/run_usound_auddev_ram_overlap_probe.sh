#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT=$(cd "$(dirname "$0")/../.." && pwd)
FIRMWARE_ROOT=${FIRMWARE_ROOT:-$REPO_ROOT/analysis/community/fw}
AUDDEV=${1:-$FIRMWARE_ROOT/aud_dev.drv}
USOUND=${2:-$FIRMWARE_ROOT/usound.drv}
EXPECTED_AUDDEV_SHA256=3349287198faaa90a503353673674d5628e85711db9ee16217db5a803484f09c
EXPECTED_USOUND_SHA256=e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA_HOME_OVERRIDE=${JAVA_HOME_OVERRIDE:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}

[ -f "$AUDDEV" ] || { echo "missing audio-device driver: $AUDDEV" >&2; exit 1; }
[ -f "$USOUND" ] || { echo "missing USB Audio driver: $USOUND" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }

actual_auddev_sha256=$(shasum -a 256 "$AUDDEV" | awk '{print $1}')
[ "$actual_auddev_sha256" = "$EXPECTED_AUDDEV_SHA256" ] || {
  echo "aud_dev.drv SHA-256 $actual_auddev_sha256 != $EXPECTED_AUDDEV_SHA256" >&2
  exit 1
}
actual_usound_sha256=$(shasum -a 256 "$USOUND" | awk '{print $1}')
[ "$actual_usound_sha256" = "$EXPECTED_USOUND_SHA256" ] || {
  echo "usound.drv SHA-256 $actual_usound_sha256 != $EXPECTED_USOUND_SHA256" >&2
  exit 1
}

PROBE_DIR=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-ghidra-usound-auddev-overlap.XXXXXX")
trap 'rm -rf "$PROBE_DIR"' EXIT
mkdir -p "$PROBE_DIR/home" "$PROBE_DIR/project"

if ! JAVA_HOME="$JAVA_HOME_OVERRIDE" \
  JAVA_TOOL_OPTIONS="-Duser.home=$PROBE_DIR/home" \
  "$GHIDRA" "$PROBE_DIR/project" usoundauddevoverlap \
    -import "$AUDDEV" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$REPO_ROOT/tools/ghidra" \
    -postScript RunUsoundAuddevRamOverlapProbe.java "$AUDDEV" "$USOUND" \
    >"$PROBE_DIR/run.log" 2>&1; then
  cat "$PROBE_DIR/run.log" >&2
  exit 1
fi

if ! grep -Fq 'USOUND/AUDDEV SHARED-RAM P-CODE PASS' "$PROBE_DIR/run.log"; then
  cat "$PROBE_DIR/run.log" >&2
  exit 1
fi

grep -E 'AUDDEV_STATE_|USOUND_CALLBACK_|USOUND_STAGE_MEMSET|SHARED_RAM_OVERLAP|USOUND/AUDDEV SHARED-RAM P-CODE PASS' \
  "$PROBE_DIR/run.log"
