#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
AP=${1:-$ROOT/analysis/community/fw/usound.ap}
CONFIG=${2:-$ROOT/analysis/community/fw/config.bin}
DRIVER=${3:-$ROOT/analysis/community/fw/usound.drv}
EXPECTED_AP_SHA256=e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf
EXPECTED_CONFIG_SHA256=900f814711f50446802ee36bcc2d1560df55b9d2fb4e2d964bb35004517b6d19
EXPECTED_DRIVER_SHA256=e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA_HOME=${JAVA_HOME:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}

[ -f "$AP" ] || { echo "missing USOUND AP: $AP" >&2; exit 1; }
[ -f "$CONFIG" ] || { echo "missing config.bin: $CONFIG" >&2; exit 1; }
[ -f "$DRIVER" ] || { echo "missing USOUND driver: $DRIVER" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }

actual_ap_sha256=$(shasum -a 256 "$AP" | awk '{print $1}')
[ "$actual_ap_sha256" = "$EXPECTED_AP_SHA256" ] || {
  echo "usound.ap SHA-256 $actual_ap_sha256 != $EXPECTED_AP_SHA256" >&2
  exit 1
}
actual_config_sha256=$(shasum -a 256 "$CONFIG" | awk '{print $1}')
[ "$actual_config_sha256" = "$EXPECTED_CONFIG_SHA256" ] || {
  echo "config.bin SHA-256 $actual_config_sha256 != $EXPECTED_CONFIG_SHA256" >&2
  exit 1
}
actual_driver_sha256=$(shasum -a 256 "$DRIVER" | awk '{print $1}')
[ "$actual_driver_sha256" = "$EXPECTED_DRIVER_SHA256" ] || {
  echo "usound.drv SHA-256 $actual_driver_sha256 != $EXPECTED_DRIVER_SHA256" >&2
  exit 1
}

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-ghidra-usound-format-chain.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

JAVA_HOME="$JAVA_HOME" \
JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" m30usoundformatchain \
    -import "$AP" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript LoadAP.java "$AP" \
    -postScript RunUsoundAppFormatConfigProbe.java "$AP" "$CONFIG" "$DRIVER" \
    >"$WORK/run.log" 2>&1 || {
      cat "$WORK/run.log" >&2
      exit 1
    }

for marker in \
  'USOUND APP FORMAT CONFIG SET index=5 len=1 value=00' \
  'USOUND APP TO DRIVER FORMAT P-CODE PASS driver-sha256=e593bdd29c2a96d4d745cf1b5cae4da2ee71c2211c551e415209b18f54e600fc module5-op3=6 driver-setter=6 format-flag@9fc33e20=00 synthetic=module5-dispatch,memcpy' \
  'USOUND APP FORMAT CONFIG P-CODE PASS ap-sha256=e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf config-sha256=900f814711f50446802ee36bcc2d1560df55b9d2fb4e2d964bb35004517b6d19'; do
  if ! grep -Fq "$marker" "$WORK/run.log"; then
    echo "missing Ghidra output marker: $marker" >&2
    cat "$WORK/run.log" >&2
    exit 1
  fi
done

grep -E 'USOUND APP (FORMAT CONFIG (GET|SET|P-CODE PASS)|TO DRIVER FORMAT P-CODE PASS)' "$WORK/run.log"
