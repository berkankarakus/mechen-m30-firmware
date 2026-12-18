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

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-usound-op4.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" usoundop4 \
    -import "$DRIVER" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript FlatLoad.java "$DRIVER" 0xbfc2fe00 0x200 0x26b0 \
    -postScript RunUsoundOp4DataPathProbe.java "$DRIVER" \
    >"$WORK/run.log" 2>&1 || { cat "$WORK/run.log" >&2; exit 1; }

for marker in \
  'S1-consume-before-enough-data consumer request=0x200 return=0x0 count=0xc0->0xc0' \
  'S2-three-packets-then-0x200 consumer request=0x200 return=0x200 count=0x240->0x40' \
  'dest-first-nonzero=0 dest-last-nonzero=191 equals-staging-bytes=true equals-ring-bytes-at-same-index=false' \
  'dest[0..16]=808182838485868788898a8b8c8d8e8f' \
  'USOUND OP4 DATA PATH PROBE COMPLETE'; do
  grep -Fq "$marker" "$WORK/run.log" || { echo "missing marker: $marker" >&2; cat "$WORK/run.log" >&2; exit 1; }
done
if grep -F 'equals-ring-bytes-at-same-index=true' "$WORK/run.log"; then
  echo "unexpected ring-equal copy" >&2
  exit 1
fi
grep -E 'OP4|USOUND OP4' "$WORK/run.log" | sed 's/^INFO  RunUsoundOp4DataPathProbe.java> //; s/ (GhidraScript)$//'
