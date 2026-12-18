#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
AL=${1:-$ROOT/analysis/community/fw/mmm_pp.al}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA_HOME=${JAVA_HOME:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}
export JAVA_HOME
EXPECTED_SHA256=9a7a6c2215b2594e2ef816b8a3e592968921afff7747f3cadbd6e71bf74047d6

[ -f "$AL" ] || { echo "missing mmm_pp.al: $AL" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
actual=$(shasum -a 256 "$AL" | awk '{print $1}')
[ "$actual" = "$EXPECTED_SHA256" ] || { echo "mmm_pp.al SHA-256 $actual != $EXPECTED_SHA256" >&2; exit 1; }

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-mmm-pp-op4.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" mmmppop4 \
    -import "$AL" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript LoadAP.java "$AL" \
    -postScript RunMmmPpOp4Probe.java "$AL" \
    >"$WORK/run.log" 2>&1 || { cat "$WORK/run.log" >&2; exit 1; }

for marker in \
  'gate-0-contextstate-2-all-success call#0 module=5 a0=0 dest=0x9fc2e600 length-ptr=0x9fc097f0 *length=0x200 op=4 slot-index=3' \
  'gate-0-contextstate-2-all-success call#1 module=5 a0=0 dest=0x9fc2e000' \
  'gate-0-first-fails result: calls=1 produced=0' \
  'fail-after-prior-success-b8-15 result: calls=1 produced=0 slot-index=1 state+0xb4=0 state+0xb8=16 state+0xbc=1' \
  'context-state-1 result: calls=0' \
  'MMM_PP OP4 PCODE COMPLETE'; do
  grep -Fq "$marker" "$WORK/run.log" || { echo "missing marker: $marker" >&2; cat "$WORK/run.log" >&2; exit 1; }
done
grep -F 'MMM_PP' "$WORK/run.log" | sed 's/^INFO  RunMmmPpOp4Probe.java> //; s/ (GhidraScript)$//'
