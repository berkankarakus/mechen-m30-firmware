#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
VARIANT=${1:?usage: run_mengine_end_position_poll_probe.sh stock|community [mengine.ap]}
AP=${2:-$ROOT/analysis/$VARIANT/fw/mengine.ap}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}

case "$VARIANT" in
  community) EXPECTED=b569605e9f66ef94023cf82d665ae119f6bbb7ed0c9d8f5e6c5be867ce91be49 ;;
  stock) EXPECTED=1340bac3cb68043f7a9651ee7959c2f502e6759c7debe0626f07ef9231896d4d ;;
  *) echo "variant must be stock or community" >&2; exit 2 ;;
esac

ACTUAL=$(shasum -a 256 "$AP" | awk '{print $1}')
if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "SHA-256 mismatch for $AP: $ACTUAL" >&2
  exit 1
fi

if [ ! -x "$GHIDRA" ]; then
  echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2
  exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-mengine-end-position.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

if ! GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" "mengine-end-position-$VARIANT" \
    -import "$AP" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript LoadAP.java "$AP" \
    -postScript RunMengineEndPositionPollProbe.java "$VARIANT" \
    >"$WORK/run.log" 2>&1; then
  cat "$WORK/run.log" >&2
  exit 1
fi

if ! grep -Fq "MENGINE END-POSITION P-CODE PASS variant=$VARIANT" "$WORK/run.log"; then
  cat "$WORK/run.log" >&2
  exit 1
fi

grep -E 'MENGINE END-POSITION (CASE|P-CODE)' "$WORK/run.log"
