#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
MENGINE_AP=${1:-$ROOT/analysis/community/fw/mengine.ap}
MMM_MP_AL=${2:-$ROOT/analysis/community/fw/mmm_mp.al}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
MENGINE_SHA256=b569605e9f66ef94023cf82d665ae119f6bbb7ed0c9d8f5e6c5be867ce91be49
MMM_MP_SHA256=57b541ad791637e30135db6c114da98d5680b5f0907ffabf74bf57fa4977a199

MENGINE_ACTUAL=$(shasum -a 256 "$MENGINE_AP" | awk '{print $1}')
if [ "$MENGINE_ACTUAL" != "$MENGINE_SHA256" ]; then
  echo "SHA-256 mismatch for $MENGINE_AP: $MENGINE_ACTUAL" >&2
  exit 1
fi

MMM_MP_ACTUAL=$(shasum -a 256 "$MMM_MP_AL" | awk '{print $1}')
if [ "$MMM_MP_ACTUAL" != "$MMM_MP_SHA256" ]; then
  echo "SHA-256 mismatch for $MMM_MP_AL: $MMM_MP_ACTUAL" >&2
  exit 1
fi

if [ ! -x "$GHIDRA" ]; then
  echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2
  exit 1
fi

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-mengine-mmmmp-linked.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

if ! GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" menginemmmmplinked \
    -import "$MENGINE_AP" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript LoadAP.java "$MENGINE_AP" \
    -postScript MapMmmMpAlongsideMengine.java "$MMM_MP_AL" \
    -postScript RunMenginePlayOrderProbe.java linked \
    >"$WORK/run.log" 2>&1; then
  cat "$WORK/run.log" >&2
  exit 1
fi

if ! grep -Fq 'MENGINE MMM_MP LINKED P-CODE PASS' "$WORK/run.log"; then
  cat "$WORK/run.log" >&2
  exit 1
fi

grep -E 'MMM_MP (MAP|ADDITIONAL MAP)|MENGINE (MMM_MP|PLAY ORDER)' "$WORK/run.log"
