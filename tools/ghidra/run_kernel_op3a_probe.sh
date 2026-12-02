#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KERNEL=${1:-$ROOT/analysis/community/fw/kernel.drv}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
EXPECTED=58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6

if [ ! -f "$KERNEL" ]; then
  echo "missing kernel.drv: $KERNEL" >&2
  exit 1
fi

if [ ! -x "$GHIDRA" ]; then
  echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2
  exit 1
fi

ACTUAL=$(shasum -a 256 "$KERNEL" | awk '{print $1}')
if [ "$ACTUAL" != "$EXPECTED" ]; then
  echo "kernel.drv SHA-256 mismatch: $ACTUAL" >&2
  exit 1
fi

if [ -z "${JAVA_HOME:-}" ] && command -v brew >/dev/null 2>&1; then
  JAVA_PREFIX=$(brew --prefix openjdk@25 2>/dev/null || true)
  JAVA_HOME="$JAVA_PREFIX/libexec/openjdk.jdk/Contents/Home"
fi

if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/java" ]; then
  export JAVA_HOME
  PATH="$JAVA_HOME/bin:$PATH"
  export PATH
fi

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-kernel-op3a.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

if ! JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-Duser.home=$WORK/home" \
  "$GHIDRA" "$WORK/project" kernelop3a \
    -import "$KERNEL" \
    -loader BinaryLoader \
    -processor 'MIPS:LE:32:default' \
    -noanalysis \
    -scriptPath "$ROOT/tools/ghidra" \
    -postScript MapSegments.java 1 \
      "$KERNEL" 0xbfc07e00 0x200 0xb00 1 \
    -postScript MapSegments.java 1 \
      "$KERNEL" 0x5100 0x4300 0x600 1 \
    -postScript RunKernelOp3AProbe.java "$KERNEL" \
    >"$WORK/run.log" 2>&1; then
  cat "$WORK/run.log" >&2
  exit 1
fi

if ! grep -Fq 'KERNEL OP3A PROBE COMPLETE' "$WORK/run.log"; then
  cat "$WORK/run.log" >&2
  exit 1
fi

grep -E 'KERNEL OP3A input=|KERNEL OP3A PROBE COMPLETE' "$WORK/run.log"
