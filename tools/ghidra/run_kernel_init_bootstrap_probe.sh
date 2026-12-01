#!/usr/bin/env bash
# Run the real ker_init MIPS16 bootstrap with isolated RAM and explicit ROM stubs.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
INIT=${1:?usage: run_kernel_init_bootstrap_probe.sh HASH_MATCHING_KER_INIT.BIN}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
EXPECTED_SHA256=f4c62848fb06ccbe6fba4323c4e29e46791c1abb25af648f0518eb0747492ec8

if [ -z "${JAVA_HOME:-}" ] && command -v brew >/dev/null 2>&1; then
  JAVA_PREFIX=$(brew --prefix openjdk@25 2>/dev/null || true)
  JAVA_HOME="$JAVA_PREFIX/libexec/openjdk.jdk/Contents/Home"
fi
if [ -n "${JAVA_HOME:-}" ] && [ -x "$JAVA_HOME/bin/java" ]; then
  export JAVA_HOME
fi

[ -f "$INIT" ] || { echo "missing ker_init.bin: $INIT" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
actual_sha256=$(shasum -a 256 "$INIT" | awk '{print $1}')
[ "$actual_sha256" = "$EXPECTED_SHA256" ] || {
  echo "unexpected ker_init.bin SHA-256: $actual_sha256" >&2
  exit 1
}
WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-ghidra-ker-init-bootstrap.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"

JAVA_TOOL_OPTIONS="-Duser.home=$WORK/home" "$GHIDRA" "$WORK/project" kerinitbootstrap \
  -import "$INIT" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis \
  -scriptPath "$ROOT/tools/ghidra" \
  -postScript RunKernelInitBootstrapProbe.java "$INIT" >"$WORK/run.log" 2>&1 || {
    cat "$WORK/run.log" >&2
    exit 1
  }

grep -F 'KERNEL INIT BOOTSTRAP PCODE PASS' "$WORK/run.log" || {
  cat "$WORK/run.log" >&2
  exit 1
}
grep -E 'SYNTHETIC (FILL|SETUP|SERVICE)' "$WORK/run.log"
