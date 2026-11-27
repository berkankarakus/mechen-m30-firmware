#!/usr/bin/env bash
# Execute the real ker_init selector builder against explicitly synthetic ROM data.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
INIT=${1:-$ROOT/analysis/community/fw/ker_init.bin}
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
INPUT_SHA=$(shasum -a 256 "$INIT" | awk '{print $1}')
[ "$INPUT_SHA" = "$EXPECTED_SHA256" ] || {
  echo "ker_init.bin SHA-256 $INPUT_SHA != $EXPECTED_SHA256" >&2
  exit 1
}

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-ghidra-ker-init-selector.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project"
JAVA_TOOL_OPTIONS="-Duser.home=$WORK/home" "$GHIDRA" "$WORK/project" kerinitselector \
  -import "$INIT" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis \
  -scriptPath "$ROOT/tools/ghidra" \
  -postScript RunKernelInitSelectorProbe.java "$INIT" >"$WORK/run.log" 2>&1 || {
    cat "$WORK/run.log" >&2
    exit 1
  }

for expected in \
  'label=second-lookup-3 index=5 first=2 mapped=10 second=3 path=fixed-rom-boundary selector=19 descriptor=0x13579bdf' \
  'label=second-lookup-4 index=5 first=2 mapped=11 second=4 path=fixed-rom-boundary selector=20 descriptor=0x2468ace0' \
  'label=first-lookup-3 index=5 first=3 mapped=10 second=3 path=fixed-rom-boundary selector=27 descriptor=0xdeadbeef' \
  'label=selector-max-byte index=5 first=31 mapped=31 second=7 path=fixed-rom-boundary selector=255 descriptor=0x55aa55aa' \
  'label=selector-byte-wrap index=5 first=32 mapped=32 second=0 path=fixed-rom-boundary selector=0 descriptor=0xaa55aa55' \
  'label=nonzero-state-guard index=5 first=2 mapped=10 second=3 path=guard-return selector=165 descriptor=0x13579bdf'; do
  grep -Fq "$expected" "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
done
grep -Fq 'label=second-lookup-3 index=5 first=2 mapped=10 second=3 path=fixed-rom-boundary selector=19 descriptor=0x13579bdf final-isa=0 final-ra=0xbfc334f3' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -Fq 'label=nonzero-state-guard index=5 first=2 mapped=10 second=3 path=guard-return selector=165 descriptor=0x13579bdf final-isa=1 final-ra=0x00700101' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -F 'KER INIT SELECTOR PCODE PASS' "$WORK/run.log"
grep 'KER INIT SELECTOR PROFILE PASS' "$WORK/run.log"
AFTER_SHA=$(shasum -a 256 "$INIT" | awk '{print $1}')
[ "$INPUT_SHA" = "$AFTER_SHA" ] || {
  echo "input SHA-256 changed: before=$INPUT_SHA after=$AFTER_SHA" >&2
  exit 1
}
echo "KER INIT INPUT SHA256=$AFTER_SHA"
