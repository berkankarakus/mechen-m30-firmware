#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
XSYS=${1:-$ROOT/analysis/community/fw/ker_xsys.bin}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA_HOME=${JAVA_HOME:-${JAVA_HOME_OVERRIDE:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}}
EXPECTED_SHA256=deaf67edce7eca6397abd1ca91f742ccbe70f451bb4926c75c7e46862e3b2988

[ -f "$XSYS" ] || { echo "missing ker_xsys.bin: $XSYS" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
INPUT_SHA=$(shasum -a 256 "$XSYS" | awk '{print $1}')
[ "$INPUT_SHA" = "$EXPECTED_SHA256" ] || {
  echo "ker_xsys.bin SHA-256 $INPUT_SHA != $EXPECTED_SHA256" >&2
  exit 1
}

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-ghidra-vm-record.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/project" "$WORK/home"

JAVA_HOME="$JAVA_HOME" \
GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" vmrecord \
  -import "$XSYS" \
  -loader BinaryLoader \
  -processor 'MIPS:LE:32:default' \
  -noanalysis \
  -scriptPath "$ROOT/tools/ghidra" \
  -postScript MapSegments.java 1 "$XSYS" 0xbfc19580 0 0x800 1 \
  -postScript RunVmRecordServiceProbe.java "$XSYS" \
  >"$WORK/run.log" 2>&1 || {
    cat "$WORK/run.log" >&2
    exit 1
  }

grep -Fq 'VM_READ_VALID_TRAILER PASS' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -Fq 'VM_READ_BAD_TRAILER PASS' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -Fq 'VM_READ_OFFSET PASS' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -Fq 'VM_READ_MULTI_SELECTOR PASS' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -Fq 'VM_READ_PREFIX_VALID PASS stored-payload=0x200 requested=0x2' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -Fq 'VM_READ_PREFIX_VALID PASS stored-payload=0x200 requested=0xe' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -Fq 'VM_READ_PREFIX_BAD_TRAILER PASS stored-payload=0x200 requested=0x2' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -Fq 'VM_WRITE_CHECKSUM PASS payload=0xe stored=0x12 address=0x000d0000' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -Fq 'VM_READ_PREFIX_VALID PASS stored-payload=0xe requested=0xe selector=0xd' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -Fq 'VM_WRITE_CHECKSUM PASS payload=0x200 stored=0x204 address=0x000d0000' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -Fq 'VM_READ_PREFIX_VALID PASS stored-payload=0x200 requested=0xe selector=0xd' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -Fq 'VM_READ_PREFIX_VALID PASS stored-payload=0x200 requested=0x200 selector=0xd' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -Fq 'VM_WRITE_CHECKSUM PASS payload=0x200 stored=0x204' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -Fq 'VM_WRITE_CHECKSUM PASS payload=0x3fc stored=0x400' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -Fq 'VM_WRITE_DIRECT PASS payload=0x3fd stored=0x3fd' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -Fq 'VM RECORD SERVICE P-CODE PASS' "$WORK/run.log" || { cat "$WORK/run.log" >&2; exit 1; }
grep -E 'VM_(READ|WRITE)|VM RECORD SERVICE' "$WORK/run.log"

AFTER_SHA=$(shasum -a 256 "$XSYS" | awk '{print $1}')
[ "$INPUT_SHA" = "$AFTER_SHA" ] || {
  echo "input SHA-256 changed: before=$INPUT_SHA after=$AFTER_SHA" >&2
  exit 1
}
echo "KER_XSYS INPUT SHA256=$AFTER_SHA"
