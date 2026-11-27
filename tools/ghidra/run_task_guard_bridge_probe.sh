#!/usr/bin/env bash
set -euo pipefail
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
KERNEL=${1:-$ROOT/analysis/community/fw/kernel.drv}
XSYS=${2:-$ROOT/analysis/community/fw/ker_xsys.bin}
WRITER_TASK_ID=31
SELECTOR_INDEX=31
LOOKUP_SLOT=2
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA25_PREFIX=$(brew --prefix openjdk@25 2>/dev/null || true)
JAVA_HOME_25="$JAVA25_PREFIX/libexec/openjdk.jdk/Contents/Home"
JAVA_HOME_FALLBACK=/Library/Java/JavaVirtualMachines/temurin-21.jdk/Contents/Home
[ -x "$JAVA_HOME_25/bin/java" ] || JAVA_HOME_25="$JAVA_HOME_FALLBACK"
[ -x "$JAVA_HOME_25/bin/java" ] || { echo "no usable JDK found" >&2; exit 1; }

EXPECTED_KERNEL=58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6
EXPECTED_XSYS=deaf67edce7eca6397abd1ca91f742ccbe70f451bb4926c75c7e46862e3b2988
[ -f "$KERNEL" ] || { echo "missing kernel.drv: $KERNEL" >&2; exit 1; }
[ -f "$XSYS" ] || { echo "missing ker_xsys.bin: $XSYS" >&2; exit 1; }
[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
KERNEL_SHA=$(shasum -a 256 "$KERNEL" | awk '{print $1}')
XSYS_SHA=$(shasum -a 256 "$XSYS" | awk '{print $1}')
[ "$KERNEL_SHA" = "$EXPECTED_KERNEL" ] || { echo "kernel.drv SHA-256 mismatch: $KERNEL_SHA" >&2; exit 1; }
[ "$XSYS_SHA" = "$EXPECTED_XSYS" ] || { echo "ker_xsys.bin SHA-256 mismatch: $XSYS" >&2; exit 1; }
WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-task-guard-bridge.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/kernel-project" "$WORK/xsys-project" "$WORK/home"
JAVA_HOME="$JAVA_HOME_25" JAVA_TOOL_OPTIONS="-Duser.home=$WORK/home" "$GHIDRA" "$WORK/kernel-project" taskguardwriter \
  -import "$KERNEL" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis \
  -scriptPath "$ROOT/tools/ghidra" \
  -postScript RunKernelTaskCreateProbe.java "$KERNEL" "$LOOKUP_SLOT" "$WRITER_TASK_ID" \
  >"$WORK/kernel.log" 2>&1 || { cat "$WORK/kernel.log" >&2; exit 1; }
grep -F 'KERNEL TASK OP4A PCODE PASS' "$WORK/kernel.log"
GUARD=$(sed -nE 's/.* guard=([0-9a-fA-F]{8}).*/\1/p' "$WORK/kernel.log" | tail -n 1)
[ -n "$GUARD" ] || { cat "$WORK/kernel.log" >&2; echo "task probe did not emit guard value" >&2; exit 1; }
JAVA_HOME="$JAVA_HOME_25" JAVA_TOOL_OPTIONS="-Duser.home=$WORK/home" "$GHIDRA" "$WORK/xsys-project" taskguardreader \
  -import "$XSYS" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis \
  -scriptPath "$ROOT/tools/ghidra" \
  -postScript MapSegments.java 1 "$XSYS" 0xbfc34000 0 0x800 0 \
  -postScript RunKerXsysAlternateStackProbe.java "$XSYS" "$SELECTOR_INDEX" "0x$GUARD" \
  >"$WORK/xsys.log" 2>&1 || { cat "$WORK/xsys.log" >&2; exit 1; }
grep -F 'KER XSYS TASK-GUARD CROSS-CHECK PASS' "$WORK/xsys.log"
for outcome in \
  "label=selector-index-${SELECTOR_INDEX}-below sp-mask=0x1b9ff limit=0x1ba00 path=alternate" \
  "label=selector-index-${SELECTOR_INDEX}-equal sp-mask=0x1ba00 limit=0x1ba00 path=alternate" \
  "label=selector-index-${SELECTOR_INDEX}-above sp-mask=0x1ba01 limit=0x1ba00 path=direct"; do
  grep -F "KER XSYS ALTERNATE STACK PROFILE PASS $outcome" "$WORK/xsys.log" >/dev/null || {
    cat "$WORK/xsys.log" >&2
    echo "missing chained selector outcome: $outcome" >&2
    exit 1
  }
done
[ "$KERNEL_SHA" = "$(shasum -a 256 "$KERNEL" | awk '{print $1}')" ] || { echo "kernel input changed" >&2; exit 1; }
[ "$XSYS_SHA" = "$(shasum -a 256 "$XSYS" | awk '{print $1}')" ] || { echo "xsys input changed" >&2; exit 1; }
echo "KERNEL TASK-GUARD TO XSYS CHAIN PASS writer-task-id=$WRITER_TASK_ID selector-index=$SELECTOR_INDEX guard=0x$GUARD numeric-equality=synthetic lookup-slot=$LOOKUP_SLOT rom-effects=synthetic scheduler-link=not-established"
