#!/usr/bin/env bash
# Assembles tools/letter_jump/entry_hook.S (binutils, source only, no image is written) and runs the stock
# browser.ap folder-list handler FUN_40d14f14 with and without the entry hook on real MIPS16 p-code.
# The hook is installed in emulator memory only. Nothing here touches a device, an image or the SD card.
set -euo pipefail

ROOT=${M30_REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA_HOME=${JAVA_HOME:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}
export JAVA_HOME
AP=$ROOT/analysis/stock/fw/browser.ap
EXPECTED_SHA=b6e25204d0844b3731292016936b327d70c958e8f2ba46c59216c7633eb8f2f4
AS=${MIPS_AS:-mipsel-linux-gnu-as}
LD=${MIPS_LD:-mipsel-linux-gnu-ld}
OBJCOPY=${MIPS_OBJCOPY:-mipsel-linux-gnu-objcopy}

[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
actual=$(shasum -a 256 "$AP" | awk '{print $1}')
[ "$actual" = "$EXPECTED_SHA" ] || { echo "browser.ap SHA-256 $actual != $EXPECTED_SHA" >&2; exit 1; }

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-letter-hook.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project" "$WORK/scripts"
cp "$ROOT/tools/ghidra/LoadAP.java" "$ROOT/tools/ghidra/RunLetterJumpHookProbe.java" "$WORK/scripts/"

"$AS" -mips32 -mips16 -o "$WORK/hook.o" "$ROOT/tools/letter_jump/entry_hook.S"
"$LD" -T "$ROOT/tools/letter_jump/entry_hook.ld" -o "$WORK/hook.elf" "$WORK/hook.o"
"$OBJCOPY" -O binary "$WORK/hook.elf" "$WORK/hook.bin"

GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" letterhook \
    -import "$AP" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis \
    -scriptPath "$WORK/scripts" -postScript LoadAP.java "$AP" \
    -postScript RunLetterJumpHookProbe.java "$WORK/hook.bin" >"$WORK/run.log" 2>&1 \
  || { cat "$WORK/run.log" >&2; exit 1; }

expect() {
  grep -Eq "$1" "$WORK/run.log" || { echo "missing: $1" >&2; cat "$WORK/run.log" >&2; exit 1; }
}
expect 'GUARD msg=0x2705 flag=0->0 .* EQUAL-TO-STOCK'
expect 'GUARD msg=0x2705 flag=1->0 hooked\[v0=0 calls=\[\]\] DIFFERS'
expect 'GUARD msg=0x2707 flag=0->1 hooked\[v0=0 calls=\[SCAN\(a0=9fc15000,a1=1,a2=2707\)\]\] DIFFERS'
expect 'GUARD msg=0x2707 flag=1->1 hooked\[v0=0 calls=\[SCAN'
for message in 2701 2702 2703 2704 2706; do
  expect "GUARD msg=0x$message flag=1->0 .* EQUAL-TO-STOCK"
done
expect 'GUARD msg=0x2702 flag=0->0 .* EQUAL-TO-STOCK'
expect 'GUARD msg=0x2100 flag=1->1 .* EQUAL-TO-STOCK'
expect 'GUARD msg=0x2708 flag=1->1 .* EQUAL-TO-STOCK'
expect 'GUARD msg=0x2100 flag=0->0 .* EQUAL-TO-STOCK'
echo "LETTER JUMP HOOK PROBE PASS hook=$(wc -c <"$WORK/hook.bin" | tr -d ' ') bytes"
