#!/usr/bin/env bash
# Assembles tools/play_counter/tick_hook.S (binutils, source only, no image is written) and runs the stock
# music.ap tick wrapper FUN_400d4edc followed by the hook on real MIPS16 p-code. The hook is installed in
# emulator memory only. Nothing here touches a device, an image or the SD card.
set -euo pipefail

ROOT=${M30_REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA_HOME=${JAVA_HOME:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}
export JAVA_HOME
AP=$ROOT/analysis/stock/fw/music.ap
EXPECTED_SHA=faa6b68a68de78ef45c2a9d9ad664b6b6310a93f21f9a07b29467827abd49193
AS=${MIPS_AS:-mipsel-linux-gnu-as}
LD=${MIPS_LD:-mipsel-linux-gnu-ld}
OBJCOPY=${MIPS_OBJCOPY:-mipsel-linux-gnu-objcopy}

[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
actual=$(shasum -a 256 "$AP" | awk '{print $1}')
[ "$actual" = "$EXPECTED_SHA" ] || { echo "music.ap SHA-256 $actual != $EXPECTED_SHA" >&2; exit 1; }

WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-tick-count.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project" "$WORK/scripts"
cp "$ROOT/tools/ghidra/LoadAP.java" "$ROOT/tools/ghidra/RunTickCountProbe.java" "$WORK/scripts/"

"$AS" -mips32 -mips16 -o "$WORK/hook.o" "$ROOT/tools/play_counter/tick_hook.S"
"$LD" -T "$ROOT/tools/play_counter/tick_hook.ld" -o "$WORK/hook.elf" "$WORK/hook.o"
"$OBJCOPY" -O binary "$WORK/hook.elf" "$WORK/hook.bin"

GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$WORK/home}" \
  "$GHIDRA" "$WORK/project" tickcount \
    -import "$AP" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis \
    -scriptPath "$WORK/scripts" -postScript LoadAP.java "$AP" \
    -postScript RunTickCountProbe.java "$WORK/hook.bin" >"$WORK/run.log" 2>&1 \
  || { cat "$WORK/run.log" >&2; exit 1; }

expect() {
  grep -Eq "$1" "$WORK/run.log" || { echo "missing: $1" >&2; cat "$WORK/run.log" >&2; exit 1; }
}
expect 'A1 start +elapsed=1000 +new=false v0=0 total-calls=1 counts=0 flags=0x8 total-cell=200000'
expect 'A2 just below half +elapsed=99999 .* counts=0 '
expect 'A3 exactly half +elapsed=100000 .* counts=1 flags=0x48 '
expect 'A4 later in the track +elapsed=120000 .* counts=0 flags=0x48 '
expect 'A5 restart \(no new-track bit\) +elapsed=500 .* counts=0 flags=0x48 '
expect 'A6 half again after restart +elapsed=150000 .* counts=0 flags=0x48 '
expect 'A7 new track detected +elapsed=300 +new=true .* counts=0 flags=0x19 total-cell=0'
expect 'A8 second track start +elapsed=400 .* total-calls=1 counts=0 flags=0x18 total-cell=180000'
expect 'A9 second track at half +elapsed=90000 .* counts=1 flags=0x58 '
expect 'B1 sub-item at 150 s .* counts=0 '
expect 'C1 paused at 150 s .* total-calls=0 counts=0 '
expect 'D1 total unknown +elapsed=150000 .* total-calls=1 counts=0 .* total-cell=0'
expect 'E1 at half, cell filled +elapsed=100000 .* total-calls=0 counts=1 flags=0x48 '
expect 'TICKCOUNT F stock v0=0 hooked v0=0 SAME'
echo "TICK COUNT PROBE PASS hook=$(wc -c <"$WORK/hook.bin" | tr -d ' ') bytes"
