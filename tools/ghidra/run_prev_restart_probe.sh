#!/usr/bin/env bash
# Assembles tools/prev_restart/prev_restart.S (binutils, source only, no image is written) and runs the
# stock music.ap Previous handler FUN_bfc16718 on real MIPS16 p-code with the wrapper reached through
# the handler's sender pool word. Nothing here touches a device, an image or the SD card.
set -euo pipefail

ROOT=${M30_REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
JAVA_HOME=${JAVA_HOME:-/opt/homebrew/opt/openjdk@25/libexec/openjdk.jdk/Contents/Home}
export JAVA_HOME
MUSIC_AP=$ROOT/analysis/stock/fw/music.ap
MUSIC_SHA=faa6b68a68de78ef45c2a9d9ad664b6b6310a93f21f9a07b29467827abd49193
AS=${MIPS_AS:-mipsel-linux-gnu-as}
LD=${MIPS_LD:-mipsel-linux-gnu-ld}
OBJCOPY=${MIPS_OBJCOPY:-mipsel-linux-gnu-objcopy}

[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
actual=$(shasum -a 256 "$MUSIC_AP" | awk '{print $1}')
[ "$actual" = "$MUSIC_SHA" ] || { echo "music.ap SHA-256 $actual != $MUSIC_SHA" >&2; exit 1; }

WORK_ROOT=${TMPDIR:-/private/tmp}
case "$WORK_ROOT" in
  *[[:space:]]*) WORK_ROOT=/private/tmp ;;
esac
WORK=$(mktemp -d "$WORK_ROOT/m30-prev-restart.XXXXXX")
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$WORK/home" "$WORK/project" "$WORK/scripts"
cp "$ROOT/tools/ghidra/LoadAP.java" "$ROOT/tools/ghidra/RunPrevRestartProbe.java" "$WORK/scripts/"

"$AS" -mips32 -mips16 -o "$WORK/wrap.o" "$ROOT/tools/prev_restart/prev_restart.S"
"$LD" -T "$ROOT/tools/prev_restart/link.ld" -o "$WORK/wrap.elf" "$WORK/wrap.o"
"$OBJCOPY" -O binary "$WORK/wrap.elf" "$WORK/wrap.bin"

GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:+$GHIDRA_JAVA_OPTIONS }-Duser.home=$WORK/home" \
  JAVA_TOOL_OPTIONS="${JAVA_TOOL_OPTIONS:+$JAVA_TOOL_OPTIONS }-Duser.home=$WORK/home" \
  "$GHIDRA" "$WORK/project" prevrestart \
    -import "$MUSIC_AP" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis \
    -scriptPath "$WORK/scripts" -postScript LoadAP.java "$MUSIC_AP" \
    -postScript RunPrevRestartProbe.java "$WORK/wrap.bin" >"$WORK/run.log" 2>&1 \
  || { cat "$WORK/run.log" >&2; exit 1; }

expect() {
  grep -Eq "$1" "$WORK/run.log" || { echo "missing: $1" >&2; cat "$WORK/run.log" >&2; exit 1; }
}
expect 'WRAPPER bytes=[0-9]+ at 0x40495180 pool 0xbfc16810 -> 0x40495181'
expect 'PREV-RESTART plain elapsed 100ms +msgs=\[0x319\] calls=\[\] idx-after=2 flags=0x0'
expect 'PREV-RESTART plain elapsed 5000ms +msgs=\[0x319\] calls=\[\] idx-after=2 flags=0x0'
expect 'PREV-RESTART plain elapsed 5001ms +msgs=\[0x312, 0x311\] calls=\[\] idx-after=2 flags=0x0'
expect 'PREV-RESTART plain elapsed 100000ms +msgs=\[0x312, 0x311\] calls=\[\] idx-after=2 flags=0x0'
expect 'PREV-RESTART plain mode1 elapsed 100000ms +msgs=\[0x312, 0x311\]'
expect 'PREV-RESTART sub-item idx2 elapsed 100000ms +msgs=\[\] calls=\[405151a0\(a0=1\)\] idx-after=1 flags=0x6000'
expect 'PREV-RESTART sub-item exit elapsed 100000ms +msgs=\[0x319\] calls=\[40394eb4\(a0=0\)\] idx-after=255 flags=0x0'
expect 'PREV-RESTART sub-item exit elapsed 100ms +msgs=\[0x319\]'
expect 'PREV-RESTART paused elapsed 100000ms +msgs=\[0x319\]'
expect 'PREV-RESTART stopped elapsed 100000ms +msgs=\[0x319\]'
expect 'PREV-RESTART fastscan elapsed 100000ms +msgs=\[0x319\]'
echo "PREV RESTART PROBE PASS wrapper=$(wc -c <"$WORK/wrap.bin" | tr -d ' ') bytes"
