#!/usr/bin/env bash
# Static p-code probes behind docs/findings-play-counter-feasibility.md (stock music.ap and mengine.ap).
# Real MIPS16 code runs in disposable Ghidra projects; helper calls that leave the probed function are
# synthetic and listed in each probe's SYNTHETIC line. Nothing here touches a device or the SD card.
set -euo pipefail

ROOT=${M30_REPO_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}
SCRIPT_DIR=${M30_GHIDRA_SCRIPT_DIR:-$ROOT/tools/ghidra}
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-ghidra-play-counter.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

MUSIC_AP=$ROOT/analysis/stock/fw/music.ap
MUSIC_SHA=faa6b68a68de78ef45c2a9d9ad664b6b6310a93f21f9a07b29467827abd49193
MENGINE_AP=$ROOT/analysis/stock/fw/mengine.ap
MENGINE_SHA=1340bac3cb68043f7a9651ee7959c2f502e6759c7debe0626f07ef9231896d4d

[ -x "$GHIDRA" ] || { echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2; exit 1; }
mkdir -p "$WORK/scripts"
cp "$SCRIPT_DIR/LoadAP.java" "$SCRIPT_DIR"/Run{PlayKey,OpenFileSetup,EofPathA,EofPathB,TrackChange,NextKey,PrevKey,TrackRepeat,MusicTotalTimeQuery}Probe.java "$WORK/scripts/"

check_sha() {
  local file=$1 expected=$2 actual
  actual=$(shasum -a 256 "$file" | awk '{print $1}')
  [ "$actual" = "$expected" ] || { echo "SHA-256 mismatch for $file: $actual" >&2; exit 1; }
}

# run_probe LABEL AP SCRIPT [ARG]: runs one probe, leaves its log in $WORK/LABEL.log
run_probe() {
  local label=$1 ap=$2 script=$3 arg=${4:-}
  local project="$WORK/$label/project" home="$WORK/$label/home" log="$WORK/$label.log"
  mkdir -p "$project" "$home"
  if ! GHIDRA_JAVA_OPTIONS="${GHIDRA_JAVA_OPTIONS:--Duser.home=$home}" "$GHIDRA" "$project" "m30pc-$label" \
    -import "$ap" -loader BinaryLoader -processor 'MIPS:LE:32:default' -noanalysis \
    -scriptPath "$WORK/scripts" -postScript LoadAP.java "$ap" \
    -postScript "$script" $arg >"$log" 2>&1; then cat "$log" >&2; exit 1; fi
}

expect() {
  local log=$1 pattern=$2
  grep -Eq "$pattern" "$WORK/$log.log" || { echo "missing in $log: $pattern" >&2; cat "$WORK/$log.log" >&2; exit 1; }
}

check_sha "$MUSIC_AP" "$MUSIC_SHA"
check_sha "$MENGINE_AP" "$MENGINE_SHA"

run_probe key_changed "$MUSIC_AP" RunPlayKeyProbe.java changed
run_probe key_same "$MUSIC_AP" RunPlayKeyProbe.java same
expect key_changed 'KEY PROBE PASS case=changed .* key@9fc15590=true key@9fc15634=true'
expect key_same 'KEY PROBE PASS case=same .* key@9fc15590=true key@9fc15634=false'

run_probe open "$MUSIC_AP" RunOpenFileSetupProbe.java
expect open 'CASE k0 same-type +play=ok +ret=1 active-copy=true'
expect open 'CASE k0 same-type +play=FAIL +ret=0 active-copy=false'
expect open 'CASE k1 same-type +\+60==0 +ret=0 active-copy=false'
expect open 'CASE k0 new-type play=ok db4=0 +ret=0 active-copy=true'

run_probe eofa "$MUSIC_AP" RunEofPathAProbe.java
expect eofa 'A-CASE mode0 plain elapsed==total +msgs=\[0x318\]'
expect eofa 'A-CANARY PASS natural-end-message-path address=0x9fc15fec size=0x14 preserved=yes'
expect eofa 'A-CASE mode0 plain elapsed==total-1000 +msgs=\[\]'
expect eofa 'A-CASE mode1 plain elapsed==total +msgs=\[\]'
expect eofa 'A-CASE mode2 plain elapsed==total +msgs=\[\]'

run_probe eofb "$MENGINE_AP" RunEofPathBProbe.java
expect eofb 'B-CASE stopped, last==total +calls=\[file_switch\(0,4,0\)@poll0\]'
expect eofb 'B-CANARY PASS natural-end-file-switch-path address=0x9fc15fec size=0x14 preserved=yes'
expect eofb 'B-CASE stopped, last=total-3000 +calls=\[\]'
expect eofb 'B-CASE playing, stalled 13 polls +calls=\[6011114c@poll11\]'

run_probe track "$MUSIC_AP" RunTrackChangeProbe.java
expect track 'at fetch: elapsed=300 last=300 total=200000 key=0102030405060708'
expect track 'exit +: elapsed=300 last=300 total=0 key=1112131415161718 fetch-calls=1'
expect track 'COUNTER-INPUT PASS elapsed-cell=0x9fc15420 elapsed=99999 total-cell=0x9fc1541c total=200000 .* would-count=false'
expect track 'COUNTER-INPUT PASS elapsed-cell=0x9fc15420 elapsed=100000 total-cell=0x9fc1541c total=200000 .* would-count=true'
expect track 'COUNTER-INPUT PASS elapsed-cell=0x9fc15420 elapsed=100001 total-cell=0x9fc1541c total=200000 .* would-count=true'

run_probe total_query "$MUSIC_AP" RunMusicTotalTimeQueryProbe.java "$MUSIC_AP"
expect total_query 'MUSIC TOTAL-TIME QUERY P-CODE PASS wrapper=0xbfc16484 service=0xbfc16408 msg=0x32c '

run_probe nextkey "$MUSIC_AP" RunNextKeyProbe.java
expect nextkey 'NEXT-KEY plain mode0 idx0 count1 +msgs=\[0x318\] .* flags=0x0'
expect nextkey 'NEXT-KEY plain mode2 idx0 count1 +msgs=\[0x318\] .* flags=0x0'

run_probe prevkey "$MUSIC_AP" RunPrevKeyProbe.java
expect prevkey 'PREV-KEY plain mode0 idx2 count5 +msgs=\[0x319\] calls=\[\] idx-after=2 flags=0x0'
expect prevkey 'PREV-KEY plain mode2 elapsed|PREV-KEY plain mode0 elapsed 100ms +msgs=\[0x319\] calls=\[\] idx-after=2 flags=0x0'
expect prevkey 'PREV-KEY sub-item mode0 idx2 count5 +msgs=\[\] calls=\[405151a0\(a0=1\)\] idx-after=1 flags=0x6000'
expect prevkey 'PREV-KEY sub-item mode0 idx0 count1 +msgs=\[0x319\] calls=\[40394eb4\(a0=0\)\] idx-after=255 flags=0x0'

run_probe repeat "$MUSIC_AP" RunTrackRepeatProbe.java
expect repeat 't3 bit still set\] at fetch: elapsed=600 last=600 total=0'
expect repeat 't3 bit clear\] exit +: elapsed=600 last=600 total=0 key=1112131415161718 fetch-calls=0'

echo 'PLAY COUNTER PROBES PASS key-chain open-setup eof-path-a eof-path-b track-change half-time-inputs total-query next-key prev-key repeat-ticks'
