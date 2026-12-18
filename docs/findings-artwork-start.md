<!-- Statik analiz bulgusu (cihazda test edilmedi). Alt ajan çıktısı; ana oturum şunu baytlardan doğruladı: mengine.ap içinde `li 5000` (82f3 086a) yalnızca 0x3a64'te, community ve stock aynı, aday 0x3a64-0x3a67'de farklı; `_play` içinde mod 3 yolunda -5000 (0x78 0xec 0xff 0xff) ofseti. Diğer iddialar ajanın okumasına dayanır; VERIFIED = dump veya baytta okundu, HYPOTHESIS = çıkarım. Kaynak: m30-work/findings/artwork_start.md. -->

# Artwork start delay and Previous-key findings (read-only discovery)

Labels: VERIFIED = read in code/bytes. HYPOTHESIS = inferred.
Dumps: M = ghidra/mengine_community.c, U = ghidra/music_community.c (line numbers are file lines).
Address mapping: LoadAP table at 0x100..0x1000 (12-byte {file_off, load_addr, size}), resident via header 0x08.
Mapper script used: scratchpad map.py (same rule as tools/ghidra/LoadAP.java).

## 1. Where the delay can come from

### Engine side (mengine.ap, mmm_mp.al) - runs BEFORE the UI sees the reply
- VERIFIED: dispatcher FUN_60090d64 (M:321). Ids follow SDK app_msg.h order from 0x300:
  0x311 PLAY -> FUN_600911b0 (M:506) -> ptr 0x60091204 = 0x60190eec = _play (FUN_60190eec, M:1455).
  0x318 PLAY_NEXT -> FUN_6009134c (M:612); 0x319 PLAY_PREV -> FUN_60091370 (M:624); both -> FUN_600912cc (M:589)
  -> mengine_file_switch (ptr 0x60091344 = 0x60191368) -> reply via 0xbfc1197c.
- VERIFIED: _play (M:1455) calls FUN_60190d58 (M:1375: set file) -> FUN_60150fec (M:1273): mmm_mp_cmd 0x11 SET_FILE,
  0x2a, 0x13 MEDIA_INFO; then cmd 0x19 PLAY (M:1507); only then reply (FUN_600911b0 -> 0xbfc1197c).
  Same order as SDK mengine_play_deal.c _set_file/_get_file_info/_play and mengine_message_done.c mengine_play
  (reply after _play). The UI send_sync_msg blocks until that reply.
- SDK reference only (not M30-binary proof): `music_scene_playing.c::_scene_play_init` calls `music_play()` before
  `_playing_loop_deal`. Do not use this SDK order alone to claim that every M30 `0x311` handoff precedes artwork.
- VERIFIED: engine has no tag/artwork code of its own: no "APIC", "ID3", "PICTURE", "image/jpeg", "ALBUM.PIC",
  "mmm_id.al" strings in mengine.ap (only "mmm_mp.al"). mmm_mp.al and mmm_id.al are byte-identical to stock
  (sha256 57b541ad.. and 04fa4563..). Any ID3 skipping inside SET_FILE/MEDIA_INFO is stock behaviour in the
  unchanged parser/DSP libs, so it cannot be what the community changed.
- VERIFIED: the 7 mengine diff regions (248 B) are not artwork. Mapped: 0x98c/0xabc -> 0xbfc1168c/0xbfc117bc in
  FUN_bfc11504 (M:7062, resident periodic status/FF handler); 0x30ae,0x30fe,0x3160 -> 0x60150dae/dfe/e60 (FUN_60150d78,
  FUN_60150dd4, entry of func_0x60150e60); 0x3332 -> 0x60151032 in FUN_60150fec; 0x3404-0x34db (216 B) ->
  0x60151104-0x601511db = FUN_6015111c (M:1322): reads index*0x1a00 records (0xe00 + 0xa0c bytes) from a file,
  i.e. a table loader, not tag parsing. HYPOTHESIS: DSP/EQ/frequency table work.
- Conclusion (b) engine-side artwork scan: not present in community diff. Any engine-side delay is identical to stock.

### UI side (music.ap) - scene loop and conditional play handoff
- VERIFIED chain per track (UI thread):
  FUN_4011508c playing loop (U:1158): flag 0x200 -> FUN_400d4edc (engine status) -> flag 1 -> FUN_400951e4 (U:681)
  -> FUN_401d51b8 = play_scene_getid3 (U:2222) -> get_id3_info = FUN_781db200 (U:27153, ptr at 0x401d52cc = 0x781db201)
  -> per-format parser; sets apic_type (+0x1e) and offset (+0x28), flag |= 4.
  Then FUN_40154ddc = play_scene_paint (U:1345, called U:1208): if flag 0x10 and 4 -> FUN_40154c00 (U:1262)
  -> FUN_480546e8 (U:9135) = music_paint_albumart analogue; then FUN_4805447c (U:9026) blits.
- VERIFIED: FUN_480546e8 differs from the SDK: it does sys_load_mmm("mmm_id.al") (string at 0x480549f0), mmm_id_cmd
  open (cmd 0) / set info (2) / decode (7) / close (1), and NO sys_os_time_dly(2) polling loop (the only
  (2,0,0,0x31) calls are in unrelated fns at U:1245, 5097, 5494, 15688). Decode is therefore a blocking
  mmm_id_cmd in the UI thread. Result goes to a cache file ALBUM.PIC (string 0x48054a28; header 'O','K'+x,y,w,h,
  then RGB565 w*h*2, limit 45000 B = 150x150 test at FUN_4805447c U:9077), which FUN_4805447c re-reads and blits.
  The ALBUM.PIC cache already exists in stock (same strings/pointers).
- VERIFIED conditional order in `FUN_40154ddc`: at `0x401551d6`, global flag `0x10` enters the refresh block; if flag
  `0x04` is also set, it calls `FUN_40154c00`, which synchronously calls `FUN_480546e8`. At `0x401551e6`, flag
  `0x800` controls whether the following call is skipped. When `0x800` is clear, the call at `0x401551ea` reaches
  pointer `0x40155348 = 0xbfc16589` (`FUN_bfc16588`), whose body sends message `0x311`. Thus this reachable branch
  orders artwork decode before that `0x311` send. When `0x800` is set, this `0x311` call is skipped; a later,
  separate `0x800` branch calls `FUN_40614f9c`, which sends `0x337`, not `0x311`.
- The checked-in `tools/ghidra/run_artwork_play_order_probe.sh` executes the real `FUN_40154ddc` with separate,
  synthetic UI-event and player-state flags (`0x08` and `0x14`). It confirms the wrapper event order
  `FUN_40154c00 -> FUN_bfc16588 -> post-play 0x32d wrapper -> artwork blit`. The probe stubs the artwork wrapper,
  play wrapper, and surrounding boundaries; it proves conditional control-flow reachability, not decode duration,
  real message delivery, or that these flags occur on first play.
- VERIFIED ID3/FLAC artwork locating (UI thread, music.ap banks, not mmm_mp): 
  FUN_71412a9c (U:19762) ID3v2 header; FUN_714125ac (v2.2 frames, U:19574) and FUN_714127dc (v2.3/2.4, U:19666) stop after
  <7 text frames; for APIC they read at most 0x80 bytes of the frame and look for FFD8 with FUN_71412790 (U:19641,
  max 128-byte window), then seek-skip with FUN_781db4d8 (U:27273; seek + 512-byte read). FLAC: FUN_714d284c (U:20706) reads
  PICTURE block, 128-byte window search (FUN_714d2800), block walker FUN_714d266c (U:20602). ID3v1: FUN_713d25b0 (U:19455).
  So the APIC scan is bounded and cheap (a handful of 512-byte SD reads); it does not read the whole picture.
- Handoff conclusion: on the conditional path above, the blocking decode is called before the `0x311` wrapper, so its
  runtime can delay that particular message handoff. The flag producer/caller that makes this the first-play path
  has not been identified; this does not prove that artwork delays every initial start or that it starves audio.
- HYPOTHESIS (not measured): perceived "start delay" = UI frozen (no repaint, time stuck at 0:00, keys unserviced) for the
  whole decode, plus possible CPU/SD (FS lock 0x33/0x34 pairs) contention starving the engine thread and the DSP feed.
  Needs on-device timing (log sys time before/after FUN_480546e8) to separate these.

## 2. Community diff regions that implement the fallback (music.ap, 42 regions)

VERIFIED hook: music.ap file 0xed50 (4 B, 4e6a58c1 -> 20f10610 = extended B) at 0x48054850 inside FUN_480546e8, on the
branch where decode status byte (+0x11) == 0xFF (stock: write 'N','O' to cache = "no art"). File 0xefa0-0xeff3 (84 B,
stock zero fill) at 0x48054aa0-0x48054af3 = new trampoline: it re-executes the displaced li 'N'/li 'O' stores,
then jumps through literal at 0x48054af0 = 0x7111295d = FUN_7111295e (U:16736), and returns via literal 0x48054aec =
0x48054859 (back into FUN_480546e8). The exact instruction-level logic of the cave is HYPOTHESIS (no MIPS16e
disassembler here; I read the bytes and the Ghidra "indirect jump" note at U:9207), the two literals are VERIFIED.
FUN_7111295e has the same argument list as FUN_480546e8 (mode, offset, in-region, out-region), so it is a drop-in.

Fallback body (all UI thread, music.ap banks, no DSP/engine involvement; VERIFIED by addresses):
- 0x16550-0x168fb (940 B) -> 0x71112750-0x711128fb: FUN_71112752, FUN_71112782 (U:16620). Bounds: target window w,h in 1..0x96
  (150); JPEG must have 1 or 3 components (+0x13); block count after FUN_71892538 (ceil-div by sampling*8) must be
  < 0x1000 (4096 blocks of 8x8 MCU units, about <=1024x1024 for 4:2:0); output = (width>>3, height>>3), i.e. 1/8
  DC-only style downscale, then fit to <=150x150. Whether decode is DC-only is HYPOTHESIS from the >>3 sizes.
- FUN_7111295e (U:16736, unchanged bytes): opens the file, sets up reader (+0xc = 0xc000 byte budget, HYPOTHESIS meaning),
  calls FUN_71892b2c/FUN_71892c04, FUN_71112782, then FUN_71752a44 (U:23225) writes ALBUM.PIC ('OK' header + RGB565).
  Sets flag |= 4 when ok.
- 0x20410-0x20ad7 -> 0x71752510-0x71752bd7: FUN_71752510 (U:23012) (output/colour conversion),
  FUN_71752a44, FUN_71752b14 (U:23282: header probe, w < 0x281, 3 components), FUN_71752b98 (file open helper).
- 0x2240c-0x22abb, 0x22c0d-0x2335f, 0x2340c-0x239db -> banks 0x7185/0x7189/0x718d: JPEG core: FUN_718d26b8 (U:25424) marker
  loop (SOI 0xFFD8 search, SOF0 0xC0 case, DHT FUN_718d252c), FUN_718d2990 (U:25636), FUN_7189273c (U:24871), FUN_71892xxx
  helpers, FUN_7185283c (U:24496). VERIFIED these hold the JPEG parser; exact per-function role HYPOTHESIS.
- Metadata scan changes (also UI thread): 0x1a6b0-0x1a81f (ID3v1, FUN_713d25b0), 0x1aeac-0x1b00b (FUN_714125ac),
  0x1b090-0x1b0cb (FUN_71412790 FFD8 window), 0x1b0dc-0x1b313 (FUN_714127dc APIC), 0x1c66c-0x1c7f7 (FLAC walker/PICTURE),
  0x1b600-0x1bde0, 0x1bffc-0x1c377, 0x1cac4-0x1d3ab, 0x1d400-0x1de1b, 0x1df2c-0x1e332 (other format tag parsers and
  helper FUN_7161296c; HYPOTHESIS), 0x154f0 (FUN_710525ec), 0x115cc..0x132a4 (get_id3_info table/dispatch banks
  0x7815b/0x781db/0x7825b), 0x21e4 (FUN_400951e4 getid3 trigger), 0x3116, 0x9e00-0xab2c (0x40494xxx/0x4051xxxx),
  0xc488, 0xd615 (literal 300 -> 500 before "ALBUM.PIC", use unknown), 0x38 (header: 0x9fc15400 data segment size
  0x678 -> 0x6d8, +96 B for new globals; HYPOTHESIS), 0x2d76a/0x2d7f0 (1 B each, 4 -> 8).
- Blocks the audio start? VERIFIED: not the reply (see section 1). Fallback runs in the UI thread, never in the engine
  thread or a DSP lib; the JPEG code is MIPS code in music.ap. Remaining unknown: decode time per image size and whether
  it starves the engine (needs device timing or QEMU with SD image + tracks of known artwork sizes).
  Caveat: stock FUN_480546e8 also decodes in the UI thread (mmm_id), so large artwork cost exists in stock; the community
  adds a second, CPU-bound attempt only when mmm_id fails (status 0xFF), i.e. it makes the failure path slower, not the success path.

The host emulator records the static fallback guard in
`tools/sim/artwork_fallback.py`: the community path is attempted only for
status `0xff`, accepts dimensions from 1 through 150, accepts one or three
JPEG components, accepts a positive block product up to and including
`0x1000`, and limits the RGB565 output to 45,000 bytes. The decompile excerpt
is preserved locally at `analysis/local-evidence/artwork-fallback-community.c`;
it is ignored and is not a public repository artifact.
JPEG decoding and UI timing remain outside the model.

`ArtworkSession` in `tools/sim/m30_model.py` now keeps the two proven timing
facts separate: `audio-start` precedes artwork work, while an active decode is
marked `ui_blocked` until the cache record is complete. This is a host trace
contract, not a measured duration and not evidence of asynchronous decoding.

The cache writer's observable record is modeled separately in
`tools/sim/artwork_cache.py`: successful records use the six-byte `OK` plus
`x,y,w,h` header followed by `w*h*2` RGB565 bytes; failed records use `NO`
with zero geometry and no pixel payload. The byte order and color interpretation
of the RGB565 payload remain opaque.

## 3. Previous key

- VERIFIED: bytes at mengine.ap 0x3A64 are 82f3 086a 4bea in BOTH stock and community (patch not pre-applied).
  0x3A64 maps to 0x60190f64, inside _play = FUN_60190eec (M:1455). Decompile at M:1481: for play_mode 3
  (PLAY_FBON) it stores bp_time_offset = 0xffffec78 (= -5000), bp_file_offset = 0, bp_info_ext = 0, then
  mmm_mp_cmd 0x15 (SET_BREAK_POINT) and 0x20 (SET_FFB, -4). Matches SDK mengine_play_deal.c _play(PLAY_FBON).
  So 5000 is the fast-backward start offset for the previous file after fast-backward ran past 0:00 (called from
  mengine status handler: ENGINE_STOPPED + fast_status==FB -> mengine_file_switch(..., FORCE_SWITCH_PREV, PLAY_FBON)).
  It is NOT a Previous-key threshold, and compares against nothing.
- VERIFIED: the Previous-key message handler has no time test. 0x319 PLAY_PREV -> FUN_60091370 (M:624, file 0x1e70):
  bytes decode to: load play_status into a local (unused), jal 0x600912cc with switch_mode 3 (FORCE_SWITCH_PREV).
  FUN_600912cc (M:589): if status==1 (playing) clear bk_infor and play_mode=4 else 0; call mengine_file_switch; reply.
  Only two imm-5000 sites exist in mengine.ap (scan of MIPS16e EXTEND 0xf382/0xf47d): 0x3A64 (above) and 0x9a0
  (0xbfc116a0, FUN_bfc11504 M:7124 "total-5000 <= cur_time": FF/end-of-track window, +250 ms steps). No cur_time>5000
  restart branch exists in the engine binary (stock or community), unlike the PD196 SDK mengine_play_prev
  (mengine_message_done.c:652, cur_time > 5000 -> _stop, _play, reply TRUE).
- Consequence (VERIFIED by reading, not tested on device): tools/patch_prev_restart.py does not make Previous restart
  the track. Applying it changes the FFB break point offset -5000 -> 0, HYPOTHESIS: a backward-scan hand-over into the
  previous track starting at/near its end instead of 5 s before the end (could chain-skip tracks). Previous still
  switches to the previous file (mode 3).
- UI side: Previous handler FUN_bfc16718 (U:28658, music.ap resident): sends message 0x319 via (*0xbfc16810)(0,0,0x319),
  after decrementing the displayed track index at (+8) (wrap/shuffle via fn 0xbfc16804, flag +2==0x10 && +1!=3), sets
  redraw bits 0xcec. No time check. Next = FUN_bfc16614 (U:28611) with 0x318 (also U:5307 for an error path).
  Any real "restart" feature must change BOTH: the engine handler and this UI handler (else the track number shown
  becomes wrong and a shuffle-history entry is consumed).
- Edge cases (SDK source, binary not individually decoded for these, HYPOTHESIS for the binary):
  * First track: _next_or_prev forces FSEL_MODE_LOOPALL for FORCE switches, so Previous on track 1 wraps to the LAST
    track in every repeat mode (single/folder/all/intro/shuffle), then restores repeat_mode (mengine_play_deal.c:456-540).
  * SDK threshold semantics if implemented as in PD196 with 0: "cur_time > 0" restarts, but at exactly 0:00 it still
    switches to the previous track, so threshold 0 would NOT "always restart".
  * Paused/stopped: SDK restart does _stop(STOP_NORMAL) and only calls _play if play_status was PlaySta, so it stays
    stopped at 0:00 (no breakpoint); the switch path uses play_mode 0 when not playing (no autoplay) and clears bk_infor.
  * Intro (browse) mode: _play re-reads GET_STATUS into g_intro_start, so restart re-arms the intro timer; shuffle:
    restart should not pop shuffle history (UI index code above does).
  * Audible/AA files: SDK skips the restart branch (g_is_audible).
- Options to get "Previous always restarts" (HYPOTHESIS, needs code space): (1) rewrite FUN_60091370 to run _stop(0) then
  _play(0)/cur_time=0/clear bk_infor and reply TRUE (handler is 0x34 bytes; needs a cave or a shared tail); (2) UI-only:
  make FUN_bfc16718 send STOP(0x312)+PLAY(0x311) instead of 0x319 and skip the index decrement.

### 3.1 Previous key: restart on first press, previous track on second press (static, 2026-12-18)

Owner request: pressing `<` should first jump to the start of the current track, and a second press should go to the previous track. Static analysis only; nothing was built, no bytes or constants are proposed here. Source: stock `music.ap` resident handler `FUN_bfc16718` (pool words read from the resident segment at file `0xc00`, VA `0xbfc16400`) and stock `mengine.ap` `FUN_60091370`, `FUN_600912cc`; sections 3 above and 7.1 of `findings-play-counter-feasibility.md`.

* VERIFIED (decompile, correction to the "UI side" bullet above): the decrement of the index byte at `0x9fc15730 + 8`, the wrap through the function at `0x40494c8d`, and the `0x4000` clearing are all inside `if (*0x9fc15418 & 0x4000)`, that is, only in sub-item mode (the `0x4000` path of the counter doc, a window inside one file). For an ordinary track (`0x4000` clear) the handler does no index bookkeeping: it clears `0x2000`, sends message `0x319` through the resident sender (pool `0xbfc16810 -> 0xbfc16409`) and sets the redraw bits `0xcec`. The shown track number follows from the refill in the new-track branch (counter doc 16.4), not from this handler.
* VERIFIED (section 3 above, unchanged): the engine handler for `0x319` has no time test; the PD196 SDK `mengine_play_prev` restarts the file when the current time exceeds 5000 ms and otherwise switches to the previous file, which is exactly the behaviour requested ("first press restarts, second press within 5 s goes back").
* INFERENCE (feasible, two places could carry the change): (a) in the engine handler `FUN_60091370`, as the SDK does (stop, play from 0, reply); (b) in the UI handler `FUN_bfc16718`, by testing the elapsed time in milliseconds at `0x9fc15420` (the value the tick wrapper refreshes every 250 ms) against 5000 when `0x4000` is clear. Because the UI handler does no index bookkeeping for ordinary tracks, (b) needs no index fix-up, which section 3 above wrongly listed as required. Sub-item mode should keep the stock behaviour.
* Behaviour to expect (INFERENCE from the SDK structure and the tick wrapper): after a restart the elapsed time is near 0, so a second press within about 5 s takes the stock previous path; a press after 5 s of playing restarts again. Paused or stopped tracks: the SDK restarts only if the track was playing (otherwise it switches); first track: the stock switch path wraps to the last track in every repeat mode (SDK, binary not tested).
* Interaction with the play counter (INFERENCE): a restart does not go through `FUN_601911b4`, so the new-track bit is not set and the "already counted" flag is not cleared; a restarted track is therefore not counted twice, and the tracks of a restart that happens before half-way are counted once, as before.
* UNKNOWN: how a restart is expressed in the engine without the SDK's stop-and-play pair (whether stop `0x312` followed by play `0x311` from the UI restarts the current file at 0:00 and keeps the display in step, as the SDK's `_stop` and `_play` do); whether seeking to 0 is possible by another message; free space for the extra test in the resident handler (the handler and its pool words occupy `0xbfc16718` to `0xbfc16817`); device behaviour. `tools/patch_prev_restart.py` changes only the fast-backward break point and, per section 3, does not implement this.

### 3.2 Engine PLAY and STOP handlers and free space for a Previous restart (static, 2026-12-18)

Source: stock `mengine.ap` decompile (`FUN_600911b0`, `FUN_60091218`, `FUN_60190eec`) with the dispatch table at file `0x1b14` decoded (entries `0x601d0f31`, `0x601d0d25`, ..., `0x600911b1` PLAY at `0x1b2c`, `0x60091219` STOP at `0x1b30`, `0x60091265` PAUSE, `0x60091299` RESUME), and the stock `music.ap` resident segment (file `0xc00`, VA `0xbfc16400`). Continues section 3.1.

* VERIFIED (decompile): PLAY (`0x311`, `FUN_600911b0`) calls `_play` (`FUN_60190eec`) with the mode cell, which is 0 in normal use. `_play` acts only when the engine state byte (`*0x60191070`, pool word) is 0 or 1; in state 2 (playing) it does nothing and returns 1. So a PLAY sent while the track is playing does not restart it. Mode 0 sets the state to 2 and issues decoder commands 2 and `0x19` (start); mode 1 sets a break point first (resume); mode 3 is the fast-backward hand-over of section 3; mode 2 and 3 end in state 4.
* VERIFIED (decompile): STOP (`0x312`, `FUN_60091218`) calls a stop helper with 0, then `FUN_6009124c(2)`, and replies `0x8013`. It is the engine side of the SDK `_stop`.
* INFERENCE: the SDK restart is "stop, then play"; the M30 pair that does the same is STOP `0x312` followed by PLAY `0x311` with the mode cell 0, sent back to back from the UI. Both messages are synchronous, so the application sees no tick with the stopped status between them (INFERENCE: the sender returns after the reply). UNKNOWN: whether `_play` mode 0 after a stop starts at 0:00 or resumes from a stored position (the position handling of the decoder command `0x19` and of the break point set by mode 1 is not traced); what the stock Stop key path does in addition in the application; whether the elapsed word is zeroed by the stop.
* INFERENCE (placement without touching the handler body): the UI handler `FUN_bfc16718` reaches the sender through its own pool word (`0xbfc16810 -> 0xbfc16409`), used only by that handler. A small wrapper placed in free space and reached by redirecting that one pool word could test "message is `0x319`, flag `0x4000` clear, status byte `0x9fc156cc` is 2 (playing), elapsed `0x9fc15420` greater than 5000", send `0x312` and `0x311` in that case and forward everything else unchanged, the same pool-word technique already described in the counter doc for the tick hook. Free space found by file scan: the resident segment has zero runs of 68 bytes at `0xbfc16bbc` and 268 bytes at `0xbfc172f4` (whether the second lies inside the loaded segment is UNKNOWN), and the bank tails of the counter doc section 3. Size of such a wrapper in MIPS16 is a few tens of bytes (estimate, not built).
* Not done: no bytes, constants or patch were produced; a device test is needed to settle the UNKNOWN items before any build decision.

### 3.3 STOP followed by PLAY restarts at the beginning (static, 2026-12-18)

Source: stock `mengine.ap` decompile `FUN_601910b0` (`_stop`), `FUN_60190eec` (`_play`), `FUN_60190d58` (open helper), `FUN_600911b0`, pool words read from the banks; decoder command numbers from SDK `psp_rel/include/mmm_mp.h` (enumeration order: `AOUT_OPEN` 2, `SET_FILE` `0x11`, `CLEAR_FILE` `0x12`, `SET_BREAK_POINT` `0x15`, `GET_BREAK_POINT` `0x16`, `PLAY` `0x19`, `STOP` `0x1a`, `GET_STATUS` `0x1c`, `SET_FFB` `0x20`), which match the command numbers used in the M30 calls (`0x15`, `0x19`, `0x1c`, `0x20`).

* VERIFIED (decompile): `_stop(mode)` with the engine state byte `0x9fc15c88` equal to 2 (playing): sends `GET_BREAK_POINT` (`0x16`, into the buffer at `0x9fc15d80`), then `STOP` (`0x1a`); on success the state becomes 1 for mode 1 (pause) and 0 for mode 0 (stop; it also sets `+0x3c = 1`, `+0x3d = 0`, meaning not traced). Whatever the state, it ends by sending `CLEAR_FILE` (`0x12`), so the file is closed. In state 4 (fast scan) it first sends `SET_FFB` 0.
* VERIFIED (decompile): `_play` with mode 0 (the normal PLAY message) runs only from state 0 or 1, reopens the file through the open helper `FUN_60190d58` when it is not open (`SET_FILE` path inside `FUN_60150fec`, no break-point command in it), sends `AOUT_OPEN` (2) and `PLAY` (`0x19`). It sends `SET_BREAK_POINT` (`0x15`) only in modes 1 (resume) and 3 (fast-backward hand-over, section 3); mode 1 reads the break point from the same `0x9fc15d80` buffer that `_stop` filled.
* INFERENCE: STOP (`0x312`) followed by PLAY (`0x311`, mode cell 0) closes and reopens the current file and starts it without a break point, which is a restart at 0:00 (SDK semantics: a freshly opened file plays from its start). Resume from the saved position is the separate pause and resume pair (`0x313` stores state 1; `0x314` resume uses mode 1 with the break point). This answers the first UNKNOWN of section 3.2.
* INFERENCE: neither `_stop` nor `_play` sets the new-track bit (`0x9fc15c88 + 0x11`), so a restart this way does not touch the play counter (counter doc 16.4), as stated in 3.1.
* UNKNOWN: `_stop` also sends two notifications (calls through pool words `0x601911a8` with `(0, 2, ...)` and `0x601911ac` with `(3, 0, 0, 5)`) that were not decoded; whether they make the application show a "stopped" screen state or reset its elapsed word; device behaviour (a brief gap or click at the restart is possible, since the file is closed and reopened).

### 3.4 The two notifications in `_stop` (static, 2026-12-18)

Closes the last UNKNOWN of section 3.3. Source: pool words of `FUN_601910b0` (`0x601911a8 -> 0x60b50f19`, `0x601911ac -> 0xbfc11cbd`), existing notes in `findings-eq-usound.md` (callback registration, "State byte `+0x17`") and `findings-kernel-op-table.md` (slot `0x0f` table, banked targets), and the bytes of `kernel.drv` at file `0x2ab8`.

* VERIFIED: the first call is `FUN_60b50f18(0, 2, FUN_60150dd4)`, the same registration function `_play` uses with type 3 (`findings-eq-usound.md`, section on `FUN_60b50f18`). `FUN_60150dd4` reloads coefficient block 0 only when the settings option byte `0x9fc15db3` (config item `0xde`) is 1; the stock default is 0, so by default the call does nothing visible. It does not touch the application, the elapsed word or the new-track bit.
* VERIFIED (pool word, existing note): the second call goes through the module-`0x0f` import `0xbfc11cbd` as `(3, 0, 0, 5)`, that is kernel operation 5. The file-open helper `FUN_60190d58` makes the same call with `a0 = 3` and a second argument that depends on the file type (`0x908`, `0xa09` or `0xb0b`), so stop and open are a clear and a set of the same thing.
* VERIFIED (bytes): the operation-5 handler is a banked leaf function of about `0x1e` bytes at `kernel.drv` file `0x2ab8` (target pointer `0x2f0494b9`, first halfword `ec11`, return at `+0x1e`, followed by pool words `0x9fc1a92c` and `0x9fc1aaec`), not a loader. INFERENCE: it stores the argument pair into a kernel RAM cell for the decoder or output type; the SDK order would call op 5 `FREE_MMM` but the same table notes that the SDK name does not describe the M30 function (`findings-kernel-op-table.md`). The handler body was not decoded instruction by instruction here.
* Consequence (INFERENCE): the `_stop` call has no UI or timing effect of its own; the cost of a restart by stop and play is the decoder file close, reopen and start that any track switch also pays. A short gap at the restart is therefore expected to be like the gap between tracks (not measured).

### 3.5 Correction to section 3.2 (2026-12-18)

Section 3.2 called the pointer list at `mengine.ap` file `0x1b14` a "dispatch table" and read PLAY, STOP, PAUSE and RESUME from its order. That list is a literal-pool region, not the dispatch table. The dispatcher is the compare chain in `FUN_60090d64` (section 1 above), which was decompiled and gives `0x311 -> FUN_600911b0` and `0x312 -> FUN_60091218` through its own pool words (`0x6009102c`, `0x60091030`). The handler identities used in 3.2 and 3.3 therefore stand, but they rest on the compare chain, not on the pool-region order. Section 3.2's remark that a restart might use "another message" is answered by `findings-feature-survey.md` (no `0x315 SEEK` case in the engine).

### 3.6 Correction to section 3.1: refresh interval of the elapsed word (2026-12-18)

Section 3.1 says the elapsed word `0x9fc15420` is refreshed "every 250 ms" by the tick wrapper. That figure is not supported: the 250 ms in `findings-mmm-bp-fade.md` and `findings-mmm-bp-music-bridge.md` is the engine's step for the stored position inside the final 5000 ms window, not the application's polling interval. The polling interval of the tick wrapper is UNKNOWN here (not traced). The design point of 3.1 does not depend on it: a restart test against 5000 ms needs the word only to be roughly current.

### 3.7 Polling cadence of the tick wrapper (static, 2026-12-18)

Closes the UNKNOWN of 3.6 as far as the stock code shows. Source: stock `music.ap` decompile, loop `FUN_4011508c` (bank `0x40115000`), wrapper `FUN_400d4edc`, pool words resolved from the bank bytes, PD196 `kernel_interface.h` and sample applications (hints only).

* VERIFIED (decompile and pool words): the playing loop `FUN_4011508c` runs the wrapper when bit `0x200` of the flag word `0x9fc15418` is set; it clears the bit first, calls `FUN_400d4edc`, and every pass of the loop ends with the kernel call `(2, 0, 0, 0x31)`. Operation `0x31` is `OS_TIME_DLY` (`rom-dependencies.md`, SDK `kernel_cmd_e`), with 2 as its delay argument.
* VERIFIED: inside the wrapper, outside sub-item mode, the elapsed cell `0x9fc15420` is assigned the raw engine time on every run (`*0x400d5094 = auStack_20[0]`, read through the resident status call at pool `0x400d508c`); the last-changed cell `0x9fc15424` is updated, and the redraw bits `0x80 | 0x400` set, only when the value differs.
* VERIFIED (decompile): bit `0x200` is set at scene start together with `0x8` (`FUN_40095130`: `|= 0x208`), after an engine result of `-0x7fec` (`FUN_4011508c`, `FUN_401951xx`), and by the loop itself when the status byte `0x9fc156cc == 4`, `0x9fc15414 < 0xb` and `0x9fc15420 == 0x9fc15424` (loop code at `0x4011508c`+). What the status value 4 and the cell `0x9fc15414` mean is UNKNOWN, so the exact re-arm rule for bit `0x200` while a track plays is not settled.
* INFERENCE: the SDK sample applications use `sys_os_time_dly(2)` as their message-loop pause and comment it as 10 to 20 ms (the comments disagree), so the elapsed cell is refreshed within tens of milliseconds whenever bit `0x200` is set. Real tick length on the M30 and the effective period given the `0x200` gating are UNKNOWN. Consequence for the designs of 3.1 and the counter doc: reading `0x9fc15420` inside the wrapper gives a current value; reading it from outside the wrapper (a hook on the Previous handler) may lag by one gating period.
* Not settled: whether placing the Previous-key test in the wrapper's neighbourhood (where the value is fresh) is better than in `FUN_bfc16718`. A probe of the loop with synthetic status values is the next step.

Correction (same day): in the third bullet of 3.7 the placeholder `FUN_401951xx` is `FUN_40194fa8` (the message dispatcher called from the loop with the polled message; it sets `0x208` on the `-0x7fec` result and sets `0x200` when `0x8` is set at its end).

### 3.8 Stock Previous handler on real MIPS16 code (p-code probe, 2026-12-18)

`tools/ghidra/RunPrevKeyProbe.java` (added to `tools/ghidra/run_play_counter_probes.sh`, which passes with it) runs the stock resident `FUN_bfc16718` from `music.ap` (hash-locked) with synthetic state; the sender `0xbfc16408` and the three bank helpers `0x40494c8c`, `0x405151a0`, `0x40394eb4` are stubbed and recorded. Results:

* VERIFIED (p-code): with flag word `0x9fc15418 = 0x2000` (sub-item bit `0x4000` clear), for play modes 0, 1, 2, item index 0 or 2, and elapsed 100 ms or 100 s: exactly one message `0x319` is sent, no helper is called, the index byte is unchanged, and `0x2000` is cleared (flags 0). The handler has no time or elapsed test: elapsed does not change the outcome. This confirms section 3.1 and corrects section 3's unconditional index decrement.
* VERIFIED (p-code): with `0x4000` set and index 2 (count 5): no message, the index falls to 1, helper `0x405151a0(1)` runs (re-enters the previous sub-item) and flags stay `0x6000`. With index 0: message `0x319`, helper `0x40394eb4(0)`, index byte wraps to 255, flags 0. So in sub-item mode `<` already means "previous sub-item" and only leaves the file from the first one; a restart wrapper must act only when `0x4000` is clear.
* Probe limits: the helper results and the state cells are synthetic; elapsed is not read by the handler, so the probe sets it only to show that the outcome does not depend on it. The reference for a wrapper built later is this table: plain case = one `0x319` and flags cleared.
* Note: `RunMusicTotalTimeQueryProbe.java` already ran the `0x32c` stub (`wrapper=0xbfc16484 ... msg=0x32c`) under the same runner before section 16.6 of the counter doc re-derived it from bytes; the two agree.

### 3.9 Where the application itself sends STOP and PLAY (literal scan, 2026-12-18)

Question for a restart wrapper: does stock `music.ap` already do "stop then play" somewhere, and what does it do around it? Source: pool-literal scan of stock `music.ap` for the sender-wrapper pointers, with the bank address of each hit from the header table.

* VERIFIED (scan): the STOP sender wrapper `FUN_40194c00` (pointer `0x40194c01`, sends `0x312`) is referenced from exactly one pool, at file `0xa140` (VA `0x40495140`, bank `0x40494c00`). The PLAY sender wrapper `FUN_bfc16588` (pointer `0xbfc16589`, sends `0x311`) is referenced from two pools, in the bank of `FUN_40154ddc` (file `0x3b48`) and in the bank of `FUN_40454df4` (file `0x9724`).
* VERIFIED (disassembly of the pool at file `0xa100..0xa17f`): the pool that holds the STOP pointer also holds `0x9fc15718`, `0x9fc156cc`, `0x9fc15428`, `0x9fc15730`, `0x9fc1572c` and the helper pointers `0x40494c8d`, `0x40394eb5`, `0x405151a1`, the same helper set used by the Previous and Next handlers. The function that uses it (`save 104, ra, s1` at VA `0x40495128`) is not decompiled (the decompiler stops at bad data), so what the STOP caller does, and whether it follows with a PLAY, is UNKNOWN.
* Consequence: a restart wrapper built from raw `0x312` plus `0x311` messages would not copy a known stock sequence. The next static step is to read the function at VA `0x40495128` instruction by instruction (disassembly or a p-code probe) to see which flags and cells the stock stop path touches, before any wrapper is written. No wrapper code was written.

### 3.10 Previous-key restart wrapper: source and p-code test (2026-12-18, nothing built into an image)

Owner decision: development of the `<` behaviour (first press restarts the current track, a press after the track has been playing less than 5 s goes to the previous track). Source only: `tools/prev_restart/prev_restart.S` (MIPS16, 76 bytes of code and four pool words, linked for VA `0x40495180` by `link.ld`) and the test `tools/ghidra/RunPrevRestartProbe.java` with `tools/ghidra/run_prev_restart_probe.sh` (hash-locked to the stock `music.ap`, assembles with binutils, PASS). No HEX, `.FWU`, patch script or pool-word constant for an image was produced.

* Hook point (VERIFIED, disassembly of the resident segment): the pool word `0xbfc16810` has exactly one pc-relative reader in `0xbfc16400..0xbfc16bff`, the load at `0xbfc167d8` inside `FUN_bfc16718`; the handler's send is `sender(a0=0, a1=0, a2=0x319)` through it, and its result is stored as the handler's return value. That send is reached only with flag `0x4000` clear (`0xbfc167b2` tests it again), after the handler cleared `0x2000`. Readers of the word outside that window are not excluded (extended pc-relative loads reach further); the resident window was checked only.
* Design: the wrapper replaces the word's target. When `a2 == 0x319`, the index byte `0x9fc15738` is not `0xff`, and elapsed `0x9fc15420 > 5000` (unsigned), it sends STOP (`0x312`) then PLAY (`0x311`) through the resident sender and returns the PLAY reply. Otherwise it forwards the call unchanged. The `0xff` test separates the sub-item exit path (the handler has cleared `0x4000` and wrapped the index byte to `0xff` before sending `0x319`) from an ordinary track, because the flag alone cannot (VERIFIED by the probe: sub-item exit reaches the send with flags 0).
* Placement: bank `0x40494c00` zero tail `0x40495178..0x40495400` (648 bytes, counter doc section 3); the stock handler already calls other addresses of that bank (`0x40494c8d`), so a call into it from the resident segment is an existing pattern. Not tested: that a banked call from this handler into a not-yet-used tail address pages the bank like the existing calls (INFERENCE).
* Test result (real stock `FUN_bfc16718` on p-code with the wrapper bytes at `0x40495180` and the pool word redirected; sender and bank helpers stubbed and recorded): plain track at 100 ms and at exactly 5000 ms: one `0x319` (stock behaviour); at 5001 ms and 100 s, play modes 0 and 1: `0x312` then `0x311`, index unchanged, flags `0x2000` cleared; sub-item with index 2: no message, index to 1, `0x405151a0(1)` (stock); sub-item exit at 100 ms and 100 s: `0x319` as in stock.
* Known limits (UNKNOWN or accepted): the status byte is not tested, so on a paused or stopped track with more than 5 s elapsed the wrapper also issues STOP and PLAY, which starts playback (the SDK restarts only a playing track); whether STOP+PLAY from the UI leaves the application's state consistent was not traced in the application (the engine side is section 3.3); a short gap at the restart is expected; the wrapper does not set the new-track bit, so the play counter does not count a restart (3.1); whether the elapsed cell is current when `<` is pressed depends on the loop gating of 3.7; first-track wrap and repeat modes behave as stock after the second press. Nothing was tested on the device.

### 3.11 Play-status test added to the restart wrapper (2026-12-18)

Closes the "status byte is not tested" limit of 3.10. `tools/prev_restart/prev_restart.S` now forwards the call unchanged unless the status byte `0x9fc156cc` equals 2; `RunPrevRestartProbe.java` and `run_prev_restart_probe.sh` cover it (PASS).

* Encoding: the SDK `play_status_e` in `case/inc/music_common.h` is `StopSta 0, PauseSta 1, PlaySta 2, PlayAB 3, PlayFast 4`. The M30 evidence agrees with it: byte 0 of the block reports UI state `1` for the value 2 and states `2` or `3` for the value 4 (`findings-mmm-bp-music-bridge.md`, "The status block at `0x9fc156cc`"), and the main loop treats 4 as the fast-scan value. So 2 = playing is INFERENCE (SDK enumeration plus the M30 mapping of the same values); the byte was not observed on a device.
* Test (real stock handler plus wrapper, status set per case): status 2 and elapsed above 5000 ms: `0x312`, `0x311`; status 1 (paused), 0 (stopped) and 4 (fast scan) with 100 s elapsed: one `0x319`, as stock. The earlier 3.10 limit about paused and stopped tracks no longer applies; first-track wrap, repeat modes, the banked-call paging and the device behaviour remain as listed there.
* Size: code and pool are about 88 bytes (the assembled test binary is padded), well inside the 648-byte bank tail.

### 3.12 Placement bank of the restart wrapper (file check, 2026-12-18)

* VERIFIED (header table and file bytes): bank `0x40494c00` is the `0x800`-byte unit at file `0x9c00` (`tools/apinfo.py`); its bytes `0x40495178..0x403ff` (file `0x9c00 + 0x578 .. 0xa3ff`, 648 bytes) are all zero, so the wrapper at `0x40495180` (88 bytes) lies inside the unit that is loaded as a whole and overwrites no code or pool word.
* UNKNOWN: whether the loader or the image format checks the content of a bank (checksum), and how the resident handler's call to a banked address pages the unit in. The stock handler already calls `0x40494c8d` of this unit by the same kind of pool pointer, so the second part is an existing pattern; the first part would need the loader or the container code, which is outside this analysis (the repack tools in `tools/repack_fw.py` and `tools/verify_image.py` are the project's gate for image integrity).
