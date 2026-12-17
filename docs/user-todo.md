# User-side to-do (observations and decisions only the device owner can make)

Each item says what to do, what it settles, and which note records the result. None of these needs a firmware write; all are read-only or use new audio files.

- [ ] **Fade-out test files.** Make 30 s constant sines without a fade: WAV 16-bit 44.1 kHz, FLAC 16-bit, FLAC 24-bit, MP3; then the same with a 10 s linear fade-out. Play each to the end and note (a) whether the level dips by itself in the last seconds of the unfaded files, (b) the time shown when the sound stops versus 0:30, (c) whether MP3 is also cut. Settles: whether the abrupt end is a player/format problem or the device's own fade. Record in `findings-mmm-bp-fade.md`.
- [ ] **Card-insert screen.** Insert the card while a given screen is open (music, main menu, settings, browser) and note whether indexing starts from every screen. Settles: whether all applet handlers (`0xb0` -> `0x861c`) fire. Record in `findings-index-guards.md`.
- [ ] **Key tone.** Check whether Settings has any key-tone row and whether buttons beep (the row was not found on 2026-12-10). Already noted as "no row"; add a note only if the beep exists. Record in `findings-ui-resources.md`.
- [ ] **USB read-only probe.** Run `tools/usb_readonly_probe.sh` with the player connected (it only reads host-side information) and keep the output. Settles: the USB device class and IDs the stock firmware enumerates (card reader versus audio). Record in `findings-eq-usound.md`.
- [ ] **Recovery path decision.** Before any image with `config.bin` item `0x116 = 1` (USB audio) is tried: decide whether the ADFU/recovery path may be verified first. Not started; needs the owner's decision.
- [ ] **Flash word `0x2f0000`** (only if a read-only flash read becomes available): compare before and after card insertion. Optional.
- [ ] **USB drop characterization** (the link disconnects after a while; hardware cause possible). Settles whether the drop is cable/port/power, host-side, or firmware-side, which must be known before any USB audio or recovery attempt. Steps: (1) same cable and port, note the time to drop and what the screen/menu was doing; (2) a different short data cable, a direct host port (no hub), and a second computer; (3) an inline USB power meter to watch VBUS voltage and current at the drop; (4) host log of the drop (macOS: `log stream --predicate 'subsystem == "com.apple.iokit.IOUSBHostFamily"'`; Linux: `dmesg -w`); (5) repeat with the battery charged and with the "Off timer"/screen-off disabled. Record in `findings-device-artifacts.md`.
- [ ] **LRC test.** Put a `.lrc` file with the same base name as a track next to it (lines like `[00:05.00]hello`, optional `[offset:0]`) and play it; note whether any lyric text appears on any screen (now playing, play options). Settles whether the lyric parser in `mengine.ap` has a visible display. Record in `findings-feature-survey.md`.
- [ ] **Play-options menu.** Open the play-options menu while a song plays and write down every row (we know "Add to playlist" exists; "Add bookmark" was not seen). Settles which menu rows the music applet really shows. Record in `findings-feature-survey.md`.

## Folder sort tool (2026-12-10)

`tools/sort_card_folders.py` reorders directory entries into natural name order by renaming only (no data copy). Tried on `Music/V/VA` (147 entries): the full tree listing (name, kind, size, mtime) was identical before and after. Observations: one file carried the macOS `uchg` immutable flag and made `rename` fail with `Operation not permitted` (the owner cleared it, the run completed, the flag was restored); macOS moves `._X` companion files together with `X`. Open: check on the player that the folder view in `VA` now follows name order, then decide whether to run it on the whole card; `fsck_exfat -n` needs root (`sudo fsck_exfat -n /dev/rdisk4s1` with the card unmounted).

## Menu-key long press in the folder list (2026-12-10)

Hold the menu key for about two seconds in a folder list on the stock firmware, then release. Report whether anything happens while holding and whether the list goes up one folder on release. This decides whether the next-letter jump can sit on the menu-key long press (`findings-scroll-static.md`).

## Build and test environment for the next-letter jump (2026-12-10)

The owner's home computer has the MIPS16e cross-gcc (`mips64-linux-gnu-` toolchain) and `atjboottool`; this Mac has neither (only `mipsel-linux-gnu-binutils` and `qemu`). Any patch code for the next-letter jump (menu-key long press) will be written and checked statically here, then built and run through `./build.sh --test` on the home computer. Bring back the build log and the QEMU test output.

Update 2026-12-10: static analysis now predicts that a long press of the menu key in a folder list leaves the list (shared key table, message `0x0108`). The test above confirms or refutes that; the jump would replace this exit in the folder list (owner accepted).

## Device checks that decide the play counter (2026-12-17)

No firmware write is needed for these. They answer the questions that static analysis cannot settle; the design is in `findings-play-counter-feasibility.md`.

- [ ] **Reset button, hard-reset check.** In normal mode press the reset button once. Note: did the player restart, were settings and clock kept, did the card contents stay intact. (You already saw a recovery from a frozen player; this repeats it on purpose.) Settles: owner check 1 in `option5-readiness-checklist.md`.
- [ ] **Repeat-one and repeat modes.** With three short files, play each mode to the end of a track (normal, repeat-one, repeat-all, shuffle if present) and note whether the player moves on, replays the same file, or stops, and what the display shows (track number, elapsed time). Settles: whether the engine reports a new track when it restarts the same file (7.1, 8.1).
- [ ] **Natural end vs. skip timing.** With a 60 s file, note the displayed elapsed time at the moment the next track starts after (a) letting it end and (b) pressing next at about 58 s. Settles: the end tolerance `tol` and whether the display shows the full length at the switch.
- [ ] **Sub-item (CUE-style) playback.** If the player offers a list of items inside one file, note how to reach it and whether next/previous stay inside the file. Settles: section 8 (when `0x4000` is set).
- [ ] **Card write while playing (only if a counter build is ever decided).** Needs a build, so not now. Listed so the question is not forgotten: does an SD sector write during decoding cause audible dropouts, and what happens when power is cut during the write.
