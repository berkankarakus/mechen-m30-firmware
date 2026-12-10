# Realistic targets (2026-12-10)

Ranking of what can plausibly be delivered, from the static evidence so far. "Effort" is the work to get a testable result; "risk" is the chance of leaving the player unusable. No item here has been implemented or flashed; each needs the owner's decision before an image is produced. The normal update path is the SD card (`MECHEN_M30.HEX`), so a build that still boots can be reverted by a card update; a build that does not boot needs the ADFU recovery path, which is unproven (boot key unknown).

## Tier A: data-only change, strong evidence

| Target | Why it is realistic | What is still unknown | Effort / risk |
| --- | --- | --- | --- |
| **USB audio (external sound card)**: `config.bin` item `0x116 = 1` (and `0x115 = 1` for 24-bit/96 kHz) | The whole stack exists in stock firmware: manager app `0x12` (`usound.ap`), `usound.drv` (UAC1 sink, descriptor values from config items, volume control wired to the DAC volume). Only the config flag keeps it off. | Whether PCM reaches the DAC with no further enable (route `19` enable not found in any code; may be a hardware default); behaviour of the USB link (the unit currently drops the connection). | Low effort (one config value, no code). Medium risk: the unit then stops presenting as a card reader, so the SD-card update path becomes the only way back; USB stability and the recovery key must be settled first. |

## Tier B: small code patches in existing banks (the repo already has working precedents)

| Target | Basis | Open points | Effort / risk |
| --- | --- | --- | --- |
| **Fade-out cut on FLAC/WAV** | Cause is probably the end-of-stream or total-time handling for those formats (see `findings-mmm-bp-fade.md`). | Needs the owner's test files (unfaded 30 s sine in WAV/FLAC/MP3) to decide player versus format; then `adflac`/WAV duration code. | Unknown until the test; DSP-side fixes would be high risk. |
| **Stop automatic indexing at card insert** | Mechanism known: event `0xb0` returns `0x861c` in each applet's handler, and `playlist.ap` has no "already current" check (`findings-index-guards.md`). | Seven per-applet edits; the producer in `key.drv` must stay (it resets the card interface). Whether a manual "Update Playlist" still works afterwards is expected but untested. | Medium effort, medium risk, modest benefit (saves a long rebuild per insertion on a large card). |
| **Scroll acceleration in more lists** | Already done and working in the folder list; extending needs the other list controls. | Which lists share the same control bank. | Low value. |

## Tier C: new features that need new code

| Target | Basis | Blocker | Verdict |
| --- | --- | --- | --- |
| **Lyrics display** | The engine already finds the `.lrc` file, parses and sorts up to 800 timestamps and stores them (`findings-feature-survey.md`). | No message returns the current line; no screen in `music.ap`; a display needs an engine message handler plus drawing code in the applet. | Feasible later; clearly larger than Tier B. |
| **Bookmarks / resume per file** | `MUSICBMK.BMK` container exists on the card and `BMK` strings exist; strings "Add bookmark", "Go to bookmark", "Resume" exist. | Writer and reader code not located (hidden banks); no menu rows. | Needs the hidden-bank mapping first. |
| **Volume limit, sleep timer, line level** | Strings and menu rows exist; they are probably already usable. | Confirm on the device. | Check only. |

## Tier D: not realistic with current knowledge

Gapless playback (decoder end-of-stream behaviour is inside the DSP code, whose instruction set is not defined in the tools), DSP-level features (variable speed, ReplayGain, new codecs), Bluetooth/streaming (no hardware or firmware support found), and any change that depends on ROM bodies.

## Order I recommend

1. Owner observations (all read-only): fade-out test files, play-options menu rows, LRC test, USB drop characterisation, boot-key trial for the recovery mode (`docs/user-todo.md`).
2. Confirm the recovery path before any image: boot key found, `10d6:10d6` seen.
3. USB audio experiment (Tier A) once 1 and 2 are done; it is the owner's top priority and needs no code.
4. Fade-out fix after the test result; stop-auto-index only if the owner still wants it after step 3.

## Added 2026-12-10: folder view ordered by name instead of FAT order

Owner request. VERIFIED earlier (`findings-browser-names-sort.md`): `browser.ap` has no sort at all and lists a directory in on-disk FAT/exFAT entry order; only `playlist.ap` sorts, when it builds `MUSIC.LIB` (All songs, Artists, Albums, by tag or filename). Two ways:

* **Host-side reorder of directory entries (realistic, no firmware change):** the on-disk order is the order in which entries were created in the directory. A script run on the PC can rebuild each folder in natural name order by moving the files into a fresh directory one by one in sorted order (a move inside one exFAT volume rewrites directory entries, not file data), then replacing the old directory. Needs a dry run first, a natural-sort rule (so "Track 2" precedes "Track 10") and a stop-safe design; it writes to the card and makes the player's library stale, so the library update runs once afterwards. Not yet written; the order effect of the host's exFAT driver must be confirmed on the `ZZ` test folder first.
* **Firmware sort in `browser.ap` (Tier C):** new code that reads the folder's 12-byte entries, sorts them in RAM and presents them sorted; the item-count limit and RAM region are unknown, and new files appear at the end of the directory unsorted until re-sorted. Larger and riskier than the host-side route.

## Decision 2026-12-10: folder browsing

Owner chose the **next-letter jump** in the folder list (no index, no stored data); page jump is not wanted. Prerequisites: folders in name order (`tools/sort_card_folders.py`), a free key or long-press assignment, and a bounded forward scan of directory entries (cost per entry UNKNOWN). Static groundwork is in `findings-scroll-static.md` (message handler, list-state record, key-to-message table).
