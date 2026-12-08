# Release notes and per-release member differences (static, 2026-12-08)

Inputs: the dated modification notes in
`/Users/berkan/Projects/mechen-m30-evidence/modifications/*.txt` (the same notes
that `corpus-downloads.md` summarizes) and the extracted firmware members in
`/Users/berkan/Projects/mechen-m30-evidence/extracted/<date>/fw`. Labels:
VERIFIED = read from bytes, INFERENCE = deduced, UNKNOWN = not established. No
firmware or evidence file was modified.

## Notes and what changed between consecutive releases

SHA-256 comparison of the members of consecutive extracted releases (VERIFIED):

| Release | Note (condensed) | Members that changed from the previous release |
| --- | --- | --- |
| 2022-08-05 | Song sorting by file title; lock-screen playback and volume controls | (first release, 97 members) |
| 2022-08-16 | Lock screen disables wheel and buttons | nine APs (`browser`, `config`, `mainmenu`, `music`, `playlist`, `setting`, `udisk`, `upgrade`, `usound`) |
| 2022-09-14 | Wheel clockwise is next track | the same nine APs |
| 2022-11-17 | Volume limit function | eight APs plus `common.sty`, `setting.mcg` |
| 2022-12-16 | Fix: boot volume 0 cannot be raised | seven APs (no `.sty` or `.mcg`) |
| 2023-02-20 | Sleep timer one-time setting becomes permanent | **`config.ap` only** |
| 2023-07-26 | Any key wakes the device | ten APs including `mengine.ap` |
| 2024-02-28 | Lock-screen playback and volume | nine APs |
| 2024-03-19 | English and Russian integrated | eleven members including `drv_ui.drv`, `setting.mcg` |
| 2024-04-24 | "Repeat 1 stop" (play one song then stop) | sixteen members including `music.mcg`, `music.sty`, `setting.mcg`, `setting.sty`, `mainmenu.sty`, `manager.ap` |
| 2025-02-17 | (no note; the `.fw` file name mentions main-screen rotation and lock-screen buttons) | the same sixteen members |
| 2025-06-26 | Fix: custom EQ volume goes off after reboot | twelve members; adds `1257l.tbl` and `v1257.tbl` |

The release that changes only one member, 2023-02-20, is the most informative
diff because everything else is held constant.

## 2023-02-20: the sleep timer is settings `+0xb` (VERIFIED, byte diff)

* **VERIFIED:** Comparing `2022-12-16/fw/config.ap` with `2023-02-20/fw/config.ap`
  (both 107,520 bytes) gives 338 differing bytes. Most are literal-pool or
  branch-offset adjustments caused by the removal of a single 6-byte code
  sequence at file offset `0x1a4c`.
* **VERIFIED (MIPS16 disassembly of the old bytes):** the removed sequence is
  `lw v1,<pool>` ; `li v0,0` ; `sb v0,11(v1)`, that is, it stored `0` into byte
  `+0xb` of a RAM block during boot (the same block that the neighbouring code
  uses for `+0x13`, `+0x1c` and `+0x1d`, i.e. the settings block), between the code that sets byte `+2` of another block and the code that
  copies `+0x1c` into `+0x13` (see below). The new image has no such store.
* **VERIFIED (link to the menu):** `setting.ap` `FUN_40114dd0` ("Set shutdown
  time...", string `0x93`, timed-shutdown node `0x96`) writes the chosen minutes to
  `+0xb`, as listed in `findings-sty-string-table.md`.
* **Conclusion (VERIFIED by both):** Settings `+0xb` is the timed shutdown
  (sleep timer) in minutes, and before 2023-02-20 `config.ap` cleared it at
  every boot, which is the "one-time" behaviour in the release note. The
  earlier INFERENCE in `findings-sty-string-table.md` that node `0x96` is the sleep
  timer is therefore upgraded to VERIFIED. The other shutdown pair
  (`+0x21`, `+8`) stays the idle power-saving shutdown (INFERENCE).

## Boot volume code in the same function (VERIFIED, decompile of `config.ap`)

The same boot routine contains `if (byte(+0x1d) == 1) byte(+0x13) = byte(+0x1c)
else byte(+0x13) = <result of a helper call>`. With the menu in
`findings-sty-string-table.md` (`+0x1d`: `0` Memory, `1` Custom) this means:
`+0x1c` holds the custom default volume and `+0x13` is the volume applied at
boot. For Memory mode the helper supplies the last volume. This ties the
2022-12-16 note (boot volume `0`) to `+0x13`, `+0x1c`, `+0x1d`; the helper's body
and the exact bug were not analysed.

## How to use the notes for the remaining unknowns

* **Open:** The fields `+0x6` and `+0x14..+0x16` of the settings block have no
  access in the decompiled corpus. A release in which a note adds a function
  and the same members change might reveal them; the volume-limit release
  (2022-11-17) is the best candidate for a new settings field (volume limit is
  the "Omezeni hlas." menu entry); the release adds `setting.mcg` and
  `common.sty` changes, so the new menu node and strings can be located by
  diffing those two members.
* **Open:** The `Repeat 1 stop` release (2024-04-24) changes `music.mcg`,
  `setting.mcg` and the `.sty` tables, so the repeat-mode values (`0, 1, 2, 4`
  in the current menu, value `3` unused) can be checked against the previous
  `setting.mcg`.

## Volume limit (2022-11-17) maps to settings `+0x12` / `+0x13` (static, 2026-12-08)

* `setting.ap` handler `FUN_40214c00` (the "Omezení hlas." menu entry) calls a
  picker routine with two literal-pool pointers, `0x9fc1541b` and `0x9fc1541a`.
  With the `setting.ap` settings base `0x9fc15408` these are `+0x13` and `+0x12`.
* `music.ap` contains the same pointer pair at file offsets `0x8c64` and `0x8c68`
  (`0x9fc15707` and `0x9fc15706`, base `0x9fc156f4`), in a routine that calls a
  picker and compares the returned code with `0x8011`. The pair therefore
  belongs to one shared "bounded value" dialog used by both APs.
* Defaults seen in the format-routine seeding table are `+0x12 = 100` and
  `+0x13 = 20`; factory restore uses `min(+0x12, +0x13)` for the volume.
  **INFERENCE:** `+0x12` is the volume ceiling (100 = no limit) and `+0x13` is the
  current/boot volume that the dialog clamps to that ceiling. Not VERIFIED: the
  picker body (a kernel/ROM routine behind a pointer table) was not analysed, and
  the argument order was not confirmed against a before/after release diff,
  because the 2022-09-14 versus 2022-11-17 members differ by thousands of bytes
  from address shifts.

## `+0x6` and `+0x14..+0x16` remain unaccessed across every release (static, 2026-12-08)

All 12 release transitions in the corpus were compared (`setting.ap`,
`config.ap`, `setting.mcg`, `music.ap`, pairwise by date). None isolates a small,
localized diff that reads or writes `+0x6` or `+0x14..+0x16`; every diff either
changes unrelated fields (confirmed by decompile: `+0xb`/`+0x13`/`+0x1c`/`+0x1d`
for 2022-12-16 and 2023-02-20, `+0x25` for 2024-04-24) or is too large and
diffuse (thousands of bytes, a whole-file address shift) to localize without a
full decompile of that historical binary, which was not done here. Combined
with the prior finding that no decompiled AP or driver reads or writes these
offsets, the most likely explanation is that both fields are reserved/padding
in the current firmware lineage, not a hidden feature; this is **INFERENCE**,
not proven, since a change could still exist in a release outside this
12-member corpus or in a function not reached by any decompile.
