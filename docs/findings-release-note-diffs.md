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

## 2022-12-16 music.ap: ceiling check added for a third step mode (static, 2026-12-08)

Source: raw MIPS16 disassembly of `music.ap` in the 2022-11-17 and 2022-12-16
releases (same size, 981 differing bytes in `0x3244c..0x328eb` plus one at
`0x32c6e`; most differences are shifted literal-pool loads and branch offsets).

* **VERIFIED:** In the volume-step handler (compare of a command value against
  `9475`/`9476`, then a switch on a byte at `+0x40` of the screen object), the
  2022-11-17 build checks the settings byte `+0x12` (`lbu 18` through the
  settings pointer) for modes `0` and `1` only. The 2022-12-16 build contains a
  new block for mode `2` with the same check
  (`lh` value at `+8`, `slt` against `+0x12`). The block is `0x1a` bytes long
  and shifts the following code, which explains the branch and pool changes.
* **INFERENCE:** This is part of the "boot volume 0, volume cannot be raised"
  fix: a mode that skipped the ceiling comparison now takes the same path as
  the others. It supports `+0x12` being the volume ceiling used when raising
  the volume. The release note does not name the mode.
* **UNKNOWN:** What modes `0`, `1`, `2` mean (not mapped to UI states), and
  whether the other differing clusters (`0x324a6..0x3273f`, `0x32752..0x328eb`)
  contain more than relocation of that shift.

## 2025-06-26: a mode switch in `music.ap` gains a case (static, 2026-12-08)

Release note: "Fix the issue: when EQ is set to custom, the volume will go back
to off even though EQ is shown as custom after reboot" (the note's wording;
"volume" most likely means the EQ effect). Twelve members differ from
2025-02-17: `browser.ap`, `config.ap`, `drv_ui.drv`, `mainmenu.ap`,
`mainmenu.sty`, `music.ap`, `playlist.ap`, `setting.ap`, `setting.mcg`,
`udisk.ap`, `upgrade.ap`, `usound.ap`. Method: byte diff plus raw MIPS16
disassembly of `music.ap`; no decompile.

* **VERIFIED:** In `music.ap` the function at file offset `0x1d4c` takes a byte
  argument and switches on it through a halfword jump table at `0x1d74`. In
  2025-02-17 the bound check is `sltiu $2,7` (cases 0..6); in 2025-06-26 it is
  `sltiu $2,8` (cases 0..7) and the table has one more entry. Each case makes
  one call and branches to the common return; the default path makes the same
  call as case 0.
* **VERIFIED:** The new case 7 calls the Custom EQ producer `FUN_403d4ed0`
  (file `0x86d0`). That function does not exist in 2025-02-17: the bytes at
  `0x86d0..0x8708` are zero there, and the 2025-06-26 build adds the code and its
  three literals. It copies seven bytes from `0x9fc15720` to `0x9fc1a19c` through
  the resident copy service `0xbfc10164` and then calls the `0x303` sender
  `FUN_403d4e20` with `{7,7}`. The case 0..6 targets are the Off and six preset
  wrappers described in [`findings-eq-usound.md`](findings-eq-usound.md).
* **INFERENCE:** Before 2025-06-26 the stored EQ value 7 (Custom) hit the default
  path of the switch, which makes the Off call. That matches the release note
  ("EQ shown as custom, effect is off after reboot"). Device behavior is not
  tested. The argument's link to the settings EQ byte (`music.ap` block `+0x19`
  per the EQ findings) was not re-traced here.
* **VERIFIED (classification only):** The other differences are not the fix.
  `config.ap`, `setting.ap` and `music.ap` share the same changed block at
  `0x11a7c`/`0x1037c`/`0x2c67c` onward (a common library copy, 600+ bytes each).
  Each also has one-byte changes in a repeated header-like pattern (`69`→`99`,
  `4d`→`7d`), and `setting.ap` carries a changed date string at `0x311a`
  (`02-17`→`06-25`). `music.ap` also changes `0x86d0..0x86ff` (new data in a
  zero area). None of these was decoded.
* **VERIFIED (raw disassembly, `config.ap` `0x11a58..`):** The shared block is
  a message handler that checks a message byte `+2 == 0x81` and the halfword
  `+4` against `0x2000` and `0x1000` (and further values), and returns a status
  word in its frame. The 2025-06-26 build inserts a block of `0x18` bytes in
  that handler (a call through a pointer with a `0xff + 7` argument, then four
  `sh` stores of zero into a result structure). Branch offsets after it shift by
  `0x18` and pool-load offsets by `0x0c`/`0x18`, which accounts for most of the
  768 differing bytes in `config.ap`. `setting.ap` and `music.ap` carry the
  same code at their own offsets.
* **VERIFIED (Ghidra decompile of `FUN_48694658` in `config.ap` of both
  releases, bank window `0x48694600`):** The function is an input-event handler.
  Its argument is an event record with a code byte at `+2` (`0x81` in the first
  three branches) and a halfword at `+4` (`0x2000`, `0x1000`, `0x400`). It sends
  messages `0x25`, `0x105` and `0x106` to the current screen through a pointer
  call whose first argument is the byte at `+1` of the current-screen record,
  and it clears four fields of a state record. The only logic change in
  2025-06-26 is in the last branch, where a flag byte at `+0x18` of a state
  record is nonzero: the old build only returned `0`, the new build first sends
  message `0x106` to the current screen and clears the same four state fields
  (the same pair of actions the earlier `0x400` branch already performs).
  Everything else in the decompile differs only by pool-address shifts.
* **INFERENCE:** Message `0x106` is the screen wake message in the key filter
  model (`docs/qemu-coverage.md`, `tools/sim/key_filter.py`), so the flag at
  `+0x18` is most likely the screen-off state. Then the 2025-06-26 change makes
  a key event of this kind wake the screen and reset the key state when the
  screen is off, where 2025-02-17 dropped it. This is not the EQ fix and the
  release note does not mention it. Not tested on a device; the flag's identity
  is not proven (no write site was checked).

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
