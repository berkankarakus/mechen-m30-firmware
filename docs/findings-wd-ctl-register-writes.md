# Writes to `0xc012001c` across the M30 firmware (static, 2026-12-08)

Inputs: the hash-pinned members in `analysis/community/fw`, decompiled with
Ghidra (APs through `tools/ghidra/export_local_ap_decomp.sh`-style exports,
drivers flat-loaded with `tools/ghidra/FlatLoad.java`, base `0x80000000`,
file offset `0x200`; the base only affects absolute addresses, literal loads stay
correct). Labels: VERIFIED = read from bytes or decompile, INFERENCE = deduced,
UNKNOWN = not established. No firmware or analysis file was modified and no
device command was sent.

The address `0xc012001c` is named `WD_CTL` in `tools/sim/atj2127.py`, which is
based on public actions_flash notes (hint level, not authoritative for the
M30). The name is used below only as a label for that address.

## Files that contain the literal

VERIFIED (byte search for the little-endian word): `card.drv` (`0xaf4`),
`cards.drv` (`0x6b4`), `config.ap` (`0x20d4`, `0x2514`), `kernel.drv`
(`0x1a2c`), `ker_xsys.bin` (`0x560`), `nor_ud.drv` (`0x118c`), `setting.ap`
(`0x5a14`), `udisk.ap` (`0x1048`), `udisk.drv` (`0x2088`), `uhost.drv`
(`0x774`) and `upgrade.ap` (`0xd74`). The `0xADF0ADF0` marker word from the hint
model does not occur as a word in any file of the corpus.

## Writes seen in decompiles

| Writer | Pattern | Value | Context |
| --- | --- | --- | --- |
| `setting.ap` `FUN_402550b4` | `\|= 1`, then store, endless loop | `0x57` | end of factory restore |
| `upgrade.ap` (tail of the flow) | `\|= 1`, then store, endless loop | `0x57` | end of upgrade |
| `udisk.drv` `FUN_bfc31d9c` | store, endless loop | `0x59` | vendor SCSI command `0xcd`, sub-code `0x7e` |
| `nor_ud.drv` `FUN_800010b4` | kernel op `0x2d`, `\|= 1`, store, endless loop | `0x51` | failed validation (below) |
| `udisk.ap` `FUN_40014ecc` | store, then call through ROM table word | `0x4d` | USB application exit (below) |
| `ker_xsys.bin` exception path (existing notes) | store | `0x5d` or `0x69` | `findings-kernel-exception-dispatch-matrix.md` |
| `uhost.drv` `FUN_8000057c` (133 lines) | `\|= 1` only, inside a loop | none | repeated register touch (a feed-like use) |

### Additional writers located with `FindPointerRefs.java` (AP pool words)

The pool-word search (`tools/ghidra/FindPointerRefs.java` on the `LoadAP`
mapping) found the literal in each AP at these addresses (VERIFIED):
`setting.ap` `0x40255214`, `upgrade.ap` `0xbfc16a74`, `udisk.ap` `0x40014f48`,
`config.ap` `0x400950d4` and `0x400d4d14`.

| Writer | Pattern | Context |
| --- | --- | --- |
| `udisk.ap` `FUN_40014ecc` | store `0x4d` after clearing three other registers (`0xc00b0008`, `0xc00b000c`, `0xc00b0010`), then call the function pointer stored at ROM address `0xbfc002a0` | return path of the USB main `FUN_40014f4c` when the inner loop returns `0x8025` |
| `config.ap` `FUN_40095014` | `&= ~1` on another register, `\|= 8` on `0xc012001c`, then wait until a status word turns negative | after two kernel calls and a register update |
| `config.ap` (function around `0x400d4cf8`) | `\|= 8` on `0xc012001c`, then endless loop | after kernel op `0x2d` and a register update |

* **VERIFIED (pool bytes, decompile):** `udisk.ap` `FUN_40014ecc` copies the word at
  ROM address `0xbfc002a0` into the RAM cell `0x9fc1564c`, writes `0x4d` to
  `0xc012001c` and calls through the cell. The ROM address is in the ROM
  vector area (reset vector region `0xbfc00000`); its content is not in the
  corpus.
* **INFERENCE:** The USB application hands control to a ROM routine selected by
  the table word at `0xbfc002a0` after setting the register to `0x4d`. What that
  routine does (for example ROM USB handling) is UNKNOWN and cannot be answered
  without the ROM. The use of `|= 8` in `config.ap` followed by an endless loop
  is a different restart style from the value writes above.
* **VERIFIED (decompile):** `card.drv` and `cards.drv` (the card-command functions
  at `0x80000a..` and `0x8000069..` in the flat mapping) read a status word in a
  bounded polling loop (up to the loop counter, ending when bit `0x80` of the
  command register clears) and execute `*wd = *wd | 1` on `0xc012001c` on
  every pass where the command is still busy. They write no restart value.
* **INFERENCE:** The `|= 1` on every polling pass in `card.drv`, `cards.drv` and
  `uhost.drv` is a periodic watchdog touch while waiting for hardware, so bit
  0 is the touch bit and the later stored values (`0x4d`, `0x51`, `0x57`,
  `0x59`) are restart or mode writes.
* **VERIFIED (instruction dump, `DumpInstructions.java`):** In `kernel.drv` the
  literal sits in the pool of a short unnamed routine ending at file offset
  `0x1a24` (`jrc ra`; Ghidra did not create a function there). The routine
  loads the register at `0xc0120004`, stores a constant, polls it in a loop
  until a compare matches, then loads `0xc012001c`, sets bit 0 and stores it back
  in a counted loop of `0x1f` (31) iterations (`lw a2; or a2,a1; sw a2;
  addiu v1,-1; bteqz` with `a1 = 1`). The pool words at `0x1a28` and `0x1a2c` are
  `0xc0120004` and `0xc012001c`.
* **INFERENCE:** This is a wait-for-hardware routine that touches `0xc012001c`
  with `|= 1` 31 times, the same bit-0 touch as in `card.drv`, `cards.drv` and
  `uhost.drv`. The role of `0xc0120004` is UNKNOWN.

* **VERIFIED:** Four different restart-style values (`0x51`, `0x57`, `0x59`,
  `0x5d`/`0x69`) are written after the same two-step pattern or directly; each
  writer then spins in an endless loop that only a reset can leave.
* **INFERENCE:** The register selects a reset or watchdog behaviour and the
  written value encodes the reason (settings restore / upgrade end, USB
  vendor restart, storage validation failure, kernel exception). The meaning of
  each value is UNKNOWN; none was tied to the hint model's ADFU value `0x5F`.
* **INFERENCE:** `uhost.drv` uses `|= 1` repeatedly without a later store, which
  matches a periodic touch of the register (the `watchdog_feeds` counter in
  the hint model), not a restart. Not confirmed.
## `nor_ud.drv` `FUN_800010b4`: validation that ends in restart code `0x51`

* **VERIFIED (decompile):** The function takes a descriptor pointer, a byte list
  and a length. It asks a resident helper (`0x8000117c`, argument `1`) for a
  32-bit word and splits it into `word >> 0x1a` and `(word >> 0x14) & 0x3f`.
  It requires the list length to be 1 to 9, the first descriptor word to equal a
  literal, and each list byte to be 1 to 9 (building a bit mask). It then
  accepts the mask against rules chosen by the split fields (`0`, `4`, `8`,
  `0xc`, `0x10`) and returns `1` on success.
* **VERIFIED:** On any failed check it calls kernel op `0x2d` (`LOCAL_IRQ_SAVE` in the
  kernel op table, an SDK-hint name: interrupts are masked before the restart), writes `0x51` to
  `0xc012001c` and loops forever.
* **INFERENCE:** This is a consistency check of a storage-geometry style
  descriptor against an identification word; a mismatch is treated as fatal. No
  chip or flash identity is assumed from it.
