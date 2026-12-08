# Config item inventory (static, 2026-12-08)

## Scope and method

Question: which `config.bin` items do the community APs read, and what do the
items hold?

Method: the 11 community APs were decompiled with
`tools/ghidra/export_local_ap_decomp.sh` (output stays local). Two shared
library getters read items from `config.bin` at runtime through the kernel
file operations `0xf` (seek) and `0x11` (read) using the directory at file
offset `0x10 + id * 8` (`{offset, size}`, as in `tools/sim/config_bin.py`):
`FUN_485146bc(id)` returns the first 16-bit word (`u16`) and
`FUN_4851464c(id, buffer, max_length)` copies the payload (`buf`). Their
addresses are `0x485146bc`/`0x4851464c` in `browser`, `config`, `mainmenu`,
`music`, `playlist`, `setting`, `udisk`, `upgrade` and `usound`, `0x7f0962bc`/
`0x7f09624c` in `manager` and `0x60b10dbc`/`0x60b10d4c` in `mengine`. Every
call whose first argument is a literal id up to `0x130` and whose function
pointer pool resolves to one of these getters was collected (pool values read
with `LoadAP.java`). Values come from the hash-pinned `config.bin`, SHA-256
`900f814711f50446802ee36bcc2d1560df55b9d2fb4e2d964bb35004517b6d19`.

AP inputs are the same hash-pinned images as in
[persistent record inventory](findings-persistent-record-inventory.md).
This is static decompiler output; no p-code, device or ROM was used.

## Limits

* Calls with a computed id are not listed, so the set is a lower bound.
* The `u16` getter returns only the first word; a larger payload is not read
  by that call.
* Ids `0xc8..0xe0` and several others are read by the same seven APs, which
  points at a shared initializer; the use of each value is not traced here.
* The meaning of an item is UNKNOWN unless a note below says otherwise.

## Items read with a literal id

| Id | Size | Value in `config.bin` | Getter | Read by |
| --- | ---: | --- | --- | --- |
| `0x0` | 20 | 00 00 08 00 81 00 02 00 03 00 07 00 80 00 01 00 … | buf | config |
| `0x1` | 14 | 01 00 05 00 00 00 01 00 02 00 03 00 04 00 | u16 | browser, config, mainmenu, mengine, music, playlist, setting, udisk, upgrade, usound |
| `0x4` | 8 | 00 00 02 00 00 00 01 00 | u16 | manager |
| `0x5` | 8 | 00 00 02 00 00 00 01 00 | u16 | manager |
| `0x6` | 8 | 00 00 00 00 09 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0x50` | 8 | 01 00 02 00 00 00 01 00 | u16 | manager |
| `0x51` | 20 | 02 00 08 00 00 00 01 00 02 00 03 00 04 00 05 00 … | u16 | manager |
| `0x52` | 20 | 02 00 08 00 00 00 01 00 02 00 03 00 04 00 05 00 … | u16 | manager |
| `0x53` | 8 | 05 00 00 00 07 00 01 00 | u16 | config |
| `0x54` | 8 | 05 00 00 00 07 00 01 00 | u16 | config |
| `0x55` | 8 | 05 00 00 00 07 00 01 00 | u16 | config |
| `0x56` | 8 | 00 00 02 00 00 00 01 00 | u16 | config |
| `0x57` | 8 | 02 00 00 00 02 00 01 00 | u16 | config |
| `0x58` | 14 | 28 00 05 00 0d 00 14 00 1a 00 23 00 28 00 | u16 | config |
| `0x59` | 8 | 01 00 02 00 00 00 01 00 | u16 | config |
| `0x5a` | 8 | 00 00 02 00 00 00 01 00 | u16 | config |
| `0x5c` | 8 | 01 00 02 00 00 00 01 00 | u16 | browser, config, mainmenu, music, playlist, setting, udisk, upgrade, usound |
| `0x64` | 8 | 00 00 02 00 00 00 01 00 | u16 | manager |
| `0x65` | 4 | ff ff 00 00 | buf | manager |
| `0x66` | 4 | """" | buf | manager |
| `0x7b` | 8 | 01 00 02 00 00 00 01 00 | u16 | manager |
| `0x82` | 8 | 00 00 02 00 00 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0x83` | 8 | 3c 00 00 00 78 00 01 00 | u16 | browser, config, mainmenu, music, playlist, setting |
| `0x84` | 8 | 00 00 00 00 78 00 01 00 | u16 | browser, config, mainmenu, music, playlist, setting |
| `0x85` | 8 | 00 00 02 00 00 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0x96` | 8 | 01 00 02 00 00 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0x97` | 8 | 00 00 00 00 07 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0x98` | 8 | 00 00 02 00 00 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0x9c` | 8 | 0a 00 00 00 1e 00 01 00 | u16 | browser, config, mainmenu, music, playlist, setting |
| `0xa2` | 8 | 0a 00 00 00 1e 00 01 00 | u16 | browser, config, mainmenu, music, playlist, setting |
| `0xa5` | 8 | 00 00 02 00 00 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xa6` | 12 | 00 00 04 00 fb ff 02 00 1e 00 00 00 | buf | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xc8` | 8 | 0b 00 01 00 0b 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xc9` | 8 | 00 00 00 00 04 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xca` | 8 | 00 00 00 00 04 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xcb` | 8 | 3c 00 00 00 3c 00 14 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xcc` | 8 | 5a 00 00 00 b4 00 1e 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xcd` | 8 | 00 00 00 00 63 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xce` | 8 | 00 00 02 00 00 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xcf` | 12 | 00 00 04 00 00 00 01 00 02 00 03 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xd0` | 8 | 02 00 00 00 17 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xd1` | 8 | 00 00 02 00 00 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xd2` | 8 | 00 00 02 00 00 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xd3` | 8 | 01 00 02 00 00 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xd4` | 14 | 04 00 05 00 00 00 01 00 02 00 03 00 04 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xd5` | 12 | 02 00 04 00 00 00 01 00 02 00 03 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xd6` | 8 | 00 00 02 00 00 00 10 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xd8` | 8 | 64 00 00 00 1f 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xd9` | 8 | 14 00 00 00 1f 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xdb` | 8 | 00 00 00 00 5a 00 1e 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xdc` | 8 | 04 00 00 00 3c 00 14 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xdd` | 8 | 03 00 00 00 0a 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xde` | 8 | 00 00 02 00 00 00 01 00 | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xdf` | 18 | 02 00 07 00 00 00 01 00 02 00 04 00 06 00 08 00 … | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xe0` | 18 | 02 00 07 00 00 00 01 00 02 00 04 00 06 00 08 00 … | u16 | 7+ APs (browser, config, mainmenu, mengine, music, playlist, setting) |
| `0xe1` | 8 | 00 00 00 00 04 00 01 00 | u16 | config |
| `0xe2` | 16 | 00 00 06 00 00 00 04 00 05 00 02 00 03 00 01 00 | buf | mainmenu |
| `0xe4` | 8 | 01 00 02 00 00 00 01 00 | u16 | music |
| `0xe5` | 8 | 01 00 02 00 00 00 01 00 | u16 | music |
| `0xe6` | 8 | 01 00 02 00 00 00 01 00 | u16 | music |
| `0x107` | 7 | "0x10D6" | buf | udisk, usound |
| `0x108` | 7 | "0xdd01" | buf | usound |
| `0x10a` | 7 | "0x1101" | buf | udisk |
| `0x10b` | 11 | "MECHEN M30" | buf | config, setting, udisk |
| `0x10c` | 4 | "M30" | buf | udisk, usound |
| `0x10f` | 10 | "USB AUDIO" | buf | usound |
| `0x110` | 15 | "USB CARDREADER" | buf | udisk |
| `0x112` | 20 | "MECHEN M30         " | buf | udisk |
| `0x114` | 8 | 03 00 00 00 03 00 01 00 | buf | usound |
| `0x115` | 8 | 00 00 00 00 01 00 01 00 | buf | usound |
| `0x116` | 8 | 00 00 00 00 01 00 01 00 | u16 | config |

## Notes (from earlier traces in this repo)

* `0x96` seeds settings byte `+0x18` and `0x97` the EQ selector default
  (`findings-persistent-dae-writers.md`); `0x86..0x95` and `0x115` are covered in
  `findings-eq-usound.md` (`0x115` selects the USB format flag; `0x107`,
  `0x108`, `0x10c`, `0x10f` are VID, PID, manufacturer and product strings;
  `0x114` bit `1` sets the feature-unit control bitmap).
* `0xe4`, `0xe5`, `0xe6` seed record `0x40000` bytes `+2..+4` in `music.ap`
  (`findings-persistent-record-inventory.md`); `0xe1` and `0x116` are read at
  boot by `config.ap` `FUN_40054ccc`.
* Items `0x65` and `0x66` (read with the buffer getter) and `0x4`, `0x5`,
  `0x50..0x52`, `0x64`, `0x7b` are read only by `manager.ap`; `0x53..0x5a`
  only by `config.ap`.


## Shared initializers: item to field maps (static, 2026-12-08)

The ids `0xc8..0xe0`, `0x96`, `0x97`, `0x82..0x98`, `0xa5` and `0xa6` are read by
two shared library functions present in `browser`, `config`, `mainmenu`, `music`,
`playlist`, `setting` and `mengine` (addresses `0x40dd4c00` and `0x40dd4d60` in
`config.ap`; `0x60b10e1c` and `0x60b10f7c` in `mengine.ap`). The values below
are the first 16-bit word of each item in the hash-pinned `config.bin`. Item to
field assignments are VERIFIED (decompile); the field names are not known.

### Settings record initializer (`FUN_40dd4c00`, record id `0`, `0x38` bytes)

The function writes one byte per field (`param_1 + offset`):

| Field | Item | `config.bin` value |
| --- | --- | --- |
| `+0x2` | `0xc8` | 11 (0xb) |
| `+0x3` | `0xc9` | 0 (0x0) |
| `+0x4` | `0xca` | 0 (0x0) |
| `+0x5` | `0xcb` | 60 (0x3c) |
| `+0x6` | `0xcc` | 90 (0x5a) |
| `+0xa` | `0xdb` | 0 (0x0) |
| `+0xb` | `0xcd` | 0 (0x0) |
| `+0xc` | `0xce` | 0 (0x0) |
| `+0xd` | `0xcf` | 0 (0x0) |
| `+0xe` | `0xd0` | 2 (0x2) |
| `+0xf` | `0xd1` | 0 (0x0) |
| `+0x10` | `0xd2` | 0 (0x0) |
| `+0x11` | `0xd3` | 1 (0x1) |
| `+0x12` | `0xd8` | 100 (0x64) |
| `+0x13` | `0xd9` | 20 (0x14) |
| `+0x14` | `0x6` | 0 (0x0) |
| `+0x15` | `0xdc` | 4 (0x4) |
| `+0x16` | `0xdd` | 3 (0x3) |
| `+0x17` | `0xde` | 0 (0x0) |
| `+0x18` | `0x96` | 1 (0x1) |
| `+0x19` | `0x97` | 0 (0x0) |
| `+0x1a` | `0xdf` | 2 (0x2) |
| `+0x1b` | `0xe0` | 2 (0x2) |
| `+0x24` | `0xd4` | 4 (0x4) |
| `+0x25` | `0xd5` | 2 (0x2) |
| `+0x26` | `0xd6` | 0 (0x0) |

Constants written by the function: `+8` (16-bit) = `600`, `+0x1c` = `0x32`,
`+0x1d`, `+0x1e`, `+0x1f`, `+0x22`, `+0x23` = `0`, and `+0x21` = `+8` times a
pool constant shifted right by `0x26` (INFERENCE: `600 / 100`, so `6`). The
three-way setting at `+0x1f` (`findings-persistent-record-inventory.md`)
therefore defaults to `0`. Bytes `+0` and `+1` (magic) and `+0x7`, `+0x9`,
`+0x20`, `+0x27..+0x37` are not written by this function.

### DAE record initializer (`FUN_40dd4d60`, record id `0xf0000`, `0xf0` bytes)

| Field | Item | `config.bin` value |
| --- | --- | --- |
| `+3` | `0x82` | 0 |
| `+7` | `0x85` | 0 |
| `+0xc` | `0x98` | 0 |
| `+0xd` | `0xa5` | 0 |

Sixteen 8-byte entries at `+0x10 + 8 * n` are copied from items `0x86 + n`
(`n = 0..15`; each item is `12` bytes, its first 4 bytes are skipped and the
following 8 bytes are copied), and three 16-bit words at `+0xba`, `+0xbc`,
`+0xbe` are copied from item `0xa6`
(`12` bytes). This matches the 16-band layout of the DAE record noted in
`findings-persistent-dae-writers.md`.


### Consumers of the settings record fields (static, 2026-12-08)

Method: the RAM base of the id-`0` record was taken from each AP's
`(buffer, 0, 0x38, 0x12)` call (`browser` `0x9fc154b0`, `config` `0x9fc15654`,
`mainmenu` `0x9fc155f4`, `mengine` `0x9fc15d9c`, `music` `0x9fc156f4`,
`playlist` `0x9fc15538`, `setting` `0x9fc15408`, `udisk` `0x9fc155ec`, `usound`
`0x9fc155f0`). Every literal-pool word holding that base was located with the
mapped image, and decompiled accesses of the forms `*(T *)(pool + offset)`,
`*pool` and `pool[n]` were counted per offset (reads and writes separately; the
number in brackets is the count of distinct functions, excluding the shared
initializer). Accesses through a local pointer copy of the base are not seen,
so each cell is a lower bound. A write is a decompiled assignment, not
proof of a store to flash.

| Field | Item | Read in (functions) | Written in (functions) |
| --- | --- | --- | --- |
| `+0x2` | `0xc8` | config(1), setting(2) | setting(2) |
| `+0x3` | `0xc9` | browser(1), mainmenu(1), setting(1) | - |
| `+0x4` | `0xca` | setting(1) | setting(3) |
| `+0x5` | `0xcb` | setting(1) | setting(5) |
| `+0x6` | `0xcc` | - | - |
| `+0xa` | `0xdb` | playlist(1) | - |
| `+0xb` | `0xcd` | music(2), setting(2) | music(2), setting(2) |
| `+0xc` | `0xce` | setting(1) | setting(2) |
| `+0xd` | `0xcf` | mainmenu(1), setting(2) | setting(3) |
| `+0xe` | `0xd0` | config(1), mainmenu(4), music(5), setting(39), udisk(1) | setting(30) |
| `+0xf` | `0xd1` | config(1), setting(1) | setting(2) |
| `+0x10` | `0xd2` | setting(1) | playlist(1), setting(2) |
| `+0x11` | `0xd3` | - | playlist(1) |
| `+0x12` | `0xd8` | music(1), setting(1) | - |
| `+0x13` | `0xd9` | config(1), music(1), setting(1) | config(1) |
| `+0x14` | `0x6` | - | - |
| `+0x15` | `0xdc` | - | - |
| `+0x16` | `0xdd` | - | - |
| `+0x17` | `0xde` | config(1), mengine(1), setting(2) | setting(2) |
| `+0x18` | `0x96` | mengine(1) | - |
| `+0x19` | `0x97` | mainmenu(1), music(4) | mainmenu(2), mengine(1), music(7) |
| `+0x1a` | `0xdf` | mengine(1) | - |
| `+0x1b` | `0xe0` | mengine(1) | - |
| `+0x24` | `0xd4` | setting(4) | music(1), setting(4) |
| `+0x25` | `0xd5` | mainmenu(1), music(6), setting(10) | music(3), setting(5) |
| `+0x26` | `0xd6` | mainmenu(1), music(5), setting(5) | music(4), setting(2) |

* VERIFIED (decompile): `setting.ap` is the only AP that writes most fields
  (`+0x2`, `+0x4`, `+0x5`, `+0xc`, `+0xd`, `+0xf`, `+0x10`, `+0x17`, `+0x1d`,
  `+0x1f`, `+0x21..+0x24`), consistent with it being the settings UI. Field
  `+0xe` has by far the most accesses (39 reading and 30 writing functions in `setting`)
  and is read in `config`, `mainmenu`, `music`, `setting` and `udisk`;
  its meaning is resolved in the `+0xe` section below (language and text
  encoding).
* VERIFIED (decompile): `+0x19` is written in `mainmenu`, `mengine` and `music`
  (the EQ selector mirror noted in `findings-persistent-dae-writers.md`) and
  `+0x18..+0x1b` are read in `mengine` (the builder gate and neighbours).
* `+0x25` and `+0x26` are accessed in `mainmenu`, `music` and `setting`; they are
  the repeat mode and shuffle flag (see the `+0x24..+0x26` section and
  `findings-sty-string-table.md`).

### Settings field `+0xe` is the language/text-encoding selector (static, 2026-12-08)

Same inputs and method as above.

* **VERIFIED (decompile):** `setting.ap` has thirty small setter functions
  (each returns `0x8201`) that write one constant to field `+0xe`: the values
  are `0..27`, with `19` used three times. `config.bin` item `0xd0` supplies the
  default (`2`). The count and the values match a language menu: the
  `setting.sty` strings list the languages (a `Language/Jazyk` heading followed
  by Croatian, Czech, Danish, Dutch, English, Finnish, French, German,
  Hungarian, Indonesian, Italian, Norwegian, Polish, Portuguese variants,
  Romanian, Slovak, Slovenian, Spanish, Swedish and others).
* **VERIFIED (decompile):** `music.ap` uses the field when converting tag text:
  functions at `0x40454c00`, `0x40554fe8` and `0x405d4c70` pick an encoding code
  from the first bytes of the string: `0xFEFF` selects `0x7d`, the bytes
  `EF BB BF` select `0x7c`, and any other string uses the byte at `+0xe` (also
  `0x7e` in one branch). `music.ap` `FUN_405d4c70` additionally branches on
  `+0xe == 2`. The artwork/now-playing function `FUN_40154ddc` copies the same
  byte into a message (`0x2005`).
* **INFERENCE:** `+0xe` is the user language, which also selects the code page
  used to read non-Unicode text (the `1250l.tbl`..`1257l.tbl` and `874l.tbl`
  members are code-page tables). The value-to-language mapping is now VERIFIED in
  `findings-sty-string-table.md` (default 2 is English).

### Settings fields `+0x24`, `+0x25`, `+0x26` (static, 2026-12-08)

Same inputs and method as above.

* **VERIFIED (decompile):** `setting.ap` setters write `+0x25` with the values
  0, 1, 2, 3 and 4, and `+0x26` with 0 and 16 (`0x10`). One `setting.ap`
  function (`FUN_40154e68`) writes the constant 2 to `+0x24` when two state
  bytes are both 1, and then calls `FUN_40154da4(2)`, which stores the value in
  a `0x70`-byte request and sends it through a record call. The same function
  returns `0x8010` in that case and `0x8014` otherwise.
* **VERIFIED (decompile):** `music.ap` `FUN_40394ca0` writes its argument to
  `+0x24` of the settings block and to a record at `+0xc`.
* **VERIFIED (decompile):** `music.ap` `FUN_40094dd4` calls `FUN_40614f30` with
  `byte(+0x26) | byte(+0x25)`. `FUN_40614db4` builds a request that also
  contains `+0x26 | +0x25` and reports the errors `0x8025`, `0x801d` and
  `0x8015`.
* **INFERENCE:** `+0x25` (0..4) and `+0x26` (high nibble `0x10`) together form
  one play-mode byte sent to the engine, with `+0x25` in the low nibble and
  `+0x26` in the high nibble. `music.ap` `FUN_40154ddc` splits a value the same
  way (`& 0xf` to `+0x25`, `& 0xf0` to `+0x26`).
* **Resolved later the same day:** the menu mapping (repeat off/one/all/folder = 0/1/2/4,
  shuffle = `0x10`) and the meaning of `+0x24` (play scope: all tracks, album, artist,
  genre) are VERIFIED in `findings-sty-string-table.md`.
* **VERIFIED (release diff, 2026-12-08):** `+0x25 = 3` is "Repeat 1 stop" (play
  the current track once, then stop). The release note dated 2024-04-24 adds
  this feature; the matching `setting.ap` setter (`FUN_40155148` in the current
  corpus) writes `+0x25 = 3` and is reached from a fifth entry added to the
  Repeat submenu (`setting.mcg` node 15, child index 4, new string id). This
  closes the "value 3 unused" gap noted above: the full `+0x25` map is `0` off,
  `1` one, `2` all, `3` one-then-stop, `4` folder. See
  `findings-release-note-diffs.md` for the string-table and menu-tree diff.
