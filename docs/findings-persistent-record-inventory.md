# Persistent record ID inventory (static, 2026-12-08)

## Scope and method

Question: which persistent-record IDs do the community APs pass to the resident
record service, and is the set already covered by the host model?

Method: all 11 community APs were decompiled with
`tools/ghidra/export_local_ap_decomp.sh` (output stays local and git-excluded).
Every indirect call of the form `(*pool)(buffer, id, length, op)` whose fourth
argument is a literal in `0x10..0x18` was extracted. Pool words (function
pointer and id literals) were then resolved to values by reading the mapped
image with `LoadAP.java`. The table below keeps calls with op `0x12` or
`0x13` and an id of `0` or a multiple of `0x10000`.

This is static decompiler output. No p-code was executed and no synthetic
service was used.

| Input | SHA-256 |
| --- | --- |
| `browser.ap` | `10b0e5d8ed725a76ebce0bfa6e843427115d55b59216fd461a22703e3fed34b3` |
| `config.ap` | `5b5687c00880e691500c7abbfba43dab51ae0f95d2203f74aced2e8d56357580` |
| `mainmenu.ap` | `1ef9b7a466a0f3a6bec8ce8654422c372fd68105ff94739077bfe34b435a1105` |
| `manager.ap` | `d94d2406d5e88efee1ffacff2d399ce7d865410ac7458efdb9f185eae359af7a` |
| `mengine.ap` | `b569605e9f66ef94023cf82d665ae119f6bbb7ed0c9d8f5e6c5be867ce91be49` |
| `music.ap` | `662e379602707a9c4b0dcd6b94b591dd77c2b5f7a557fcb03b8c2a5c9b1baac3` |
| `playlist.ap` | `184f2c201537e6657024a2a5a054d12fe4a7f134e06205f0786a8d71d2a29403` |
| `setting.ap` | `ad46a92fc0b12f58fdad3a7885502ef5e7481c7b2913fd7e28d46216d22a9ed7` |
| `udisk.ap` | `a7c5a1fe9b73601bfad849fc71cff7f5c919b39f740e92d5e1864435f0c1cae4` |
| `upgrade.ap` | `fdcf3a4facf1321b2727614dc6be4340adf0b555428af1fc274dde084d1876d7` |
| `usound.ap` | `e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf` |

## Record IDs with a literal id and length

| ID | Length(s) | APs and functions that read (op `0x12`) or write (op `0x13`) it |
| --- | --- | --- |
| `0` | `0x38` | config, setting, mainmenu, music, playlist, browser, mengine, udisk and usound (read only in the last three) |
| `0x10000` | `0x22` | mainmenu `FUN_40014d74` (read and write), `FUN_40014fac` (write) |
| `0x20000` | `0x14` | config `FUN_40054ccc`, `FUN_40054f84`; mengine `FUN_60050d00` |
| `0x2f0000` | `4` | config `FUN_40054ccc`; playlist `FUN_48094400`; read only in udisk `FUN_40054fd0` and usound `FUN_40054de0` |
| `0x40000` | `0x12` | music `FUN_40054c00` (read), `FUN_40054ce8` (write) |
| `0x70000` | `0xa4`, `0xa8` | browser `FUN_40054c40`, `FUN_40055174`; music `FUN_40054d88`, `FUN_40614fc0` |
| `0xa0000` | `0xdc` | mengine `FUN_60050d00`, `FUN_60050ee0`, `FUN_6009112c`; music `FUN_40054d20` (read only) |
| `0xb0000` | `0xdc` | `FUN_48c14600` in browser, config, mainmenu, music, playlist and setting |
| `0xc0000` | `0x78` | config `FUN_40054ccc` (read only) |
| `0xd0000` | `0xe`, `2`, `0x200` | config `FUN_40054ccc`; setting `FUN_40254cd8`, `FUN_40254f50`; mainmenu `FUN_40014d74` (read only); music `FUN_40254f2c` (read, length `2`); playlist `FUN_40054c54` (length `0x200`) |
| `0xf0000` | `0xf0` | config `FUN_40054ccc`, `FUN_40054f38`; mengine `FUN_60050d00` |

* VERIFIED (bytes): the six function pointers differ per AP (`0xbfc16585`
  in `config`/`setting`, `0xbfc16a25` in `browser`, `0xbfc16919` in
  `mainmenu`, `0xbfc16bb1` in `music`/`playlist`, `0xbfc11cc9` in `mengine`,
  `0xbfc16401` in `udisk`/`usound`), but each points at the same 4-byte
  resident stub, MIPS16 `li v1,0x0f; break` (halfwords `6b0f e805`), in that
  AP's own resident segment. The record calls are therefore kernel slot `0x0f`
  with the fourth argument as the operation.
* VERIFIED (M30 call sites and table bytes): these APs pass operation values
  `0x12` and `0x13` through the slot-`0x0f` stub, and the kernel table entries
  point to `0xbfc19bad` and `0xbfc19cbd`, outside every available code segment.
  AP callers use `0x12` in record-read paths and `0x13` in record-write paths.
  The names `VM_READ`/`VM_WRITE` match the PD196 SDK enum, but that is only
  cross-firmware naming support; the M30 handler bodies are unavailable, so
  the names are INFERENCE for M30 and the implementations remain UNKNOWN.
* VERIFIED (decompile): `0xd0000` is called with three different lengths
  (`0xe`, `2`, `0x200`) in different APs. Either the record is variable length
  or the id is reused with different meaning. UNKNOWN which.
* Not found elsewhere in the repo docs by id: `0x70000`, `0xb0000`, `0xd0000`
  (search of `docs/*.md` and `tools/sim/*.py`). Their contents are UNKNOWN.

## Limits

* Calls whose id or length is computed (`param_4`, stack buffers, `param_3 << 9`)
  are not in the table. The id set is therefore a lower bound, not a closed
  set.
* Other ops (`0x10`, `0x11`, `0x14`, `0x16`, `0x17`, `0x18`) appear through the
  same pointers with id `0`; their meaning is UNKNOWN and they are not listed
  above.
* IDs that the resident code creates on its own are not visible in AP code.
* `upgrade.ap` and `manager.ap` have no literal-id record call in this scan.

## Follow-up: what the callers show about three records (static, 2026-12-08)

Same inputs and method as above (decompile of the hash-pinned APs).

* **`0xd0000` is accessed with different lengths (VERIFIED, decompile).**
  `setting.ap` `FUN_40254cd8` reads `0xe` bytes into seven 16-bit words,
  zeroes every word except index 3, and passes `0xe` bytes to operation
  `0x13`.
  `music.ap` `FUN_40254f2c` reads only `2` bytes and treats `0` as an error
  (`0x8025`). `playlist.ap` `FUN_40054c54` reads `0x200` bytes, overwrites the
  first 16-bit word, and writes `0x200` bytes back. Later caller analysis
  found that this first word is assigned during the per-drive library scan;
  `music.ap` treats zero as an error and `setting.ap` clears most of its
  seven-word view. INFERENCE: the first word is a library-scan result. UNKNOWN
  why the playlist path uses `0x200` bytes, what words 1..6 mean, and how the
  record service handles differing read/write lengths.
* **`0xa0000` and `0xb0000` are different records, not copies (VERIFIED,
  decompile).** `0xa0000` carries magic `0x55b4` in `mengine.ap`; `music.ap`
  `FUN_40054d20` reads its byte at buffer offset `0x30` and turns value `0x10`
  into `7` when service call `op 9` returns `-1`, then stores it at `+4` of two
  RAM blocks. `0xb0000` carries magic `0x55b5` (`FUN_48c14600`, present in six
  APs) and the code examines `0xbc`- and `0x18`-byte parts while comparing an
  hour*60+minute value against a time read through `op 0x24`. These spans total
  `0xd4` bytes of the `0xdc`-byte record; the remaining eight bytes are not
  characterized here. The DAE record uses magic
  `0x55b9`. So `0xb0000` is not an EQ copy. INFERENCE: it is an alarm record;
  the exact field layout remains UNKNOWN.

## Follow-up: record `0x70000` (static, 2026-12-08)

Same inputs and method as above.

* **VERIFIED (decompile):** the record is `0xa8` bytes. Its magic `0x55b1` is
  the 16-bit word at `+0xa6`. `browser.ap` `FUN_40054c40` reads it at start; on
  a magic mismatch it clears `0xa0` bytes (service `op 1`), sets byte `+4` to
  `0x10` and byte `+0xa4` to `1`, then derives `+4` again from the current app
  state (`0x10` when `op 9` returns `-1`). `browser.ap` `FUN_40055174` writes
  the record back at exit.
* **VERIFIED (decompile):** `music.ap` `FUN_40054d88` copies the first `0xa4`
  bytes of the record into a RAM block when the app state byte is `7`, `0xd` or
  `9`; for `0xd` it also clears four bytes and sets `+4` to `0x10`.
  `music.ap` `FUN_40614fc0` handles status `0x861c`: it sends message `0x201`
  with parameters `{10, 0x42/0x82/0xc2}` chosen from byte `+4` (`0x10`, `7`,
  other), reads the record, copies `0xa4` bytes to a RAM block, clears the
  first word, and writes the record back. This is the same `0x861c` handoff
  that the existing `0xb0 → 0x861c → {0x201, app 10, param}` probe covers.
* **INFERENCE:** `0x70000` is a persisted resume or launch-state block shared
  by `browser.ap` and `music.ap`, not a settings record. Record byte `+4` is a
  state code (`0x10`, `7`, `0xd`, `0x11` appear); it is distinct from the
  one-byte app launch parameter. UNKNOWN: field layout beyond `+4`,
  `+0xa4` and the magic; what the first word counts; whether it stores a file
  path or an index.

**DEVICE OBSERVATION (reported):** the `0x70000` continuation state survives
power-off and power-on. This supports the persistence/resume interpretation;
it does not identify the record's other fields. Whether record byte `+4` is
related to byte `+4` at `0x9fc1a1c8` is UNKNOWN.

## Follow-up: record initialization and ownership (static, 2026-12-08)

* **VERIFIED (decompile):** when the `0x20000` record is invalid,
  `config.ap` passes a fourteen-byte zero-filled buffer to slot `0x0f`,
  operation `0x13`, with id `0xd0000` and length `0xe`. Whether the unavailable
  handler persists those bytes is UNKNOWN. This does not explain playlist's
  `0x200`-byte access or the meaning of words 1..6.
* **VERIFIED (decompile):** observed magic initialization is owner-specific:
  `config.ap` seeds IDs `0`, `0x20000` and `0xf0000`; `mainmenu.ap` seeds
  `0x10000`; `music.ap` seeds `0x40000`; `browser.ap` seeds `0x70000`;
  `mengine.ap` seeds `0xa0000`; and shared `FUN_48c14600` seeds `0xb0000`.
  This list is limited to the inspected AP call paths and does not cover
  resident-created records.

## Follow-up: who creates which record (static, 2026-12-08)

Same inputs and method as above.

* **VERIFIED (decompile):** `config.ap` `FUN_40054ccc` is the boot seeder for
  only part of the set. It reads and, on read failure or bad magic, clears and
  rewrites: id `0` (`0x38`, magic `0x55aa`), `0xf0000` (`0xf0`, `0x55b9`) and
  `0x20000` (`0x14`, `0x55ac`). It reads `0x2f0000` (4 bytes, no magic) and
  `0xc0000` (`0x78`, no magic check) without seeding them.
* **VERIFIED (decompile):** in the invalid-`0x20000` branch `config.ap` also
  passes a zero-filled 14-byte buffer to operation `0x13` for id `0xd0000`.
  The caller's buffer is verified; whether the handler persists it is UNKNOWN.
  This is consistent with `setting.ap` initializing its seven words, but does
  not explain `playlist.ap`'s `0x200`-byte access (UNKNOWN).
* **VERIFIED (decompile):** `0x10000` (magic `0x55ab`) is seeded by
  `mainmenu.ap`, `0x40000` (`0x55ae`) by `music.ap`, `0x70000` (`0x55b1`) by
  `browser.ap`, `0xa0000` (`0x55b4`) by `mengine.ap`, and `0xb0000` (`0x55b5`)
  by shared `FUN_48c14600`. The magic values are not a single sequence set by
  one seeder; each owner AP seeds its own record.

## Follow-up: magic formula, `0x40000`, and state bytes (static, 2026-12-08)

Same inputs and method as above.

* **VERIFIED (decompile):** for every record whose seeder was found, the magic
  equals `0x55aa + (id >> 16)`: id `0` → `0x55aa`, `0x10000` → `0x55ab`,
  `0x20000` → `0x55ac`, `0x40000` → `0x55ae`, `0x70000` → `0x55b1`, `0xa0000` →
  `0x55b4`, `0xb0000` → `0x55b5`, `0xf0000` → `0x55b9`. No literal word for
  `0x55ad`, `0x55af`, `0x55b0`, `0x55b2`, `0x55b3` or `0x55b6..0x55b8` was found
  in the scanned community modules, so no literal seeder was identified for
  ids `0x30000`, `0x50000`, `0x60000`, `0x80000`, `0x90000` and `0xe0000`.
  Computed IDs or magic values are not ruled out.
  `0xc0000` and `0xd0000` are accessed without a magic check.
* **VERIFIED (decompile):** `music.ap` `FUN_40054c00` seeds `0x40000` (`0x12`
  bytes, magic `0x55ae`). Defaults are constants (`+6` = 0, `+8` = 5, `+0xa` = 1,
  `+0xc` = 0, `+0xd` = 1, `+0xe` = 0, `+0xf` = 0) and config items `0xe4`,
  `0xe5`, `0xe6` (stored into bytes `+2`, `+3` and `+4`). `FUN_40054ce8` writes it back together with id `0`.
* **VERIFIED (decompile):** `browser.ap` keeps a byte at `+0xa4` of the
  `0x70000` buffer. It saves the byte, sets it to `1`, and restores it on
  results `0x8001`/`0x8002`; for result `0x8d04` it maps value `9` to `0x8802`
  and `10` to `0x8906`. `manager.ap`'s name table gives app id `9` =
  `mainmenu` and `10` = `playlist`. INFERENCE: `+0xa4` stores the app to return
  to. Byte `+4` takes `0x10`, `7`, `0xd`, `0x11`; their meaning stays UNKNOWN.
* **VERIFIED (pool values):** the `+4` byte written from record `0xa0000` (`+0x30`)
  and from `0x70000` lands in `music.ap` RAM blocks `0x9fc15584` and
  `0x9fc15628`, not in the shared block `0x9fc1a1c8`. So it is app-private
  state and has no cross-AP reader/writer pair to find.
* **Correction (2026-12-08):** the earlier reading of op `0x11` as a raw
  512-byte-sector transfer is withdrawn. The kernel op table
  (`docs/evidence/kernel-op-table-2026-11-27/kernel-op-table.txt`, names taken
  from the PD196 enum, a hint only) lists `0x10` `SD_FTELL`, `0x11` `SD_FREAD`,
  `0x14` `REQUEST_IRQ`, `0x16` `MALLOC`, `0x17` `FREE`, `0x18` `MQ_SEND`,
  `0x24` `GET_TIME`, `0x27` `SET_ALARM_TIME`. Slot `0x0f` is the whole kernel
  API, not a record service; `0x12`/`0x13` are two entries of it. The
  `0x200`-byte `0xd0000` access has no explanation yet (UNKNOWN).

## Follow-up: record `0xb0000`, `0xc0000` and state values (static, 2026-12-08)

Same inputs and method as above, plus the kernel op table above (names are an
SDK hint, not identity).

* **INFERENCE:** `0xb0000` (`0xdc` bytes, magic `0x55b5`) is an alarm record.
  `FUN_48c14600` (identical in six APs) reads it, compares an hour*60+minute
  value in the record against the current time from op `0x24` (`GET_TIME`) plus
  six minutes, and passes record fields to op `0x27` (`SET_ALARM_TIME`).
  `manager.ap`'s name table also lists an `alarm` app (id `15`), which is
  consistent with this reading. The community set has no `alarm.ap`. The
  operation names `GET_TIME` (`0x24`) and `SET_ALARM_TIME` (`0x27`) are PD196
  enum hints; the M30 call numbers and arguments are observed, but the enum
  labels are not independently verified for M30.
* **VERIFIED (decompile, scoped):** the literal-id scan found no direct
  operation-`0x13` write to `0xc0000`; `config.ap` `FUN_40054ccc` reads it.
  Separate `setting.ap` code copies the id-`0` setting byte `+0x1f` into the
  `0xc0000` view at `+0x17`, and config copies that field at boot. The actual
  persistence call for this value was not identified, so the earlier statement
  that the record may be unused is withdrawn. Computed ids remain outside the
  literal-id scan.
* **VERIFIED (hash-pinned `config.bin`, SHA-256
  `900f814711f50446802ee36bcc2d1560df55b9d2fb4e2d964bb35004517b6d19`, read with
  `tools/sim/config_bin.py`):** the items `usound.ap` pushes through operation 3
  hold text and small numbers: `0x107` = `"0x10D6"`, `0x108` = `"0xdd01"`,
  `0x10c` = `"M30"`, `0x10f` = `"USB AUDIO"`, `0x114` = bytes
  `03 00 00 00 03 00 01 00`, `0x115` = bytes `00 00 00 00 01 00 01 00`
  (first byte `0`, so the stock image selects the 16-bit flag). The first four
  match the descriptor's VID/PID/manufacturer/product string roles
  (INFERENCE from the values and lengths `6/6/8/16`).
* **Correction:** the record/RAM-block `+4` byte is not the app launch
  parameter. The manager passes the `0x201` parameter to the app entry point;
  `music.ap` stores it at `0x9fc15436`, and `browser.ap` at `0x9fc154dc`.
  Their separate `+4` state fields are written by app-specific code. Their
  meanings are described above and remain only partly known.

## Follow-up: kernel op `9` with argument `1` (static, 2026-12-08)

Same inputs and method as above (decompiles of the hash-pinned community APs).

* **VERIFIED (decompile):** the call `(1, 0, 0, 9)` through the kernel stub
  appears in seven APs (`browser` 5 times, `mainmenu` 1, `mengine` 3, `music`
  8, `playlist` 1, `setting` 3, `udisk` 2) and every caller tests the result
  against `-1`.
* **VERIFIED (decompile):** what happens on `-1` is consistent across callers:
  `mengine.ap` changes state byte `0x10` to `7` and clears a block
  (`FUN_60050d00` region), or returns failure from a check; `setting.ap` shows
  error `0x801d`; `mainmenu.ap` clears one entry of its item table unless the
  index is `3`; `playlist.ap` drops its scan flag; `browser.ap` and `music.ap`
  set `+4` to `7` (from `0x10`).
* **INFERENCE:** op `9` with argument `1` reports whether drive/card `1` is
  available (`-1` = not). The SDK name at table index `9` (`DRV_UNINSTALL`) does
  not match this use, so the table order and the SDK names are only a partial
  guide. State byte `0x10` then means "drive 1 is the current media" and `7` is
  the fallback when it is missing. These are app-private state values, not
  launch parameters. The launch-parameter path is described below.

## Follow-up: music launch-parameter branches (static, 2026-12-08)

Same inputs and method as above.

* **VERIFIED (decompile):** `music.ap` stores the AP entry argument in byte
  `0x9fc15436`; `FUN_40054d88` reads that launch-parameter byte and branches:
  values `7`, `0xd` and `9` restore the saved `0x70000`
  copy (for `0xd` it first clears four bytes and sets the byte to `0x10`);
  values `0x11` and `0x10` with no usable record call `FUN_40054d20`
  (the `0xa0000` path). Direct stores of `0x10` and `7` to the block exist in
  `browser.ap` and `music.ap`.
* **VERIFIED (grep of all 11 decompiles):** no AP directly stores the constants
  `0xd` or `0x11` into a `+4` state byte. These values occur as `0x201` launch
  parameters; the parameter is stored separately (`music` at `0x9fc15436`).
* **INFERENCE:** in the music launch-parameter path, `0x10` and `0x11` select
  the `0xa0000` fallback when no resume record is usable, while `7`, `9` and
  `0xd` select resume-record handling. These meanings apply to the launch
  parameter, not the separate `+4` fields; all further semantics are UNKNOWN.

## Follow-up: launch parameters and the separate `+4` state fields (static, 2026-12-08)

Same inputs and method as above, plus the decompile of `manager.ap`
(SHA-256 `d94d2406d5e88efee1ffacff2d399ce7d865410ac7458efdb9f185eae359af7a`).

* **VERIFIED (decompile):** `manager.ap` `FUN_7f196200` handles message `0x201`:
  byte `4` of the message is the app index (looked up through
  `FUN_7f156200`) and byte `5` is passed unchanged as the third argument of
  the kernel call at operation `0` (the app loader). So message
  `{0x201, app, param}` launches an app with a one-byte launch parameter.
* **VERIFIED (decompile):** the `0x201` senders build these `{app, param}`
  pairs: `music.ap` `FUN_40614fc0` `{3, 0x10}`, `{9, 2}`, `{3, 0x11}`,
  `{10, 0x42/0x82/0xc2}`, `{1, 2}`; `browser.ap` `{0 or 3, 0x10}` and `{9, 2}`;
  `mainmenu.ap` `{0 or 3, 0x10}`, `{0 or 3, 0x11}`, `{1, 8}`; `playlist.ap`
  `{9 or 0, 0xd}`; `setting.ap` `{9, 0xc}`; `config.ap` `{…, 1}`, `{…, 0xe}`,
  `{…, 0x12}`; `udisk.ap` and `usound.ap` return `0x861c` with `0x800f`.
* **Correction:** the app's `+4` state field does not receive the launch
  parameter. The entry-point trace below follows the parameter into separate
  per-app RAM bytes. Thus `0xd`, `0x11` and related values are known as launch
  arguments, while the meanings of the record/RAM `+4` fields remain separate.
  App id `3` is `radio` in the verified manager name table and is absent from
  the community set; why senders target that missing app is UNKNOWN.

## Follow-up: launch parameter, app `3`, and the alarm check (static, 2026-12-08)

Same inputs and method as above, plus raw byte reads of the AP headers.

* **VERIFIED (decompile):** `playlist.ap` `FUN_40054c54(ushort param_1)` uses
  `param_1 & 0x1f` as a mode (value `0xe` or `0xf` forces a flag that selects an
  extra step after scanning) and `param_1 & 0x40` as "scan drive index 1". It
  scans that drive only if kernel op `9(1)` does not return `-1`. No other mask
  (for example `0x80`) is applied in this function.
* **INFERENCE:** the music launch parameters are therefore: `0x42` = mode 2
  with card scan (sent when the state byte is `0x10`), `0x82` = mode 2 without
  card scan (state `7`, the "card missing" fallback), `0xc2` = mode 2 with card
  scan (other states). This matches the op-`9` reading of `7` above. Whether
  bit `0x80` is used elsewhere in `playlist.ap` was not traced.
* **VERIFIED (bytes):** AP headers list four entry points for `playlist`,
  `music`, `browser`, `mainmenu`, `setting` and `config`
  (`0x40014c00`, `0x40054c00`, `0x40094c00`, `0x400d4c00`) but three for
  `usound` (no fourth). The earlier note counted only the three entries of
  `usound`.
* **VERIFIED (bytes):** the manager name table (file `0x2634`) contains
  `radio.ap` at index `3`, and no `radio.ap` is in `analysis/community/fw`. The
  `0x201` messages `{3, 0x10}` and `{3, 0x11}` therefore name an app that is
  absent from this image. UNKNOWN: whether the stock image or a device with
  that app is intended, and what the manager does with a failed load (its
  case-1 branch writes result `2` when the loader returns negative).
* **VERIFIED (bytes):** the address `0x48c14600` of the shared alarm check
  `FUN_48c14600` appears at file `0x644` of all six APs (bank-table entry), but
  a thumb-tagged pointer literal `0x48c14601` appears only in `config.ap`
  (file `0x1f58`). INFERENCE: the alarm check is called from `config.ap`;
  no other AP shows a call literal.

## Follow-up: how the launch parameter reaches the app (static, 2026-12-08)

Same inputs and method as above (decompiles, header bytes, pool values read
with `LoadAP.java`).

* **VERIFIED (bytes):** in nine community APs the header word at file `0x40` is
  `0x40014c31`, the launcher stub `FUN_40014c30(param_1, desc)`. It calls the
  task-create service (op `0x4a`) with a descriptor whose second word is
  `param_1` and whose first word is the pool value `0x40014c01`, the task
  entry `FUN_40014c00`.
* **VERIFIED (decompile and pool values):** the task entry `FUN_40014c00`
  calls the AP main with `(param_1, 0)`. The main functions are `music`
  `FUN_400552a0` (pool `0x400552a1`), `playlist` `FUN_40054c54`, `browser`
  `FUN_40055174`, `mainmenu` at `0x40015050`, `setting` `FUN_40055200` and
  `config` `FUN_40054f84`. So the `{0x201, app, param}` parameter becomes the
  first argument of the AP main.
* **VERIFIED (decompile and pool values):** `music` `FUN_400552a0` stores its
  argument to byte `0x9fc15436` and then calls `FUN_40054d88`, whose branch on
  `7`, `0xd`, `9`, `0x10`, `0x11` tests that same byte (pool `0x40054f54` =
  `0x9fc15436`). `browser` `FUN_40055174` stores the argument at
  `0x9fc154dc`. `setting` `FUN_40055200` also stores its argument to a RAM byte
  at entry; that byte's address is not recorded here.
* **Correction:** the launch parameter lives in its own byte (`music`:
  `0x9fc15436`). The `+4` byte of the RAM blocks `0x9fc15584` and `0x9fc15628`
  is set by separate code (`0x10`, `7`) and is not the launch parameter
  itself; the earlier statement that `+4` holds the launch parameter is
  withdrawn. The values `7`, `0xd`, `9`, `0x10`, `0x11` tested by `music` are
  launch-parameter values.

## Follow-up: browser launch values, `0x8010`/`0x800f`, `0x1f` setting (static, 2026-12-08)

Same inputs and method as above.

* **VERIFIED (decompile and pool values):** `browser.ap` `FUN_40055174` stores
  its launch parameter to byte `0x9fc154dc`. `FUN_40054c40` tests it: values
  `1`, `9` and `10` force state `0x10` and skip the op-`9(1)` drive check; any
  other value (for example `8` from `mainmenu`, `2` from `music`) runs the drive
  check and sets `0x10` only if drive 1 is missing. INFERENCE: `9` and `10`
  are origin app ids (`mainmenu`, `playlist`). `{9, 0xc}` into `mainmenu` was not
  traced.
* **VERIFIED (decompile):** `0x8010` and `0x800f` are constant returns of tiny
  handlers (`browser` `FUN_40094dd8`/`FUN_40094df8`, `music` `FUN_402d4e34`/
  `FUN_402d4e44`) and default statuses in `udisk`/`usound` (`0x800f` when the
  `0x2f0000` flag path is not taken). They are not USB events. The earlier
  hypothesis that `0x800f`/`0x8010` mean USB attached/removed is not supported.
  In `browser.ap`, status `0x8010` becomes message `{0 or 3, 0x10}` depending on
  a RAM byte returned by `FUN_40054d90`; that byte's meaning is UNKNOWN.
* **VERIFIED (decompile):** `setting.ap` has three setters that write `0`, `1`
  or `2` to byte `+0x1f` of the id-`0` settings block and copy it to byte
  `+0x17` of record `0xc0000`; `config.ap` `FUN_40054ccc` copies it at boot and
  a getter reads `1`/`2`. INFERENCE: a three-way user setting mirrored in
  `0xc0000`. It is the line-level menu item (resolved in
  `findings-sty-string-table.md`).

## Follow-up: `0xd0000` first word and the `mainmenu` parameter (static, 2026-12-08)

Same inputs and method as above.

* **VERIFIED (decompile):** `playlist.ap` `FUN_40054c54` ends by reading the full
  `0x200`-byte `0xd0000` record, copying a 16-bit value into its first word and
  writing the `0x200` bytes back. The value is a RAM word (`uStack_12`) assigned
  inside the per-drive scan loop when the drive index is `0`. `music.ap`
  `FUN_40254f2c` reads only the first word and reports `0x8025` when it is `0`.
  `setting.ap` `FUN_40254cd8` sets words `0`, `1`, `2`, `4`, `5`, `6` of its
  seven-word view to `0` and keeps word `3`.
* **INFERENCE:** the first word of `0xd0000` is a result of the library scan
  (a nonzero value once drive 0 has been indexed). `music` treats `0` as "no
  usable library", and `setting` clears it (a reset of the library data
  except word 3). The `0x200`-byte size and the meaning of words `1..6` stay
  UNKNOWN.
* **VERIFIED (decompile):** the `mainmenu.ap` main function `FUN_40015050` is
  declared without parameters and its body does not read one, although the
  task wrapper passes `(param_1, 0)`. So the launch parameters sent to
  `mainmenu` (`{9, 2}` from several APs, `{9, 0xc}` from `setting`) have no
  visible effect in that main function (INFERENCE: a callee could read the
  register directly; none was seen).

## Follow-up: `0x9fc1a1c8` byte and the `0xc0000` setting (static, 2026-12-08)

Same inputs and method as above, plus existing notes in
`findings-kernel-op-table.md` (music-app state byte section).

* **VERIFIED (pool values):** `browser.ap` `FUN_40054d90`, the source of the
  byte that chooses app `0` or app `3` for status `0x8010`, returns byte
  `0x9fc1a1c8` (pool `0x40054da4`). `browser`'s own flag `0x9fc154dd` is
  separate.
* **VERIFIED (existing note):** the shared library function `FUN_48414600` writes
  that byte as `1` when its first argument is `0x0d`, `2` when it is `0x0e` and
  `0` otherwise. `manager.ap`'s name table gives `mengine` = `13` and `fmengine`
  = `14`.
* **INFERENCE:** byte `0x9fc1a1c8` records which engine app is active (`1` music
  engine, `2` FM engine, `0` none). `browser` then sends `{0, 0x10}` (music)
  when it is `1` and `{3, 0x10}` (radio app) otherwise. The earlier unexplained
  app `3` target is consistent with "launch radio when the FM engine is
  active". Neither `radio.ap` nor `fmengine.ap` is in this firmware image, so
  that branch cannot complete here.
* **VERIFIED (decompile):** the `setting.ap` getter `FUN_402d4cf0` for the
  three-way setting (`0xc0000` `+0x17`) returns the string ids `0x5a`, `0x5b`,
  `0x5c` for values `0`, `1`, `2`. The ids resolve to line-level
  options (see the resolved note below).

Resolved (2026-12-08): `setting.sty` ids `0x5a`, `0x5b`, `0x5c` are
"Volume synchronization", "-6db" and "0db", so the `0xc0000` `+0x17` setting is
the line-level menu item. The PD196 `S_NO_ALBUM/ARTIST/GENRE` hint does not apply
to the M30 ids. See `findings-sty-string-table.md`.

## Follow-up: factory restore and record seeding (static, 2026-12-08)

* **VERIFIED (decompile):** The factory-restore handler `setting.ap`
  `FUN_402550b4` rewrites only record `0` (see `findings-sty-string-table.md`).
  No function in the corpus seeds `0xc0000` (it is only read, by `config.ap`
  `FUN_40054ccc`) and the resume record `0x70000` is seeded by `browser.ap`
  only when its magic is missing.
* **INFERENCE:** A factory restore therefore leaves the line-level mirror in
  `0xc0000` and the `0x70000` resume state untouched; after the restore the
  settings block holds the config.bin default for `+0x1f` while `0xc0000`
  `+0x17` keeps the old value until the next setter call. UNKNOWN whether
  `config.ap` re-copies `+0x17` over `+0x1f` at the next boot (it copies `0xc0000`
  `+0x17` at boot, so the old value would win). Not device-tested.

## Follow-up: `0xd0000` seven-word record and the format functions (static, 2026-12-08)

Same inputs and method as above (decompile of `setting.ap`).

* **VERIFIED (decompile):** `setting.ap` `FUN_40254cd8` (drive index 0) and
  `FUN_40254f50` (drive index 1) are the two format-and-rebuild routines: each
  shows a dialog (`0x8000`, `4`, `0x802f`), sends message `0x204` with parameter
  `0xd` if the engine flag byte is 1 (same step as in the factory-restore
  handler), makes kernel calls with the drive index (ops `10`, `0x2c` or `0x10`,
  `0xb`), reads record `0xd0000` with length `0xe` (op `0x12`, VM_READ), sets
  words `0, 1, 2, 4, 5, 6` of the seven words to `0`, writes it back (op `0x13`),
  and finally calls a rebuild helper with a request block that contains a mode
  byte (`7` for drive 0, `0x10` for drive 1) and the play-mode byte
  `+0x26 | +0x25`; the returned value is kept in a RAM word.
* **VERIFIED:** `0xd0000` is a 14-byte (seven 16-bit words) record in the setting
  and config paths; the `0x200` length is used only by `playlist.ap`
  `FUN_40054c54`. Word `3` is kept by both format routines.
* **INFERENCE:** The mode byte `7` / `0x10` equals the music launch-parameter
  values `7` and `0x10` found earlier (`7` internal storage, `0x10` card), so the
  rebuild helper starts the library scan with the same parameter that the
  launch chain uses. Because only word `3` survives a format, it is state
  that does not depend on the library content. Its meaning is UNKNOWN.
* **VERIFIED (file bytes):** `config.sty`, `end.sty` and `logo.sty` contain no
  UTF-16 text (only blank bitmap runs); they are image-only resources.
* **VERIFIED (pool values):** `mainmenu.ap` `FUN_40014d74` reads `0xd0000` (14
  bytes) at boot into RAM `0x9fc157d8`; that address appears as a constant only
  in that read, in no other function of the nine decompiled APs. Word `3` of the
  record therefore has no reader in the community corpus (UNKNOWN; a ROM or
  engine consumer is possible).
* **VERIFIED (kernel op table, SDK-hint names):** The format routines call kernel
  op `0x2c`, which `evidence/kernel-op-table-2026-11-27/kernel-op-table.txt`
  lists as `FORMAT_DISK` (bank 3 entry `0x2f0c96fd`). The drive index is the
  first argument (`0` for the first drive, `1` for the card), as in the existing
  note on op `9(1)`. This ties `FUN_40254cd8` and `FUN_40254f50` to the actual
  disk format, not only to a library rebuild.

## Record byte `+4` versus the shared state byte (static, 2026-12-10)

VERIFIED from the `music.ap` bank at file `0x1400` (window `0x40054c00`, pool words read from the file): in `FUN_40054f..` the RAM record copy is `0x9fc15584` (`_UNK_40054f44`) and the second `0xa4`-byte block is `0x9fc15628` (`_UNK_40054f4c`); the record byte `+4` is set to `0x10` at `0x9fc15588` and copied to `0x9fc1562c`. The mode byte compared with `7`, `0xd`, `9`, `0x11`, `0x10` is the byte at `0x9fc15436`, the persisted block is read from and written to `0x70000` (`_UNK_40054f58`), and the buffer `0x9fc15630` is cleared with length 4. None of these addresses is `0x9fc1a1c8`. So record byte `+4` of the `0x70000` state block and byte `+4` of the shared state structure at `0x9fc1a1c8` are different objects: the earlier "UNKNOWN whether related" is answered as "no static link" (the values `0x10` and the codes `7/0xd/9/0x11` are stored only in the `0x9fc155xx` block). UNKNOWN: the meaning of byte `0x9fc15436`'s writer.

### Writers of the mode byte `0x9fc15436` (static, 2026-12-10)

VERIFIED: the word `0x9fc15436` occurs 13 times in `music.ap` pool blocks. Decompile-visible stores: `FUN_400552a0(param_1)` stores its one-byte argument there (`*0x9fc15436 = param_1`), calls `FUN_40054d88()`, runs `FUN_40054ff4()` when that returns 1 (otherwise the status `0x8006`), and then passes the status to `FUN_40614fc0` (the `0x861c`/`0x201` handoff) and `FUN_40054f80`; `FUN_40054ff4` itself stores `8`; two further bank functions store constant `1`. So the byte is the **launch parameter** of the music application, the value compared with `7`, `0xd`, `9`, `0x11`, `0x10` in the record-restore routine. This ties the record `+4` codes to the launch parameter chosen by the caller of `FUN_400552a0` (INFERENCE for the caller side: browser or manager apps via the app-launch message). UNKNOWN: the producer of each launch-parameter value and the product meaning of `7`, `9`, `0xd`, `0x10`, `0x11`.

Correction to the previous paragraph (2026-12-10): it repeats the 2026-12-08 follow-up above, which already identified `0x9fc15436` as the launch-parameter byte and withdrew any equality between the launch parameter and record byte `+4`. Its sentence "ties the record `+4` codes to the launch parameter" is withdrawn; the only new facts are the writer list (`FUN_400552a0` stores the argument, `FUN_40054ff4` stores `8`, two bank functions store `1`).
