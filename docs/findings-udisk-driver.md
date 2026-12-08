# `udisk.drv` overview (static, 2026-12-08)

Inputs: `analysis/community/fw/udisk.drv` (14,336 bytes), loaded flat in Ghidra
with `tools/ghidra/FlatLoad.java` (base `0xbfc2fe00`, file offset `0x200`,
MIPS16e as for `usound.drv` and `key.drv`). Labels: VERIFIED = read from file
bytes or decompile, INFERENCE = deduced, UNKNOWN = not established. No firmware
or analysis file was modified. This is a first pass; Codex's probes of
`udisk.drv` in the `mmm_pp` callback chain are documented in
`findings-eq-usound.md` and `codex-handoff.md`.

## Header and layout

* **VERIFIED (bytes):** The header begins `0x40544`, `0x78687179` (the same
  magic as the other `.drv` members), `0x200`, `0x2e50`, then `0xbfc30000`. The
  resident code is `0x2e50` bytes starting at file offset `0x200` and loaded at
  `0xbfc30000`. Header words at `+0x2c..+0x3c` give `0x3100`, `0x230`,
  `0x9fc33c00`, `0xec`, `0x9fc33e30`: a RAM area at `0x9fc33c00` (`0x230`
  bytes) and a second at `0x9fc33e30`, both inside the USB block that
  `usound.drv` also uses (`0x9fc33c48` descriptors, `0x9fc33e00..0x9fc33e20`
  format words). The two drivers therefore share the same USB RAM region.
* **VERIFIED:** Flat load finds 81 functions between `0xbfc30000` and
  `0xbfc3359c`. Most are 8 to 50 lines; two are large: `FUN_bfc30530`
  (201 lines, 41 calls) and `FUN_bfc31ee8` (120 lines, 19 calls).

## `FUN_bfc30530`: USB control-request dispatcher

* **VERIFIED (decompile):** The function copies eight bytes from hardware
  registers into a RAM buffer (`bmRequestType`, `bRequest`, `wValue`,
  `wIndex`, `wLength` layout) and branches on the first byte (`0x00`, `0x01`,
  `0x02`, `0x21`, `0x80`, `0x81`) and the second byte (`0, 1, 3, 5, 6, 9, 10`,
  `0xff`). The compared constants are exactly the standard USB values: for
  `0x00` request `5` (SET_ADDRESS) and `9` (SET_CONFIGURATION), for `0x80/0x81`
  request `0` (GET_STATUS), `6` (GET_DESCRIPTOR), `10` (GET_INTERFACE), for
  `0x01/0x02` requests `1` and `3` (CLEAR/SET_FEATURE) with endpoint
  addresses `0x81` and `2`, and for `0x21` request `0xff`.
* **INFERENCE:** `udisk.drv` implements the device side of a USB mass-storage
  function; the `0x21` / `0xff` branch is the class request "Bulk-Only Mass
  Storage Reset" (the branch name follows from the USB specification, not from a
  string in the driver). Endpoints `0x81` (IN) and `2` (OUT) are the bulk
  pair. SET_CONFIGURATION (`9`) stores the configuration value in RAM and sets a
  state flag.
* **UNKNOWN:** The hardware register addresses of the setup packet were not
  resolved (the literal pool words were not mapped to a register block), and
  no chip identity is assumed.

## SCSI bulk-only layer and descriptors (VERIFIED, bytes and decompile)

* **VERIFIED (bytes):** The signature words `0x43425355` ("USBC", command block
  wrapper) and `0x53425355` ("USBS", status wrapper) are in the resident area
  (file offsets `0x235c` and `0x3104`). `FUN_bfc31ee8` copies six words of the
  incoming block, compares the first with the CBW signature and jumps to
  `FUN_bfc315b8` (error path) on a mismatch. So the driver implements the
  USB Bulk-Only Transport.
* **VERIFIED (decompile):** `FUN_bfc31ee8` dispatches on the SCSI operation byte
  (`CB[0]`, at offset `0xf` of the block): `0x00` (`FUN_bfc31cb0`),
  `0x03` (`FUN_bfc3168c`), `0x12` (`FUN_bfc3181c`), `0x1a` and `0x5a`
  (`FUN_bfc31790`), `0x1b` (`FUN_bfc31658`), `0x1e` (`FUN_bfc319e0`),
  `0x23` (`FUN_bfc318d4`), `0x25` (`FUN_bfc319c8`), `0x28` (`FUN_bfc31b70`),
  `0x2a` (`FUN_bfc319f4`), `0x2f` (`FUN_bfc31678`), `0x55`
  (`FUN_bfc31748`), and the vendor opcodes `0xcb` (`FUN_bfc31608`), `0xcc`
  (`FUN_bfc31d28`) and `0xcd` (`FUN_bfc31d9c`). Anything else goes to
  `FUN_bfc31e8c` and then the error path.
* **INFERENCE:** The standard opcodes are, in order, TEST UNIT READY, REQUEST
  SENSE, INQUIRY, MODE SENSE(6) / (10), START STOP UNIT, PREVENT ALLOW MEDIUM
  REMOVAL, READ FORMAT CAPACITIES, READ CAPACITY, READ(10), WRITE(10), VERIFY
  and MODE SELECT(10); the names come from the SCSI standard, the driver has no
  text labels.
* **VERIFIED (bytes at file `0x3138`):** The INQUIRY data begins `ACTIONS USB DISK
  FOB    2.00` (vendor `ACTIONS`, product `USB DISK FOB`, revision `2.00`).
  Further strings: `ACTIONSUSBD`, `USB Udisk`, `Actions`, `cards.drv`.
* **VERIFIED (bytes at file `0x3229`):** The device descriptor is `12 01 00 02 00
  00 00 40 d6 10 01 11 00 01 01 02 03 01`: USB 2.0, max packet 64, vendor id
  `0x10d6`, product id `0x1101`, device release `0x0100`. The configuration
  has one interface with class `8`, subclass `5`, protocol `0x50` (mass storage,
  SCSI transparent, bulk-only) and bulk endpoints `0x81` (IN) and `0x02` (OUT)
  with 512-byte packets. The vendor id equals the config item `0x107` default
  `0x10D6` used by `usound.drv`; the udisk product id `0x1101` differs from the
  `usound` `0xdd01`.

## Vendor commands `0xcb` and `0xcc` (VERIFIED decompile)

* `0xcb` (`FUN_bfc31608`): sets a RAM flag to 1 and sends an 8-byte reply whose
  first byte is `0xff` (length taken from the command block's data-length
  field).
* `0xcc` (`FUN_bfc31d28`): sends a reply from one of two RAM areas
  (`0x9fc33d3c` when the data length equals `0xb`, otherwise `0x9fc33d28`),
  then completes the command.
* **INFERENCE:** Both are short "identify" style queries answered from RAM
  tables; their contents were not read. The purpose of the flag set by `0xcb`
  is UNKNOWN.

## Vendor command `0xcd` and a reset write (VERIFIED decompile; meaning INFERENCE)

* **VERIFIED (decompile):** `FUN_bfc31d9c` (opcode `0xcd`) reads `CB[1]` and
  `CB[2]`. If `CB[1] == 0xb3` and `CB[2] == 1` it replies with a block of `0xff`
  and sets a state byte. Otherwise it masks `CB[1]` with `0x7f` and branches on
  `0x7d` (direction bit clear: `FUN_bfc32164`; set: `FUN_bfc322f0`; both only
  if the byte at `0x9fc09f62` is nonzero) and on `0x7e`: for `0x7e` it
  finishes the command, writes `0x59` to `0xc012001c` and loops forever.
* **VERIFIED:** `0xc012001c` is the same register that the factory-restore handler
  in `setting.ap` writes (`|= 1`, then `0x57`, then an endless loop) in
  `findings-sty-string-table.md`. This driver writes the value `0x59` instead
  of `0x57`.
* **VERIFIED (file bytes):** The word `0xc012001c` appears in `card.drv`,
  `cards.drv`, `config.ap`, `kernel.drv`, `nor_ud.drv`, `setting.ap`,
  `udisk.ap`, `udisk.drv`, `uhost.drv`, `upgrade.ap` and `ker_xsys.bin`. In the
  decompiles, `setting.ap` (factory restore) and `upgrade.ap` (end of the
  upgrade flow) both write `|= 1` and then `0x57` and loop forever; `udisk.drv`
  is the only decompiled place that writes `0x59` (without the `|= 1` step).
  The uses in the other files were not read.
* **INFERENCE:** `0x57` is the ordinary restart code (after a settings restore
  or an upgrade) and the vendor command `0xcd` sub-code `0x7e` is a PC-side
  restart request that writes a different code, `0x59`. Whether `0x59` selects
  a different boot target (for example an upgrade or service mode) is UNKNOWN;
  the register's meaning was not looked up and no chip identity is assumed.
* **Cross-check with existing notes (hint level):** `tools/sim/atj2127.py`, built
  from the public actions_flash notes (not authoritative for the M30), names
  `0xc012001c` as `WD_CTL` (watchdog control) and models the ADFU recovery
  as: write the marker `0xADF0ADF0` to RAM address `0x00130000`, then write
  `0x5F` to `WD_CTL`. `findings-kernel-exception-dispatch-matrix.md` records
  that the kernel exception path writes `0x5d` or `0x69` to the same address.
  Values seen in the M30 firmware are therefore `0x57` (settings restore and
  upgrade end), `0x59` (`udisk.drv` vendor command), `0x5d` / `0x69`
  (kernel exception path) and `0x5F` only in the hint model.
* **VERIFIED (bytes and decompile):** Before writing `0x59`, the `0x7e` branch only
  sends the 13-byte status wrapper (`FUN_bfc31368(0)`). No store of
  `0xADF0ADF0` exists as a word in any file of `analysis/community/fw`, and
  `udisk.drv` contains no such store. A marker built from two 16-bit
  immediates would not appear as a word, but none was seen in this driver.
* **INFERENCE:** The `0xcd` / `0x7e` command is not the ADFU entry described in
  the hint notes (different value, no marker store). It is a plain USB-side
  restart. This is not a way to reach ADFU and must not be used as one; ADFU
  entry on the M30 remains UNKNOWN.

* **VERIFIED (decompile):** The `0x7d` handlers move a `0x54`-byte block. The
  write direction (`FUN_bfc32164`) receives the block from the host into a RAM
  buffer, and only if it carries the characters `S` at offset 2 and `N` at offset
  9 plus a fixed word at offset 4 does it write a `0x50`-byte payload into a
  `0x200`-byte unit through the helper at `0xbfc322c8` and then store the unit
  (`...,0x200, 1`). The read direction (`FUN_bfc322f0`) reads the `0x200`-byte
  unit, copies `0x50` bytes into the reply block and sends `0x54` bytes (the
  first word is the length, forced to `0x54` when zero).
* **INFERENCE:** The `0x7d` pair is a serial-number (SN) record read and write
  command: the `S` and `N` marker bytes and the settings menu entry "SN code"
  (`setting.sty` id `0x9f`, which `FUN_40115330` displays) agree. Which storage
  the `0x200`-byte unit lives in is UNKNOWN. The pair is gated by the byte at
  `0x9fc09f62` (UNKNOWN meaning).
* **Caution:** Sending vendor SCSI commands to a real device can change its
  state. No command was sent; this section is static analysis only.

## What was not done

* The individual SCSI handlers and the `0x7d` vendor handlers
  were read only to the level described above.
* The interaction with `mmm_pp.al` module 5 op 4 is covered by Codex's probes
  (`findings-eq-usound.md`); `udisk.drv` and `usound.drv` both declare slot 5 and
  have different op-4 targets (`FUN_bfc30f38` in `udisk.drv`).
