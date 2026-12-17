# Option 5 readiness checklist (device-side ROM readout payload)

Status: **deferred, nothing is built or executed.** This file records what must
be true before a device-side payload that dumps the boot ROM is attempted, and
what is already prepared. Labels: VERIFIED (shown by static evidence or a host
test), INFERENCE (reasoned, not shown), UNKNOWN (no evidence).

The standing rules apply: no flash HEX, patch, or new constant is produced until
every gate below is closed, and no device test is run without the owner's
decision. Only one device exists and it cannot be replaced, so a brick ends the
project.

## Why option 5 exists

The static corpus is exhausted for the questions that need ROM code or
hardware knowledge (see `findings-wd-ctl-register-writes.md`,
`findings-udisk-driver.md`, `findings-persistent-record-inventory.md`). The
open items that only a ROM dump (or a run-time probe) can settle:

* ADFU entry condition and what `0xc012001c` values mean (UNKNOWN).
* The ROM routine called through the table word at `0xbfc002a0` (UNKNOWN).
* VM_READ / VM_WRITE bodies and the `0x9fc09f62` vendor-command gate (UNKNOWN).

## Gates

| # | Gate | State |
|---|------|-------|
| 1 | Code-injection chain: a modified member can be repacked into an `.FWU`/HEX that the device accepts from the SD card | UNKNOWN on device. `tools/fwu_repack.py` re-encrypts the FWU payload (host round-trip only). Static: the updater (`upgrade.ap`) checks only additive sums (16-bit header sum, 32-bit per-member sums) and has no signature check; accepted names are `MECHEN_M30.FWU`/`.HEX` and 8.3 `MECHE_M30 FWU`/`HEX`; see "Acceptance conditions" in `findings-update-recovery-pipeline.md`. The decrypt stage runs in ROM and is not read. |
| 2 | Recovery path: an unmodified firmware can be flashed back, and the brick behaviour of the ROM is understood | UNKNOWN. Static: the updater writes boot record, then firmware, then verifies, so a failure between the steps may leave half-updated flash (INFERENCE); what the ROM does then is not known. Mitigation: first flash the unmodified community firmware end to end and confirm the device boots. |
| 3 | Output channel: a place where the payload can leave the ROM bytes | UNKNOWN. The kernel op table has no SD file-write op. Candidates: USB mass-storage (`udisk.drv`), VM_WRITE into a record, or the display. |
| 4 | Payload assembly: a MIPS16 assembler whose output matches the firmware compiler's bytes | VERIFIED for host binutils, see below. |
| 5 | ROM readability: the ROM range at `0xbfc00000` can be read from an AP/driver context | UNKNOWN. Drivers already execute at `0xbfc3....` (udisk.drv) and read `0xbfc002a0`; whether a plain load from the ROM window works is not shown. |
| 6 | Fault containment: a bad read must not trigger the watchdog or kernel exception path | UNKNOWN. The kernel exception path writes `0x5d`/`0x69` to `0xc012001c`. |

### Correction to Gate 3 (static, 2026-12-09)

The sentence "The kernel op table has no SD file-write op" is true only for the slot-`0x0f` kernel table. File output exists through the file-system resident entry `0xbfc1640d` (module `0x11`), documented in [`library-builder.md`](library-builder.md): op `5` open, `6` create, `7` close, `9` size, `0xd` read, `0xe` write, `0x13` set size. `playlist.ap` `FUN_40194c78` creates `MUSIC.LIB` this way, and the library builder has run on a device. So an output channel on the SD card is VERIFIED to exist for AP code. Whether code running in the ROM-read context can call it, and where the ROM bytes would be placed, remains UNKNOWN. No change to the safety rules: this does not authorise any write to the device card.

## Gate 4 evidence (VERIFIED, host)

`tools/rom/check_mips16_roundtrip.py <member> [start] [length]` disassembles a
member range with `mipsel-linux-gnu-objdump -m mips:16 -M gpr-names=numeric`,
keeps the position-independent instructions, reassembles them with
`mipsel-linux-gnu-as -march=mips32 -mips16`, and compares bytes per instruction
using labels. Results on range `0x1000..0x7000` of each member:

| Member | Instructions compared | Result |
|--------|-----------------------|--------|
| `setting.ap` | 5788 | PASS (26 alternate move encodings) |
| `config.ap` | 5414 | PASS (28 alternate move encodings) |
| `music.ap` | 7175 | PASS (2 alternate move encodings) |
| `udisk.ap` | 3830 | PASS |
| `kernel.drv` | 5040 | PASS (3 alternate move encodings) |
| `card.drv` | 576 | PASS |

The only differences are register `move` instructions, where MIPS16 has two
encodings (the compiler used `MOVE r32,rz`, the assembler picks the other); both
are architecturally identical. Instructions that are PC-relative, branches and
calls are excluded, so literal-pool loads and branch offsets are **not** covered
by this check. A payload must therefore avoid hand-encoded branches until they
are checked separately (for example by comparing a short assembled loop against
an equivalent firmware loop).

## Preparation that is allowed now

* Keep the host assembler check green on every member touched by new work.
* Decide the output channel by static analysis only (gate 3): find which of the
  existing channels can carry 64 KiB or more without a new driver.
* Study the existing firmware-update validation (`nor_ud.drv` `FUN_800010b4`,
  writes `0x51` to `0xc012001c` on validation failure) to learn what the
  device checks before it accepts an image (gate 1).

## Static status of gate 1 inputs (2026-12-08)

* The acceptance conditions listed in gate 1 are the only checks found in the
  AP and resident code. Checks inside ROM calls (decrypt integrity, file open)
  are not visible.
* Items still needed from a device or ROM before gate 1 can close: whether the
  device accepts a repacked image from the SD card, the decrypt-stage integrity
  value (if any), and the recovery behaviour in gate 2.
* The DSP members (`.dsp`) were examined as a possible alternative code
  carrier. Their instruction set is UNKNOWN (see `findings-dsp-members.md`),
  so they are not usable for gate 1.

## Preparation that is not allowed yet

* Producing a payload binary, HEX, or `.FWU` containing it.
* Any write to the SD card volume.
* Any claim about the ROM contents, chip identity, or ADFU entry.

## Decision rule

Attempt option 5 only when gates 1, 2, 3, 5 and 6 each have static or host
evidence that makes failure unlikely, or when the owner explicitly accepts the
risk. Gates 1 and 2 are the most likely to remain UNKNOWN without a device test;
if so, the owner decides.

### Round-trip tool coverage update (static, 2026-12-10)

`tools/rom/check_mips16_roundtrip.py` now renders the PC-relative address form `la rx, 0xADDR` as a local label (as it already did for `lw` literal loads and branches). Before, the absolute operand made the assembler emit a longer sequence, which failed the byte comparison and forced the instruction to raw data. VERIFIED results with the same ranges as before, all `MIPS16 ROUNDTRIP PASS`: `music.ap` `0x1000+0x5000` now emits 3527 of 9778 decoded instructions as assembled code (was 604; forced raw 5405, was 8328); `music.ap` `0x1000+0x800` emits 605 of 1003; `card.drv` `0x200+0x1000` emits 1539 of 1998; `kernel.drv` `0x1000+0x3000` (130 of 5969) and `aud_dev.drv` `0x1000+0x1800` (13 of 2885) stay low because those ranges are mostly data and literal pools. Remaining forced instructions in code ranges are mainly out-of-range `jal` targets, the 64-bit mnemonics (`daddiu`, `lwu`, `ld`) that `objdump -m mips:16` prints but a `mips32` assembler rejects, and a cascade after the first failed instruction in a block that the blame heuristic does not separate (not analysed further). Coverage is still a test of the decode-and-reassemble loop, not proof of the firmware's behavior.

Second fix (2026-12-10): when an instruction assembled longer than its original (for example a `jal` whose target lies outside the range), gas also reported "attempt to move .org backwards" for every later `.org`. The raw-fallback loop treated those cascade errors as rejections of the instructions that follow and forced all of them to raw data in the first pass. It now blames only lines with a different error message when there are any, and falls back to the old rule otherwise. VERIFIED, all `MIPS16 ROUNDTRIP PASS`: `music.ap` `0x1000+0x5000` emits 5547 of 9778 instructions (3527 after the `la` fix, 604 originally; forced raw 3385); `card.drv` `0x200+0x1000` 1539 of 1998; `key.drv` resident `0x200+0xa00` 1146 of 1256 (10 forced raw); `aud_dev.drv` banked code `0x1700+0xa00` 596 of 1180. `kernel.drv` resident `0x200+0xb00` stays at 13 of 1373: that segment starts with MIPS32 code (exception vector and entry code), which the MIPS16 decoder does not decode as intended, so low coverage there is expected, not a tool fault (INFERENCE; the segment mix was not re-decoded here).

## Image structure verifier (2026-12-10)

`tools/verify_image.py DECRYPTED_AFI.bin [--hex FILE.HEX]` is a read-only check of every checksum that `tools/repack_fw.py` recomputes: AFI post-header sum at `0xffc`, each AFI entry bounds and word sum (entry checksum at entry `+28`), FWIMAGE.FW directory sum at `0x10`, u16 header sum at `0x1fe`, each FW entry sum, and with `--hex` the FWU tail sum.

* VERIFIED: all twelve dated `dec.bin` images in the evidence corpus (2022-08-05 .. 2025-06-26) pass with zero failures. A copy of the 2025-06-26 image with one flipped bit at `0x70000` fails the FWIMAGE.FW entry check and the tool exits non-zero.
* Scope limit: it catches structural and checksum damage only. It says nothing about whether the boot stages accept the image (ROM bodies UNKNOWN) or whether a build boots; the FWU outer cipher is only covered through the tail sum when `--hex` is given.

## Feasibility of a RAM-only ROM readout and the role of the reset button (2026-12-17)

Question from the owner: can code be run on the device to learn the ROM contents, and does the device's reset button help if something goes wrong? Sources: this repository's notes (`findings-rom-dump-availability.md`, `udisk.ap` analysis) and the public README files of `ilyakurdyukov/actions_flash` (top-level and `payload/README.md`), read on 2026-12-17. No device was touched.

* **Possible in principle (INFERENCE).** The public route for ATJ2127 does not need a modified firmware image. In ADFU mode (the chip's USB boot mode, ID `10d6:10d6`) the host loads a small server (`adfus.bin`) into SRAM at `0xbfc18000`, a copy helper at `0xbfc1e000`, and reads `0x9fc00000..` back through `read_mem2`. The README states the ordinary `read_mem` cannot read the ROM (first 96 KB read as zero). The sequence uses SRAM writes, one call and RAM reads; the flash commands of the server (`0x10`, `0x60`) are not part of it (`findings-rom-dump-availability.md`). This avoids gate 1 (repacked image accepted by the updater), which is the riskiest gate.
* **Compatibility is not shown.** The payload README says "Tested ONLY on ATJ2127"; neither README names any Mechen device. The M30's chip identity rests on this repository's SDK-based assumption (no chip-identity claims are made here).
* **Two ways into ADFU, neither tested.** (a) Boot key: README: "when you turn off and connect while holding that key, it shows as `10d6:10d6`"; the key is not named, so it must be found by trial. (b) `adfu_reboot` from normal mode (`10d6:1101` mass storage): the README lists it as "reboot to ADFU mode" without saying which SCSI command it sends. VERIFIED in this repository: `udisk.ap` `FUN_40014ecc` writes `0x4d` to `0xc012001c` and calls the ROM pointer stored at `0xbfc002a0`, the same shape as the SDK's ADFU launcher path (reference only); whether the M30 accepts the matching vendor command is gated by the byte `0x9fc09f62` (UNKNOWN).
* **What the reset button can and cannot do (UNKNOWN / README-based).** Neither README mentions a reset button. The README warns: if the payload or `adfus` hangs, "the device is very difficult to reboot and looks like it is bricked"; some devices have a power switch that is "software" and then stay in ADFU after the USB cable is removed ("holding the boot key for a few seconds may help"); and "once the battery is discharged, the device should return to normal mode, but it may take many days". A hardware reset line, if the button is wired to the chip's or the PMU's reset input, would cut the hang case short; if it only pulls a GPIO read by the firmware, it would not. Which of the two the M30 button is: UNKNOWN. It does not repair flash contents; nothing in the RAM-only route writes flash, so the stored firmware stays intact (INFERENCE: the README does not say ADFU/payload state is volatile in words, but the payloads live in SRAM addresses and a fully discharged battery restores normal mode).
* **Harmless owner checks first (no commands sent to the chip).**
  1. In normal mode, press the reset button: does the player restart, does the USB host see a disconnect/reconnect, are settings kept? This shows whether the button is a hard reset.
  2. Boot-key search: with the player off, hold one candidate button, connect the USB cable, and look only at the host's USB device list (`10d6:10d6` means ADFU). Try one button at a time; disconnect and power-cycle between tries. No data is sent.
  3. If ADFU appears: confirm that the reset button (or a long press of the boot key) takes the device back to `10d6:1101` before running anything.
* **Only after those: smallest read.** `simple_switch 0xbfc18000 adfus.bin read_mem2 <addr> 0x208 file` for a single `0x208` byte window (for example `0x9fc12000`), not the whole ROM, then power-cycle and check that the player boots normally. The full ROM only after that. The server's initialisation (`init_chip`, `init_usb`) writes system, USB, DMA and watchdog registers, so the first run is the risky step, and it is a step on an irreplaceable device.
* **Alternative that is worse:** running the dump from inside the player's own firmware (a repacked image carrying a payload) needs gates 1 to 3 and 6 closed and can brick (half-written flash), while the ADFU route keeps the stored firmware untouched. If the owner ever tries a ROM readout, ADFU RAM-only is the lower-risk path.
* Decision remains the owner's. No payload download, no host command sequence, no device contact was done for this entry.

### ROM readout while the player runs normally, without ADFU (static, 2026-12-17)

Owner question (the message was cut off; read as "outside ADFU, with the device running normally, is a readout possible?").

* VERIFIED (`findings-udisk-driver.md`): the vendor SCSI commands of `udisk.drv` in normal USB mode are `0xcb` (flag plus an 8-byte reply), `0xcc` (reply from RAM tables), `0xcd` with sub-code `0xb3` (status block), `0x7d` (serial-number record read and write, gated by the byte `0x9fc09f62`) and `0x7e` (restart request that writes `0x59` to `0xc012001c`). None of them reads an arbitrary address or sends ROM bytes. So the stock firmware offers no read-memory primitive on the USB side; `actions_flash` documents only `inquiry` and `adfu_reboot` for this mode as well.
* INFERENCE: ROM bytes are reachable for code that runs in normal mode (`udisk.ap` loads the word at `0xbfc002a0` and calls through it), so the missing pieces are not the read but (1) a way to run own code and (2) an output channel (SD file through the file-system entry in `library-builder.md`, the display, or USB).
* Ways to run own code in normal mode: only a repacked image through the updater (gate 1; the updater checks additive sums, which `tools/verify_image.py` reproduces, but whether the ROM decrypt stage rejects a modified image is UNKNOWN). That path writes flash, so a bad image can leave a half-written flash (gate 2); the reset button does not repair flash contents. The `.dsp` members are not usable (instruction set UNKNOWN). No vulnerability was sought or found in the `0x7d` write handler (it copies only a fixed 0x50-byte record after checking marker bytes).
* Conclusion: outside ADFU there is no lower-risk readout than a repacked image; ADFU RAM-only (section above) remains the lower-risk route. The reset button is useful for a hang in a running (modified or stock) firmware, not for corrupted flash.

## Repack tool identity and single-member round trip (static, 2026-12-17)

Host-only checks of gate 1; nothing was written to the evidence corpus, the SD card or the device. Outputs went to a scratch directory.

* VERIFIED: `tools/repack_fw.py HEX dec.bin OUT.HEX` with no replacement reproduces all twelve stock HEX files (2022-08-05 .. 2025-06-26) byte for byte (`cmp` identical, sizes 11,592,192 to 11,662,336 bytes). This covers the FWU sector cipher with the recovered session key, the interleaved crypto blocks, the AFI and FWIMAGE.FW sums and the FWU tail sum on every release, not only on `2025-06-26`.
* VERIFIED: replacing `music.ap` in the `2025-06-26` image with a same-size copy that has one bit flipped at member offset `0x1234` gives a HEX of the same size. An independent inverse of the sector cipher (written for this check, same key derivation) turns it back into an image that differs from the original `dec.bin` in exactly 8 bytes: the flipped bit and the sum fields that the tool recomputes. `tools/verify_image.py` passes that image with `--hex` (all entry sums, directory sum, header sum, tail sum).
* Scope limit: the key derivation in the inverse is the tool's own, so this does not test the cipher independently of the stock identity result above. It says nothing about whether the device ROM accepts the file or how the update behaves on a half-failed write (gates 1 and 2 stay UNKNOWN on device). Resizing a member is not supported by the tool.

### Owner observation: reset button after a firmware hang (reported 2026-12-17)

The owner reports one earlier case where the player froze because of a file and the reset button restarted it from the beginning without any problem. This answers owner check 1 above only in part:

* INFERENCE: the button restarts the processor, so a hang of the running firmware is recoverable with it (it behaves as a reset, not only as a GPIO the firmware polls; a frozen firmware would not have polled it).
* UNKNOWN: whether the same restart works when the chip is in ADFU with a hung RAM payload, whether it keeps the player out of ADFU when the boot key is released, and what the player does if the reset comes during a flash write. A restart after a software hang says nothing about the last two.
* Not yet recorded by the owner: whether settings, the time and the SD card contents were intact after that reset, and whether the USB host saw a disconnect.

Owner follow-up (2026-12-17): the USB cable was not connected during that reset, and the owner saw no problem afterwards (the owner did not state which settings, clock or card contents were checked). So the USB host behaviour on reset is unobserved (UNKNOWN), and "no problem observed" is not a check of settings or data integrity.

Update (2026-12-17, gate 2): the stock updater renames a consumed `.HEX` update file to `MECHEN_M30~.HEX` before it decrypts and writes (VERIFIED order, `findings-update-recovery-pipeline.md` last section), unlike the SDK updater, which renames after the check. For any future test image, name it `MECHEN_M30.FWU` so that the original name survives an interruption, and keep an untouched copy of the file elsewhere. The updater's own behaviour on a half-written flash stays UNKNOWN.
