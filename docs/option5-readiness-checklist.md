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
