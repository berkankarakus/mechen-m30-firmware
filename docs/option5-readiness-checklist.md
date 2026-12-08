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
| 1 | Code-injection chain: a modified member can be repacked into an `.FWU`/HEX that the device accepts from the SD card | UNKNOWN on device. `tools/fwu_repack.py` re-encrypts the FWU payload (host round-trip only). |
| 2 | Recovery path: an unmodified firmware can be flashed back, and the brick behaviour of the ROM is understood | UNKNOWN. Mitigation: first flash the unmodified community firmware end to end and confirm the device boots. |
| 3 | Output channel: a place where the payload can leave the ROM bytes | UNKNOWN. The kernel op table has no SD file-write op. Candidates: USB mass-storage (`udisk.drv`), VM_WRITE into a record, or the display. |
| 4 | Payload assembly: a MIPS16 assembler whose output matches the firmware compiler's bytes | VERIFIED for host binutils, see below. |
| 5 | ROM readability: the ROM range at `0xbfc00000` can be read from an AP/driver context | UNKNOWN. Drivers already execute at `0xbfc3....` (udisk.drv) and read `0xbfc002a0`; whether a plain load from the ROM window works is not shown. |
| 6 | Fault containment: a bad read must not trigger the watchdog or kernel exception path | UNKNOWN. The kernel exception path writes `0x5d`/`0x69` to `0xc012001c`. |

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

## Preparation that is not allowed yet

* Producing a payload binary, HEX, or `.FWU` containing it.
* Any write to the SD card volume.
* Any claim about the ROM contents, chip identity, or ADFU entry.

## Decision rule

Attempt option 5 only when gates 1, 2, 3, 5 and 6 each have static or host
evidence that makes failure unlikely, or when the owner explicitly accepts the
risk. Gates 1 and 2 are the most likely to remain UNKNOWN without a device test;
if so, the owner decides.
