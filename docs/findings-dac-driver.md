# M30 DAC driver: static boundary

`drv_dac.drv` is the low-level codec/DAC bus helper. It is not the audio
decoder and it does not contain the user-visible fade curve. The result below
comes from Ghidra 12.2 and raw `yqhx` bytes; no hardware bus trace was taken.

## Reproducible checks

```sh
PYTHONPATH=tools/emu python3 tools/emu/dac_binary_probe.py \
  analysis/community/fw/drv_dac.drv
bash tools/ghidra/run_dac_probe.sh analysis/community/fw/drv_dac.drv
bash tools/emu/run_qemu_dac_probe.sh analysis/community/fw/drv_dac.drv
```

The driver SHA-256 is identical in the local community, stock, first-pass,
V1.101.11, V1.101.12, and V5 extractions:

```text
a3d21100a8fd324a77c08aaecf444ddc4f66ace56bd9dfbdc228e508ef956a33
```

## Container and functions

The image has one resident payload:

| Field | Value |
|---|---:|
| file offset | `0x200` |
| length | `0x800` |
| destination | `0xbfc18d00` |
| BSS | `0x9fc16090`, `0x16c` bytes |
| entry field | `0xbfc18d08` |
| static functions | 27 |

The decompiled functions expose a small GPIO/serial-bus abstraction. A device
context passed to the helpers contains register pointers and masks at offsets
`+0x04`, `+0x08`, `+0x0c`, `+0x10`, `+0x14`, `+0x18`, and `+0x1c`.

Observed operations:

- `FUN_bfc18db8` / `FUN_bfc18de4`: set/clear the masked output at context
  `+0x18`.
- `FUN_bfc18e10` / `FUN_bfc18e3c`: set/clear the masked output at `+0x08`.
- `FUN_bfc18e68` / `FUN_bfc18e88`: set/clear the masked output at `+0x14`.
- `FUN_bfc18ee8` / `FUN_bfc18f08`: set/clear the masked output at `+0x04`.
- `FUN_bfc18f68` and `FUN_bfc18fa0`: find the first set bit and read one
  masked bus bit.
- `FUN_bfc191d4`: shifts one byte out, eight bits, using the set/clear and
  delay helpers.
- `FUN_bfc19240`: samples eight bus bits into one byte.
- `FUN_bfc19060`: sends a byte sequence while polling the bus-ready helper.
- `FUN_bfc19114`: receives a byte sequence.

The entry-adjacent functions `FUN_bfc18d08` and `FUN_bfc18d1c` return zero;
`FUN_bfc18d30` and `FUN_bfc18d70` perform line setup/teardown around the
context. The `drv_dac` name is therefore consistent with a codec control bus,
not with PCM decoding.

## Two-wire protocol shape

A targeted Ghidra decompile of the actual resident code narrows the bus
contract beyond byte transfers:

- `FUN_bfc18fe0` drives the context's `+0x18` masked line high, drives the
  `+0x08` masked line high, then takes the first line low followed by the
  second. This is the canonical SDA/SCL ordering of an I2C START condition.
- `FUN_bfc19028` takes the first line low, raises the second, then raises the
  first: the corresponding I2C STOP ordering.
- `FUN_bfc191d4` tests bits 7 through 0 and toggles the second line for each
  bit, so transmitted bytes are MSB-first. `FUN_bfc19240` samples eight bits
  and shifts them into the same MSB-first byte order.
- `FUN_bfc19330` releases/reconfigures the sampled line, raises the clock,
  samples the data bit, and returns success when that bit is zero. The writer
  uses that result as its ACK check. In the receive path,
  `FUN_bfc192e0` drives the data line low for ACK and high for NACK;
  `FUN_bfc19114` selects NACK for the final received byte.

Taken together, the real helper code has a **bit-banged I2C-shaped control
protocol** with MSB-first bytes and active-low ACK. The address/data line
identities here describe the helper context's two masked lines; there is no
board trace proving physical pin names, voltage, timing, pull-ups, or the
codec's register/address map. The machine-readable shape check runs as part of
`tools/ghidra/run_dac_probe.sh`; it checks the low/high helper semantics and
condition-to-level mapping for ACK, NACK, and the final receive byte. The QEMU
probe separately confirms that the unchanged helpers execute through their
byte-transfer paths with synthetic GPIO RAM.

## Consequence for the requested playback work

This driver now establishes the serial protocol shape, but it still does not
tell us which device address or register controls volume, mute, ramping, or
fade-out. Those meanings require tracing callers and the codec register
tables. The DSP files (`ad*.dsp`) remain separate and unexamined; they should
not be treated as solved by this driver analysis.

No firmware patch is proposed. The safe next step is to locate callers of the
DAC context/API in the resident audio path and correlate their arguments with
the existing fade/volume state machine. Without that caller trace, changing
these bit operations would risk silencing the device or leaving the codec
bus in an invalid state.

## Caller search boundary

The local extracted-artifact search does not reveal a direct caller pointer for
the DAC helper set. The `drv_dac.drv` payload is byte-identical in all six
local images, while `config.ap` contains the driver filenames in its resource
area and reaches them through generic configuration/service calls. A scan for
the little-endian resident entry and helper addresses across the extracted
`analysis` tree (excluding the container-level `dec.bin` copy) finds the
expected driver/container occurrences but no second `.ap`, `.bin`, DSP, or
other driver payload that directly names those helper addresses.

This narrows the useful search boundary to an indirect resident table, fixed
ROM, or other audio caller. It does **not** prove that the DAC driver is unused,
nor does it identify codec registers. The scan is reproducible with:

```sh
PYTHONPATH=tools/emu python3 tools/emu/dac_caller_scan.py \
  analysis --exclude-name dec.bin
```

The result should be treated as negative evidence only. Reconstructing a
caller from guessed service IDs would be lower confidence than the existing
byte-transfer probe and is not a safe firmware patch target.

## Volume and gain operations (callers found, 2026-12-01)

The earlier caller search was negative because callers do not hold pointers to
the DAC helpers: they reach the driver through its kernel slot. `drv_dac.drv`'s
header slot byte is `0x0b`, so each AP carries a `li v1,0x0b; break` stub and
calls it with `a3` as the operation. `tools/ghidra/FindStubCalls.java` (stub address, pc-relative load, preceding
`li a0..a3`; run after `LoadAP.java` with the slot as argument) and
`CallSiteArgs.java` find the callers below (VERIFIED static).

The driver's data segment (`0x9fc16000`, file `0xa00`) holds a nine-entry far
pointer table at `+0x28`, operations 0..8, all in bank A0 (file `0xb00`, window
`0x9000`):

| Op | Function | Observed behavior (`tools/ghidra/run_dac_volume_ops_probe.sh`, op 1 to 3) |
| ---: | --- | --- |
| 0 | `0x9254` | calls `0x909c` (I2C reset write, 100-tick delay, a 15-entry register table to device `0x34`, 10-tick delay, GPIO bits `0x3c00`) and `0x9000` (GPIO enable, delay, device `0xc0` registers 1, 3, 1, 2 = `0`, `0`, `0xc0`, `0x3f`); returns 1 |
| 1 | `0x926c` | operation 2 then operation 3 with the same argument; returns 1 |
| 2 | `0x915c` | device `0x34` register `0x58` = `0xeabd`; device `0xc0` register 2 = `0xc0` for argument 0, else the argument below 27, else `0x1a + ((argument - 0x1a) >> 1)`; returns 0 |
| 3 | `0x91e4` | device `0x34` register `0x56` = `0xc000` for argument 0, else `(argument * 63 / 100) * 16 - 0x800` as 16 bits; returns 0 |
| 4, 7, 8 | `0x92b4`, `0x929c`, `0x92a8` | empty |
| 5 | `0x92c0` | returns 1 |
| 6 | `0x92cc` | returns whether the argument byte is `0x80` |

The I2C write helper `0x9344` takes `(device, byte0, byte1, byte2, count)`,
writes `count + 1` bytes with up to ten retries between kernel operations
`0x2d`/`0x2e` (IRQ save and restore). Argument ranges are not clamped (operation 3
at 255 wraps; operation 2 at 255 gives `0x8c`), so callers must stay within
range. Which parts these two devices are, and the register meanings, are
UNKNOWN (device `0x34` and `0xc0` are I2C addresses as written, not part
numbers).

Callers (VERIFIED decompile and p-code of the callee):

- `config.ap` boot `FUN_40054f84`: operations 0, then 3 with 0, then 2 with 0
  (initialize, then mute both stages).
- `mengine.ap` init `FUN_60051278`: operation 5, then operations 2 and 3 with 0.
- `mengine.ap` `FUN_60210d00` (volume applier): reads mode byte `+0x17` and
  volume byte `+6` of the RAM structure at `0x9fc1a1c8` (the same structure whose
  byte 0 `music.ap` reads in `FUN_40094d10`). Mode 2 sends operation 3 with 100;
  mode 1 sends operation 3 with `0x51` and issues a kernel debug print; other
  modes send operation 3 with the volume byte; then operation 2 with the volume.
  The RAM structure is the shared application state: its layout matches the
  public SDK `app_info_state_t` (type, state, app_state, filter key, key lock,
  sound state, volume at `+6`), which is only a hint. Writers found by a pool
  scan (`ScanPointerUsers.java`): the volume setter `FUN_486d4800` (library
  copy in `music.ap`, `setting.ap`, `mainmenu.ap`, `config.ap`) and
  `FUN_60b50f00` in `mengine.ap` both only store their argument at `+6`; the
  mode byte `+0x17` is copied from byte `+0x1f` of the persisted settings block
  by `config.ap` `FUN_40054ccc` at start-up, and `setting.ap` has a three-row
  menu whose callbacks (`FUN_402d4d4c`, `FUN_402d4d74`, `FUN_402d4d9c`, table
  at `0x40315544..`) set both bytes to 0, 1 and 2. `setting.sty` contains the
  English strings `The line level`, `Volume synchronization` and `-6db`
  (`0x154c..0x159c`). The row table (`0x40315530..`) gives the three rows string
  ids `0x5a`, `0x5b`, `0x5c`, and `FUN_402d4cf0` shows the current mode with the
  same ids (mode 0 gives `0x5a`, 1 gives `0x5b`, 2 gives `0x5c`). Those ids are
  not plain resource indices of `setting.sty` (the EQ label ids `0x1c..0x23`
  also do not match any constant index offset), so the id-to-text link is not
  resolved. By behavior the best fit is mode 0 = `Volume synchronization` (gain
  follows the volume), mode 1 = a fixed reduced level (`-6db`, `0x51` percent)
  and mode 2 = `The line level` (fixed 100 percent); this is INFERENCE from the
  MEngine code, not from the strings. MEngine's `_play`
  also calls `FUN_60b50f18(1, 3, callback)`, which sets the low nibble of the
  state's sound byte (`+5`) and runs the callback; its DAC relation is UNKNOWN.
- `mengine.ap` `FUN_60150f14`: operation 6 with `0x80` or `0x88` depending on a
  rate class (result ignored).
- `usound.ap`: operation 5 (`FUN_40094e88`) and operation 1 with a variable
  argument (`FUN_400950c0`).
- A shared library routine (`FUN_48d14600` in `music.ap`, `browser.ap`,
  `mainmenu.ap`, `playlist.ap`, `setting.ap`, `upgrade.ap`) calls operation 5 when
  a flag byte is 1.

Volume range (VERIFIED decompile of `music.ap` `FUN_40114c00` plus the p-code
values above): the byte at `0x9fc1a1c8+6` is a 0 to 100 value, because the
volume bar routine prints it as one, two or three decimal digits. Operation 2
therefore maps 0..100 onto amplifier register values 0..`0x3f`: 0 mutes
(`0xc0`), 1 to 26 are one-to-one, and above 26 the slope halves, ending at 100
= `0x3f`, which is also the value the driver's initialization writes (`0x3f`).
Operation 3 maps the same 0..100 monotonically onto the 16-bit codec word
`0xf800` (1) to `0xfbf0` (100) read as signed (`-2048` to `-1040`). What these
numbers mean in decibels is UNKNOWN (register scales are not recovered).
`tools/sim/test_dac_volume.py` pins these ranges.

This identifies the volume and gain write path. It does not give the fade curve:
no caller of operations 1 to 3 ramps its argument (the callers are `config.ap`,
`mengine.ap` and `usound.ap` above). MEngine instead hands fade times to the
media library (`FUN_60051034` stores settings bytes `+0x1a`/`+0x1b`, config items
`0xdf`/`0xe0` with values 0, 1, 2, 4, 6, 8, 10, multiplied by `0x32`, and sends
mmm_mp commands 8 and 9); the fade evidence is in
[`findings-mmm-bp-fade.md`](findings-mmm-bp-fade.md), the codec identity or any
audible behavior, so no volume or fade patch is proposed. Host model:
`tools/sim/dac_volume.py`.

## Host byte boundary

`tools/sim/dac_bus.py` now exposes the narrow byte-level slice proven by these
helpers: complete byte sequences can be queued, sent, and received, and the
eight-bits-per-byte transfer count is available for traces. It is still a
byte-level host contract; it does not yet model the recovered START/STOP,
bit-order, ACK/NACK, electrical GPIO, bus-ready timeout, codec register
address, volume/mute behavior, or PCM/audio timing.

## Real-code QEMU boundary

`tools/emu/run_qemu_dac_probe.sh` executes the exact resident `0x800`-byte
payload in QEMU/Malta. The probe uses two copies of the unchanged payload: the
normal copy is the direct entry target, while a second copy at the translated
`0x8fc18d00` region preserves the original MIPS16 helper-call jump region.
This is a probe linker arrangement, not a firmware rewrite.

The probe passed the six local `drv_dac.drv` members (`community`, `stock`,
`first-pass-verify`, `V1.101.11`, `V1.101.12`, and `V5`) and verifies:

- `FUN_bfc191d4` completes an eight-bit transmit for `0xa5`;
- `FUN_bfc19060` completes a command plus two-byte transfer when the synthetic
  GPIO context has a zero ready mask;
- `FUN_bfc19240` returns `0xff` for an all-high sampled mask and `0x00` for an
  all-low mask.

The zero ready mask is deliberate: the public helper drives the same synthetic
RAM word that it later polls, so a nonzero mask would invent an electrical
feedback model. The result proves byte-level control flow and context access,
not codec register meanings, GPIO timing, PCM/DAC output, or hardware
compatibility.
