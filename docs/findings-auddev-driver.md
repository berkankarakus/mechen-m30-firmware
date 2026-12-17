# M30 `aud_dev.drv`: banked audio-device service

`aud_dev.drv` contains a small resident stub, a loaded far-pointer table, and
banked MIPS16 code. Its ROM dispatch boundary and hardware-facing effects are
still only partly understood.

## Reproducible checks

```sh
PYTHONPATH=tools/emu python3 tools/emu/auddev_binary_probe.py \
  analysis/community/fw/aud_dev.drv
```

`tools/ghidra/run_auddev_bank_probe.sh` is retained as an exploratory
disassembly, not as a validated runtime bank-loader probe. The `aud_dev.drv`
A/B unit-table layout and bank-5 file offset are now VERIFIED from the header
bytes and independent bank-5 code checks. The older assumptions in that
script and in `tools/inspect_drv.py` do not establish the device's bank-load
mechanism; see [the unit-table evidence](findings-kernel-op-table.md#driver-bank-tables-verified).

The member is byte-identical in the local community, stock, first-pass,
V1.101.11, V1.101.12, and V5 extractions. SHA-256:

```text
3349287198faaa90a503353673674d5628e85711db9ee16217db5a803484f09c
```

## YQHX segments and the far-pointer table

The header has four segment descriptors. The fourth descriptor at header
offset `0x2c` loads the 21-word table from file `0x200`, length `0x54`, to
`0x9fc09f00`. The resident stub is file `0x300`, length 8, at `0xbfc09f58`.
The other two descriptors are empty; BSS size is zero and the entry field is
`0x1c009000`. `tools/emu/yqhx.py` currently parses all four descriptors and
includes this table in its load plan; `test_yqhx.py` covers the fourth entry.

The resident bytes `10 6b 05 e8 0f 6b 05 e8` are MIPS16 `break 0` stubs for
modules `0x10` and `0x0f`. They are not the COP2-looking words at file `0x200`.
The loaded table begins `25 9b 08 2c 91 9b 08 2c`; entry 18 at file `0x248`
is `0x2c149401`.

The header's little-endian `u16` bank tables use 0x100-byte units: the upper
nibble gives size and the low 12 bits give start. Table B begins at header
`0x100`, with its base at `+0x4c`; entry 5 decodes to file `0x1f00`, size
`0x600` (VERIFIED bytes). Entry 18 of the loaded far-pointer table,
`0x2c149401`, identifies group B, bank 5, and tagged MIPS16 window address
`0x9401` (aligned `0x9400`). The independent `0x2c149958` reference at file
`0x240c` reaches the `spk_comp.dat` name at file `0x2458` with that mapping;
file `0x2500` begins bank 6. This verifies the static file/window mapping,
not the runtime bank-load effect or the fixed-ROM operation dispatcher
(UNKNOWN). `tools/emu/driver_banks.py` parses the distinct `drv_ui.drv`
big-endian start/end layout and is not an `aud_dev.drv` decoder.

## Operation dispatch and EQ shared memory

`mmm_pp.al` calls module `0x0c`, op `0x12` with argument 0 equal to `1` and
argument 1 pointing to `dae_cfg` shared memory. Other calls use argument 0
values `0`, `2`, and `3` (VERIFIED code for that module). MEngine requests
`mmm_mp.al` by name; its EQ command `0x1f` also calls module `0x0c`, op
`0x12`, with argument 0 equal to `1` and the shared pointer as argument 1
(VERIFIED decompile; see [the current chain](findings-kernel-op-table.md#from-config-item-0x96-to-the-dsp-file-name)). The path that loads
`mmm_pp.al` remains UNKNOWN. The table-index-equals-op mapping is an
INFERENCE: the 13 observed calls align with entries, but the fixed-ROM
dispatcher is absent.

Under that candidate mapping, entry 18 points to the MIPS16 bytes at `0x9400`.
The static Ghidra analysis of that verified file range says the `id=1` path checks
`SHM+7`, reads flags and values around `SHM+3..+0xd`, consumes sixteen
8-byte bands from `SHM+0x10..+0x8f`, and reads gain adjustments from
`SHM+0xc0..+0xcb` into a structure at `cfg+0x94`. This is the first evidence
that the EQ shared-memory band area reaches an audio-device routine. Because
the ROM dispatch mapping is not proven, treat the association between op
`0x12` and this entry as an inference.

The same routine is reported to handle `id=0` with a rate structure
`{2, rate*1000, 0x80}`, including a 44000-to-44100 adjustment; entry 19 is
reported as a getter. The producer's EQ builder writes seven bands and clears
bands 7–15, while the consumer reads sixteen. That shape is consistent with
the observed `0xf0`-byte shared-memory structure; it does not show how the
values become audible DSP coefficients.

### Conditional `id=1` groups (direct Ghidra decompile)

A hash-pinned Ghidra decompile of the candidate bank-5 routine at `0x9400` is
retained in
[`auddev-id1-decompile.c`](evidence/auddev-bank5-groups-2026-11-24/auddev-id1-decompile.c).
It shows that `id=1` applies groups only when the corresponding `dae_cfg` flag
is exactly 1:

| Flag | Observed group |
|---|---|
| `+7` | Copy the 16 bands at `+0x10..+0x8f`, applying per-band adjustments from `+0xc2..+0xcb`; otherwise the EQ group is disabled. |
| `+8` | Speaker compensation using `spk_comp.dat` or RAM records, selected by `+0x93`; `+0x94` supplies a length/order field. |
| `+9` | Gain fields `+0x98/+0x9a`, adjusted by `+0xc6` and clamped to `-60..+12`. |
| `+0xa` | Fields `+0x9c/+0x9d`. |
| `+0xb` | Fields `+0x90/+0x92`, adjusted by `+0xca` and clamped to `0..15`. |
| `+0xc` | Three dynamic-range/limiter records beginning at `+0x9e`, with constants 50 and 500 written by the routine. |
| `+0xd` | Output-gain fields `+0xba/+0xbc/+0xbe`; the builder correlates their source with config item `0xa6`. |

Both `+8` source branches were exercised by
`tools/ghidra/run_auddev_speaker_comp_probe.sh` with the real MIPS16 routine
and a synthetic record count of 2. For `+0x93=0`, it passes far pointer
`0x2c149958` (the `spk_comp.dat` name in this bank), requests open (`0x0d`),
two 8-byte reads (`0x11`), and close (`0x0e`). For `+0x93=1`, it issues two
kernel calls with op `0x12`, reading from `0x001f0000` and `0x001f0008` into
the same two buffers. Each path then copies the 16 EQ bands. File contents,
VM-read behavior, VFS behavior, and memcpy are synthetic; the probe does not
establish that the file exists or what either source contains. The decompile's
file open/read failure branches call the debug output path and do not return,
so a failed real file operation appears to leave this routine in a permanent
loop. Factory initialization leaves `+8=0`; who could enable it on a persisted
device remains unknown.

The probe also checks the resulting state for this synthetic count-2 case:
both source branches set the consumer's speaker-group enable/count word at
`cfg+0x134` to `0x00020001`, while the 16 EQ-band bytes at `cfg+0x94..+0x113`
remain byte-identical to the supplied bands when all correction fields are
zero. This does not identify the meaning or audible use of the two loaded
speaker tables; their contents and downstream consumer remain unknown.
The host model exposes this case only through an explicit synthetic table
loader, and only at 48 kHz with count 2 (plus sufficient file-backed capacity).
Other inputs remain fail-closed; the modeled table bytes are opaque and are
not converted into a DSP or audible-effect claim.

The decompile also shows a final rate guard: when the stored rate is above
48 kHz, it clears consumer-state fields at byte offsets `+0x40`, `+0x3a`, and
`+0x28`. This is code-level evidence of state clearing, not proof that every
related audio group is disabled. The `+7` source is config item `0x85`, whose default is zero;
the MEngine builder sets `+7=1` when it submits an EQ structure. The builder
also sets `+0xd` when the selector is nonzero. Consequently, Off and a
zero-valued Custom curve need not produce identical input structures: the
output-gain group is enabled for Custom and disabled for Off. Its audible
effect and physical units remain unknown.

The `cfg+0x28 != 0` path was executed with real MIPS16 instructions by
`tools/ghidra/run_auddev_service31_effect_probe.sh`. It calls the resident
delay stub with `(2, 0, 0, 0x31)` once, then checks `cfg+0x28` again. With the
synthetic service leaving that flag set, the routine returns `-1` before
copying EQ bands or changing the seeded `+0x3a` flag. The service return value
does not affect this result: tested returns `0`, `1`, and `-1` all behaved the
same. When the synthetic service clears the flag, the routine proceeds, copies
16 bands, and returns 0. This establishes the caller's one-shot retry gate;
the service timing and any real concurrent flag-clearing operation remain
unknown.

The DRC gate is `dae_cfg+0x0c`: Ghidra renders its source as `param_2 + 3`,
where `param_2` is an `int *`, so the expression means byte offset `0x0c`.
The p-code probe enables flags `+7,+9,+0xa,+0xb,+0xc,+0xd` in a synthetic
structure and checks the resulting band, gain, DRC-record, and output-gain
state fields. A second case keeps the same other fields but clears `+0xc`,
verifying that the DRC flag and its records/constants remain unwritten. The
three DRC record copies use the same candidate `memcpy` shim as the 16 EQ band
copies. The reproducible command and exact scope are in
[`group-probe evidence`](evidence/auddev-bank5-groups-2026-11-24/README.md).

The runner checks mapped code bytes against file offset `0x1f00` in the
hash-pinned driver. The header table independently verifies that file offset;
the runner does not validate the runtime bank loader or ROM dispatch mapping.
Association with module `0x0c` operation `0x12`, the caller-supplied
structure base, the untested `+8` file/RAM path, and any audible DSP or hardware
effect remain separate evidence boundaries.

The reported follow-up also says the `0xf0`-byte structure is persistent
record ID `0xf0000` with magic `0x55b9`, and that `config.ap` and `mengine.ap`
run their config-item initializer only after an invalid/missing record. The
MEngine initializer's field writes are independently reproduced in
[`initializer evidence`](evidence/auddev-dae-gates-2026-11-24/README.md), but
its persistent read/write wrapper was not recovered in that run. If the
reported wrapper is correct, config.bin supplies factory values only on
first initialization or record reset; a valid record can retain older values.
The zero defaults for `+8..+0xb` therefore describe a cleared/factory block,
not every persisted unit.

`tools/ghidra/run_auddev_eq_copy_probe.sh` executes the candidate bank-5 entry
at `0x9400` with either a synthetic payload or an optional `0xf0`-byte EQ
structure. It pins the driver SHA-256 and the Ghidra script checks that the
mapped code bytes match file offset `0x1f00` before execution. Real MIPS16 instructions make 16
calls through the slot at `0x98fc`, whose image value is `0xbfc09f59`, the odd
pointer to the resident module-`0x10` `break 0` stub. The captured call shape is
`a0=0x9fc34094+8*i`, `a1=source+0x10+8*i`, `a2=8`, `a3=0` for `i=0..15`;
the run took 907 p-code steps. The probe now services each call with an
explicit candidate `memcpy(a0,a1,a2)` shim and verifies all 16 destination
bands byte-for-byte against their source. The MIPS16 caller and its addresses
are real; the copy operation is a hypothesis from the shared call shape, not
the unavailable fixed-ROM implementation. This closes the caller's local
data-layout check under that shim, but does not prove ROM dispatch, DSP
coefficient use, or audible output.

`tools/ghidra/run_eq_auddev_chain_probe.sh` runs the real `mengine.ap` builder
for Off, Hip-hop, and default Custom, then feeds the resulting `0xf0`-byte
buffers to the candidate `aud_dev` consumer. The harness initializes the
builder buffer with `0xaa`, so the seven active band records and zeroed
inactive band region are produced by the builder, while trailing adjustment
bytes are deliberately preserved sentinels, not firmware defaults. For each
preset, the chain passes three tail cases: preserved sentinels, a synthetic
zeroed adjustment area, and synthetic low/high threshold-and-gain settings.
The candidate MIPS16 code's observed gain adjustments match those settings
band by band, and all 16 destination records are checked under the same
synthetic module-`0x10` memcpy shim. This verifies the candidate consumer's
record layout and adjustment arithmetic for these inputs; it does not prove
ROM dispatch, the actual service implementation, runtime tail values, DSP
consumption, or audible difference.

The same runner now adds two synthetic mode-2 cases with band 0 at 80 Hz,
`+0xc0=5`, and `+0xc2=-1/+1`. Real MIPS16 execution changes the frequency to
85/75 Hz respectively while leaving its gain unchanged. The host model applies
this mode-2 frequency shift and the measured mode-1 range gain adjustments.

A further synthetic mode-1 fixture activates all three exact-frequency gain
corrections: target frequencies at `+0xcc/+0xd0/+0xd4` match the first three
bands (80/200/480 Hz), and signed deltas at `+0xce/+0xd2/+0xd6` adjust their
gains by `+2/-3/+4`. The same fixture enables the low/high range corrections
for those bands, verifying that range and exact-frequency deltas accumulate
(`+27`, `+22`, and `-11` from the Rock gains). The p-code probe checks all 16
output records. This also resolves the interleaved field layout: each
exact-frequency word is followed by its signed gain adjustment. The host model
now applies these exact matches; its tests and the full producer-to-consumer
p-code runner pass. The copy service remains a synthetic `memcpy` candidate,
and firmware runtime correction values are not established.

### Signed-halfword gain wrap and factory reachability

`run_auddev_idx18_drc_probe.sh` also executes a boundary case with band gain
`0x7ff0` and synthetic `+0xc6=0x0020`. The real MIPS16 consumer stores
`0x8010`, confirming modulo-16-bit addition; interpreted as signed, that word
is `-32752`. The host model and its boundary test match this result.

This input is not present in the inspected factory configuration. Seventeen
available `config.bin` copies (twelve dated extracts and five working copies)
have the same SHA-256, `900f8147…517b6d19`. Their sixteen factory-band gain
words, in item order `0x86..0x95`, are `[-10, -10, 50, 43, 53, 0, 28, 0,
40, 26, 15, 40, 60, -80, 20, 43]`; item `0x85` defaults to zero. The DAE
initializer does not populate correction words `+0xc2..+0xcb`, and the
invalid-record path clears the structure before initialization, leaving
`+0xc6` zero on a fresh default path. Config items `0x99..0xa2` initialize the
separate records around `+0xa2`, not these gain corrections.

The source `config.bin` copies were local firmware extracts, not repository
files, so the check is reproducible only when a matching input with the stated
SHA-256 is available. The parser and full decoded band table are recorded in
[`config-dae-factory` evidence](evidence/config-dae-factory-2026-11-24/README.md).
The values above make the range conclusion reviewable without implying that
the binary is checked in.

Therefore the tested wrap is **VERIFIED firmware arithmetic**, but it is not
reachable from the inspected factory defaults. The range of `+0xc6` in an
already-valid persisted DAE record, and any later writer to that field, remain
**UNKNOWN**; this probe does not establish user reachability.

The banked code also references `spk_comp.dat`, a speaker-compensation filter
asset. Its relation to EQ gain processing and the downstream coefficient or
DSP path remains unknown. `drv_dac.drv` register writes and the fixed-ROM
operation dispatcher are the next static targets.

## Emulator boundary

The host YQHX parser now records four segment descriptors, including this
table segment. The aud_dev binary probe checks both nonempty segments and the
far-table word. This models the file's declared load layout; it does not
execute the banked code, emulate the ROM dispatcher, or model audio hardware.

`tools/sim/auddev_driver.py` also models the observed MMIO read/modify/write
effects for candidate operations 4, 6, and 8. The formulas come from the
banked MIPS16 routines and their literal pools; the model requires callers to
provide each input register word and returns the observed zero result. It
does not claim that the missing ROM dispatcher selects these routines with
`table[op]`.

Operation 6 writes the low nibble of `0xc0000110` to 6, or to 2 for codes
`0x0b`, `0x16`, and `0x2c`. It selects the low three bits of
`0xc000100c` from the observed input-code table. When bit 0 of `0xc0052000`
is set, the selector is adjusted by the modeled branches; interpreting the
input as a sample-rate code is an inference. The firmware stores the
`0xc000100c` selector only when its computed value differs from the current
value; the host model preserves that conditional store.

Operation 4 updates `0xc0000000`, `0xc0050000`, `0xc005001c`, and
`0xc0050004`. Operation 8 updates either `0xc0051010` or, for argument 0
equal to 4, `0xc0090060` and `0xc0051000`. The model keeps these operations
numbered because their higher-level meanings have not been established.
Seventeen host tests cover the formulas, branch cases, conditional stores,
input validation, and
no-partial-write behavior; they validate the model implementation, not the
firmware-to-ROM dispatch boundary or physical register effects.

Remaining unknowns include whether the ROM dispatcher indexes the table
directly by op, how the runtime bank loader uses the verified static table,
the exact behavior of non-EQ operations, `spk_comp.dat`
consumption, and the coefficient/DSP output path. No firmware patch or device
write has been made.

## `0xc0160000` block: audio output control routines (static, 2026-12-09)

Decompile of the banked `aud_dev.drv` code (flat map: file offset + `0x10000`, `FlatLoad.java` + `DumpAt.java`; pool words read from the file):

- `FUN_000118e4(index_a, index_b)` programs the register at `0xc0160060`: it writes `(index_a & 0xff) << 5 | 0x102c0`, clears and re-sets fields using a 0x20-byte table entry selected by `index_b` (table pointer `0x2c109a90`, a tagged far pointer in the bank scheme above), sets bit 11 (`0x800`) and bit 12 (`0x1000`), then writes buffer-style values to `0xc0160064` (`0x100000 - entry[3]`), `0xc0160068` (`entry[4] + 0x100000`), `0xc0160078` and `0xc016007c` (`0x100000`), `0xc0160088` (`entry[5] << 1`) and `0xc016008c` (`entry[6] << 1`), and finally ORs `0x1802` plus `entry[7]` into `0xc0160060`.
- `FUN_00012670` and `FUN_0001269a` clear bits 1, 11 and 12 of one control register each (the same three bits that `FUN_000118e4` sets), then call a helper.
- `FUN_00012700` computes two scaled values `(0x...-a)*b/c` and `(a+0x...)*b/c` from a divisor returned by a helper and stores them in two cells.
- `0xc0160050` is only a literal in the pool at file `0x1908` (together with `0xc0160034`, `0x38`, `0x48`, `0x4c`) and at `0x2764`; no routine in this driver writes it.

INFERENCE: the `0xc0160000..0xc0160090` block is the audio output (DAC/I2S-side) controller of the SoC: control register `0xc0160060` with enable bits 1, 11, 12; start/end style pointers around the `0x100000` base; sample counts doubled for two channels; and `0xc0160050` a status register read elsewhere (bit 3 near the end of playback, see [DSP loader findings](findings-mmm-dsp-loader.md)). This is a reading of register-write patterns, not documentation; no device trace exists. UNKNOWN: field meanings of the 0x20-byte table entries and what sets bit 3 of `0xc0160050`.

### Buffer pointer registers `0xc0160038/48/4c` and the status write-back (static, 2026-12-09)

The routine that starts at file `0x1820` (mapped `0x11820`; the Ghidra start in this fragment depends on the entry detection, the body is the part after the pool at `0x18e4..0x1910`) was decompiled with the same flat map as above. The pool words are `0xc0160030`, `0x000102c0`, `0x2c109b10` (a tagged far pointer), `0xc0160034`, `0xc0160038`, `0x9fc09f78`, `0xc0160048`, `0xc016004c`, `0xc0160050`. VERIFIED from the decompile:

- `*r = len + base` (the register in `v1`, the pool order makes it `0xc0160038`);
- when the low nibble of the byte at `0x9fc09f78` is not `2`, `0xc0160048 = base` and `0xc016004c = base`;
- `*0xc0160050 = *0xc0160050` (the status register is read and written back unchanged);
- `0xc0160088/8c` take two entry fields doubled (see above) and `0xc0160060 |= 0x1802`, then `|= entry[7]`.

INFERENCE: `0xc0160038` is an end-of-buffer register (base plus length), `0xc0160048` and `0xc016004c` are start or read/write pointers for the output ring, and the byte at `0x9fc09f78` (directly below the DSP shared block `0x9fc09f80`) is a mode byte whose low nibble `2` means "keep the current pointers". The read-then-write-back of `0xc0160050` is the pattern of a write-one-to-clear status register, which fits the write of `8` by `mmm_bp.al` and the bit-3 polling elsewhere (see [DSP loader findings](findings-mmm-dsp-loader.md)); not verified on a device. UNKNOWN: the identity of the other status bits.

### The `0xc0160000` block is three register banks with a 0x30 stride (static, 2026-12-09)

Method: for every decompiled `aud_dev.drv` routine (flat map as above), map each pool symbol to its literal and list the `0xc016xxxx` registers it names (VERIFIED from decompile and pool words):

| routine | registers named |
|---|---|
| `thunk_FUN_00011836` / fragment at `0x11820` | `0xc0160034 38 48 4c 50 58 5c` |
| `FUN_000118e4` | `0xc0160060 64 68 78 7c 80 88 8c` |
| `FUN_00012700` | `0xc0160080 64 68` |
| `FUN_00012670`, `FUN_0001269a` | `0xc0160060` and `0xc0160030` (one bit-clear each) |
| `FUN_00011b7a`, `FUN_000125b8` | `0xc0160000`, `0xc0160030` |

The offsets of the two larger groups line up with a fixed stride of `0x30`: `0x30 -> 0x60` (control), `0x34 -> 0x64`, `0x38 -> 0x68` (end pointer), `0x48 -> 0x78` and `0x4c -> 0x7c` (pointers), `0x50 -> 0x80` (status, read and written back), `0x58 -> 0x88` and `0x5c -> 0x8c` (sizes shifted left by one). The first bank at `0xc0160000` is only seen as `0xc0160000` and `0xc0160030` in two routines, so its shape is not confirmed.

INFERENCE: the block holds three identical channel register banks at `0xc0160000`, `0xc0160030` and `0xc0160060` (a ring-buffer or DMA style engine per channel: control word, start/end values around a `0x100000` base, two pointers, a status word that is cleared by writing it back, and two sizes). `0xc0160050`, polled by the decoder step and tested by MEngine and `mmm_bp`, is the status word of the middle bank; its bit 3 is the "buffer event" flag of that channel. Which channel is the DAC output, which an input and what the third carries is UNKNOWN (`usound.drv` pools name `0xc0160064`, `68`, `80` and `84`, i.e. the third bank; `mmm_mr.al` does not name any `0xc016xxxx` register, VERIFIED by pool scan).

### The three channel banks share one control word layout (static, 2026-12-09)

Follow-up to the three-bank subsection above. Pool words were resolved with file offset = address - `0x10000`. VERIFIED from decompile and pool words:

* The enable routine (the fragment near `0x118e4`) sets `0x1802` in the control register of its bank (`0xc0160060 |= 0x1802`: bits 1, 11 and 12). The disable routines clear exactly these bits: `FUN_00012670` clears bit 1, bit 11 and bit 12 of **`0xc0160060`**; `FUN_0001269a` does the same for **`0xc0160030`**; `FUN_000125b8` does the same for both **`0xc0160030` and `0xc0160000`** (it also contains a decoder-damaged prologue, so only these bit operations are taken from it).
* `FUN_00011b7a(param, byte)` first sets bit 2 of `0xc0001004`, calls a helper, sets bit 8 of `0xc0000000` and bit 3 of `0xc0160000`, ORs `0x30` into `0xc0001040` and `0x3000` into `0xc0001044`, and then switches on `param mod 30` (via the multiply-by-`0x8888889`-style reciprocal) between configurations `0`, `3`, `6`, `10` and more, passing `0`, `1` or `2` to helpers in the `0x0c109xxx` bank window. The case value looks like a `tier * 30 + index` packing; its meaning is UNKNOWN.

So all three banks `0xc0160000`, `0xc0160030` and `0xc0160060` use the same control bits for enable (VERIFIED for the 3rd bank by the enable code, for the 1st and 2nd by the disable code). This upgrades the earlier statement "three identical channel register banks" from INFERENCE to VERIFIED for the control word, not for the other fields. Which bank is the DAC output, which an input and what the third carries remains UNKNOWN. The `switch (param mod 30)` selection in `FUN_00011b7a`, which picks a bank number `0..2` per case, is the best lead for that.

### `FUN_00011b7a` selector values and its place in the bank layout (static, 2026-12-09)

Using the bank-table layout verified in [`findings-kernel-op-table.md`](findings-kernel-op-table.md#driver-bank-tables-verified) (table B base is header `0x4c` = `0x500`, window `0x9400`, entries are `u16` with size nibble and start in `0x100` units), the `aud_dev.drv` B table at header `0x100` decodes to `0x3000`, `0x6003`, `0x8009`, `0x1011`, `0x8012`, `0x601a`, `0x4020`, `0x4024`. Bank 4 (`0x8012`) is file `0x1700..0x1f00`, so `FUN_00011b7a` (file `0x1b7a`) is in B bank 4 at window address `0x987a`. VERIFIED arithmetic from those bytes. This gives the same B window `0x9400` that I derived independently for the `key.drv` banked code, and it also confirms table A at window `0x9000` (header `0x48`, `0x80`): the A-window guess recorded in `findings-key-driver.md` is supported by this document.

The switch in `FUN_00011b7a` acts on `param mod 30` and handles exactly ten values: `0`, `3`, `6`, `10` (`0xa`), `13` (`0xd`), `19` (`0x13`), `20` (`0x14`), `21` (`0x15`), `23` (`0x17`) and `24` (`0x18`); every other value only runs the common prologue. Each case calls helpers of B bank 3 (far pointers `0x2c0c9401/9449/94c5...` in the loaded table: `0x9400`, `0x94c4`, `0x9528`, `0x9614`, `0x96f0`, `0x9790` in the decompile) with a small index `0..3` and, for several cases, the second argument. The cases form groups: `0/6/13` call the `0x9400` helper with index `0`, `1`, `3`; `3` and `10` call `0x9400`, `0x96f0` and `0x9528` with index `1` or `2`; `19`/`24` call `0x94c4` with `0`/`1`; `20`/`21` call `0x96f0` with `0`/`1`; `23` combines `0x94c4(0)`, `0x96f0(2)` and `0x9614(0)`. This looks like a table of ten audio route configurations selected by a number, each touching up to three channel banks. The meaning of the selector values, and which caller supplies them, is UNKNOWN. The exported entry nearest to the function, `0x2c1098a1` (table index 15, window `0x98a1`, file `0x1ba0`), lies inside the function as the decompiler bounded it, so the export boundary and the decompiler's function boundary disagree: the true function start is probably later than `0x1b7a` (INFERENCE), and the caller question stays open.

Caveat on the paragraph above: the helper pointers `0x2c0c94xx..97xx` decode to B bank 3 (`byte2 / 4`), but the unit-table entry for bank 3 (`0x1011`) is only `0x100` bytes (file `0x1600..0x1700`), while the helper windows reach `0x9790`, `0x300` bytes above the window base. Either the bank-index rule or the size nibble reading does not hold for this pair, or the helpers sit in a neighbouring bank. So "B bank 3" for the helpers is not established; only the case structure of `FUN_00011b7a` is VERIFIED.

Correction of the caveat above (2026-12-09): the helper call targets printed by the decompiler (`0x0c109400`, `0x0c1094c4`, `0x0c109528`, `0x0c109614`, `0x0c1096f0`, `0x0c109790`) are jump-immediate targets, not far-table entries. Read with the same byte rule (`byte2 / 4`), `0x0c10xxxx` has `byte2 = 0x10`, so the bank index is **4**, not 3; I mixed them up with the table entries `0x2c0c94xx` (bank 3, a different set of functions). Bank 4 is `0x8012` = file `0x1700..0x1f00`, window `0x9400..0x9c00`, and all six helper windows fit in it; they sit at file `0x1700`, `0x17c4`, `0x1828`, `0x1914`, `0x19f0` and `0x1a90`, i.e. in the same bank as `FUN_00011b7a`, below it. So there is no inconsistency in the bank rule. What stays open: these file offsets land a few bytes inside the decompiler's function starts (`0x17b4`, `0x1820`, `0x18e4`, `0x19c4`, `0x1a7e`), so the exact helper entry points (and which of them are the channel-programming routines documented above, such as `FUN_00011820` for the pointer registers `0xc0160048/4c/50`) are not matched yet. INFERENCE: the helper at window `0x9528` (file `0x1828`, next to `FUN_00011820`) is the pointer-register routine and `0x96f0` is near the bank-2 enable routine `FUN_000118e4`; not verified.

Helper entry points resolved (static, 2026-12-09). VERIFIED from file bytes: the six helper offsets `0x1700`, `0x17c4`, `0x1828`, `0x1914`, `0x19f0` and `0x1a90` all start with the halfword `0xec11` (bytes `11 ec`) at `0x1700`, `0x17c4`, `0x1828`, `0x19f0`, and at `+2` after a short instruction at `0x1914` and `0x1a90`, and each is preceded by a literal-pool block (for example `0xc0001040`, `0xc0001044` right before `0x1828`, `0xc016005c` before `0x1914`, `0xc016008c` before `0x19f0`). The Ghidra exporter detects functions only at SAVE prologues, so it started `FUN_00011820` at the pool words `0x1820`, eight bytes before the real entry `0x1828`; the same holds for the other helpers. That explains the earlier offset mismatch: the six helpers are real entry points, and the decompiled bodies I used for them are shifted by the preceding pool, but their instruction streams are the same. So the helper at window `0x9528` (file `0x1828`) is the routine that writes the pointer registers `0xc0160048/4c/50` (its pool references decode to those registers), and the helper at `0x96f0` (file `0x19f0`, pool ending at `0xc016008c`) works on the `0xc0160060` bank (VERIFIED for the pools, INFERENCE for the routine roles). The first instruction `0xec11` is the same at four entries; I do not assign it a mnemonic.

### Helper-to-bank table and the ten selector cases (static, 2026-12-09)

Method: for each helper entry, list the `0xc0xxxxxx` literal words in the pool block that follows the helper's code and ends before the next entry. MIPS16 PC-relative loads reach forward only, so a literal pool is used by code before it; the pool block between two entries therefore belongs to the earlier helper. VERIFIED from file bytes:

| window | file | pool after the code | role |
|---|---|---|---|
| `0x9400` | `0x1700` | `0xc0001040`, `0xc0001044` | pad/pin-mux style registers only |
| `0x94c4` | `0x17c4` | `0xc0001040`, `0xc0001044` | same registers only |
| `0x9528` | `0x1828` | `0xc0160030 34 38 48 4c 50 58 5c` | **bank 1** (`0xc0160030` group): buffer pointers and status |
| `0x9614` | `0x1914` | `0xc0160060 64 68 78 7c 80 88 8c` | **bank 2** (`0xc0160060` group) |
| `0x96f0` | `0x19f0` | `0xc0001040`, `0xc0001044` | pad/pin-mux style registers only |
| `0x9790` | `0x1a90` | `0xc0160000 04 08 18 1c 20 28 2c` | **bank 0** (`0xc0160000` group) |

This corrects my previous paragraph, which attached `0x96f0` to bank 2: `0x9614` is the bank-2 helper and `0x96f0` is a mux helper. The three buffer helpers (`0x9790`, `0x9528`, `0x9614`) program banks 0, 1 and 2 with the same register pattern (pool: control-like word, pointer pair, status, two sizes).

Cases of `FUN_00011b7a` (`param mod 30`; `p` is the second argument; the number in brackets is the index argument), VERIFIED from the decompile:

| selector | calls |
|---|---|
| 0 | `0x9400(0)`, `0x9528(0,p)` |
| 6 | `0x9400(1)`, `0x9528(1,p)` |
| 13 | `0x9400(3)`, `0x9528(3,p)` |
| 3 | `0x9400(1)`, `0x96f0(1)`, `0x9528(1,p)`, `0x9790(1,p)` |
| 10 | `0x9400(2)`, `0x96f0(2)`, `0x9528(2,p)`, `0x9790(2,p)` |
| 19 | `0x94c4(0)`, `0x9614(0,p)` |
| 24 | `0x94c4(1)`, `0x9614(1,p)` |
| 20 | `0x96f0(0)`, `0x9790(0,p)` |
| 21 | `0x96f0(1)`, `0x9790(1,p)` |
| 23 | `0x94c4(0)`, `0x96f0(2)`, `0x9614(0,p)`, `0x9790(2,p)` |

So selectors 0, 6, 13 program only bank 1, selectors 19 and 24 only bank 2, selectors 20 and 21 only bank 0, selectors 3 and 10 banks 1 and 0, selector 23 banks 2 and 0. INFERENCE: the selector chooses a route (a source or sink combination) and the index argument picks a variant of that route; the three banks are three buffer channels, of which two are used together by several routes (for example a stereo or two-stream path). Which selector is DAC playback, USB sound, recording or loopback is UNKNOWN; the caller that supplies the selector (the aud_dev op that wraps this function) is not identified. The index values `0..3` for bank 1 versus `0..2` for banks 0 and 2 suggest bank 1 has one more variant.

### Who calls the selector function: `mmm_pp.al` (static, 2026-12-09)

Module identity (VERIFIED from bytes): the resident stubs `0c 6b 05 e8` (`li v1,0x0c; break 0`) exist in nine APs and three `.al` modules (for example `mengine.ap` at `0xbfc11cb5`, `setting.ap` at `0xbfc16571`, `mmm_pp.al` at `0xbfc13a5d`). The low nibble of the top byte of far pointers (`0xc` in `aud_dev.drv`, `0xf` in `kernel.drv`, an open question in `tools/sim/driver_bank_table.py`) therefore matches the module slot: **`aud_dev.drv` is module `0x0c`**, and its loaded table index equals the operation number (index 18 = op `0x12`, index 15 = op `0x0f`). INFERENCE for the rule; consistent with all three drivers checked. The libc stub is module `0x10` (op 1, 3, 4, 5 are memset/copy style calls); the earlier remark that the "copy service" is behind op `0x12` refers to the libc/aud_dev mix-up and is not needed here.

Method: a script that resolves each call `(*ptr)(a, b, c, N)` of the AP and `.al` decompiles through the AP's bank tables and keeps those whose pointer equals the module-`0x0c` stub. VERIFIED callers of aud_dev op `0x0f`: exactly two, both in `mmm_pp.al`:

* `FUN_68012f28(state, block)` (entry in the module's table at file `0x93c`): copies a `0x24`-byte block and then calls aud_dev with `op 6 (block[2], block[3])`, `op 0xe (block[5])`, **`op 0xf (block[1], block[4])`**, `op 0x11 (0x30, 0, 800)`, `op 4 (2, block[3])`, and `op 8 (block[6], block[8])` unless `block[0] == 3`.
* its close counterpart `FUN_68012fe0` calls `op 0x10 (block[1])` when a flag is set, `op 5 (block[3])`, and `op 9`, `op 0xd` unless `block[0] == 3`.
* the worker `FUN_bfc13768` calls `op 0xf (state[1], state[4])` again when `0x9fc...+0xb4 == 1` and the route flag `state[0x30]` (`+0xc0`) is clear, and `op 0x10 (state[1])` when the same flag is set and bit 3 of a status word is set.

So the selector of `FUN_00011b7a` is **word 1 of the `0x24`-byte open block** of `mmm_pp.al` (`state[1]`), its second argument is word 4, and op `0x10` undoes the route with the same selector. The routine runs once at open and can be re-run by the worker. UNKNOWN: who builds the block (the caller of `mmm_pp` op 4 in the open path) and the concrete selector values; the value domain `param mod 30` suggests `selector = 30 * k + route`, with `k` unknown. The `mmm_pp` role (post-processing and USB sound path in the earlier findings) makes this the most direct lead for which routes belong to DAC playback and USB sound.

### mmm_pp command 2 and its caller (static, 2026-12-10)

VERIFIED from the `mmm_pp.al` dispatcher `FUN_bfc138c0` (pool words at file `0x82c..0x954`): command 1 -> `0x68012e29`, 2 -> `0x68012f29` (the open routine that calls aud_dev op `0x0f`), 3 -> `0x68012fe1` (close), 6 -> `0x68013059`, 8 -> `0x68013141`, 9 -> `0x6801318d`, `0x11` -> `0x68013119`; commands 4 and 5 store `param_3` into state words `0x13` and `0x14`. Command 2 passes `param_3` as a pointer to the `0x24`-byte block.

VERIFIED: `mengine.ap` calls the module-`0x42` stub (`0xbfc11cc5`) with command 2 at `FUN_60190eec`, but passes a single byte (`*(byte *)(state + 8)`), not a block pointer. That call therefore cannot be the `mmm_pp` command 2 as decoded (a byte is not a valid block pointer); it fits the `mmm_mp.al` dispatcher (different command table, `switch` at decompile line 414). `usound.ap` contains no module-`0x42` stub. UNKNOWN: which caller builds the block for `mmm_pp` command 2 (no static candidate found in the 11 APs), so the selector values stay UNKNOWN. This also weakens my earlier remark that `usound.ap` might send the block; there is no evidence for it.

### mmm_mp does not call aud_dev op 0x0f (static, 2026-12-10)

VERIFIED: `mmm_mp.al` has resident stubs for modules `0x43`, `0x0c` (aud_dev, `0xbfc13945`), `0x10`, `0x0f` (kernel, `0xbfc1394d`) and `0x11`. Its only decompiled `... ,0xf)` call through a stub (line 3827) uses the module-`0x0f` kernel stub, not aud_dev. The caller scan over 11 APs and 4 `.al` modules finds aud_dev op `0x0f` only in `mmm_pp.al`. So `mmm_mp` is not the source of the selector; the earlier plan to trace `mmm_mp` command 2 to `FUN_00011b7a` is withdrawn. UNKNOWN stays: who sends `mmm_pp` command 2 with the `0x24`-byte block (possibly a path not visible in static decompiles, e.g. through the ROM or the unanalyzed `mmm_bp.al`, which has no aud_dev stub and is therefore unlikely).

### Reference scan for the mmm_pp open routine (static, 2026-12-10)

VERIFIED: the tagged word `0x68012f29` (open routine of `mmm_pp.al`) occurs exactly once in all files of `analysis/community/fw`, at `mmm_pp.al` file `0x93c` (its own function table). No other module stores or loads this address. Calls to it therefore go only through the `mmm_pp` dispatcher `FUN_bfc138c0` (command 2) after the ROM or loader hands the module a command; this branch cannot be closed statically. The selector source remains UNKNOWN and depends on the ROM dispatcher and on whichever caller (outside the 15 analysed modules) uses `mmm_pp` at all, which matches the earlier open item that no corpus member selects `mmm_pp.al`.

### Op `0x10` is the route-disable counterpart; bank-to-user mapping (static, 2026-12-10)

Method: `aud_dev.drv` unit table B decoded with `tools/sim/driver_bank_table.py` (table index = op number): index 15 -> bank 4 file `0x1ba0` (the route-enable switch, `FUN_00011b7a`), index 16 -> **bank 6 file `0x25d8`** (window `0x94d8`). Bank 6 (file `0x2500`, size `0x400`) was decompiled with `FlatLoad.java` (`0x10000` + file offset) and its pool words read from the file (`0x26c4` = `0xc0160030`, `0x26c8` = `0xc0160000`, `0x26cc` = `0xc0160060`).

* VERIFIED: aud_dev op `0x10` is `FUN_000125d8(selector)`. It computes `selector mod 30` and clears bits `0x2`, `0x800` and `0x1000` (the three bits of the shared enable value `0x1802`) of the channel control words, then calls a helper (`0x2c189401`, bank 6 entry 0). Which control word(s) it clears: selectors `0`, `6`, `13` -> `0xc0160030` (bank 1); `3`, `10`, `15`, `16` -> `0xc0160030` and `0xc0160000` (banks 1 and 0); `19`, `24` -> `0xc0160060` (bank 2); `20`, `21` -> `0xc0160000` (bank 0); `23` -> `0xc0160060` and `0xc0160000` (banks 2 and 0); other values fall to the helper only. This is the exact mirror of the route-enable table above, so op `0x10` is **VERIFIED** to undo what op `0x0f` sets up for the same selector (it was INFERENCE before). Selectors `15` and `16` are handled here but not by the enable switch (UNKNOWN why).
* Users of each bank (VERIFIED from literal pools in the community files): `mmm_bp.al` uses `0xc0160034` and `0xc0160050` (bank 1), `mmm_mp.al` and `mmm_pp.al` use `0xc0160050` (bank 1 status), `usound.drv` uses `0xc0160064`, `0xc0160068`, `0xc0160080` and `0xc0160084` (bank 2), and `aud_dev.drv` uses all three banks. All applets share a small pool (`0x3c 44 50 6c 74 80`) that covers banks 1 and 2.
* VERIFIED call: `usound.ap` (bank function `FUN_487145c4`) calls aud_dev op `0x10` with `0x13` (19); its only other aud_dev calls are op 0 and op 4.
* INFERENCE: selector `19` (and `24`) is the **USB-audio route** (bank 2 only), because `usound.drv` programs bank 2 and `usound.ap` tears down selector 19; ordinary playback (`mmm_bp`, bank 1) uses selectors `0`, `6`, `13`, and selectors `20`, `21` (bank 0 only) are a third source. The matching op `0x0f` call for selector 19 was not found in any AP or `.al` module (the scan finds op `0x0f` only in `mmm_pp.al`), so who enables the USB route is UNKNOWN; `usound.drv` may do it through a path that is not an `.ap`-style module stub.

### Who enables the USB route: `usound.drv` cannot call aud_dev; op 4 (static, 2026-12-10)

* VERIFIED: `usound.drv` contains resident call stubs (`li v1,N; break 0`) for modules `0x10` (file `0x28a8`) and `0x0f` (file `0x28ac`) only; it has no module-`0x0c` (aud_dev) stub, so it cannot call aud_dev op `0x0f` through the usual stub. Its pool has bank-2 addresses `0xc0160064`, `0xc0160068`, `0xc0160080`, `0xc0160084` but not the bank-2 control word `0xc0160060`, so the enable bits (`0x2`, `0x800`, `0x1000`) of that word are not set by `usound.drv` code that is visible in its literal pools.
* VERIFIED: `usound.ap` makes exactly three aud_dev calls: op 0 `(byte[0x9fc1a1c8+7], 0, byte[0x9fc1a1c8+8], 0)` in its main function, op 4 `(2, byte[state+1], 0, 4)` (bank function `FUN_48714400`) and op `0x10` `(0x13, 0, 0, 0x10)` (bank function `FUN_487145c4`). No op `0x0f` in `usound.ap` or any other AP (only `mmm_pp.al`), so no visible code enables route `19`/`24`.
* VERIFIED: op 4 (table index 4, bank 0 file `0x688`, `FUN_00010688(a, b)`) sets bit `0x800` of `0xc0000000`, bit `0x1` of `0xc0050000`, clears bit `0x80` of `0xc005001c`, and, when `b == 0`, writes the value `a` into bits `4..5` of `0xc0050004` (clears `0x30`, ORs `a << 4`, toggles bit 0, sets bit `0x10` of `0xc0050000`), otherwise into bits `12..13` (clears `0x3000`, ORs `a << 12`, sets bit `0x100`, sets `0x20` of `0xc0050000`). INFERENCE: a clock or pin source select for one of two channels in a second peripheral block at `0xc0050000`; `usound.ap` calls it with source `2` and a state byte as the channel. Not identified further.
* UNKNOWN: whether the USB sound path needs route `19` enabled at all (the hardware default, or a kernel-op path from `usound.drv`'s ten module-`0x0f` calls, could set bank 2), and who does it. This is the open link between a PC audio stream and the DAC output; a device observation (does the PC see audio flowing and hear it) would decide it.

### `usound.drv` kernel-call inventory (static, 2026-12-10)

Stub addresses: `0xbfc326a9` = module `0x10` (libc), `0xbfc326ad` = module `0x0f` (kernel); the module bytes are at file `0x28a8` / `0x28ac`. A decompile scan of `usound.drv` lists these call sites:

* VERIFIED kernel (module `0x0f`) ops: `0x1e` in `FUN_bfc300bc` with argument `10`; `0x4b` in `FUN_bfc31208` (print of a literal, same pattern as the AP failure text); `0x21` and `0x22` in `FUN_bfc31754` (`0x21` with the callback pointer and period `0x32`, `0x22` with the returned slot index); `0x1b` in `FUN_bfc31f94` (copies of config items into descriptor buffers, lengths 1 and 0x10, so the descriptor path from the AP); `0x1d` in `FUN_bfc322e4` and `FUN_bfc3251c` with small values `1`, `2`, `5`, `10`; `0x14` with values `10`, `0x14` and a pointer; `0x36` with `(ptr, 2)`; `0x15` with `10`. Module `0x10` calls: `FUN_bfc30dc4` and `FUN_bfc31654` (ring copy with wrap at `0x1000`) and `FUN_bfc31de8`, all four-argument calls with a trailing `0`.
* VERIFIED link to existing notes: `0x21`/`0x22` are the kernel timer-callback register and clear operations (see the callback registry section of [findings-kernel-op-table.md](findings-kernel-op-table.md)), so `usound.drv` runs a periodic callback of period `0x32` while streaming.
* UNKNOWN: names and meaning of kernel ops `0x1b`, `0x1d`, `0x14`, `0x15`, `0x36` for M30 (no M30 operation-table note decodes them here; PD196 names are only a hint). None of the ops is aud_dev, so no call in `usound.drv` selects aud_dev route `19`.

### PD196 labels for the `usound.drv` kernel calls (hint only, 2026-12-10)

Method: counted the PD196 `kernel_cmd_e` enum (`psp_rel/include/kernel_interface.h`, 67 names) by position and compared with M30 evidence. Anchors that already agree with M30 code: `VM_READ`/`VM_WRITE` = `0x12`/`0x13`, `MQ_SEND` = `0x18` (the `0xb0` submit in `key.drv`), `GET_AB_TIMER` = `0x1c` (the millisecond clock that the on-device scroll acceleration uses), `SET_IRQ_TIMER1`/`DEL_IRQ_TIMER1` = `0x21`/`0x22`, `OS_TIME_DLY` = `0x31`, `OS_SCHED_LOCK/UNLOCK` = `0x33/0x34`.

* INFERENCE (position + call shape): `0x14` = `REQUEST_IRQ` and `0x15` = `FREE_IRQ` (`usound.drv` calls `0x14` with `(10, handler, 0)` and `(0x14, handler, 0)`, `0x15` with `10`: two interrupt numbers and one release); `0x1d` = `MDELAY` and `0x1e` = `UDELAY` (arguments `1, 2, 5, 10` and `10`, all plausible delays); `0x1b` = `GET_FW_INFO` (called with a buffer and item `0x4f`/length 1 and item `0x50`/length `0x10`, the descriptor strings fetched for the USB device; the matching config items are copied by the AP, see above).
* UNKNOWN / mismatch: `0x36` is `SET_GWTIME` by position, which does not fit its use `(ptr, 2)` in `usound.drv`; the M30 meaning of `0x36` and of `0x4b` (print) is not identified. Names above are hints, not identity (the existing note already shows one M30 index that disagrees with its SDK name).
* Consequence: none of these ops is a PCM transfer or route selection; they set up interrupts, timing and descriptor strings. USB PCM therefore moves through the FIFO/RAM-ring path (`0xc0080084/88`, rings) and interrupt callbacks, consistent with the earlier reading.

### Op 4 call shape is shared by normal playback and USB audio (static, 2026-12-10)

* VERIFIED (decompile of the stock files): the same four-argument call `(2, x, 0, 4)` appears in `mmm_pp.al` (`x = param_2[3]`, one call, `mmm_pp.c` line 126; stub pool word `bfc13a5d`), `mmm_bp.al` (`(2, 0, 0, 4)`), `mmm_mp.al` (`(2, 0, 0, 4)`) and `usound.ap` (`x = byte[state+1]`, `usound.c` line 2071). So the playback modules and the USB-sound manager use one routine with identical first, third and fourth arguments; only the second argument (`0` for `mmm_bp`/`mmm_mp`, a state byte for the others) differs.
* INFERENCE: because `usound.ap` runs the same set-up call as ordinary playback (the routine that touches `0xc0000000` bit `0x800` and the `0xc0050000/04` word, see the entry above) before it streams, the output stage is brought up the same way for USB audio as for music playback. This lowers the chance that the USB path lacks an output-stage init; it does not say anything about route `19` (bank 2) enable bits.
* NOT checked: that the stub `0xbfc13a5c` of `mmm_pp.al` is the aud_dev stub (module `0x0c`) in every file. The earlier entries identify the module for `usound.ap`; for the three `mmm_*` files only the call shape is compared.
* UNKNOWN (unchanged): who sets route `19`/`24` in bank 2; only a device observation (PC sees the stream and the player's output is audible) decides it.

### Rockbox ATJ213x register headers compared with the M30 audio blocks (hint only, 2026-12-17)

Source: public Rockbox `firmware/target/mips/atj213x/regs/` headers (generated, "atj213x version 1.1", no chip name in the files) and `firmware/export/atj213x.h`. Fetched through the web, not stored here.

* VERIFIED (header text): that port maps its blocks at `0xb0xxxxxx` (CMU `0xb0010000`, DMAC `0xb0060000`, MCA `0xb0080000`, DAC `0xb0100000`, ADC `0xb0110000`, UDC `0xb00e0000`, SD `0xb00b0000`, GPIO `0xb01c0000`). The DAC block there has `DAC_CTL +0x0` (bit `0` EN), `DAC_FIFOCTL +0x4` (bit `0` FIRT, `[2:1]` FINS, bit `4` DSPE, `[6:5]` EMCO), `DAC_DAT +0x8`, `DAC_DEBUG +0xc`, `DAC_ANALOG +0x10`, `DAC_ANALOG2 +0x14`. The DAC is DMA request source `6`; clock enable bits are in `CMU_DEVCLKEN` (DAC bit 17).
* VERIFIED (this repo): the M30 firmware uses a different address map (`0xc0000000` clock-like block with offsets up to `0x1040`, `0xc0050000` region, `0xc0160000` audio-controller banks), so the Rockbox register addresses do not carry over. The M30 map also has registers at offsets that the Rockbox DAC block lacks (`0xc005001c`, `0xc0052000`, `0xc0051010`).
* INFERENCE (weak, structure only): aud_dev op 4 sets bit `0` of `0xc0050000` and toggles bit `0` of `0xc0050004`, in step with `DAC_CTL.EN` at `+0x0` and `DAC_FIFOCTL.FIRT` at `+0x4`; it also writes a 2-bit value into bits `4..5` of `0xc0050004`, which does not match the Rockbox `DSPE`/`EMCO` split (`4` and `6:5`). The agreement of two bit positions is not evidence of identical blocks. Do not name M30 registers after the Rockbox fields.
* Value of the source for this project: low for register naming; useful as a model of what a DAC-plus-DMA path looks like (FIFO, DMA trigger source, analog control word) when reading `mmm_pp`/`usound.drv`, and as a pointer to the Rockbox drivers `pcm-atj213x.c`, `dma-atj213x.c`, `audio-atj213x.c` for the software flow (not fetched).

### Rockbox ATJ213x PCM software flow compared with M30 (2026-12-17; reference only)

* VERIFIED (retrieval/hash): the four linked files were fetched from Rockbox `master` on 2026-12-17. Their local SHA-256 values, in link order, are `28b690edc2e4c3d96061851f08a60098c08181729179e5be3ede7cf7050b8410`, `cba6df71a36e934302dd9fde747ecf7b0052a868f52b16e419c742e9f4fbcdfb`, `0374eeecf82f8d6b550f6ff9a05c041ddbda852034d42a6a31b6b3adbf69de51`, `6fac2fb3893452b5a26b22dd0116e506b5d5cefc2e01260725cdcb60d0da415d`.

* VERIFIED (correction): the preceding section's three software-flow source files have now been fetched; the entries below record the limits of what they establish.

* VERIFIED (Rockbox source): `builtin_pcm_sink` registers `sink_dma_init` (calls `audiohw_preinit`), `sink_set_freq` (writes `CMU_AUDIOPLL` with APEN and the selected DAC PLL/clock divisors), `audiohw_postinit`, and `sink_dma_start`. `sink_dma_start` stops any previous transfer, prepares samples, records the DMA descriptor with `dma_setup`, then kicks the first chunk. `dma_continue` resets the channel, programs source/destination/mode/count, enables the per-channel clock for channels 4–7, unmasks completion and DMA interrupts, then writes the start command. The descriptor targets `DAC_DAT` and selects the DAC as the DMA request source.
* VERIFIED (scope of these four files): they do not write the DAC enable or DAC FIFO-control registers. DAC/FIFO setup is behind `audiohw_preinit`/`audiohw_postinit`; those hook implementations and the generic PCM-sink lifecycle dispatcher were not among the fetched files. Thus these sources establish PLL configuration and the exact DMA-program-before-start sequence, but not whether the PLL, DAC, or FIFO is enabled first at runtime.
* VERIFIED (Rockbox source): `audio_set_output_source` is a no-op. The input mux can enable FM monitoring through the analog mixer, while PCM playback itself configures one DMA path to `DAC_DAT`. No separate digital route-enable step appears in these files.
* VERIFIED (M30 corpus): aud_dev call `(2, x, 0, 4)` is shared by playback modules and `usound.ap`; M30 `usound.drv` separately buffers USB FIFO data and configures its ring/DMA path. M30 `mmm_pp` selects/loads a DSP. These are functional neighbors only: no one-to-one identity with Rockbox's PLL, DAC FIFO, DMA channel, or route controls has been established. In particular, M30 module IDs `0x0f`/`0x10` and their services do not identify a DAC route.
* INFERENCE (comparison): Rockbox's `DAC_DAT` destination plus DAC DMA-request selection is a useful checklist for M30: trace the first audio-buffer consumer, the peripheral destination/request selector, and any clock/route gate that must be written before the first transfer. It does not license transferring Rockbox addresses, field names, or enable order to M30.
* UNKNOWN (M30): whether the M30 op-4 writes enable the audible output route, whether another route selector must be enabled before samples reach the DAC, and the ordering among that step, DSP startup, and USB ring/DMA operation. The existing bank-2 selectors 19/24 and their enabling caller remain unresolved; no M30 register is renamed from the Rockbox source.

#### Rockbox generic PCM lifecycle order (verified from `firmware/pcm.c`)

* VERIFIED (Rockbox call order): `pcm_init()` invokes sink `.init` → `sink_dma_init()` → `audiohw_preinit()`. Later `pcm_postinit()` invokes sink `.postinit` → `audiohw_postinit()`. On first `pcm_play_data()`, `pcm_apply_settings()` runs before `pcm_play_dma_start_int()`; when the frequency is pending, this calls `.set_freq` → `sink_set_freq()` → writes `CMU_AUDIOPLL`. Only after that does `.play` start the DMA path described above. Therefore the observed software order is `preinit → postinit → audio PLL configuration → DMA setup/enable/start`.
* UNKNOWN (Rockbox hook effects): this establishes when the two audio-hardware hooks run, not what DAC/FIFO register writes they contain. The four requested ATJ213x source files do not define those hook bodies, so the exact DAC/FIFO enable point relative to the PLL is still unverified.
* UNKNOWN (M30 transfer): this Rockbox lifecycle reference does not establish that M30's op-4, `mmm_pp`, module `0x0f`/`0x10`, or `usound.drv` follow the same order. M30's audible-route gate and call ordering remain unresolved.

Source: [`firmware/pcm.c`](https://github.com/Rockbox/rockbox/blob/master/firmware/pcm.c), `pcm_init`, `pcm_postinit`, `pcm_play_data`, and `pcm_apply_settings`.

### Correction: USOUND route initialization calls selector 19 (M30 p-code, 2026-12-17)

* VERIFIED (real MIPS16 p-code): `usound.ap` `FUN_48714400`, with the conditional flag seeded to `0`, calls aud_dev module `0x0c` in this order: op `4` with `(a0=2, a1=state[1], a2=0, a3=4)`, op `0x0f` with `(a0=0x13, a1=2, a2=0, a3=0x0f)`, then op `0x11` with `(a0=state[2], a1=state[1], a2=5000, a3=0x11)`. The probe intercepted the real module stub and recorded arguments and return addresses.
* SYNTHETIC: the probe supplied `state[1]=0x5a`, `state[2]=0xa5`, flag `0`, and returned `0` from each aud_dev call. It did not execute aud_dev or model register/MMIO effects.
* Correction to the 2026-12-10 static inventory above: the claims that `usound.ap` has no op `0x0f` call and calls only op `0`, op `4`, and op `0x10` are incomplete. This function calls op `0x0f` with selector `19` and op `0x11`. VERIFIED (static decompile): the separate `FUN_487145c4` close path calls op `0x10` with selector `19`.
* UNKNOWN: how this function's caller relates it in time to the USB stream callbacks. Within the function itself, the op `0x0f` call carrying selector `19` is between op `4` and op `0x11`. This does not prove that selector 19 enables the audible DAC path or that samples reach the headphone output; op `0x0f` register effects and the hardware route remain unverified.

### Selector 19 register effect (M30 p-code, 2026-12-17)

* VERIFIED (real MIPS16 p-code): aud_dev op `0x0f` table target for selector `19` was executed from bank B4 with bank B6 and bank B0 call targets mapped at their far-pointer windows. The real code reached `0xbfc09f5c` twice, with arguments `(0,3,0,0x3a)` and `(0x32,3,0,0x3a)`, then completed with return value `0`.
* VERIFIED (emulated code writes): starting from zeroed MMIO, the route control word `0xc0160060` ended at `0x00011e02`; mask `0x1802` was set. The same execution wrote bank-2 words `+0x64=0x000fec78`, `+0x68=0x00101388`, `+0x78=0x00100000`, `+0x7c=0x00100000`, `+0x88=0x00000300`, and `+0x8c=0x00000100`.
* SYNTHETIC: RAM and MMIO were zero-initialized; each call to ROM helper `0xbfc09f5c` returned `0`. This is the real driver instruction path under those supplied boundary values, not a measurement of physical register behavior.
* VERIFIED (paired driver behavior): op `0x10` clears mask `0x1802` from bank-2 control word `0xc0160060` for selector `19` (the separate op-`0x10` p-code/decompile finding above). Together, op `0x0f` setting and op `0x10` clearing those bits establish the software enable/disable pair for this control word.
* UNKNOWN: whether this control word gates samples all the way to the DAC or headphone output, and whether the synthetic ROM return values match the device's runtime results.

### Selector 19 call order in the USOUND AP (M30 static decompile, 2026-12-17)

* VERIFIED (static decompile, `usound.ap`): `FUN_487145c4` acquires a kernel object with op `0x0d`; on success, it calls `FUN_48714400` (the aud_dev op-4 / op-0x0f / op-0x11 sequence above). Only after that call returns does it issue kernel ops `0x0f` and `0x11`, enter `FUN_48714538` in a loop, and later issue aud_dev op `0x10` for selector `19` while closing.
* VERIFIED (scope): this establishes that selector 19's op `0x0f` setup precedes the later read/loop work in this AP function and its matching op `0x10` teardown. The enclosing caller and the exact relationship to `usound.drv`'s registered USB callbacks were not executed or resolved here.
* UNKNOWN (hardware meaning): the call order and paired control-word writes do not establish that selector 19 is required for PCM to reach the DAC or headphone output. Rockbox's separate ATJ213x route setup is only a comparison hint; it does not identify M30 registers or prove equivalent hardware behavior.

### Rockbox FIFO feedback and second-route comparison (2026-12-17)

* VERIFIED (Rockbox playback code): `pcm-atj213x.c` does not poll DAC FIFO occupancy or trim a clock divider from FIFO fill. It prepares two converted chunks; its comment says this avoids the small DAC FIFO running dry at chunk boundaries. `playback_cb` advances on DMA completion. The only `FIFOCTL` polling in that file is in the separate ADC recording path.
* VERIFIED (Rockbox playback path): the PCM DMA descriptor targets `DAC_DAT` and selects `DTRG(DAC)`. `audio_set_output_source()` is a no-op. In these four files there is one direct PCM-to-DAC DMA path and no separate output-route enable step. DAC/FIFO initialization is outside the four requested files; their exact enable order is UNKNOWN.
* VERIFIED (M30 static call order + p-code register effect): `usound.ap` calls selector 19's aud_dev op `0x0f` in `FUN_48714400` before the subsequent kernel op `0x0f`/`0x11` calls and `FUN_48714538` loop in `FUN_487145c4`. The real aud_dev code sets mask `0x1802` in `0xc0160060`; its op `0x10` counterpart clears that mask. The ROM helper return and MMIO image in the p-code run were synthetic, as noted above.
* UNKNOWN (M30 route requirement): the ordering makes `0xc0160060` a concrete register to inspect before the stream loop, but neither the register's physical meaning nor whether those bits are necessary for audible DAC output is established. Rockbox cannot supply that missing M30 hardware interpretation.
