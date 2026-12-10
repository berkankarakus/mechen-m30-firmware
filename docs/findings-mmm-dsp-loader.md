# `mmm_mp.al` DSP filename loader boundary

This is a static Ghidra finding. It does not execute an audio decoder and it
does not propose a firmware patch.

## Reproducible check

```sh
bash tools/ghidra/run_mmm_dsp_loader_probe.sh \
  analysis/community/fw/mmm_mp.al
```

The `.al` member is a normal offset-4 YQHX image for the resident/overlay
loader (`mmm_mp.al` resident segment: file `0x400`, size `0x454`, destination
`0xbfc13500`; BSS `0x9fc13b04`, size `0x1e0`; entry `0xbfc13865`). Ghidra's
`LoadAP.java` maps 14 blocks and recovers the selection function at
`0x68312d00`.

## Proven selector and table

`FUN_6815327c` calls the stream parser `FUN_68152d70` with its sub-structure
at `param_1 + 0x80`. The parser writes the format code into the first word of
that sub-structure; the recovered raw/PCM branch explicitly writes `6` to the
same field. Later, `FUN_68312d00` reads the field at `param_1 + 0x80`,
multiplies the value by `0x10`, and uses that stride against a literal table at
`0x68312f60`. The table contains fixed-width 16-byte names. The first entries
are:

```text
adMP3.dsp
adWMA.dsp
adWAVH.dsp
adFLAC.dsp
adAPE.dsp
adSBC.dsp
adAAC.dsp
adDSD.dsp
adAAX.dsp
adOGG.dsp
adALAC.dsp
adWMAL.dsp
adTTA.dsp
audiopp.dsp
adppext.dsp
adppdrc.dsp
```

The names are stored with the mixed-case spelling above; the extracted FAT
members in this repository are lower-case, which is compatible with the
device's case-insensitive FAT lookup but is not silently treated as proven
for every filesystem path.

The same function also selects one of three format-dependent addresses based
on a byte in the loaded state and performs the open/close-style calls through
resident pointers. Those calls establish a loader boundary, not the exact
decoder ABI; the probe therefore checks the table and selector shape without
assigning meanings to the indirect calls.

## Emulator consequence

The emulator now models a safe format-selection step in
`tools/sim/dsp_model.py`: map a verified format index to one of these names,
normalize the extracted lower-case member name, and check the offset-zero
`yqhx` descriptor plus a SHA-256 fingerprint. If the selected member is not in
the local corpus (the table includes entries such as `adSBC.dsp` that are not
among the extracted members), the model returns an unavailable selection. It
never substitutes another codec and never executes an opaque DSP payload.

This closes the immediate “where does the index come from?” gap: it is a
parser-produced format code, not a UI filename index. The remaining high-value
trace is the message/parameter path that supplies the DSP EQ/playback block
after this codec selection.

## Executed format-code cases

`run_mmm_mp_dsp_start_probe.sh` now runs the real MIPS16 selector with decoder
format codes 3 and 4 at both 48 kHz and 96 kHz. The observed open requests are
`adWAVH.dsp` for code 3 and `adFLAC.dsp` for code 4 at both rates. The probe
also retains the processing-DSP selection cases: with processing flag 1, the
second open request is `adppdrc.dsp` at 48 kHz and `audiopp.dsp` at 96 kHz.

This establishes that the M30 selector reaches the `adFLAC.dsp` open request
for the 96 kHz context; it does not establish that the DSP loads successfully,
accepts a 96 kHz stream, or decodes it. The open/fill services and runtime
context are synthetic. The probe does not parse an actual FLAC header or run
the DSP payload.

## `kernel.drv` DSP request handshake `FUN_800010b4` (static, 2026-12-08)

Source: Ghidra decompile of `analysis/community/fw/kernel.drv` (resident part at
`0x80000000`), pool words read directly from the file. Nothing was executed.
Labels: VERIFIED / INFERENCE / UNKNOWN.

* **VERIFIED:** `FUN_800010b4(param)` stores `param` to the register word at
  `0xc00b0028`, stores `1` to `0xc00b001c`, then polls a halfword at
  `*(0x9fc1aa1c) + 0x1e`. Pool values: timeout counter `0x30000`, the
  pointer variable at `0x9fc1aa1c`, registers `0xc00b0028` and `0xc00b001c`.
  The loop ends successfully when that halfword equals `0xfffe` (stores `0`
  to `0xc00b001c` and returns `0`). When the counter runs out it stores `0`
  to `0xc00b001c`, calls the resident printer `0xbfc08771` with the string
  `<S_ERR> req_dsp fail!!!` (file `0x111c`) and returns `-1`.
* **INFERENCE:** This is the MIPS side of a request/acknowledge exchange with
  the DSP: `0xc00b0028` carries a request value, `0xc00b001c` is the request
  flag, and the DSP (or code on its behalf) answers by writing `0xfffe` into a
  shared record. It matches the shape of the sibling-chip host interface in
  [`findings-dsp-members.md`](findings-dsp-members.md) (data bytes plus a
  request/status pair), but the ATJ2127 register layout is not documented, so
  the register roles are not proven.
* **VERIFIED (literal scan, all non-resource members):** `0xc00b0028` appears
  only in `ker_init.bin` (`0x1090`, a register table with `0xc00b0008`,
  `0xc00b000c`, `0xc00b0010`, `0xc00b0004`, `0xc00b0024`) and `kernel.drv`
  (`0x113c`). `0xc00b001c` appears only in `kernel.drv` (`0x1140`). `0xc00b0004`
  is the interrupt mask used by the kernel IRQ registry, so this register block
  also holds interrupt-controller registers; it is not DSP-only.
* **UNKNOWN:** Who calls `FUN_800010b4`, what values `param` takes, what the
  DSP-side responder is, and where the `.dsp` image is copied into DSP memory.
  The string `invalid dsp epc:` in `ker_xsys.bin` (file `0x278`) is in the
  kernel exception handler; its meaning (DSP exception program counter or a
  different use of the word) is not established.
* **VERIFIED (negative, static scan):** No caller of `FUN_800010b4` was found in
  the community members. Checked: 32-bit pool words equal to `0x800010b4` or
  `0x800010b5` in every non-resource member (none); MIPS16 `jal` targets in
  `kernel.drv` decoded by hand (none reach `0x800010b4`); the disassembly
  listing shows only its own definition at that address. It is not an entry of
  the kernel op table either (`kernel-op-table.txt` has no `0x800010b4`).
  Possible callers are therefore outside the scanned forms: ROM code, a call
  through a computed address, or a `jalx` form that was not decoded. UNKNOWN.

## DSP start sequence in `mmm_mp.al` `FUN_68312d00` (static, 2026-12-08)

Source: Ghidra decompile of `analysis/community/fw/mmm_mp.al` (loaded with
`LoadAP.java`, `DumpC.java`) and the literal pool at `0x68312e00..0x68312e4c`
read with `DumpWords.java`. Labels as above. This corrects the earlier summary
that the MIPS-side DSP start path was not in the corpus: the register writes are
in this function. Nothing was executed.

* **VERIFIED (order of operations):**
  1. Two resident calls, then a call with selector `0x14` and argument `0x1d`.
  2. Open the first `.dsp` file by name from the 16-byte table
     (`format code * 0x10 + 0x68312f60 - 0x10`), through the stub at
     `0xbfc1394c` (`li v1,15; break`, file `0x84c`), selector `3`. `-1` means
     failure.
  3. Choose the second file by flag and rate: flag byte `+2` of the state at
     `0x9fc13b04` equal to `0` gives `adppext.dsp` (`0x68313040`); otherwise
     rate above `0xbb80` gives `audiopp.dsp` (`0x68313030`) and a rate of
     `0xbb80` or lower gives `adppdrc.dsp` (`0x68313050`). Open it the same way
     with the second argument `1`.
  4. On success write these registers: `*0xc0000008 = 0x4800`;
     `*0xc0001004 |= 0x80000000`; `*0xc0000000 &= ~2`; `*0x9fc13b10 = 0`;
     `*0xc00b0004 |= 0x20000000`; `*0xc0000000 |= 2`.
  5. On failure of either open, call selector `0x15` with argument `0x1d`.
* **VERIFIED (value link):** `0x4800` equals the unit address of the decoder
  code segment `0x29000` relative to `0x20000` in 2-byte units
  ([`findings-dsp-members.md`](findings-dsp-members.md)). So the value written to
  `0xc0000008` has the same form as the address operands measured in the DSP
  images.
* **INFERENCE:** `0xc0000008` is the DSP start/entry address register,
  `0xc0000000` bit 1 is a reset/run control that is cleared and then set (the
  clear-then-set order suggests reset release), `0xc0001004` bit 31 is a clock or
  enable bit, and `0xc00b0004` bit 29 enables the DSP interrupt in the kernel's
  interrupt mask. The sibling-chip documents show the same kinds of controls
  (reset, boot start at an internal address, IRQ), but the ATJ2127 registers are
  not documented, so their roles are not proven.
* **VERIFIED (negative):** The image copy into DSP memory is not in this
  function. It happens inside the open call (stub `li v1,15`, selector `3`),
  whose body is in the kernel or ROM, not in `mmm_mp.al`. UNKNOWN.
* **Not examined:** The second `.dsp` file is opened but only one start address
  (`0x4800`) is written, so how the second image (code segment `0x34200`) is
  entered is UNKNOWN.
* **VERIFIED (all five modules):** `mmm_mp.al`, `mmm_bp.al`, `mmm_id.al`,
  `mmm_mr.al` and `mmm_pp.al` each contain a literal `li ...,18432` (`0x4800`)
  stored through a pool pointer whose value is `0xc0000008`. The `0xc0000008`
  literal appears in no other member of the community firmware. So every module
  that starts the DSP (playback, Bluetooth playback, JPEG, recording,
  post-processing) uses the same start value `0x4800`.
* **VERIFIED (image segments):** All 14 decoder/JPEG/record images
  (`adaac`, `adaax`, `adalac`, `adape`, `addsd`, `adflac`, `admp3`, `adogg`,
  `adtta`, `adwavh`, `adwma`, `adwmal`, `aemp3`, `aewav`, `jpeg`) carry a code
  segment at DSP address `0x29000` (unit address `0x4800`) and a `0x120`-byte
  segment at `0x20000` (unit address `0`, `0x90` halfwords). The three
  post-processing images (`adppdrc`, `adppext`, `audiopp`) have **no** segment
  at `0x29000`; their code is at `0x34200` (unit address `0xd100`). So the
  start value `0x4800` always enters a decoder-type image, and the
  post-processing images are entered some other way (UNKNOWN: from DSP code,
  or by the mailbox of `FUN_800010b4`).
* **INFERENCE:** The `0x120`-byte segment at unit address `0` is a vector or
  entry table (the measured `XXXX 0e00` words, see `findings-dsp-members.md`),
  placed where a DSP would fetch its reset and interrupt entries, while the
  host start register selects `0x4800` instead of that table, so the table is
  not the entry for a host-started run. Not proven.


## DSP-to-MIPS event handler `FUN_68112ebc` in `mmm_mp.al` (2026-12-08)

Source: bank at file `0x1800` (window `0x68112d00`, size `0x610`); `FUN_68112ebc` is decompile-only (jump table not recovered by Ghidra); case bodies were decompiled with `FlatLoad.java` (base `0x68111500`, offset `0x1800`, size `0x610`) and `DumpAt.java`. No hardware or p-code run.

VERIFIED from decompile and pool words:

- Entry: if `*0x9fc13b10 == 0`, set bit `0x20000000` in `0xc00b0004` (the same bit the DSP start sequence sets). If `*0x9fc13b0c == 0`, make service call selector `0x14` with `(handle+0x17c, 500)`; return `-1` when it fails. Otherwise, if `*0x9fc13b10 == 0`, return 0.
- It then reads the event code `FUN_68112dc4()` = signed halfword at `0x9fc09fa4` (DSP unit `0x4fd2`), stores its low byte at `0x9fc13b18 + 0x10`, and dispatches through a 32-entry halfword jump table at `0x68112f48` (base `0x68112f48`). Codes 1, 8, 9, 16 (`0x10`), 17 (`0x11`) and 31 (`0x1f`) have their own targets; all other codes go to the common return at `0x68113288`.
- Event 1 (`0x68112f88`): copies stream parameters from the handle structure (`+0x90` sample rate, `+0x94`, `+0x9c`, `+0x18`, `+0x1c`, `+0x80` format index, `+0x1b4`) into the shared block at `0x9fc09fa0` and into three service calls (selectors `0x12`, `0x12`, `0x13`), then calls a format-dependent setup (`+0x194` object, command `0xb`) with halfword `0x9fc09fb8` set to `0x20` (format index 5), `0x13` (other formats with rate below `0xbb81`) or `0x70` (format index 8). For format index 8 and a rate above `0x582` (1410) with low byte of `*handle != 2`, halfword `0x9fc09fbc` is set to `0x583`, else 0.
- Event 8 (`0x681130e8`): command 4 with parameters at `handle+0x100`; copies three fields between `handle+0x110` and the block (`+8`, `+0xc`, `+0x10`).
- Event 9 (`0x68113270`): command 9 with `handle+0x100`.
- Event 16 (`0x6811314e`): sets up a small state at `0x9fc13b18` for format index 5 or 3 (value pairs `0x10`, `0x04`), copies the block fields `+0xc`, `+8`, `+0x10`, and adds half of a length to the handle (`+0x164`).
- Event 17 (`0x68113220`): copies `handle+0x120` to the local state. Event 31 (`0x6811322a`): sets result 1, or `-1` for format index 9 or 10 when the halfword at `0x9fc09fbc` is negative.

INFERENCE:

- Event codes are DSP-to-MIPS requests (the DSP writes the halfword at `0x9fc09fa4`, which fits cell `4fd2` being used only with the `05` family in the DSP code, i.e. written). The MIPS side answers by filling parameter fields and returning a result.
- `0x9fc09fb8` / `0x9fc09fbc` carry a format code and a DSD-rate flag (format index 8 matches the `adDSD` index; rate threshold `0x582` is just below 1411, the earlier DSD tier values 705/1411). Not verified with a device.
- This supports the reading that the high byte `05` of the access word marks a DSP write to the cell and `01` a read: `4fd2` (MIPS reads it) is `05` in 13 of 13 uses, while `4fc6`, `4fdf` (MIPS-written) are `01` in 28 of 28 and 38 of 38 uses. Other cells (`4fd6`, `4fd8`, `4fd4`) mix both, as expected for read-modify-write counters.

### DSP-side writes of the event cell `4fd2` (2026-12-09, negative)

Windows around `[4fd2][0003]` in `addsd.dsp`, `admp3.dsp` and `adwavh.dsp` show runs of neighbouring cells accessed in sequence, for example `4fd0 fc50 6760 4fd1 0003 ff40 4fd2 0003 058c 03c1 fa40`. The value stored into the cell is not an immediate word next to the address in these windows, so the event codes (1, 8, 9, 0x10, 0x11, 0x1f) cannot be matched to DSP constants without the instruction set. The most common three-halfword left context of `4fd2 0003` is `4fd1 0003 058c` (6 windows), then `fb7f 2186 ff40` and `4fd1 1186 ff40` (4 each). UNKNOWN: which value the DSP writes for each event.

### Per-frame step order in `mmm_mp.al` (2026-12-09)

Scratch decompiles were regenerated (`LoadAP.java` + `DumpC.java` for the resident segment). VERIFIED from decompile and pool words:

- `FUN_bfc13694(handle, out)` is the per-step routine of the decode loop (called from the task loop `FUN_bfc137d4`, which polls the stop flag `handle+0x198` with service `0x19`/`0x1a` between steps). It calls three function pointers from a table at file `0x6bc` (resident addresses `0xbfc137bc..0xbfc137c4`): `0x68112d01`, `0x68112ebd`, `0x68112e01`.
- Order inside each iteration: (1) `FUN_68112d00(handle)`: bumps a counter at `0x9fc13b08` (zeroed when `handle+0x160` is 0) and, when a service query (`0x13`) says the state is 1-3 and the counter exceeds `0x37` (or exceeds `0x32` when the state is 0), polls bit 3 (`0x8`) of the hardware register `0xc0160050` up to ten times with a sleep service call (`0x31`, argument 1) between reads; (2) `FUN_68112ebc(handle)`: the DSP event handler described above, nonzero return ends the step (a `-1` return is an error); (3) `FUN_68112e00()`: marks the block (`0x55aa` into `0x9fc09f80`), calls the stub `FUN_68112db4(0xffffeeee)` and a service call with selector `0x3b`, and, only when a record at `0x9fc13b18` has type 8 with state 1, performs one read through `0xbfc13531` into the record's buffer.
- After the three calls: when `0x9fc13b0c` is non-zero a final service call (`+0x194` object, command 10) ends the step; otherwise the loop repeats until `handle+0x164` reaches `handle+0x168 * handle+0x180`.

INFERENCE: one iteration = wait for the hardware status bit, take one DSP event and answer it, then re-arm the block for the next DSP request. `0xc0160050` is outside every register range documented so far; its meaning is UNKNOWN (an audio output or DSP status register is plausible, not verified).

### `0xc0160050` bit 3 across modules (2026-12-09)

VERIFIED counts: the word `0xc0160050` appears as a literal in `mmm_mp.al` (1), `mmm_bp.al` (2), `mmm_pp.al` (3), `mengine.ap` (1), `aud_dev.drv` (2) and in all applets with the shared six-register pool (`0xc016003c/44/50/6c/74/80`: browser, config, mainmenu, music, playlist, setting, udisk, upgrade, usound). `aud_dev.drv` contains the largest register set in this block (`0xc0160000..0xc0160088`), so the block belongs to the audio device.

Already documented elsewhere: [`mmm_bp.al` writes `8` to it when a status of 3 arrives](findings-mmm-bp-fade.md), and `mengine.ap` tests bit `0x8` near the end of a track ([bp music bridge](findings-mmm-bp-music-bridge.md)). New here: `mmm_mp.al` `FUN_68112d00` also waits on bit `0x8` of the same register (up to ten polls) once a counter says the stream is near its end.

INFERENCE: bit 3 of `0xc0160050` is a hardware "output/stream finished" flag that is read by the decoder step, by `mmm_bp` and by MEngine, and cleared by writing `8` (write-one-to-clear is an inference from the `mmm_bp` write of `8`). The DSP is a plausible producer but there is no direct evidence. Not verified by a device.

## Interrupt controller registers around `0xc00b0004` (static, 2026-12-09)

VERIFIED from decompile and pool words:

- `ker_init.bin` (segment at `0xbfc32000`), `FUN_bfc3302e`: writes `0x00fc0408` to `0xc00b0008`, `0x00fc0003` to `0xc00b000c`, `0x10` to `0xc00b0010`, **`0` to `0xc00b0004` (interrupt mask cleared)**, reads and rewrites `0xc00b0024`, writes `0` to `0xc00b0028`, writes `0` to `0xc00a00d0`, then calls the clear routine `0xbfc045f5` on `0x9fc1a7a0` with length `0x80`. `FUN_bfc330dc` clears four words in a table. Together with `FUN_bfc32224` (22 + 4 controller slots at `0xc00a004c`/`0xc00a00c0`, see [kernel loader findings](findings-kernel-loader.md)) this is the boot-time interrupt setup: all sources are masked first.
- `kernel.drv` resident segment (file `0x200`, size `0xb00`, address `0xbfc08000`, the same page as the exception vector at `0xbfc08180`), `FUN_bfc08270(op, bits)`: saves interrupt state through the ROM stub `0xbfc064b0`, reads the old mask `*0xc00b0004`, and then writes `old | bits` (for `op != 0`) or `old & 0xefffffff` (for `op == 0`, i.e. it clears **bit 28** only). Afterwards it calls a ROM helper (`0xbfc05368` for `op != 0`, `0xbfc05124` for `op == 0`), restores state through `0xbfc064bc`, and returns `old & 0x10000000` (the previous state of bit 28). So this function is a generic enable (any bits) and a disable of one fixed source (bit 28); the ROM helpers' effects are UNKNOWN.
- `FUN_bfc082d4` clears bit 0 and then sets bit 0 of one register, then clears bit 3 of a second register, each followed by the ROM call `0xbfc07a50`, and finally calls a clear routine (`0xbfc045f5`-style) on a 8-byte area; the registers are the literals at `0xbfc08318` / `0xbfc0831c` (not resolved here).

INFERENCE: the DSP interrupt is enabled by `*0xc00b0004 |= 0x20000000` (bit 29) in `mmm_*` code, not through `FUN_bfc08270`, which handles bit 28. The path from the interrupt vector to a handler for the DSP source runs through the fixed ROM (`0xbfc08180` indexes a table with `Cause & 0x7c`, then ROM helpers), so the handler body is UNKNOWN. In the MIPS-side decode loop the DSP event is read by polling (`FUN_68112ebc` reads the event cell `0x9fc09fa4` each step and the `0xc0160050` bit 3 is polled), so a MIPS interrupt handler may only wake the task and not carry the event code (INFERENCE, not shown).

## `mmm_mr.al`: WAV writer and the DSP stop handshake (static, 2026-12-09)

Source: `LoadAP.java` + `DumpC.java` on `mmm_mr.al` (resident segment `0xbfc10c00`, three banks at `0x50012500`, `0x50052500`, `0x50092500`; 23 functions). VERIFIED from decompile and pool words unless marked.

- **Role:** a module that writes WAV files. `FUN_50052500(handle, buffer)` builds a 0x2c- or 0x30-byte header in memory with the ASCII tags `RIFF`, `WAVE`, `fmt ` and `data`: format code in the handle (`+0x24`) 0 gives wave format tag 1 (PCM, 16 bits, header 0x2c, data position `0x210`), 1 gives tag `0x11` (IMA ADPCM, 4 bits per sample, 0x30-byte header, block size `0x800`, `0x7f9` = 2041 samples per block), 2 gives tag 2 (MS ADPCM). Any other code returns `-1`. The byte rate is computed as `rate * bits * channels / 8`. `FUN_50052644` selects the format and sample parameters and calls the writer; `FUN_5005281c` copies and scales a 0x24-byte parameter block (time units divided by 1000 with a shifting loop).
- **Same DSP start as the player:** `FUN_500528a8` is the same sequence as `mmm_mp.al` `FUN_68312d00` (two 0x20-byte block clears at `0x9fc09f80`/`0x9fc09fa0`, service `0x14`, open of the DSP image through `selector 3`, then `*0xc0000008 = 0x4800`, interrupt-mask bit set, `0xc0000000` bit 1 toggled). So the encoder side uses the DSP, which agrees with the presence of `aewav.dsp` and `aemp3.dsp`.
- **Event/command primitives:** `FUN_50092534` writes `0x55aa` to a cell, `FUN_5009251c` returns a halfword at `+4` of a block, `FUN_50092558` combines them with the empty stubs and a service call (`0x3b`): the same set as in `mmm_mp.al`.
- **Stop handshake (`FUN_500529d8`):** loop: when a flag is set, run `FUN_50092558` once; if the halfword at `0x9fc09fa0 + 0x1e` (`0x9fc09fbe`, DSP unit `0x4fdf`) is not `0xeeff`, write `0xeeff` to it; if the halfword at `0x9fc09f80 + 0x1e` (`0x9fc09f9e`, unit `0x4fcf`) equals `0xffff`, stop waiting; otherwise sleep one tick (service `0x31`) and retry, up to 0x32 times. After a timeout it prints an error through service `0x4b` with that halfword (and calls service `0x3c`). In both exits it calls service `0x15` with argument `0x1d`, clears bit 1 of `0xc0000000` (the same bit the start sequence sets), clears a bit of the interrupt mask and calls service 7.

The pool words behind the two cells are `0x9fc09fa0` (file `0x10b4`) and `0x9fc09f80` (file `0x10b8`), as listed above.

Cross-check with the DSP code: `eeff` occurs directly before the cell word `4fcf` (7 times; `b7f3` precedes it 15 times) and cell `4fdf` occurs in 55 `[addr][0003]` pairs, always with the `01` family; cell `4fcf` is always followed by `058c`. INFERENCE (stronger than before): the stop protocol is "MIPS writes `0xeeff` to cell `4fdf`, the DSP reads it, finishes and writes `0xffff` to cell `4fcf`"; the DSP side shows the matching access shapes (`4fdf` read, `4fcf` written, both 16-bit). With this pair the `05` high byte of the access word is consistent with "write" for `4fcf` and the `01` byte with "read" for `4fdf`, so the earlier doubt about the direction rule is reduced for these two cells; the other cells are not resolved. The values the DSP writes are still UNKNOWN beyond `0xffff` at `4fcf`.
