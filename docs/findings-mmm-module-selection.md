# `mmm_mp.al` versus `mmm_pp.al`: module-selection evidence

Static, read-only examination of the extracted stock and community `fw/` trees (99 regular-file members each), the MEngine callsite, the existing kernel-loader decompile, and a hash-pinned MIPS16 p-code probe of `mmm_pp.al`. `VERIFIED` describes observed bytes or a cited decompile; `INFERENCE` describes the likely runtime interpretation; `UNKNOWN` marks a missing link. No firmware was executed or changed.

## Result

- **VERIFIED:** Both trees contain **both** `mmm_mp.al` and `mmm_pp.al`. The statement in [findings-kernel-op-table.md](findings-kernel-op-table.md) that “no corpus member names `mmm_pp`” is false for these extracted `fw/` trees. The two modules are byte-identical across stock and community, respectively.
- **VERIFIED (decompile, stub bytes, and MIPS16 p-code):** The MEngine path `FUN_60051278` → `FUN_60051034` passes `(&"mmm_mp.al", 1, 0, 2)` to the tagged resident entry `0xbfc11cc9` (code address `0xbfc11cc8`). `bash tools/ghidra/run_mengine_module_load_probe.sh` executes the caller to that stub address and observes `(a0=0x6005114c, a1=1, a2=0, a3=2)`. The probe now verifies the stub word `0xe8056b0f`, encoding `li v1,0x0f; break 0`; together, the callsite arguments and stub bytes establish a syscall to slot `0x0f` with `a3=2`. The filename is at `mengine.ap` file offset `0x144c`, mapped to `0x6005114c`; the service pointer is at file offset `0x146c`, mapped to `0x6005116c`. This holds for the hash-pinned community image. The probe intercepts at the stub and does not execute `break 0` or the ROM dispatcher. Synthetic returns at other ROM/service boundaries do not establish successful open/load/initialization or the meanings of `(1, 0, 2)`; see [the named-module-request evidence](findings-mmm-bp-context-init-boundary.md#named-module-request-in-mengineap).
- **INFERENCE:** If the ROM dispatcher uses `a3` to index the kernel operation table, this request selects entry 2, whose kernel.drv body accepts the `.al` header layout and has the `stub.al` special case. This makes op 2 the strongest candidate, not a proven dispatch edge. Successful open/load/initialization and the meanings of `(1, 0, 2)` remain **UNKNOWN**.
- **VERIFIED within the bounded scan:** No bytes spelling `mmm_pp.al` or `MMM_PP  AL` occur in any of the 99 regular-file `fw/` members of either tree. The only exact lowercase `mmm_mp.al` occurrence in each tree is `mengine.ap+0x144c`; neither uppercase DOS spelling occurs. Thus this scan finds no direct named caller for `mmm_pp.al`.
- **VERIFIED (MIPS16 p-code with synthetic services):** Direct entry into `mmm_pp.al` reaches its id-3 attach path. The probe registers the synthetic SHM pointer, executes kernel op `0x49`, stores the returned pointer at `ctx+0x9c`, registers the callback through op `0x4a`, and reaches module `0x0c`, op `0x12` with `(a0=1, a1=0x9fc18000)`. This proves the extracted module's attach/callback handoff is executable; it does not prove that the device loader selects this module.
- **VERIFIED (kernel op-1 MIPS16 p-code, external effects synthetic):** `bash tools/ghidra/run_kernel_op1_loader_probe.sh analysis/community/fw/kernel.drv analysis/community/fw/mmm_pp.al` accepted the hash-pinned image, read its `0x44`-byte header and single segment, copied that segment to `0xbfc13500`, and cleared BSS at `0x9fc13c00` for `0xd0` bytes. The synthetic file service supplied bytes; header validation and BSS fill were also intercepted. The probe stopped before calling the module entry. MEngine's observed request uses `a3=2`, while this probe enters kernel op 1; no edge between those paths is established. This proves only that the op-1 image loader accepts this `mmm_pp.al` layout.
- **VERIFIED (MIPS16 p-code with synthetic services):** `mmm_mp.al` initializer `FUN_68052d00` attaches id 3, stores the synthetic returned pointer at `0x9fc13b04`, and registers task entry `0xbfc137d5` with context `0x9fc13b2c`, stack `0x9fc1c480`, size `0x500`, id 3 and flags `0xff`. Reproduce with `tools/ghidra/run_mmm_mp_init_registration_probe.sh`; its SHM, libc, scheduler and task-create boundaries are synthetic. This confirms the MEngine image has a runnable initializer, but does not establish loader choice or task execution.
- **UNKNOWN:** Which loader or feature selects `mmm_pp.al` at runtime. Its direct entry and compatibility with kernel op 1 are exercised, but no caller that chooses its overlapping resident image was established. The MEngine stub establishes slot `0x0f` and the caller supplies `a3=2`; whether the ROM dispatcher maps that value to kernel table entry 2 is unverified. Actual file loading, resident dispatch, SHM lifetime and module `0x0c` behavior remain unresolved or synthetic.

## Input identity and layout

All hashes are SHA-256 of the named files, checked with `shasum -a 256` in this run.

| Member | Stock | Community |
| --- | --- | --- |
| `mmm_mp.al` | `57b541ad791637e30135db6c114da98d5680b5f0907ffabf74bf57fa4977a199` | `57b541ad791637e30135db6c114da98d5680b5f0907ffabf74bf57fa4977a199` |
| `mmm_pp.al` | `9a7a6c2215b2594e2ef816b8a3e592968921afff7747f3cadbd6e71bf74047d6` | `9a7a6c2215b2594e2ef816b8a3e592968921afff7747f3cadbd6e71bf74047d6` |
| `mengine.ap` | `1340bac3cb68043f7a9651ee7959c2f502e6759c7debe0626f07ef9231896d4d` | `b569605e9f66ef94023cf82d665ae119f6bbb7ed0c9d8f5e6c5be867ce91be49` |
| `kernel.drv` | `58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6` | `58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6` |

**VERIFIED bytes:** Both `.al` files have `yqhx` at header offset `+4`. `mmm_mp.al` declares a first segment `(file offset 0x400, length 0x454, destination 0xbfc13500)`, BSS `(length 0x1e0, address 0x9fc13b04)`, and tagged entry `0xbfc13865`. `mmm_pp.al` declares `(0x400, 0x56c, 0xbfc13500)`, BSS `(0xd0, 0x9fc13c00)`, and tagged entry `0xbfc138c1`. The first segment destinations overlap; **INFERENCE:** the modules are alternative residents at that address, not two simultaneously intact images. These header fields alone do not show which path chooses either one.

## Loader boundary

**VERIFIED decompile:** [Kernel bank B0 loader evidence](evidence/kernel-op-table-2026-11-27/kernel-bank-b0-a2-loaders.c) (SHA-256 `dc21dcce8f179ce53f8ec12a2b8e6eed8313d6ecb559729c3779d86215286317`) shows `FUN_00009578` and `FUN_000096a0` accepting a filename parameter, opening it through an indirect service, checking a `0x44`-byte image header, copying declared segments, and recording slot data. The second also compares against `stub.al`. [The kernel finding](findings-kernel-op-table.md#operations-03-the-apcodecimage-loaders-verified-decompile-rom-helpers-inference) treats these as plausible codec/mmm-library operations. **UNKNOWN:** The resident `0xbfc11cc8` body and its exact link to either bank B0 operation are absent, so the MEngine call cannot be assigned a particular kernel operation from this evidence. The host `ResidentDriverLoader` in `tools/emu/driver_loader.py` is explicitly a synthetic materializer and does not resolve firmware path selection.

## P-code probes and dispatch hypothesis

The extracted operation-1 loader at `kernel.drv:0x9578` was executed in Ghidra MIPS16 p-code against hash-pinned `adhifi.al` and `mmm_mp.al`. Both reached the real section-read and BSS-clear call sites. With a synthetic nonzero header-validator return, op1 returned `-1` before section reads, BSS fill, or slot/secondary-table updates. Operation 2 at `0x96a0` was then executed against `mmm_mp.al`; it copied its declared sections and reached BSS clear. A second run supplied the same `mmm_mp.al` bytes under a temporary `stub.al` filename to exercise the equality branch; the compare result was synthetic, while the real instructions wrote the special flag byte. Reproduce with `tools/ghidra/run_kernel_op1_loader_probe.sh` and `tools/ghidra/run_kernel_op2_loader_probe.sh`.

**Tested inference, not dispatch proof:** The hash-pinned MEngine call passes `("mmm_mp.al", 1, 0, 2)` to an import stub whose verified instruction word is `li v1,0x0f; break 0`. The operation table labels entry 2 `LOAD_MMM`, and op2 accepts this `.al` header layout and contains the `stub.al` special case. If the ROM service uses `a3` as the operation-table index, op2 is the strongest candidate. The available M30 code does not expose the ROM dispatcher or establish the four arguments' meanings, so no direct MEngine-to-op2 edge is proven. The filesystem, validator, compare, fill, and other ROM-helper effects in the p-code probes are synthetic; module entry code and natural device startup were not executed.

The tracked stock, v1.101.11, v1.101.12, v5, and community kernel.drv files have the same SHA-256, so these loader instructions are byte-identical across those inputs. The MEngine caller still needs a ROM body or device-side trace to resolve the dispatch.

## Commands and bounds

The first code lookup was CodeGraph `codegraph_explore` with query `mmm_mp.al mmm_pp.al module loader callsites which path selects loads these AL modules`, followed by `mmm_mp mmm_pp load filename loader mode firmware kernel decompile`; neither returned a firmware name selector. The named MEngine callsite above comes from the existing Ghidra decompile. The direct `mmm_pp.al` entry probe was run with `tools/ghidra/run_mmm_pp_attach_probe.sh` against the hash-matching community member. Its ROM/kernel open, copy, IRQ, scheduler and module `0x0c` services are synthetic; the probe is not a loader or device boot trace.

Commands run for the current byte checks, from the repository root:

```sh
shasum -a 256 analysis/stock/fw/mmm_mp.al analysis/stock/fw/mmm_pp.al analysis/stock/fw/mengine.ap analysis/stock/fw/kernel.drv analysis/community/fw/mmm_mp.al analysis/community/fw/mmm_pp.al analysis/community/fw/mengine.ap analysis/community/fw/kernel.drv docs/evidence/kernel-op-table-2026-11-27/kernel-bank-b0-a2-loaders.c
python3 - <<'PY'
from pathlib import Path
for corpus in ('stock', 'community'):
    root = Path('analysis') / corpus / 'fw'
    files = sorted(p for p in root.iterdir() if p.is_file())
    print(corpus, len(files))
    for p in files:
        data = p.read_bytes()
        for name in (b'mmm_mp.al', b'mmm_pp.al', b'MMM_MP  AL', b'MMM_PP  AL'):
            start = 0
            while (at := data.find(name, start)) >= 0:
                print(corpus, p.name, name.decode('ascii'), hex(at))
                start = at + 1
PY
```

The scan covers exact, case-sensitive ASCII lowercase names and uppercase space-padded DOS names in regular files directly under each extracted `fw/` tree. It does not cover other case patterns, encoded/computed strings, package records outside `fw/`, ROM, dynamic dispatch, or live execution. The file contents were read through `analysis/{stock,community}/fw` symlinks; neither tree was modified.

## `adhifi.al` is native MIPS32 code (2026-12-08)

VERIFIED bytes: `adhifi.al` (7,680 bytes) has the same 0x44-byte header layout as the other `.al` modules. Its first segment (file 0x400, size 0xd44, address `0xbfc27000`) holds ordinary little-endian MIPS32 instructions (`jr ra; clear v0` at the first word, then `addiu sp,sp,-0x40`, register saves). It is not MIPS16, which is why the standard `LoadAP.java` run reports one function and bad instruction data. The second segment (file 0x1144, size 0x330, address `0x9fc28c00`) is a table of pointers into the first segment plus data; the entry field is `0xbfc27bdc`.

Decompile of the first real function, `FUN_bfc27008(handle, out)` (MIPS32 mapping with `FlatLoad32.java`, then `DumpAt.java`): a file-feeding step for a decoder.

- It reads the source in 0x200-byte sectors (one or four per call) through a function pointer stored at the start of the handle structure, into a ring buffer (`0x9fc09f88` base, `0x9fc09f90` index, size at `0xbfc27d44`).
- After each successful read it calls a fixed routine at `0x700281a0` with the handle (outside this module; not resolved).
- It updates a position counter in the handle (`+0x34`, compared with `+0x0`) and fills an output record (`out[0..0xd]`) with position, time and two 32-bit status words.
- It clears bit 5 of `0xc005001c` when a seek is pending (and arms a target at position + 1000), and when the playing state is 3 and the position is within 1000 of the end (`handle+0x64`). It sets bit 5 again when the position passes the target. The same register is written by `aud_dev.drv` operation 4 (see [aud_dev findings](findings-auddev-driver.md)).

INFERENCE: bit 5 of `0xc005001c` is an output gate (mute) around seeks and the end of a track; 1000 is probably milliseconds. Not verified; no ROM or device trace.

Consequence for the rest of the corpus: native MIPS32 segments exist in `.al` modules, so earlier "bad instruction data" results for `.al` files may hide MIPS32 code. The other `.al` modules were decompiled as MIPS16 and their MIPS16 functions are valid (p-code probes passed); only `adhifi.al` has been checked for this so far.

Scan result (VERIFIED counts): aligned MIPS32 `jr ra` words (`08 00 e0 03`) occur more than twice in only three members: `adhifi.al` (14, no MIPS16 `jrc ra`), `ker_init.bin` (7, with 19 MIPS16 returns) and `upgrade.ap` (35, with 164 MIPS16 returns). `adhifi.al` is therefore the only module that is purely MIPS32. Remaining functions in its first segment are not yet decompiled.

### `adhifi.al` banked code at `0x70028000`: MP3/AAC frame scanner (2026-12-08)

VERIFIED bytes: the second header table of `adhifi.al` (header `0x100`) holds one bank entry: file `0x1300`, window address `0x70028000`, size `0x928` (the `0x70028000` word is the only `0x7002xxxx` pool word in this module; the call `0x700281a0` from `FUN_bfc27008` lands in this bank). The bank is MIPS32 code. Mapped with `FlatLoad32.java` (base `0x70026d00`, offset `0x1300`, size `0x928`) and decompiled with `DumpAt.java`; two functions start at `0x700281a0` and `0x700283d0`.

`FUN_700281a0(handle)` scans a buffer byte by byte for frame headers:

- Mode flag `0x9fc28c14 == 1`: a header is `0xff`, then `(byte1 & 0xf6) == 0xf0` (a 12-bit sync with layer bits zero), and the frame length is `((byte3 & 3) << 11) | (byte4 << 3) | (byte5 >> 5)`. This is the ADTS (AAC) header layout.
- Mode flag `0x9fc28c18 == 1`: the 24 bits after `0xff` are kept in `0x9fc28e4c` and masked with `0xfe0c03` to compare each header with the first one seen (`0x9fc28f1c`). The mask keeps the version/layer/protection bits and the sampling-rate bits, so this is consistent with an MPEG audio (MP3) header check. The frame length comes from a call to `0x70028000` (INFERENCE: MPEG frame-length helper; not decompiled here).
- For each accepted header it stores the offset (`+0x88/+0x94`), the length (`+0x8c/+0x98`) and increments a frame counter (`+0x90`).

`FUN_700283d0(handle, request)` converts the frame counter to a time with `frames * handle[+0xa8] >> 12` (stored at `+0x30`), compares it with a requested time at `request+0x2c`, seeks the file through the handle's function table and rescans sector by sector until the requested time is reached. This is consistent with a time-seek by frame scanning, used for files without a seek table (INFERENCE).

VERIFIED/INFERENCE split: the header byte tests and field arithmetic are directly visible in the decompile; calling the code "AAC (ADTS)" and "MP3" follows from those standard layouts and is INFERENCE. Not exercised in p-code. Nothing in this bank touches DSP registers or the DSP image.

### `adhifi.al` command entry and a MIPS-to-DSP address conversion (2026-12-08)

Decompile of the remaining first-segment functions (`FUN_bfc27428`, `FUN_bfc275cc`, `FUN_bfc277ac`; `DumpAt.java`).

`FUN_bfc277ac(handle, command, arg)` is the module's command dispatcher (VERIFIED switch):

| command | action (VERIFIED from decompile) |
|---|---|
| 0 | open: `FUN_bfc275cc` copies fields of the argument structure into module state at `0x9fc28e58`; format code `*arg == 7` with `arg[9] == 1` selects the ADTS-style scan, `*arg == 1` selects the MPEG-style scan; returns a pointer to the state or `0xfffffffd` |
| 1 | `func_0xbfc27778(handle)` (not decompiled) |
| 3 | re-arm after seek: sets bit 5 of `0xc005001c`, runs a pending scan seek (`0x700283d0`), reloads position fields |
| 4 | `func_0xbfc27000` (returns 0 immediately) |
| 5 | seek to a requested time (negative means from the end; within 10000 of the end sets a flag); runs the frame scan |
| 9 | start: `FUN_bfc27428` sets up the ring buffer, then calls the feeder `FUN_bfc27008` |
| 0xa | feeder `FUN_bfc27008` |
| 0xb | set ring buffer: base = `arg & 0xfffff`, length in 0x200-byte sectors = `arg >> 20` |

The command numbers belong to this module's own interface; they are not the kernel op table and not the `mmm_mp.al` 0x19/0x1c commands.

VERIFIED in `FUN_bfc27428`: with the ring buffer enabled it stores the CPU pointer `base | 0x9fc00000` at `0x9fc09f88` and a second value `(base - 0x20000) / 2 + 0x20000` at `0x9fc09fa8`. The second value is the same buffer expressed in a halved address space that starts at `0x20000`.

INFERENCE: this is the MIPS-to-DSP address conversion: a CPU address `0x9fc00000 + X` with `X >= 0x20000` appears to the DSP as unit address `0x20000 + (X - 0x20000) / 2`, which matches the measured fact that DSP unit addresses are two bytes wide from base `0x20000` (see [DSP members](findings-dsp-members.md)). If the same halving applies below `0x20000`, the `coeffi.bin` window `0x9fc0e000`/`0x9fc0f000` would be DSP units `0x7000`/`0x7800`; the earlier count (26 and 22 halfwords) was not conclusive. UNKNOWN whether the window is mapped below `0x20000` at all, and what `0x9fc09fa8` is passed to (the DSP side of the buffer hand-off is not in this module).

Pool-word scan (VERIFIED counts): words in `0x9fc09f80..0x9fc09fbf` appear as literals in `adhifi.al` (1), `mmm_bp.al` (13), `mmm_id.al` (2), `mmm_mp.al` (8), `mmm_mr.al` (11) and `mmm_pp.al` (10), always as the pair `0x9fc09f80` / `0x9fc09fa0`. So every codec-side module uses the same shared state block at `0x9fc09f80` (ring buffer base, index, counters; field `+0x28` is the converted value `0x9fc09fa8`). Where the DSP-side hand-off reads `+0x28` is UNKNOWN: the matching literals sit in banked `mmm_*` code (`0x68xxxxxx`), which has not been decompiled with resolved globals.

### Shared block `0x9fc09f80..0x9fc09fc0` is cleared before the DSP start (2026-12-08)

VERIFIED: in `mmm_mp.al` `FUN_68312d00` (the DSP start sequence), the first two calls take the literals at file `0x5808` (`0x9fc09f80`) and `0x5810` (`0x9fc09fa0`) with length `0x20` each, so the two 0x20-byte blocks are initialised (cleared, INFERENCE from the call shape and the `0x20` length argument) before the two DSP images are opened and before `0xc0000008 = 0x4800`. The same two literals appear in the other `mmm_*` modules and in `adhifi.al`, which writes ring-buffer base, index, size and the halved DSP-unit copy (`+0x28`) into the same area (see above).

INFERENCE: the 64-byte area `0x9fc09f80..0x9fc09fc0` is the parameter block shared with the DSP (ring buffer descriptor and counters), and DSP unit addresses for it follow the halved mapping. Not verified: no DSP-side access to it has been identified, since the DSP instruction set is unknown.

### `FUN_70028000` is the MPEG audio frame-length computation (2026-12-09, tested)

The helper that `FUN_700281a0` calls for the MPEG-style mode was decompiled (`FlatLoad32.java` base `0x70026d00`, offset `0x1300`, size `0x928`; `DumpAt.java` at `0x70028000`). Its argument is the 24 bits after the `0xff` sync byte (`byte1 << 16 | byte2 << 8 | byte3`). VERIFIED from the decompile:

- bits 19-20 select the MPEG version (`3 - value`, with 0 mapped to 2.5), bits 17-18 select the layer (`4 - value`), bits 12-15 index a halfword bitrate table, bits 10-11 index a halfword sampling-rate table (shifted right by the version), bit 9 is the padding bit;
- it stores the samples per frame at `0x9fc28e30`: `0x180` (384) for layer 1, `0x480` (1152) for layers 2 and 3, and `0x240` (576) for layer 3 with a low-sampling-frequency version;
- the frame length is `((bitrate * 12000 / rate) + padding) * 4` for layer 1, `bitrate * 144000 / rate + padding` for layer 2 (`0x23280` = 144000), and for layer 3 the same value, halved for the low-sampling-frequency versions.

This confirms the earlier INFERENCE that the `0x9fc28c18` mode is an MPEG audio (MP3) frame scanner; the formula is the standard one. A second table pointer (`0x403d841c`-relative far pointer into another bank) holds the rate and bitrate tables; the values were not extracted. Not run in p-code.
