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
