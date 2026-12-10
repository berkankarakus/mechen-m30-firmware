# Kernel operation table, shared-memory registry and the config-to-DSP flow

Read-only static analysis and Ghidra p-code, 2026-11-27. Inputs (SHA-256 checked
by the tests and probes named below):

| Member | SHA-256 |
| --- | --- |
| `kernel.drv` | `58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6` |
| `aud_dev.drv` | `3349287198faaa90a503353673674d5628e85711db9ee16217db5a803484f09c` |
| `config.ap` | `5b5687c00880e691500c7abbfba43dab51ae0f95d2203f74aced2e8d56357580` |
| `config.bin` | `900f814711f50446802ee36bcc2d1560df55b9d2fb4e2d964bb35004517b6d19` |
| `mmm_pp.al` | `9a7a6c2215b2594e2ef816b8a3e592968921afff7747f3cadbd6e71bf74047d6` |

The PD196 SDK (`Suber/PD196_ATJ2127`) is used only as a labeled hint for
operation names. It is not M30 evidence. Decompiles and the full 77-entry table
are in [`evidence/kernel-op-table-2026-11-27`](evidence/kernel-op-table-2026-11-27/README.md).

## Driver bank tables (VERIFIED)

`yqhx` drivers carry two bank tables of little-endian `u16` entries. The upper
nibble is the bank size and the low 12 bits the start, both in `0x100`-byte
units. Table A is at header `0x80` (base: header `0x48`, window `0x9000`),
table B at header `0x100` (base: header `0x4c`, window `0x9400`). Evidence:

- `aud_dev.drv` table B entry 5 decodes to file `0x1f00`, size `0x600`, the
  bank the `RunAuddevIdx18*` probes execute.
- In `kernel.drv` both tables have nine contiguous entries and the last bank
  ends exactly at the file end (`0x4c00`).

Far pointers carry the group in the high nibble of the top byte (1 is A, 2 is
B), the bank in `byte2 / 4` and the window address in the low 16 bits (bit 0
is the MIPS16 tag). Implemented in `tools/sim/driver_bank_table.py`.

The `drv_ui.drv` parser in `tools/emu/driver_banks.py` uses big-endian four-byte
`(start, end)` pairs. The two decoders must remain scoped to their respective
evidence. On the real `drv_ui.drv` (SHA-256
`011f4e6a50738026ac641370f493c5df2e59adc435871d8a213e717604d2576a`),
the observed far pointer `0x26089471` resolves to file `0x8af1` with the
existing UI parser (aligned entry `0x8af0`, nonzero MIPS16 bytes). Applying the
kernel/aud_dev unit-table parser directly resolves its B2 candidate to file
`0x7671` (aligned `0x7670`, bytes `e3 64`). Those bytes resemble a MIPS16 SAVE
instruction, but the unit parser's bank identity conflicts with the UI
driver's separate layout: its header/table describes ten B banks with the
public B2 runtime base at `0x260a5000`, and the hash-pinned Ghidra probe maps
file `0x8af0` there as the B2 thunk. The earlier `0x7a71`/zero-byte comparison
was stale and did not match the current unit parser. The known UI B3 pool at
file `0x992c..0x996c` also falls in B3 under the existing parser, versus B6
under direct unit-table indexing. Keep the parsers separate: the unit-table
decoder is supported by `kernel.drv` and `aud_dev.drv`, while the big-endian
pair decoder is supported by `drv_ui.drv`. These are file-layout findings; the
hardware bank loader is still UNKNOWN.

## Slot 0x0f operation table (VERIFIED bytes, dispatcher link INFERENCE)

The resident segment of `kernel.drv` (file `0x200`, VA `0xbfc08000`) starts
with 77 word entries (`table[op]`, 0-based); entry `0x3e` is zero. The
exception vector at `0xbfc08180` follows the table.

| Class | Count |
| --- | --- |
| ROM pointers below `0xbfc08000` (bodies not in the corpus) | 29 |
| Bank far pointers (decodable from `kernel.drv`) | 34 |
| Resident `kernel.drv` code | 11 |
| Outside every corpus segment (`0xbfc19bad`, `0xbfc19cbd`) | 2 |
| Hole | 1 |

The order is consistent with the PD196 `kernel_cmd_e` enum (67 names) for the
sampled entries: `EXECE_AP`, `LOAD_CODEC` and the next loader are neighbors in
bank B0, `MALLOC`/`FREE` are `0xbfc07bf9`/`0xbfc07c75`, `MQ_SEND`..`MQ_FLUSH` are
consecutive ROM functions, `OS_SCHED_LOCK/UNLOCK` are operations `0x33/0x34`.
It is a hint, not an identity: operation 3 is named `FREE_AP` in the SDK but
the M30 function at that index loads an image and frees nothing (see below).
Entries `0x43..0x4c` have no SDK name. That the ROM dispatcher at `0xbfc06f18`
indexes this table with `a3` is an inference from this match and from the call
shapes; the dispatcher body is not in the corpus. Slot `0x10` (libc) and `0x11`
(vfs) have no provider in the 31 `yqhx` members (header byte 1 scan), so their
tables and the copy/fill service stay synthetic.

`VM_READ` (`0x12`, `0xbfc19bad`) and `VM_WRITE` (`0x13`, `0xbfc19cbd`) are not
inside any member segment, and no image supplies their bytes: a search of every
`fw/` member, the AFI members (`NORBREC`, `NORMBREC`, `NORFWSC`, `NORHWSC`,
`NOR_ID`, `CARDPRDU`, `FWIMAGE.FW`) and `dec.bin` for the handler pointers
found none of the code. The exception constructor in `ker_init.bin` builds
`0xbfc19624/0xbfc195d4/0xbfc19a75` with `lui/addiu`, so no literal pool holds
them either. `NORBREC.BIN` at base `0xbfc18000` does not fit (its code at the
corresponding offsets is mid-function), and its own base is about `0xbfc32000`;
its table of `KER_*.BIN` names points at the four `ker_*.bin` members and a
buffer `0xbfc19580`. The region holds code (the VM functions, handlers) and a
table the kernel writes (`0xbfc19934`), so whether it is boot ROM, a mask-ROM
image or RAM filled by an unidentified loader is UNKNOWN. The persistent read
and write path is therefore not decodable from the corpus. A memory dump of
`0xbfc19000..0xbfc1a000` and `0xbfc00000..0xbfc08000` from a device (ADFU or a
hardware stub) would settle it; the caller side (`helper(buf, id, len, op)` with
ids such as `0xf0000`) is the only ABI evidence available.

Machine-readable form: `tools/sim/kernel_ops.py` (`parse_kernel_op_table`).

### SDK wrapper evidence for VM calls (not handler evidence)

The checked-out PD196 SDK's `kernel_interface.h` defines
`sys_vm_read(a, b, c)` as `sys_op_entry(a, b, c, VM_READ)` and
`sys_vm_write(a, b)` as `sys_op_entry(a, b, 0, VM_WRITE)`. This confirms the
SDK-side operation names and positional wrapper ABI, but the header only routes
calls through the syscall stub; it contains neither operation body nor the
`0xbfc19bad`/`0xbfc19cbd` implementation. M30 callers use the corresponding
`buffer, id, length` positions for reads and `buffer, id, 0` for writes. Treat
this as SDK corroboration, not M30 proof. Source: PD196 repository commit
`b964feb76a7890a0ee32db188689da3254b724f9`,
[`kernel_interface.h`](https://github.com/Suber/PD196_ATJ2127/blob/b964feb76a7890a0ee32db188689da3254b724f9/psp_rel/include/kernel_interface.h),
SHA-256 `a570fe9b0a7fb0b6450126ad5003955e0b2fce845c2f3d150df1087675dab0b1`.

## Operations 0..3: the AP/codec/image loaders (VERIFIED decompile, ROM helpers INFERENCE)

Bank B0 of `kernel.drv`, read with the repo's `MapSegments.java`/`DumpAt.java`:

- Operation 0 (`0x9408`, `EXECE_AP` in the SDK): `(name, slot, param)`. It takes
  a lock (`0xbfc05125`), opens the file by name, reads a `0x4c`-byte header,
  compares the word at `+4` with a ROM literal (value unknown; the AP files
  carry `yqhx` there), then for the four 12-byte records `{file offset, length,
  destination}` at `+0x08`, `+0x14`, `+0x20`, `+0x2c` seeks and reads each
  nonzero section straight to its destination, clears BSS (length `+0x38`,
  address `+0x3c`), stores the file start in a 12-byte-stride table, closes the
  file and calls the entry at `+0x40` as `entry(param, copy of 8 bytes from
  +0x44)`. Return value 0 means success, anything else gives `-1`. The AP's
  own banks are not loaded here (UNKNOWN who loads them). This is the real
  `yqhx` loader; the earlier `FUN_bfc0a408` reading in
  `findings-kernel-loader.md` was already withdrawn.
- Operations 1 and 2 (`0x9578`, `0x96a0`): same open/read pipeline for a
  `0x44`-byte header, no entry call; they fill the other fields of the same
  12-byte-stride table (offsets `+8` and `+4`) and clear interrupt-slot words
  (`0xc00a00xx`). They fit codec and mmm-library loaders. Operation 2 also
  special-cases the name `stub.al` (bytes at `0x9400`).
- Operation 3 (`0x9808`): loads a five-section image, stores a handle in a
  separate four-byte-stride table and clears interrupt slots and two 0x20-byte
  buffers. It frees nothing, so the SDK name `FREE_AP` does not hold. Which
  M30 operation unloads an AP is UNKNOWN.
- All four open files through a flash filesystem routine in bank A2
  (`0x1f089001`, file `0x1200`): the name is converted to upper-case 8.3,
  `0x20`-byte directory entries from offset `0x200` are compared, a descriptor
  from an eight-entry table at `0x9fc1a8c8` is returned (`+4` = start offset
  times `0x200`), and failures print `<S_ERR> sd_open fail`.
- Helpers `0xbfc05125/0xbfc05369` (lock/unlock), `0xbfc043ad/0xbfc04419/
  0xbfc04391` (seek/read/close), `0xbfc04635` (copy), `0xbfc045f5` (fill) are
  ROM; their names are inferred from call shapes.
- A separate static call-site cross-check now supplies the boot-side call
  shape: `ker_init.bin` `FUN_bfc321c8` computes tagged bank-0 address
  `0x2f009409` and calls it with `("manager.ap", 6, 0)`. The address maps
  to bank-0 operation 0 at `0x9408`; the extracted M30 body at that offset
  is the YQHX AP loader described above. This establishes a direct extracted
  `ker_init` → bank-0 operation-0 loader call path and its arguments, but not
  that natural device boot reaches it. `EXECE_AP` is only the SDK label; the
  loader behavior comes from the M30 decompile.
- The manager launch relay is recorded in
  [`manager-201-launch-parameter-2026-12-01`](evidence/manager-201-launch-parameter-2026-12-01/README.md).
  In a hash-pinned MIPS16 probe, manager message byte `+5` is forwarded as
  kernel operation-0 argument `a2`; app ID 11 resolves to `config.ap`. The
  operation-0 loader's MIPS16 body calls the loaded entry with that third
  argument as `a0`. Which real producer chooses the config launch parameter,
  and whether all launches take this manager path, remain UNKNOWN. None of
  these operations touches shared memory id 3.

## Operations 0x43 and 0x44: copy registry

`tools/ghidra/run_kernel_copy_registry_ops_probe.sh` executes the real MIPS16
bank-6 code from the hash-pinned `kernel.drv`:

- `0x43` (`FUN_00009078`) uses the four-entry registry at `0x13d38`, separate
  from the eight-entry SHM registry at `0x13d58`. It records `{id, 0x10,
  u16 length, source pointer}`, copies `length` bytes from `source` to
  `source + length`, and returns that end address.
- `0x44` (`FUN_0000911c`) looks up the id in the four-entry registry, marks
  its record free (`id = 0xff`), and returns zero.

The probe verified one register/copy/delete cycle with id `0x23`, length 4,
and bytes `12 34 56 78`. The IRQ save/restore calls and ROM `memcpy` at
`0xbfc04635` are synthetic; the copy callback performs the requested memory
copy. A `FindA3Ops.java` scan of all 16 community `.ap`/`.al` members found no
direct `li a3,0x43` or `li a3,0x44` call sites. This negative result does not
exclude computed operation values or code outside that corpus.

The host `FirmwareBreak0Boundary` now models the separate four-slot registry
for a verified normal op-`0x43` registration and op-`0x44` deletion. It emits
the source, destination (`source + length`) and length as a copy-request event;
it does not copy bytes because the break boundary has no modeled memory map.
The full-registry failure path remains unresolved in the host model. As with
the other kernel events, this does not establish the ROM dispatcher binding or
execute a fixed-ROM service.

## Operation 0x42: scaled timer interval

The hash-pinned `kernel.drv` resident function `FUN_bfc08224` calls ROM
`0xbfc04fd8` for a tick value, divides by the byte pointed to by
`0xbfc08268`, then doubles the quotient. With `a0=0`, it saves this scaled
value at the address pointed to by `0xbfc0826c` and returns it. With nonzero
`a0`, it returns the elapsed difference from that saved value, including the
counter-wrap adjustment.

`tools/ghidra/run_kernel_timer_probe.sh` executes the real MIPS16 function and
verifies capture, elapsed-time and wrap paths. The ROM tick provider and the
divisor byte are synthetic (the probe uses divisor 10); therefore the exact
tick unit and the real runtime divisor remain UNKNOWN. The code supports
calling this a timer-interval operation, but does not identify its product
purpose. `tools/sim/kernel_timer.py` models the captured-baseline, elapsed and
wrap arithmetic with an explicit divisor and caller-supplied synthetic tick;
it does not model the ROM tick provider.

## Operations 0x47, 0x48, 0x49 and 0x4a, 0x4b

Bank A6 of `kernel.drv`, decompiled and executed with
`tools/ghidra/run_kernel_shm_ops_probe.sh` (IRQ locks synthetic):

- `0x47` create (`a0` id, `a1` pointer, `a2` length): stores the pointer in an
  eight-slot table at `0x13d58` without copying data; with no free slot it calls
  `0x4b` and returns `-1`.
- `0x49` attach (`a0` id): returns the stored pointer, or 0.
- `0x48` delete (`a0` id): frees the slot.
- A second create with the same id is not checked: it takes another slot and
  attach returns the first match (decompile only, not executed).
- `0x4b` is a guarded debug-output wrapper (`flag & 2` then `flag |= 4`, call,
  clear), not a panic. `0x4c` is the lower guard: it calls ROM
  `0xbfc04a2c` only when `flag & 2` is set and `flag & 4` is clear.
  `tools/ghidra/run_kernel_debug_print_guard_probe.sh` executes both real
  resident functions and verifies the direct `0x4c` cases (flags 0, 2, 6)
  plus the `0x4b` wrapper case (flag 2); the debug-output targets are synthetic.
- `0x4a` (bank B0 `0x9944`) is a task create: it records `{entry, argument,
  stack top, u16 size}`, fills the stack with `0x5a`, stores `{addr & 0x3ffff,
  size}` in an eight-slot table and calls ROM `0xbfc069e1`. `mmm_bp`/`mmm_pp`
  call it with `{0xbfc27735, context, buffer, 0x4b0}` (INFERENCE from decompile).
  The ROM call receives only `{entry, argument, stack top}`, the id byte and the
  flag byte; the size is not passed. A second table at `0xbfc19934 + 0x40` holds
  `(stack base + 0xc0) & 0x3ffff` per id (a guard limit, INFERENCE). The id
  lookup `0xbfc196d0` is outside every corpus segment (UNKNOWN).

Caller-level probe: `manager.ap` `FUN_7f016230` is hash-pinned by
`tools/ghidra/run_manager_task_registration_probe.sh`. With successful synthetic
resource/kernel returns, its real p-code builds the stack record
`{entry=0x7f016201, argument=param_1, stack_top=param_2[2],
size=param_2[1]}`, then calls op `0x4a` with id `param_2[0]` and the acquired
resource handle as flags. With a synthetic negative op-`0x4a` return, the code
releases the resource (resource selector `0x11`) and calls op `0x34` to unlock
the scheduler. On the successful path this caller returns without an op-`0x34`
call (VERIFIED control flow); whether the kernel task-registration service
changes scheduler state or schedules before returning is UNKNOWN. The resource
service, scheduler operations and task-create result are synthetic, and the
registered callback is never executed by the probe.

Peripheral caller probes: `usound.ap`
(`e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf`) and
`udisk.ap` (`a7c5a1fe9b73601bfad849fc71cff7f5c919b39f740e92d5e1864435f0c1cae4`)
each contain a small helper at `0x487146bc` and
`0x486d46bc`, respectively. Their real p-code builds a task record with the
local callback (`0x487145c5` / `0x486d45c5`), `param_1 & 0xff`, stack top
`0x9fc1cd00`, and size `0x280`, then issues op `0x4a` with id `4` and flags
`0xff`. `tools/ghidra/run_peripheral_task_registration_probe.sh` hash-checks
both APs and verifies four input values per helper. The kernel return is
synthetic and the callbacks are not executed. Whether these helpers are reached
in normal app startup remains UNKNOWN; the static `li a3,0x4a` scan found no
other app-specific sites in `browser.ap`, `upgrade.ap`, or `playlist.ap`, but
shared resident code and computed calls limit that negative result.

Applet task inventory (`LoadAP.java` + `FindA3Ops.java` + `DumpAt.java`,
community images; hashes below) found four more op-`0x4a` initializers. Each
passes id `3`, flags `0xff`, and a context pointer as the task argument:

| Module / SHA-256 | Initializer | Task entry | Stack top | Size |
| --- | --- | --- | --- | ---: |
| `mmm_mp.al` `57b541ad791637e30135db6c114da98d5680b5f0907ffabf74bf57fa4977a199` | `FUN_68052d00` | `FUN_bfc137d4` | `0x9fc1c480` | `0x500` |
| `mmm_pp.al` `9a7a6c2215b2594e2ef816b8a3e592968921afff7747f3cadbd6e71bf74047d6` | `FUN_68012d00` | `FUN_bfc13768` | `0x9fc1c480` | `0x500` |
| `mmm_mr.al` `1deb29d505e962d628353d2eb88bd7710f3206bb5df4f6bd95aae118ea8ab199` | `FUN_50012500` | `FUN_bfc10d48` | `0x9fc1c480` | `0x500` |
| `mmm_bp.al` `ab5d98b578406c4e04fb7b546317fbec0d36ce4a7c139ef0922b06bb4b753c5b` | `FUN_68061c00` | `FUN_bfc27734` | `0x9fc1bdf0` | `0x4b0` |

The registration ABI and records above are VERIFIED by MIPS16 disassembly,
decompile, and literal-pool reads. `mmm_pp`'s initializer was executed by
`run_mmm_pp_attach_probe.sh`; it captured id `3`, flags `0xff`, entry
`0xbfc13769`, context argument, stack top `0x9fc1c480`, and size `0x500`.
`mmm_mp`'s initializer was also executed by
`run_mmm_mp_init_registration_probe.sh`: it attached id `3`, stored the
synthetic returned handle at `0x9fc13b04`, and registered entry
`0xbfc137d5`, argument `0x9fc13b2c`, stack top `0x9fc1c480`, size `0x500`,
id `3`, flags `0xff`. The only observed difference in the task entry is the
MIPS16 mode tag (`0xd4` versus `0xd5`); the two initializers remain separate
module images and this does not establish which loader selects either one.
The `mmm_mp` probe also observed one op-`0x33`/`0x34` pair. Its SHM handle,
libc operations `0x01/0x12/0x17`, scheduler services and op-`0x4a` result are
synthetic; op-`0x01` was modeled as a bounded fill, while `0x12` and `0x17`
were return-only stubs. `mmm_mr`'s `FUN_50012500` was then executed by
`run_mmm_mr_init_registration_probe.sh` with module-5 ops `0x01/0x17`,
scheduler ops `0x33/0x34`, and task-create op `0x4a` stubbed. Both synthetic
op-`0x4a` outcomes were tested: result 0 returns context `0x9fc11248`; result
`-1` returns null. Both paths registered entry `0xbfc10d49`, argument
`0x9fc11248`, stack top `0x9fc1c480`, size `0x500`, id `3`, flags `0xff`, and
unlocked the scheduler. No task callback was run. Only `mmm_bp`'s initializer
and all four task-entry loops remain decompile-only. `adhifi.al` and
`mmm_id.al` produced no literal `li a3,0x4a` hit; op selection by a register or
computed syscall is outside that scan. Whether any applet initializer is
selected by the runtime loader remains UNKNOWN.

### Op 0x4a task/guard table p-code boundary probes

Reproduce with: bash tools/ghidra/run_kernel_task_create_probe.sh <kernel.drv> [lookup-slot] [task-id] [entry-a3-sentinel]

This executes the real extracted MIPS16 body at 0x9944; ROM lookup (0xbfc196d0), fill (0xbfc045f5) and task-create (0xbfc069e1) remain synthetic helper boundaries. The default slot result and task ID are synthetic inputs, not claims about the ROM lookup helper's real return value.

For descriptor {entry=0xbfc27735, argument=0x9fc21b08, stack_top=0x9fc1bdf0, size=0x4b0}, the probe passed slot results 2 and 7, plus synthetic out-of-range results 8 and 0xffffffff. Results below 8 wrote the expected {stack_top & 0x3ffff, size} into exactly the selected 8-byte record. Results 8 and 0xffffffff left the eight-record area unchanged, but the real op body still reached synthetic fill and task-create boundaries. This does not prove the ROM lookup helper returns either value in normal use, nor that 0xffffffff is its failure sentinel.

With synthetic slot 2, task IDs 7, 8, 31, 63, 127 and 255 wrote the expected guard word at 0xbfc19974 + id*4; ID 0x103 behaved as ID 3 after the operation's byte mask. The probe compares the full 0x500-byte synthetic region against an expected image, so only the chosen stack record and ID-indexed word may change. This falsifies the simple hypothesis that task IDs are limited to 0–7: the 8-entry stack-record slot and byte-ID guard index are distinct. The formula is observed across the byte range, but the real guard-table extent and valid runtime IDs remain unknown. Literal task-helper callsites in this corpus use IDs 3 and 4; generic AP entry points pass a dynamic *param2 whose runtime values are unresolved. Dispatcher binding and ROM lookup semantics remain unresolved.

At the fill boundary, valid slots overwrite register a3 with 0x3ffff, while out-of-range slots preserve a caller-seeded value; the probe asserts both cases. Its meaning to the ROM fill helper is unknown. At task-create, only the record pointer, ID and flag are treated as explicit call arguments; a3 is reported as unspecified, not labeled as a record-size argument.

No AP callback or task is started. Stack fill writes only the declared 0x4b0 bytes through a synthetic boundary. The adjacent canary checks this harness write range only; they do not constrain ROM fill behavior. Task-create returns immediately through a synthetic stub. This verifies extracted op behavior, not ROM, scheduler, or device behavior.


Consequence (VERIFIED in kernel code, dispatcher link INFERENCE): `config.ap`
`FUN_40dd5034` creates id 3; `mmm_mp.al` `FUN_68052d00` and `mmm_pp.al`
`FUN_68012d00` attach id 3. The former stores the returned pointer at
`0x9fc13b04`; the latter puts it in its context at `+0x9c`. The `mmm_pp.al`
path is p-code-probed; the `mmm_mp.al` initializer is decompile/pool-verified
only. The runtime loader's choice remains UNKNOWN.
The music/MEngine path requests `mmm_mp.al`; the loader path for `mmm_pp.al`
is UNKNOWN. Only `config.ap` references
`FUN_40dd4fe8` and so creates the segment; `music.ap`, `mainmenu.ap`,
`playlist.ap`, `setting.ap` and `browser.ap` contain the code but no pointer to
it (static pointer scan; computed calls are not excluded).

## From config item 0x96 to the DSP file name

Models: `tools/sim/dae_shm_flow.py`, tests `tools/sim/test_dae_shm_flow.py`.

1. `config.ap` `FUN_40dd4c00`: item `0x96` to `state+0x18`; `FUN_40dd4fe8`: `+2/+3`
   from `state+0x18 == 1`; `FUN_40dd5034`: register 0xf0 bytes as id 3 (p-code,
   `run_config_item96_shm_probe.sh`).
2. `FUN_40054f84` call gate (VERIFIED static MIPS16 control flow and pool):
   the indirect call through `0x40055348` targets `FUN_40dd4fe8` with state
   `0x9fc15654` and DAE image `0x9fc15700`. It is inside the
   `(param_1 & 0xff) == 0` branch, after module setup and before that branch's
   message loop. The nonzero-low-byte branch does not call it. Both branches
   reach the common save tail, so a save after the nonzero path does not itself
   imply that this invocation patched `+2/+3`. This call-site conclusion is
   static; the whole `FUN_40054f84` was not p-code executed.
3. Persisted blocks (VERIFIED decompile and pool words): `config.ap`
   `FUN_40054f38`, in the common tail of `FUN_40054f84`, writes the RAM settings
   block (`0x9fc15654`, id 0, `0x38` bytes) and the RAM DAE image (`0x9fc15700`,
   id `0xf0000`, `0xf0` bytes) to flash. Only the zero-low-byte path has just
   called `FUN_40dd4fe8` in this invocation. `mengine.ap` init `FUN_60050d00` reads the same ids back: the
   settings block to `0x9fc15d9c` and the DAE block to its local structure
   `0x9fc15dd4`. Only `config.ap` and `mengine.ap` reference id `0xf0000` among
   the `.ap` members (plus the card and kernel drivers' unrelated words). The
   ROM flash read/write services are assumed to return what was written.
3. `mengine.ap` builder `FUN_601d0d58` copies the local structure to the pointer
   from kernel op `0x49` (id 3) and then sends mmm_mp command `0x1f` (module
   `0x0c` op `0x12`, `a0=1`, the shared pointer), which feeds `aud_dev`. It runs
   from the `0x303` handler `FUN_601d0f30` and from `_play` (`FUN_60190eec`: the
   builder pointer literal `0x601d0d59` sits at `0x60191084`), directly before
   `AOUT_OPEN` and `PLAY`. Its gate is byte `+0x18` of the settings block copy
   at `0x9fc15d9c` (`0x9fc15db4`), the byte `config.ap` seeds from item `0x96`
   (same persisted byte, default 1), and local `+0x0c != 1`. It is not the
   `eq_type` payload byte (which lands at `0x9fc15cc8/cc9` in MEngine's
   `0xdc`-byte block `0x9fc15cb0`, id `0xa0000`); an earlier note that Off skips
   the builder was wrong. The builder also mirrors the selector into
   `+0x19` of the settings copy.
3. `music.ap` `FUN_40094dd4(file_info, mode)` (called by `FUN_40095130` from
   `FUN_40054ff4`, which `FUN_400552a0` calls): read the byte at `0x9fc1a1c8`
   through `FUN_40094d10` (0, 1 and 2 are tested; 2 sends message `0x204` first);
   if it is not 1, send the stored EQ selector (`FUN_40094d4c`, block `+0x19`)
   and the volume (`FUN_40094d28`); send the play-mode byte (`FUN_40614f30`);
   only then set the file and start playback. Selector default (`config.bin`
   item `0x97`) is `[0, 0, 7, 1]`, Off. `mainmenu.ap` sends `0x303` only from
   its EQ screens. That byte `1` means "engine already playing" is an
   inference; its writer was not traced.
4. `mmm_mp.al` (reached from MEngine through the slot-`0x42` stub) command
   dispatcher `FUN_bfc13864` forwards to `FUN_68092d00`; commands used by
   MEngine's `_play`: `0` open (`FUN_68052d00`, attaches id 3 with op `0x49`),
   `0x11` set file, `0x15`/`0x20` mode, `0x19` PLAY (`FUN_68012da0` which calls
   `FUN_68312d00`, the DSP start), `0x1a` stop, `0x1e` volume, `0x1f` set EQ.
   Command numbers are VERIFIED code; names are SDK hints only.
5. DSP start `FUN_68312d00` (bank file `0x5700`, literals decoded): shared `+2 ==
   0` opens `adppext.dsp`; nonzero opens `adppdrc.dsp` when the context sample
   rate is below `0xbb81` (at most 48000 Hz) and `audiopp.dsp` above it. The
   decoder DSP is opened first by index (`ctx+0x80`).
6. `mmm_pp.al` holds a simpler variant (command 8 to `FUN_68013258`: nonzero
   `+2` gives `audiopp.dsp` at every rate). Both `mmm_pp.al` and `mmm_mp.al`
   are present in the extracted stock and community trees and share the
   resident base `0xbfc13500`; which feature loads `mmm_pp.al` is UNKNOWN.
   MEngine requests `mmm_mp.al` by name (VERIFIED caller/literal, successful
   load INFERENCE). See [`findings-mmm-module-selection.md`](findings-mmm-module-selection.md).
   The earlier `mmm_pp` probe results stay valid for that module only.

Order in `_play` (VERIFIED code): builder copy, mmm_mp command `0x1f`, `AOUT_OPEN`,
`PLAY` (DSP selection). The copy therefore precedes the DSP choice whenever the
gate is open.

P-code check of the whole chain (`tools/ghidra/run_config_to_mengine_dae_chain_probe.sh`,
synthetic: config item getter and reader, fill/copy stubs, flash as files, command
stub, shared buffer; real: `FUN_40dd4c00`, `FUN_40dd4d60`, `FUN_40dd4fe8`,
`FUN_40054f38`, `FUN_60050d00`, `FUN_601d0d58`). Item `0x96` = 0, 1, 2:

| item `0x96` | saved `dae+2/+3` | MEngine local `+2/+3` | builder body | shared `+2/+3` | DSP at or below 48 kHz / above |
| --- | --- | --- | --- | --- | --- |
| 0 | 0/1 | 0/1 | skipped (`+0x18 == 0`) | 0/1 | `adppext.dsp` / `adppext.dsp` |
| 1 | 1/0 | 1/0 | runs, command `0x1f` sent | 1/0 | `adppdrc.dsp` / `audiopp.dsp` |
| 2 | 0/1 | 0/1 | runs, command `0x1f` sent | 0/1 | `adppext.dsp` / `adppext.dsp` |

The selector (Off or Rock) changes only `+7` and `+0xd`, never `+2/+3`; forcing
local `+0x0c = 1` skips the body. The DSP columns apply the independently
probe-verified `mmm_mp.al` rule to the shared byte. The config cases were not
all replayed through one common session. `FUN_40dd4d60` does not write the
`0x55b9` DAE magic; the probe sets it, standing in for `FUN_40054ccc`.

Result of the model: with the config default (item `0x96` = 1) the persisted
`+0x18` byte is 1, so the builder gate is open; MEngine's local structure is the
DAE image config saved, whose `+2` is 1, so the builder copy keeps shared `+2 =
1`. A 44.1 kHz play opens `adppdrc.dsp` and a 96 kHz play opens `audiopp.dsp`
(`+2 = 0`, for example when item `0x96` was 0 at the first initialization, opens
`adppext.dsp`). The shared `+2` could only become 0 if the flash blocks were
rewritten by something else. This reverses the first model, which assumed a
zero local structure; that came from the BSS range, but `FUN_60050d00` overwrites
the structure from flash before use (`mengine.ap`'s BSS still covers
`0x9fc15dd4`, header `0x9fc15c08` plus `0x3e4`).

## Linked MEngine PLAY to `mmm_mp` DSP-start probe

`bash tools/ghidra/run_mengine_mmm_mp_linked_probe.sh` maps the hash-checked
MEngine image, then adds the `mmm_mp.al` dispatcher, PLAY-handler, DSP-start,
and resident segments to the same Ghidra program. One MIPS16 p-code session
runs MEngine `_play` and continues through the real `mmm_mp` command dispatcher
(`0x68092d00`), PLAY handler (`0x68012da0`), and DSP start (`FUN_68312d00`).
For the seeded 44.1 kHz context, the log records the decoder request
`adWMA.dsp` followed by `adppdrc.dsp`; the latter observes `SHM+2=1`, copied by
MEngine from its local DAE structure. The event sequence is
`SHM copy → op 0x49 attach → command 0x1f → command 0x02 → command 0x19 →
mmm_mp PLAY handler → DSP start → return`.

The continuation at the MEngine command boundary translates its synthetic
handle to a seeded `mmm_mp` context and enters the actual module dispatcher.
Kernel op `0x49` returns the shared pointer synthetically and the probe places
that pointer in the module's SHM cell. Preparation, memory copy, file open and
close, audio-device/decoder services, RAM, and MMIO are also synthetic. This
proves the code-level call and data path under those shims; it does not prove
that firmware dispatches or schedules the module this way, that the DSP file
loads, or that audio output changes. The full flag/rate matrix remains in the
separate `run_mmm_mp_dsp_start_probe.sh` probe.

Not established (INFERENCE overall): that no other code rewrites the flash
blocks between `config.ap`'s save and MEngine's read, that the ROM
`VM_READ`/`VM_WRITE` round-trip preserves the image, whether the resident
message service used for `0x303` is synchronous, and the semantic name and
runtime value of byte `0x9fc1a1c8`. Device observation is still needed for the
runtime value and any DSP/audio effect.

## Music-app state byte and manager message `0x204`

Inputs: community `music.ap` SHA-256
`662e379602707a9c4b0dcd6b94b591dd77c2b5f7a557fcb03b8c2a5c9b1baac3` and
`manager.ap` SHA-256
`d94d2406d5e88efee1ffacff2d399ce7d865410ac7458efdb9f185eae359af7a`.
The decompiles and pool resolutions are static M30 evidence; no device run was
made.

- **VERIFIED, M30 code:** music `FUN_48414600` has a literal pool entry at
  `0x484146f4` containing `0x9fc1a1c8`. For `param_1 <= 0x12`, `param_2 == 0`
  leaves byte `0x9fc1a1c8` untouched; `param_2 == 1` writes zero to
  `0x9fc1a1ca`; for other `param_2` values it writes byte 0 as 1 when
  `param_1 == 0x0d`, 2 when `param_1 == 0x0e`, and 0 otherwise. Larger
  `param_1` returns before these writes. The numeric arguments are preserved
  here without assigning undocumented semantic names.
- **VERIFIED, M30 code:** `FUN_40094d10` reads byte `0x9fc1a1c8`.
  `FUN_40094dd4` sends message `0x204` with second byte `0x0e` to app id 8 only
  when that byte equals 2. It does so through `FUN_48494678`; that helper
  resolves the target app record and calls the resident queue boundary with
  selector `0x18`.
- **VERIFIED, M30 code:** manager app id 8's `FUN_7f196200` dispatches by
  `message_id - 0x201`; case 3 therefore handles `0x204`. It either writes
  response byte 1 immediately when its state byte at `base + 0x18` is zero, or
  sends event `0x102`, polls a service until it returns a non-`0x0f` status,
  then writes response byte 1. The meaning of the request and response fields
  remains unknown.
- **INFERENCE only:** app ids `0x0d` and `0x0e` correspond to MEngine and
  FMEngine according to the extracted manager app-name table. The state values
  and handoff shape are consistent with tracking an engine transition, but
  that semantic label is not established by these instructions.
- **SDK corroboration only:** PD196 labels kernel selector `0x18` `MQ_SEND`.
  M30's helper call shape and manager consumer support a queue-send reading;
  the ROM dispatcher itself is unavailable, so the SDK name is not treated as
  an independent M30 identity.

The static decompiles are retained in
[`music-state-and-manager-message.c`](evidence/kernel-op-table-2026-11-27/music-state-and-manager-message.c).
The manager function is also in
[`manager-functions.c`](evidence/playlist-param-index-2026-11-24/manager-functions.c).
The host model in `tools/sim/music_app_state.py` mirrors only the two state-byte
writes and outgoing message request described above; it deliberately does not
name the state or claim queue delivery. Its tests are in
`tools/sim/test_music_app_state.py`.
`0x304` is a separate MEngine state-update message, dynamically covered in
[`findings-asrc-drain.md`](findings-asrc-drain.md#dynamic-0x304-producer-payload);
its payload must not be conflated with this `0x204` handoff.

## MEngine message `0x331` and `0x303` delivery limits

Input: community `mengine.ap` SHA-256
`b569605e9f66ef94023cf82d665ae119f6bbb7ed0c9d8f5e6c5be867ce91be49`.

- **VERIFIED, static M30 code:** `FUN_60090d64` dispatches message `0x331`
  through the pointer at `0x60091018`, whose value is `0x601d0d25` (the
  MIPS16-tagged entry for `FUN_601d0d24`). That handler reads the state base
  from pointer cell `0x9fc15ec8`, writes the first payload byte from
  `message + 4` to `state + 2`, calls the callback with `(message, 1)`, and
  returns `0x8013`.
- **VERIFIED, MIPS16 p-code with synthetic inputs:**
  `tools/ghidra/run_mengine_331_dispatch_probe.sh` runs the real dispatcher and
  handler. With pointer cell `0x9fc15ec8` seeded to `0x9fc15cb0`, payload
  `0x7b` is written to `0x9fc15cb2`; adjacent bytes remain unchanged and the
  callback receives `(message, 1)`. The pointer-cell contents and callback
  return are synthetic. The existing EQ initialization probe separately
  executes the MEngine initializer and observes that it sets this cell to the
  same state base.
- **UNKNOWN:** no producer for `0x331` has been identified. A raw `0x331`
  constant in `config.ap` at file offset `0x2855` has no Ghidra references at
  the corresponding byte addresses, so it is not evidence of a sender.
- **UNKNOWN:** `music.ap` `FUN_40614f08` passes message id `0x303` to a resident
  helper and returns its result. The MEngine receiver is reached through its
  dispatcher, but neither that wrapper nor the SDK's `send_sync_msg` name
  establishes whether M30 waits for completion. The resident queue semantics
  are unavailable.
- **VERIFIED, static M30 code:** `_play`'s `FUN_60191080(1, 3, ptr)` target is
  `FUN_60b50f18`, not an unmapped address. MEngine bank-table entry `0x31c`
  maps file range `0xe100..0xe8ff` at `0x60b50d00`; the function starts at file
  offset `0xe318`. Its code updates state and invokes an optional callback.

The hash-pinned dispatcher probe and decompile are retained in
[`mengine-0x331-handler.c`](evidence/kernel-op-table-2026-11-27/mengine-0x331-handler.c).

## Media-library slots 0x40..0x43 (INFERENCE, halfword scan of the stubs)

A scan of all `yqhx` members for `li v1, SLOT; break` stub halfwords (`6bNN e805`)
finds slot `0x42` only in `mengine.ap`, slot `0x43` only in `mmm_mp.al`, and slot
`0x40` in `manager.ap`, `music.ap`, `udisk.ap` and `usound.ap`. The PD196
`api.a` names these slots `mmm_mp_cmd` (`0x42`), `audio_decoder_cmd` (`0x43`)
and the `mmm_id/mr/vp` command family (`0x40`). So `mengine.ap` calls slot
`0x42`, whose body is probably `mmm_mp.al`, and `mmm_mp.al` calls slot `0x43` (the
decoder side). No file has a header slot byte of `0x40..0x43`: the `.al`
members are registered by the loaders in operations 1 and 2, not by a slot
header. The mapping is not proven.

### `manager.ap` module `0x40`, selector 3

`manager.ap` (SHA-256
`d94d2406d5e88efee1ffacff2d399ce7d865410ac7458efdb9f185eae359af7a`)
contains a resident import stub at `0xbfc13df0` with the exact MIPS16 bytes
for `li v1,0x40; break 0`. `FUN_7f296200` calls it in a polling loop with
`a0=0xff00`, `a1=&byte`, `a2=4`, and `a3=3`. A nonzero result leads to a
kernel delay request `(5,0,0,0x31)` before polling again; zero exits the loop
and returns the byte. The caller `FUN_7f296244` stores that byte at the manager
state pointer's `+0x14`.

`tools/ghidra/run_manager_module40_op3_probe.sh` executes the real polling-loop
instructions. With synthetic module returns `1` then `0`, it observes two
module calls and one kernel delay. The M30 code's control flow and arguments
are VERIFIED; what selector 3 means and what the module does with `0xff00` are
UNKNOWN. The PD196 SDK groups slot `0x40` under `mmm_id/mr/vp` commands, which
is only an SDK hint, not an M30 semantic identification. Static decompile of
the caller `FUN_7f1d6200` shows it invokes `FUN_7f296244` for incoming message
`0x208`, then copies the returned byte to the response structure at `+4` and
calls a kernel service. This ties the poll to the `0x208` request/response path;
the message's external meaning remains UNKNOWN. The host break-0 boundary
classifies module id `0x40` as observed but leaves `service_effect()` unresolved,
so this evidence does not add a guessed module result. Reproduce the poll with:

```sh
bash tools/ghidra/run_manager_module40_op3_probe.sh
```

## aud_dev table 18 internal state

`tools/sim/auddev_dae_update.py` (tests `test_auddev_dae_update.py`) encodes the
six-run probe matrix: `cfg+0x3a` is 1 only at or below 48000 Hz, `cfg+0x28` is 1
at or below 48000 Hz, `cfg+0x40` is copied from `dae+0x0c` and cleared above
48000 Hz, and the 16 bands are copied at every rate. Paths that call ROM
services or adjust gains raise `NotImplementedError`.

## Kernel operation `0x21` callback registry

Input: community `kernel.drv`, SHA-256
`58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6`.
The operation table entry at file offset `0x284` is `0x1f0c9255`; the bank
table resolves it to bank A3, file offset `0x1654`, window address `0x9255`
(MIPS16-tagged). Its body is at `0x9254`.

- **VERIFIED, M30 code and hash-pinned MIPS16 p-code:**
  `tools/ghidra/run_kernel_timer_registration_probe.sh` executes the body. It
  searches six 8-byte entries at `0x9fc1a9ec`, then five at `0x13da0`. On the
  first entry whose halfword at `+4` is zero, it stores `a0` at `+0`, copies
  `a1` to both `+4` and `+6`, calls IRQ restore, and returns the slot index
  `0..10`. If all entries have nonzero `+4`, it calls the debug-print helper
  and returns `0xffffffff`. With `a1=0`, a following registration reuses and
  overwrites the same first entry; therefore zero is the observed empty-slot
  marker.
- **VERIFIED, M30 code and hash-pinned MIPS16 p-code:** operation `0x22` at
  bank-A3 entry `0x92f8` clears the complete selected 8-byte record and returns
  zero for indices `0..10`. Index `11` reaches the debug-print boundary and
  returns `0xffffffff`. The expanded
  `tools/ghidra/run_kernel_timer_registration_probe.sh` runs both operations;
  IRQ save/restore and debug print remain synthetic.
- **VERIFIED, static decompile:** `FUN_bfc084ec` walks five 8-byte records at
  `0x13da0`. For each record with nonzero `+4`, it decrements `+6`; when that
  reaches zero it reloads `+6` from `+4` and calls the function pointer at
  `+0`. This is a consumer of the low-address five-entry table. The six-entry
  table at `0x9fc1a9ec` has no consumer identified in this pass.
- **VERIFIED, MIPS16 p-code with synthetic callbacks:**
  `tools/ghidra/run_kernel_timer_callback_consumer_probe.sh` executes
  `FUN_bfc084ec` for three consecutive calls. With periods/countdowns
  `(2,2)`, `(1,1)`, `(3,1)` and an inactive fourth slot, callback order is
  `B,C`, then `A,B`, then `B`; expired countdowns reload from the period field.
  The callback targets are intercepted synthetic stubs, so this confirms the
  table algorithm and call order, not callback code or a real timer event.
- **INFERENCE:** the PD196 kernel enum names index `0x21` `SET_IRQ_TIMER1`.
  This is naming support from another firmware, not an M30 semantic proof.
- **UNKNOWN:** which runtime event calls `FUN_bfc084ec`, what the five-entry
  countdown units represent, who consumes the six-entry table, and what the
  duplicated `a1` fields mean beyond their observed storage. The consumer
  probe directly enters the function; it does not establish its runtime caller.
  IRQ save/restore, debug print, and callback targets are synthetic.

Reproduce with:

```sh
bash tools/ghidra/run_kernel_timer_registration_probe.sh
```

## Banked op targets that are not inside a SAVE function (2026-12-08)

`tools/ghidra/RunKernelOpTargetListing.java` resolves all 34 banked op targets in
`kernel.drv` and finds a `SAVE` based function start for 28 of them. The other
six (op `0x04`..`0x07`, `0x0c`, `0x39`) were checked by hand against the bank
bytes (file offsets below are in `kernel.drv`):

| Op | Target pointer | Bank offset | File offset | First halfword | First return-like halfword |
|---|---|---|---|---|---|
| `0x04` | `2f049401` | `0x000` | `0x2a00` | `ec11` | `e820` at `+0x1e` |
| `0x05` | `2f0494b9` | `0x0b8` | `0x2ab8` | `ec11` | `e8a0` at `+0x1e` |
| `0x06` | `2f0494f1` | `0x0f0` | `0x2af0` | `ec11` | `e8a0` at `+0x1e` |
| `0x07` | `2f049529` | `0x128` | `0x2b28` | `ec11` | `e8a0` at `+0x1e` |
| `0x0c` | `1f009001` | `0x000` | `0xe00` | `ec11` | `e820` at `+0x1a` |
| `0x39` | `1f1090a1` | `0x0a0` | `0x18a0` | `67c4` | `e820` at `+0x32` |

* **VERIFIED (bytes):** `ec11` disassembles as the MIPS16e `zeb` (zero-extend
  byte) of `a0`; five targets start with it and `0x39` starts with `move`. None
  starts with `SAVE` (`0x64xx`), and each has a `jr ra` (`e820`, followed by a
  delay-slot store) or `jrc ra` (`e8a0`) within `0x1a..0x32` bytes.
* **VERIFIED (bytes):** For every target except the two at bank offset `0` the
  bytes directly before it are literal-pool words (for example `9fc1aaec`,
  `c00a0074`, `00013d20`, `9fc1a8a8`), the pattern a MIPS16 compiler leaves after
  a function's return.
* **INFERENCE:** All six are prologue-less leaf function entries; the first
  four listed take a byte argument (`zeb a0`) and index a table (`sll`/`addu`
  then a store, in ops `0x05`..`0x07`). Ops `0x04` and `0x0c` start at the bank
  start. The SDK-hint names (`FREE_CODEC`, `FREE_MMM`, `BANK_FLUSH`,
  `DETECT_DISK`, `FREE_DMA_CHAN`, `GET_GWDATE`) are not confirmed by this.

## Reproduction

```sh
PYTHONPATH=tools/sim python3 -m unittest test_driver_bank_table test_kernel_ops \
  test_dae_shm_flow test_auddev_dae_update
bash tools/ghidra/run_kernel_shm_ops_probe.sh
bash tools/ghidra/run_mmm_pp_dsp_select_probe.sh
bash tools/ghidra/run_config_item96_shm_probe.sh
bash tools/ghidra/run_config_to_mengine_dae_chain_probe.sh
```
