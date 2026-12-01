# Kernel exception dispatch matrix

The extracted `ker_init.bin` constructor at `0xbfc32bc8` initializes the real
exception table at `0x9fc1a9a4`; the extracted `kernel.drv` vector at
`0xbfc08180` indexes it with `Cause & 0x7c`. I extended the existing composed
Ghidra p-code probe to execute that constructor once, then exercise vector
dispatch for every exception code 0–13 with the corresponding cause bits and
unrelated high/low cause bits set.

The table values and observed dispatch targets are:

| ExcCode | Handler pointer | ISA tag | Frequency in table |
|---:|---:|---|---|
| 0 | `0xbfc19624` | MIPS32 | one slot |
| 1–8 | `0xbfc19a75` | MIPS16 | default handler |
| 9 | `0xbfc06f18` | MIPS32 | one slot |
| 10 | `0xbfc195d4` | MIPS32 | one slot |
| 11–13 | `0xbfc19a75` | MIPS16 | default handler |

For each code, the probe checks the constructor-produced slot against this
table, runs the vector until its selected handler address, and verifies the
saved EPC, RA, and full Cause word at `0x13dcc`, `0x13dd0`, and `0x13dd4`.
The first failed matrix attempt exposed the MIPS16 mode requirement for the
default handler: its tagged pointer is odd (`0xbfc19a75`) while the emulator's
canonical PC is `0xbfc19a74`. The probe now sets the matching Ghidra ISA context
and compares the canonical PC while retaining the tagged pointer in its
reported matrix.

Reproduce against the local 2025-06-26 extracted members:

```sh
bash tools/ghidra/run_kernel_initialized_exception_probe.sh \
  /path/to/hash-matching/kernel.drv \
  /path/to/hash-matching/ker_init.bin
```

The observed run passed all 14 cases. The kernel and init members have the
same SHA-256 values in the eight locally checked dated corpora:
`kernel.drv` `58f9d0c6…05d8bd6` and `ker_init.bin`
`f4c62848…47492ec8`. This establishes the matrix for those byte-identical
members, not for every possible M30 firmware revision.

**Limits:** this is Ghidra p-code execution of extracted code with synthetic
CP0 inputs and RAM. It observes dispatch only up to each selected handler;
none of the handlers, fixed ROM, or real exception entry conditions were
executed. It identifies routing, not handler semantics, hardware exception
behavior, or boot-time invocation.

## Extracted alternate exception-stack selector

The neighboring MIPS32 code at `0xbfc340a4` reads a stack-table index from
`0x9fc1a495`, loads the corresponding word from `0xbfc19974 + index*4`, and
compares it with `sp & 0x3ffff`. A hash-pinned Ghidra p-code probe executes the
real instructions with RAM-backed globals/table and stops at the fixed-ROM
boundary `0xbfc05f90`.

With a synthetic table word of `0x12000`, masked `sp=0x11fff` and equality
`sp=0x12000` both take the alternate-stack path; `sp=0x12001` takes the direct
path. This confirms the strict comparison: `table_word < masked_sp` selects
the direct path, while equality selects alternate-stack setup. In that setup
the code decrements the next-stack pointer at `0x9fc1a8a0` by 184 bytes, moves
`sp` to the previous pointer minus four, stores the old `sp` there, and
increments bytes at `0x9fc1a493` and `0xbfc19930`. The table index byte remains
unchanged in these profiles.

The same selector was then executed natively on QEMU Malta with the
hash-matching `ker_xsys.bin`. The BIOS fixture keeps the real table read at
`0xbfc19974` and substitutes only the six `lui` operands that address
writable globals (`0x9fc1a495`, `0x9fc1a493`, `0x9fc1a8a0`, and
`0xbfc19930`) so those accesses land in Malta RAM. It places a return-only
stub at the fixed-ROM boundary `0xbfc05f90`. QEMU 24Kf and 34Kf both passed
four cases: at index 0, below and equal use alternate-stack setup while above
takes the direct path; at index 1, a different table entry selects the direct
path. For the index-1 discriminator, table[0]=`0x12000`, table[1]=`0x10101`,
and masked SP=`0x11000`; reading entry 0 or an unaligned table word by mistake
would switch stacks. The asymmetric bytes also make the tested endianness
observable through the branch outcome.
Assertions cover final SP, saved old SP, updated stack-top pointer, both
counters, unchanged index, and the direct-path canary/state.

This is real extracted MIPS32 execution under compatible generic MIPS CPUs,
with synthetic RAM globals/table threshold and an instrumented ROM boundary.
It does not execute the unavailable exception handler or establish Malta as
an ATJ2127 model, real boot-time global values, caller flow, or hardware
effects. The harness polls Malta's 16550 THRE status before each serial result
byte. Reproduce with:

```sh
python3 tools/emu/run_malta_xsys_stack_probe.py /path/to/hash-matching/ker_xsys.bin
```

Reproduce with:

```sh
bash tools/ghidra/run_ker_xsys_alternate_stack_probe.sh \
  /path/to/hash-matching/ker_xsys.bin
```

This establishes the extracted selector's branch and memory effects for the
tested synthetic table values. It does not identify the table's real contents,
the meanings of the two counters, how callers reach this code, the writable
hardware mapping of `0xbfc19930`, or the fixed-ROM handler's behavior.

## Extracted `ker_xsys` exception-entry frame stores on Malta

QEMU Malta also executes the separate real MIPS32 entry at `0xbfc34074`. The
harness maps virtual pages `0x12000/0x13000` to Malta RAM, seeds five words at
`0x13dcc..0x13ddc` with a canary, sets CP0 EPC to `0x80001234`, and calls the
entry directly. The code stores that EPC at `0x13dd8`, stores its call-return
RA at `0x13ddc`, and jumps to a return-only stub at the fixed-ROM boundary
`0xbfc06d6c`. Both QEMU 24Kf and 34Kf pass: the first three seeded words remain
untouched and the final two contain the expected EPC/RA. Reproduce with the
same Malta probe command above.

This executes the extracted frame-producing instructions, but it does not
raise a hardware exception or reproduce the natural caller, Cause, kernel
vector sequence, or fixed-ROM handler. In particular, it does not establish
that this entry leads to `FUN_bfc344f4`; that call edge remains unresolved.

## Malta QEMU vector-to-entry composition with a synthetic slot-9 bridge

The Malta exception-vector probe now has an optional `--xsys` mode. It raises
a real QEMU `break 0`, executes the hash-pinned `kernel.drv` vector at
`0xbfc08180`, and reads slot 9 from the BIOS-mapped exception table. The
builder seeds that slot with the constructor-observed value `0xbfc06f18`.
At that address, a synthetic direct-jump bridge enters the hash-pinned
`ker_xsys.bin` prologue at `0xbfc34074`; this replaces the unavailable fixed
ROM handler for the experiment and is not a recovered call edge.

The vector writes EPC, interrupted `$ra`, and Cause to `0x13dcc..0x13dd4`.
The real xsys entry then appends CP0 EPC and `$ra` at `0x13dd8/0x13ddc` and
jumps to a harness checkpoint at `0xbfc06d6c`. Since both the bridge and the
vector transfer use `j`/`jr` without linking, the seeded interrupted `$ra`
remains `0x12345678`; the probe asserts it in both RA frame slots. It also
checks the EPC values and canaries at `0x13dc8` and `0x13de0`. QEMU 24Kf and
34Kf pass. Reproduce with:

```sh
python3 tools/emu/run_malta_exception_vector_probe.py \
  /path/to/hash-matching/kernel.drv \
  --xsys /path/to/hash-matching/ker_xsys.bin
```

This composes the extracted vector and entry instructions under a real QEMU
exception event. The slot-9 table value is seeded, the ROM bridge and final
checkpoint are synthetic, and the firmware's actual handler-to-entry
relationship, constructor invocation, complete device boot, and ATJ2127
hardware behavior remain unknown.

## Malta QEMU constructor-to-entry composition

The constructor/vector probe also accepts `--xsys`. In one Malta run it
executes hash-pinned `ker_init.bin` constructor `0xbfc32bc8` and its real
MIPS16 table setter, then checks slots 0–13 and unchanged sentinels at 14
and 31. A real `break 0` executes the extracted `kernel.drv` vector, which
selects the slot-9 value produced by that constructor. An explicit synthetic
bridge at the selected `0xbfc06f18` transfers to the unmodified, hash-pinned
`ker_xsys.bin` entry `0xbfc34074`. The vector's three frame writes, the
entry's two frame writes, and both adjacent guards pass on QEMU 24Kf and
34Kf. Run it with:

```sh
python3 tools/emu/run_malta_constructor_vector_probe.py \
  /path/to/hash-matching/kernel.drv \
  /path/to/hash-matching/ker_init.bin \
  --xsys /path/to/hash-matching/ker_xsys.bin
```

The harness calls the constructor itself. Two audited table-pointer bases
are redirected into RAM; the constructor's `0xbfc32c5c` continuation is
replaced with a jump to the checker. The fixed-ROM slot-9 bridge and
`0xbfc06d6c` checkpoint are synthetic. This confirms the extracted
constructor, vector, and entry are compatible in one run; it does not recover
the missing ROM handler-to-entry edge or device boot order.

## Extracted five-word exception-frame consumer

The hash-pinned `ker_xsys.bin` also contains MIPS16 function
`FUN_bfc344f4`. Its literal at `0xbfc34554` is `0x00013dcc`; the following
literal at `0xbfc34558` is the tagged callback pointer `0xbfc04841`. A
read-only Ghidra decompile shows a five-iteration loop that calls that pointer
with a descriptor at `0xbfc3454c`, the next 32-bit word beginning at
`0x13dcc`, and argument `2`. The descriptor bytes are `exc:`. The five reads
therefore cover `0x13dcc..0x13ddc`: the three words saved by the kernel
exception vector and the EPC/RA pair saved by the `ker_xsys` entry. The
function checks bit 1 of the word at `0x9fc1aa5c`: clear writes `0x5d` and set
writes `0x69` to MMIO address `0xc012001c`. The kernel-init trace independently
shows a write of `1` to that address, but does not identify the peripheral
function. These byte values' hardware effect is still unknown.

The real MIPS16 function was run in Ghidra p-code with five distinct seeded
words and a synthetic callback stub replacing the unavailable ROM callback.
The probe observed five calls in order, each with the expected frame word,
descriptor, and width argument, and verified canaries immediately before and
after the frame. Two RAM-backed status/MMIO profiles then confirmed the real
code writes `0x5d` when bit 1 is clear and `0x69` when it is set. This models
the address as RAM; it does not simulate the peripheral. Reproduce with:

```sh
bash tools/ghidra/run_ker_xsys_exception_frame_probe.sh \
  /path/to/hash-matching/ker_xsys.bin
```

This establishes the extracted consumer's frame-reading and callback ABI,
plus its conditional values written to the MMIO address, under synthetic
callback and RAM-backed MMIO. It does **not** establish that the missing fixed
ROM handler calls this function or that it is the ExcCode 9 path. A
direct-pointer scan of the locally extracted members found no reference to
`0xbfc344f4`; an indirect ROM call remains possible.

## Shared ROM diagnostic-callback hypothesis

The same hash-pinned member contains MIPS16 function `FUN_bfc3416c`. Its
guard-failure branch loads the same callback pointer literal, `0xbfc04841`,
and calls it with the descriptors `sp ` and `stk overflow`, each paired with
a 32-bit value and argument `2`. It then calls the default handler at
`0xbfc19a75`. The runner decompiles this function and checks both call shapes;
the byte strings and callback pointer are also checked against the pinned
input. `FUN_bfc344f4` uses the same callback with descriptor `exc:` and five
words from the exception frame.

These independent call shapes make a diagnostic formatting/emission helper
the strongest current interpretation for the ROM callback at `0xbfc04840`.
Its ROM body is unavailable, so the exact formatting contract and output
destination remain unknown.

The hash-pinned p-code probe now also executes the actual extracted
`FUN_bfc3416c` instructions through its guard-failure branch. It seeds the
function's low-RAM lookup table and state flag to force that branch, and uses
synthetic MIPS16/MIPS32 stubs for unavailable fixed-ROM services: the stack
classification call, a returned stack value, and the diagnostic callback. It
observes two callback entries with `(descriptor, value, 2)`:
`(0xbfc341d0, 0x200, 2)` and `(0xbfc341d4, 0x55, 2)`, then reaches the canonical
default-handler PC `0xbfc19a74`. The guard branch also clears bit 8 in the
seeded word at `0x9fc1a9e8`.

This confirms the extracted branch's control flow, argument preparation, and
state write for this synthetic profile. The ROM stubs supply the values that
select the branch; the test does not establish their real return values, run
the diagnostic ROM body, or prove that firmware naturally reaches this
branch. The full callback-output and fixed-ROM semantics therefore remain
unknown.

The probe isolates the two guard conditions. With a matching guard word, a
synthetic stack distance of `0x93` takes the failure path, while `0x94` returns
normally without diagnostics and preserves the state word, confirming the
extracted strict `< 0x94` comparison. With distance `0x180` but a mismatched
guard word, the failure path also runs. These controlled profiles verify both
failure causes and the boundary in the extracted instructions; the ROM
service's real return value and natural input state remain unverified.

The exact `ker_xsys.bin` SHA-256 above is shared by the locally available
dated extracted corpora from 2022-09-14 through 2025-06-26 that contain this
member. A raw little-endian literal scan across the local extracted corpus found
neither tagged nor untagged entry pointer for these functions. This is bounded
negative evidence: a computed address, resident dispatch, or missing fixed-ROM
call can still reach either function. It means the local extracted code does
not currently provide the missing caller edge.


## Task guard / exception-selector cross-check

The op-0x4a p-code probe derives the guard word for its synthetic descriptor as
(stack_top - size + 0xc0) & 0x3ffff. I extended the extracted ker_xsys
alternate-stack selector probe to seed that same value at 0xbfc19974 + 3*4 and
set the selector byte at 0x9fc1a495 to 3. With masked SP one below 0x1ba00 and
equal to it, the selector takes the alternate-stack path; one above takes the
direct path. The default index-0 profiles still pass.

This cross-checks two extracted address/data conventions using a synthetic
shared table and synthetic selector byte. It supports the inference that the
op's per-ID guard word is consumable by the exception selector when the byte
index matches. It does not prove any natural path writes selector index 3 to 0x9fc1a495, that
a task ID is the same value as this selector index, that the runtime mapping
is identical, or how many guard entries are allocated.
The selector's real callers and ROM behavior remain unknown. Reproduce with
bash tools/ghidra/run_ker_xsys_alternate_stack_probe.sh
<hash-matching-ker_xsys.bin>.


### Chained task-writer to exception-selector probe

Reproduce the two-stage Ghidra run with:

```sh
bash tools/ghidra/run_task_guard_bridge_probe.sh
```

The wrapper hash-checks the extracted `kernel.drv` and `ker_xsys.bin`. It
executes the real extracted op-`0x4a` body in MIPS16 p-code with synthetic
lookup slot 2 and writer task ID 31, reads the resulting guard word from the p-code
memory image, then passes that observed word to a second Ghidra run of the
real extracted MIPS32 selector with synthetic selector index 31. The two numeric inputs are deliberately equal in this harness; no natural task-ID to selector-index link has been established. For the fixed descriptor, the writer emits
`0x1ba00`; the selector receives index 31 and that value and takes alternate
stack at masked SP `0x1b9ff` and `0x1ba00`, and the direct path at
`0x1ba01`. The wrapper and both individual runs pass.

A separate REA/Ghidra analysis of ker_init.bin identifies FUN_bfc334b0 as a selector writer: it computes a selector from state and fixed-ROM table bytes, then stores it at 0x9fc1a494 and 0x9fc1a495. FUN_bfc33500 initializes these fields. The fixed-ROM table contents are unavailable, so the natural selector value and any relationship to task IDs remain unknown.

This is a value bridge between two independent emulator runs, not one shared
RAM image. The selector-index byte and stack pointers are synthetic; the op's
ROM lookup, fill and task-create services remain synthetic. The result
corroborates the address/data convention across extracted code, but does not
prove real table allocation, scheduler linkage, natural exception state, ROM
behavior or ATJ2127 hardware behavior.


## Signed selector-index byte

Binutils disassembly of the hash-pinned ker_xsys.bin confirms that the selector
loads 0x9fc1a495 with signed MIPS lb, shifts the sign-extended value left by
two, and adds it to 0xbfc19974 before the word load. The p-code probe now
distinguishes signed from unsigned indexing: for indices 0x80 and 0xff it
places different threshold sentinels at the signed and unsigned candidate
addresses, then executes the real selector at an SP equal to the signed-entry
threshold. Both runs take the alternate-stack path using the signed address:
index 0x80 reads 0xbfc19774 (base - 0x200); index 0xff reads 0xbfc19970
(base - 4). The unsigned decoys are one byte threshold lower and would select
the direct path. The hash-pinned wrapper asserts both branch outcomes and
effective addresses.

This proves the extracted selector's signed-byte address calculation for these
synthetic inputs. It does not establish that the natural selector ever takes a
high-bit value. The extracted ker_init function at 0xbfc334b0 computes this
byte from two unavailable fixed-ROM table lookups and stores it at
0x9fc1a495; those table bytes and the runtime value range remain unknown. If a
high-bit value occurs, the selector reads before 0xbfc19974; index 0xff lands
inside the preceding 8-slot task-record region at 0xbfc19970. Whether that
alias is intentional or reachable is unresolved. Reproduce with
bash tools/ghidra/run_ker_xsys_alternate_stack_probe.sh.


## `ker_init` selector-builder p-code differential

The hash-pinned `ker_init.bin` function at `0xbfc334b0` is MIPS16e. The new
Ghidra p-code probe executes its real instructions, including the local
`FUN_bfc33024`, and stops at the absent fixed-ROM service `0xbfc06180`:

```sh
bash tools/ghidra/run_kernel_init_selector_probe.sh
```

The six profiles verify that a nonzero state byte at `0x9fc1a491` takes the
early return without changing the selector/descriptor sentinels. With that
guard clear, changing the synthetic first ROM lookup from 2 to 3 changes the
selector from `2*8+3=19` to `3*8+3=27`; keeping the first lookup at 2 while
changing the second lookup from 3 to 4 changes the selector from 19 to 20.
Boundary profiles produce `31*8+7=255`, then `32*8+0=256`, which is stored as
selector byte `0`; the descriptor lookup follows that truncated byte and reads
the synthetic table entry at index 0. At the fixed-ROM edge the real caller has
switched from MIPS16e to MIPS32 with RA `0xbfc334f3`; the guard path returns in
MIPS16e to the synthetic caller RA `0x00700101`.
Each selected synthetic descriptor word is copied to both `0x9fc1a49c` and
`0x9fc1a4ac`, while the selector is copied to `0x9fc1a494` and `0x9fc1a495`.
The runner hash-checks the input and verifies it remains unchanged.

This is a differential execution of the real selector-building caller under
explicit synthetic state and fixed-ROM bytes. It confirms the table-to-selector
data flow, byte truncation, mode transition, and early-return guard in the
extracted instructions. It does not
recover the missing ROM table, identify the state fields' natural producer,
establish a natural selector value, execute `0xbfc06180`, or prove device boot
behavior. In particular, synthetic byte choices must not be read as the real
selector range. The examined file SHA-256 is
`f4c62848fb06ccbe6fba4323c4e29e46791c1abb25af648f0518eb0747492ec8`.
