# `mmm_bp.al` terminal state and `music.ap` mode-4 advance

## Result

The investigated binaries do **not** establish a path from the `mmm_bp.al`
status-3 terminal branch to `music.ap`'s mode-4 track-index advance. The
strongest current result is a bounded negative one: the two recovered paths
terminate or dispatch through separate state and resident-service boundaries,
and the hash-pinned modules contain no aligned direct pointer/state literals
joining them. This does not exclude computed pointers, runtime-populated
callback tables, or a resident service translating decoder state into a music
event.

## Evidence on each side

In `mmm_bp.al`, `FUN_bfc216a8` reads status indirectly through the pointer at
the decoder context's `+0xd0`. If it reads `3`, it stores state `2` in the
context at `+0x24`, copies two halfwords from the object referenced at `+0x78` to
`+0xdc/+0xde`, and returns. That branch contains no direct call to the
`music.ap` advance callback or to a callback slot. A preceding call to
`FUN_bfc27520` processes the decoder input ring; it is not an output-drain or
track-advance callback. The verified instruction order and callback findings
are in [the decoder fade note](findings-mmm-bp-fade.md).

In `music.ap`, `FUN_400d4edc` loads the EOF/tick callback pointer from literal
`0x400d509c` and calls `FUN_40494e94`. At the final-item boundary, community
mode 4 reaches `FUN_405151a0(0)` and updates the music selection; stock mode 4
takes the end-notification/UI route. The dynamic probe supplies a synthetic
progress value through the shared resident service at `0xbfc164dc`; playback
RAM and that service result are controlled inputs. The entry has five
verified `music.ap` call sites, including a distinct two-argument caller; the
`usound.ap` and `udisk.ap` callers also pass event/result buffers. It is not
established as a dedicated snapshot API. Thus the call into mode 4 is real AP
execution, but the decoder status is not among the probe's inputs. See
[the ASRC/EOF note](findings-asrc-drain.md).

The two contexts are distinct in the recovered image references: `mmm_bp.al`
uses its context/callback slots rooted at `0x9fc21b00/0x9fc21b04`, while the
music/engine path uses its separately recovered playback-state objects. The
status-3 branch does not visibly publish its status into the music AP's
mode/index fields. No direct reference to the decoder entry `0xbfc216a9` or
its context/callback slots was found in `music.ap`, `mengine.ap`, or
`mmm_mp.al`; no direct music/engine state literal was found in `mmm_bp.al`.

## Reproducible bounded check

With the extracted stock/community firmware trees available locally:

```sh
python3 tools/ghidra/check_mmm_bp_music_bridge_literals.py /path/to/analysis
bash tools/ghidra/run_mmm_bp_fade_probe.sh /path/to/analysis/community/fw/mmm_bp.al
M30_REPO_ROOT=/path/to/repository bash tools/ghidra/run_asrc_music_tick_probe.sh
```

The scanner pins SHA-256 for `music.ap`, `mengine.ap`, `mmm_bp.al`, and
`mmm_mp.al` in both variants, then scans aligned little-endian 32-bit words
for the direct code/context/state literals listed above. Both variants pass
with no direct cross-module literal hit. Its scope is deliberately narrow: it
does not disassemble every import table or rule out unaligned/computed values.
The other two commands recheck the decoder terminal code and the real
music-tick-to-mode-4 callback edge; both use only local firmware inputs and
disposable Ghidra projects.

## `mmm_mp.al` state word at context `+0xd0` (decompile, 2026-12-01)

The music path loads `mmm_mp.al`, not `mmm_bp.al` (see
[the module-selection note](findings-mmm-module-selection.md)). Its own context
has a state word at `+0xd0` with an error code at `+0xd4`. All writers below are
VERIFIED from the community `mmm_mp.al` decompile; the state names are
INFERENCE from the transitions:

| Writer | Effect |
| --- | --- |
| PLAY handler `FUN_68012da0` (command `0x19`) | refuses to start if the word is nonzero (error code to `+0xd4`, word stays at 3); on success writes 1 and sets `+0x18c = 1`; a failed start writes an error code to `+0xd4` and the word 3 |
| STOP `FUN_6801301c` (command `0x1a`) | if the word is neither 0 nor 3, waits until it becomes 0 or 3, then writes 0 |
| CLEAR_FILE `FUN_68013108` (command `0x12`) | writes 3, waits, then writes 0 |
| worker task `FUN_bfc137d4` (registered with op `0x4a`) | while the word is not 3 and `+0x18c != 0` calls the decode step `FUN_bfc13694` |
| decode step `FUN_bfc13694` | result 1 (normal end of data): writes 0 and clears `+0x18c`; any other nonzero result: writes 3, clears `+0x18c`, returns -1 |

So in `mmm_mp.al` the word reads 0 idle, 1 playing, 3 stopped on an error or a
forced stop, and a normal end of stream returns it to 0 without passing
through 3. This is an integer in the context, not a pointer. The `mmm_bp.al`
reader `FUN_bfc216a8` dereferences a pointer at its own context's `+0xd0` and
treats 3 as terminal; whether a bridge exists between the two layouts is
UNKNOWN (different modules, different contexts). Who polls the word on the
engine side, and so how MEngine learns about a normal end, is the open
question; it is not shown by these functions.

### Engine side: the status poll (decompile, 2026-12-01)

`mmm_mp.al`'s entry `FUN_bfc13864` handles command `0x1c` itself (the public
SDK enum names it `GET_STATUS`; a hint only): it copies a `0x18`-byte block to
the caller, built from the context as `+0xd0` state, `+0xd4` error code,
`+0xd8` = context `+0x140`, `+0xdc`/`+0xe0`/`+0xe4` = context `+0x104`/`+0x108`/
`+0x10c`. Command `0x1d` returns `+0xd4` alone.

MEngine's resident poller `FUN_bfc11504` is reached through the MEngine task loop
`FUN_bfc117d0`: `FUN_60051278` makes a computed call through the literal at
`0x600513b0` to `0xbfc117d1`, and Ghidra resolves the call target to
`FUN_bfc117d0`. That loop checks byte `0x9fc15c3e`; when it is 1, it clears the
byte and calls `FUN_bfc11504`. `FUN_60051034`, called immediately before that
computed callback, writes 1 to the same byte. The loop then waits for events and
delays with kernel op `0x31`. This is a direct MEngine task/event-loop path, not
a ROM callback hypothesis. VERIFIED static decompile and references; repeated
poll scheduling after the initial flag clear is UNKNOWN.

`FUN_bfc11504` issues command `0x1c` and acts on the state word (names are
INFERENCE):

- State 1 with the engine byte at `*0xbfc11798 == 2`: a stall counter counts
  polls in which the fourth word (a position, in milliseconds by the 11000 and
  2000 comparisons) did not change while it lies between 2000 ms and the total
  length minus 2000 ms; twelve in a row make the poller treat the state as 3.
  When the engine byte at `+4` of a second block is 3 and the position has
  advanced by 11000 ms past a recorded start, it sends `{0, 4, 0}` (preview-style
  advance).
- State 0 while the engine byte is 2 or 4 (a track that was playing has ended)
  and a flag byte `+6` is 0: if byte `+2` is 0 and the position is within 5000 ms
  of the total length, it steps the stored position up by `0xfa` (250 ms) per poll
  until it reaches the total, otherwise it sends `{0, 4, 0}`; with byte `+2` equal
  to 1 it sends `{0, 4, 2}`, any other value `{0, 3, 3}`.
- State 3 resets engine bytes (error path).

So a normal end of data reaches the poller's indirect MEngine file-switch call,
not `mmm_mp.al` itself. The repo's earlier `{0x304, payload 0x44}` finding is a
different edge (UI tick to the mode-4 callback).

### Poller task wiring (static MIPS16 decompile and references, 2026-12-02)

The community `mengine.ap` SHA-256 is
`b569605e9f66ef94023cf82d665ae119f6bbb7ed0c9d8f5e6c5be867ce91be49`.
Its resident image maps file offset `0x800`, length `0x7d0`, to `0xbfc11500`,
so `FUN_bfc117d0` and `FUN_bfc11504` are present in this AP image despite their
`0xbfc...` addresses. `FUN_60010d30` registers task entry `FUN_60010d00` with
kernel op `0x4a`; the task entry calls `FUN_60051278`. When SHM id 3 attaches,
`FUN_60051278` initializes the MEngine state through `FUN_60051034`, then
indirectly calls the resident `FUN_bfc117d0` entry. The registration probe
verifies the task record with synthetic service results; the call chain and
poller gates here are static, not a full task p-code run.

### Stock/community end-position difference (MIPS16 p-code, 2026-12-02)

The stock `mengine.ap` SHA-256 is
`1340bac3cb68043f7a9651ee7959c2f502e6759c7debe0626f07ef9231896d4d`.
Comparing `FUN_bfc11504` in stock and community shows a different decision in
the state-0, engine-state-2/4, byte-`+6`-zero path above. For selector byte
`+2 == 0`, both use a 5000 ms window and a 250 ms position step, but:

- Stock requests `{0, 4, 0}` when position equals total length or is earlier
  than `total - 5000`; otherwise it advances position by 250 ms and clamps it
  to total.
- Community advances and clamps only when MMIO bit `0x8` is clear and position
  is at least `total - 5000`; otherwise it requests `{0, 4, 0}`.

Selector byte `+2 == 1` instead requests `{0, 4, 2}`; values `2`, `3`, and
`0xff` request `{0, 3, 3}` in both images. These selector branches do not use
the stock/community position rule above.

The literal at `0xbfc117c8` resolves to MMIO address `0xc0160050`; the meaning
of bit `0x8` is UNKNOWN. The cross-build difference is VERIFIED by static
decompile and real-code p-code execution, not as a device-visible playback
effect. Whether it changes auto-advance or audible playback depends on MEngine
helper outcomes and hardware state, which remain UNKNOWN.
`tools/sim/mengine_file_switch.py` models only this branch decision, with
`mmio_flags` supplied by the caller. In the
community image, `0xbfc117a8` contains the MIPS16 pointer `0x60191369` to
`FUN_60191368`; the poller's `(0, 4, 0)` call therefore enters the existing
MEngine file-switch function with switch mode 4 and requested mode 0. The
function's helper outcomes remain synthetic in its p-code probe, so the actual
track advance is not established by this link alone.

The hash-pinned p-code probe executes the real `FUN_bfc11504` body in both
images. Eight scenarios per image cover just before the 5-second window, its
inclusive boundary, exact end, MMIO bit `0x8` set, selector byte `+2` values
`0`, `1`, `2`, `3`, and `0xff`. All sixteen observed position updates and
transition calls match the host model.
At exact end with selector zero and MMIO bit clear, community clamps at total
and makes no transition call; stock makes the `(0, 4, 0)` call. With selector
zero and bit `0x8` set inside the window, community calls `(0, 4, 0)` while
stock advances by 250 ms. Selector one sends `(0, 4, 2)` and selectors `2`,
`3`, and `0xff` send `(0, 3, 3)` in both images.

For these runs the command-`0x1c` status/position response was injected as
status zero plus the selected position. The MMIO word at `0xc0160050` was
synthetic, and the indirect file-switch call was recorded and returned zero;
the actual meaning of the MMIO bit, poll scheduling, message delivery, and
playback effect remain UNKNOWN. Reproduce with
`bash tools/ghidra/run_mengine_end_position_poll_probe.sh community` and the
same command with `stock`.

For selector zero, the bounded host sequence model makes one practical
consequence explicit: if the poller's outer gates keep passing and MMIO bit
`0x8` stays clear, the community branch advances in 250 ms steps to the exact
total and then keeps returning that same position without calling the
file-switch function. Stock requests `(0, 4, 0)` on the following poll. This
is a branch-level prediction, not a device result; the MMIO bit meaning,
repeated scheduling, and callee outcome remain unknown.
`mengine_end_position_poll_sequence` exposes this case for bounded host-side
regression checks.

Reproduce the address and call-site checks with `LoadAP.java` followed by
`DumpAt.java 0x60051278,0x60051034,0xbfc117d0,0xbfc11504`,
`DumpRefsTo.java 0x60051034,0xbfc117d0,0xbfc11504`, and
`DumpWords.java 0xbfc11928 0xbfc1197c`. The only device/runtime claim remains
UNKNOWN: the message queue, status services, and timing are not exercised here.

## Missing bridge

The most useful next boundary is the owner that writes the indirect status
pointer at decoder context `+0xd0`, plus the full resident-service ABI behind
`0xbfc164dc`. Call sites across `music.ap`, `usound.ap`, and `udisk.ap` are
mapped in
[the ASRC/EOF note](findings-asrc-drain.md#resident-entry-0xbfc164dc-call-site-boundary),
but its ROM implementation is absent, and callers use both event/result
buffers and a two-argument form. The current p-code probe stubs only the two
calls in the tick/EOF path, and the decoder analysis does not recover the
status pointer's producer. Recovering those endpoints may show a shared engine
event or state update; until then, connecting status 3 to the mode-4 change
would be speculation. The resident call with selector `0x1c` in `mmm_bp` and
the `mmm_mp` command byte `0x1c` are separate interfaces and are not treated as
equivalent based on the numeric value alone.

## MEngine transition handler `FUN_60191368` (MIPS16 p-code, 2026-12-02)

The poller's `*0xbfc117a8` pointer resolves to `FUN_60191368(a, b, c)` in
`mengine.ap` (bank `0x60190d00`). The poller calls it as `(0, 4, x)`. The
hash-pinned `tools/ghidra/run_mengine_file_switch_probe.sh` executes the real
MIPS16 body for nine decision cases. Stop, readiness, advance, idle, and
`_play` callees return scripted values; those services are synthetic. The
probe also records the stop-helper argument as `0x78` for every tested input.

* It calls a stop helper (`FUN_601910b0`, which issues engine calls with
  selectors `0x20`, `0x16`, `0x1a` and `0x12` through the resident entry
  `0xbfc11cc5` on the handle at `0x9fc15c0c`), then `FUN_60150e18` and
  `FUN_601911b4(b)`, which selects the next track record in the playlist
  structure at `0x9fc15cb0` (`+0x8e` index wraps to 1 at `+0x8c`).
* After successful stop/readiness and accepted track-advance handling, the
  final branch depends on the byte at `0x9fc1a1c8 + 2`:
  * equal to 1: it clears `0x9fc15c88 + 0x12`, stores the requested mode `c`
    (or 4) into the cell `0x9fc15ec4`, and for mode 3 copies `+0x14` to `+8`.
    It does not call `_play` (`0x60190eed`). If the idle check is false, it
    also clears `0x9fc15c0b` and byte `+3` through the pointer at
    `0x9fc15ecc`.
  * otherwise: it sets `0x9fc15c88 + 0x12 = 1` and calls `_play` unless the
    mode is 4.
* Stop/readiness failure returns status 1 without changing the shared control
  byte. Advance failure outside mode 4 returns status 2 before that byte is
  changed. Once the function reaches the final branch, the byte is set to 0
  for the active path or 1 for the inactive path, even if `_play` later fails.
* The probe initializes the indirect idle-state pointer and its target as
  synthetic RAM. Its values and the helper outcomes are test inputs, not
  observed device state.

### Stop helper `FUN_601910b0` (MIPS16 p-code, 2026-12-02)

The hash-pinned `tools/ghidra/run_mengine_stop_helper_probe.sh` executes the
real helper body for six combinations of initial state, first argument, and
the scripted results of engine commands `0x1a` and `0x1d`.

* VERIFIED (p-code): with initial state byte `4`, the helper sends command
  `0x20`, then sets the byte to `2`; both initial state `4` and initial state
  `2` then send command `0x16` with argument `0x9fc15d80`, followed by command
  `0x1a`. It always sends command `0x12` after that branch.
* VERIFIED (p-code): when command `0x1a` returns zero, first argument `1`
  leaves state byte `1`; first argument `0x78` sets state byte `0` and writes
  state offsets `+0x3c=1`, `+0x3d=0`. When command `0x1a` returns `-1`, the
  helper returns zero, leaves state byte `2`, queries command `0x1d`, and
  writes a normalized result to state `+3`. Tested query values `0x10001`,
  `0x10007`, and `0x77777777` normalize to `1`, `6`, and `3`. A zero result
  from command `0x1a` makes the helper return 1.
* VERIFIED (p-code): the error query is handled by real `FUN_600910e8`, which
  passes the returned word to `FUN_60091070`. That function subtracts the
  literal `0x00010001`; relative values 0, 1/2, and 6 map to bytes 1, 2, and
  6, while an unlisted value maps to 3. The query result itself is synthetic.
* VERIFIED (p-code): the `0x78` input is tested as a value against `1`; it is
  not used as a delay or timeout by this helper. Its wider semantic name is
  UNKNOWN.
* Synthetic: the module-`0x0f` gateway at `0xbfc11cc5` returns scripted
  command results; the callback at `0x60b50f19` and module-`0x0f` import at
  `0xbfc11cbd` return synthetic zero. The probe initializes `a3=0`; the outer
  caller's runtime `a3` value was not traced. It confirms state writes and
  call order for the scripted inputs, not the effects of those external
  services.

* No send or post call to `music.ap` appears in this function.
* A byte search of every module in `analysis/community/fw` finds the address
  `0x9fc15ec4` only in `mengine.ap`; `music.ap` does not reference it.

Reading: when `+2 == 1` (the same flag the DAE chain uses as "engine active")
the handler only updates shared MEngine state. How `music.ap` learns that the
track changed is not shown by this function (UNKNOWN). Candidate paths are the
shared `0x9fc1a1c8` block, which `music.ap` reads, and the resident event
queue; neither is traced.

### Consumer of the mode cell `0x9fc15ec4` (static, 2026-12-01)

`FUN_60191368` is the `mengine_file_switch` already named in
[the artwork-start note](findings-artwork-start.md). The mode cell it writes has
one reader found in the `mengine.ap` bank at file `0x1800` (VA `0x60090d00`):
the message-handler table at file `0x1b14..0x1b60` points `0x311` PLAY at
`FUN_600911b0`, which reads the cell.

* VERIFIED (decompile): `FUN_600911b0` tests the cell. If it equals 4, it sets
  the flag byte reached through pool slot `0x60091208` to 1, clears `+3` of the
  structure at `0x9fc15ecc` and clears the cell. Any other value is passed to
  the helper at pool slot `0x60091204` (the `_play` entry per the artwork note).
  It then zeroes the cell and replies through `0x60091214` with status
  `0x8013`.
* INFERENCE: with `0x9fc1a1c8 + 2 == 1`, an end-of-track `file_switch(0, 4, x)`
  therefore does not play by itself. The next track starts when a `0x311` PLAY
  message reaches `FUN_600911b0`, and mode 4 makes that PLAY a no-op reset.
* UNKNOWN: who sends that `0x311` after an end of track (the `music.ap` side or
  the resident event queue) is not traced.

### `music.ap` side: where `0x311` PLAY is sent (static, 2026-12-01)

* VERIFIED (bytes + decompile): the resident function at `0xbfc16588` in
  `music.ap` (segment file `0xc00`, VA `0xbfc16400`) starts with a `save`, loads
  `0x311` (extended `li v0`, halfwords `f300 6a11`), zeroes two argument
  registers and calls through a pointer. Its pointer `0xbfc16589` appears in
  `music.ap` only twice: at file `0x3b48` (VA `0x40155348`, used by the artwork
  refresh `FUN_40154ddc`, already documented) and at file `0x9724` (VA
  `0x40454f24`, used by `FUN_40454df4`, a decoder open path that calls it after
  an open error code `-0x7fe7` when the byte at `+0x60` of its context is not 1).
  So `music.ap` sends PLAY from a flag-driven refresh and from an open-failure
  path.
* VERIFIED (decompile): the `music.ap` main loop `FUN_4011508c` sets event flag
  `0x200` in the word at `0x9fc15418` when the byte at `0x9fc156cc` is 4, the
  word at `0x9fc15414` is below 11, and the words at `0x9fc15420` and
  `0x9fc15424` are equal. The next loop pass clears `0x200` and calls the event
  handler `FUN_400d4edc`. The `<11` limit mirrors the poller's 11000 ms
  preview-next threshold, and `4` matches the mode value the poller sends, but
  that these cells carry the same quantities is INFERENCE (cell meanings are
  not resolved; `0x9fc156cc` appears in `music.ap` and `setting.ap` only).
* UNKNOWN: what writes `0x9fc156cc`, `0x9fc15414`, `0x9fc15420` and
  `0x9fc15424` during playback, and what `FUN_400d4edc` does with the event.

### The status block at `0x9fc156cc` (static, 2026-12-01)

* VERIFIED (decompile): in the refresh `FUN_40154ddc`, after the PLAY wrapper at
  `0xbfc16589` returns, the function calls `FUN_40155350(0x9fc156cc)` with that
  block as its argument, so the block is refreshed right after a PLAY send.
  The same function reports UI state `0x1004` from the block: byte 0 equal to 4
  gives 2 when byte `+2` is 1 and 3 otherwise; byte 0 equal to 2 gives 1;
  anything else gives 0. The block is therefore an engine play-status record
  (byte 0 = status, with 4 and 2 as the active values), not a flag owned by the
  UI.
* VERIFIED: the open-error reporter near `0x400d4cfe` maps byte `+3` of the
  same block to message codes (`+3 == 2` → `0x8019`, `1` → `0x801a`, `6` →
  `0x29`, other → `0x801b`), so `+3` carries an error or result class.
* INFERENCE: the main-loop end-of-track flag `0x200` (previous section) tests
  byte 0 == 4 on this block together with the counters at `0x9fc15414` and the
  equal-pair `0x9fc15420`/`0x9fc15424`. Which side writes byte 0 (the reply of
  the status wrapper or MEngine) is UNKNOWN; the block is referenced only from
  `music.ap` and `setting.ap`.

### Who fills the status block: message `0x32d` is not an MEngine message (static, 2026-12-01)

* VERIFIED (bytes): `FUN_40155350` in `music.ap` (resident, pointer
  `0xbfc164b1`) is a send wrapper for message `0x32d` (extended `li v1`,
  halfwords `f320 6b0d`); the neighbor at `0xbfc164dc` sends `0x32e`. Its
  argument is the status block `0x9fc156cc`.
* VERIFIED (decompile): MEngine's dispatcher `FUN_60090d64` handles
  `0x102, 0x303, 0x304, 0x311..0x314, 0x316, 0x318, 0x319, 0x31b..0x31e,
  0x322..0x324, 0x328, 0x32f, 0x331, 0x333..0x337`. It has no `0x32d` or
  `0x32e` case. The status request therefore is not answered by this
  dispatcher.
* INFERENCE: the writer of the block's byte 0 is outside the MEngine message
  table, most likely the resident/ROM message service behind the wrappers
  (UNKNOWN, no ROM). This closes the ROM-less trace of the status block: it can
  only be observed on the device or with the ROM.

### Classification of the nine `0x9fc156cc` literals in `music.ap` (static, 2026-12-08)

Input: `analysis/community/fw/music.ap`, SHA-256
`662e379602707a9c4b0dcd6b94b591dd77c2b5f7a557fcb03b8c2a5c9b1baac3`, loaded
with `tools/ghidra/LoadAP.java`, decompiled with `export_local_ap_decomp.sh`
(819 functions). A byte search of the mapped image finds nine literal-pool words
equal to `0x9fc156cc`, at `0x400d4e04`, `0x400d507c`, `0x40115300`,
`0x4015534c`, `0x401952ac`, `0x40495124`, `0x40515374`, `0x40614d9c` and
`0xbfc168ac`.

* VERIFIED (decompile): none of the nine uses stores to the block directly.
  Six only read a byte (`+0` or `+2`) in comparisons: the main-loop flag test
  (`+0 == 4`), the UI-state mapping, and the resident reader at `0xbfc168ac`.
  The other three read byte `+0`, `+2` or `+3` and also pass the block to the
  sender described next.
* VERIFIED (decompile): three uses pass the block address to the resident
  function pointer `0xbfc164b1` (the `0x32d` sender): pools `0x400d4e14`,
  `0x400d5080` and `0x40155350` all hold `0xbfc164b1`. At the `0x400d507c` site
  the code reads `block[0]`, calls the sender, then reads `block[0]` and
  `block[3]` again.
* INFERENCE: the call followed by rereads is consistent with a request whose
  result may be reflected in the block, but it does not establish that the
  receiver writes the block. No direct writer was found in `music.ap`; the
  receiver of message `0x32d` remains UNKNOWN. It is not in the MEngine
  dispatcher and was not found in the scanned AP/AL modules.
* INFERENCE: `0x9fc156cc` and `0x9fc15418` appear in `music.ap` and
  `setting.ap`, which are not resident together; they are probably AP-private
  RAM reused by each AP, not a shared cross-AP block. Unlike `0x9fc1a1c8`
  (referenced by 11 modules), they have no cross-AP reader/writer pair to find.
* UNKNOWN: `setting.ap`'s eight uses were not classified.

The decompile is a local, git-excluded artifact; Ghidra pointer resolution is
decompiler output, not a p-code execution.

Update (2026-12-08, same inputs): `setting.ap` uses `0x9fc156cc` as the base of
a table of 20-byte (`0x14`) menu-item entries indexed by item number, with
callback pointers at entry `+0xc` and `+0x10` (pools `0x40c14ebc`,
`0x40c15058`, `0x40c94d84`, `0x40c950a0`, `0x4879480c`, `0x487d4940`; two more
pools are fill-call destinations). That is a different structure from the
`music.ap` status block (byte `+0`, `+2`, `+3`). **VERIFIED (decompile):**
the same RAM address holds unrelated data in `music.ap` and `setting.ap`, so it
is AP-private RAM reused by each AP, not a shared block. The earlier
"INFERENCE" for this is upgraded accordingly.

### Where messages `0x32a`, `0x32c`, `0x32d`, `0x32e` are handled (byte scan, 2026-12-08)

Input: every file in `analysis/community/fw` (`.ap`, `.drv`, `.al`, `.dsp`, `.fnt`
included). Method: raw byte scan for the MIPS16 extended `li` encoding of each
id (extend halfword plus a second halfword whose low five bits match) and for
the id as a 32-bit little-endian word. No decompile and no p-code.

* VERIFIED (bytes): `music.ap` resident code holds extended `li v1` stubs for
  `0x302` (`0xbfc16460`), `0x32c` (`0xbfc1648c`), `0x32d` (`0xbfc164b8`),
  `0x32e` (`0xbfc164e4`), `0x32f` (`0xbfc16510`), `0x32a` (`0xbfc1653c`) and
  `0x316` (`0xbfc165e6`), spaced `0x2c` bytes apart.
* VERIFIED (bytes): the extended-`li` pattern for `0x32c`, `0x32d`, `0x32e`
  appears only in `music.ap` at the stub positions, plus once each in
  `mainmenu.ap` (`0x32d`, `0x32e`) and `setting.ap` (`0x32a`). The `mainmenu.ap`
  bytes at `0xbfc164b8`/`0xbfc164e4` are different code (checked 2026-12-08), so
  its resident segment has another layout and those occurrences are not
  verified stubs. No module has a second occurrence that a dispatcher compare
  would add. `0x32f` also appears in `mengine.ap`, where the
  dispatcher handles it. None of the ids `0x32c`, `0x32d`, `0x32e` occurs as a
  32-bit word in any module.
* UNKNOWN: this scan found no matching extended-`li` receiver compare or
  32-bit ID word for `0x32c`, `0x32d`, or `0x32e`. It does not establish that
  the receiver is absent from community code: a table, transformed value,
  shared helper, or other non-literal dispatch could evade this byte scan.
  The earlier MEngine dispatcher check also found no explicit cases, but the
  receiver location remains UNKNOWN. `0x32a` appears as a 32-bit word once in
  each of eleven modules; that is probably an unrelated constant and was not
  traced.

Update (2026-12-08): message `0x32a` is a different shape from `0x32c..0x32e`.
`setting.ap` `FUN_40154c3c` builds a message record `{0x32a, param}` and sends
it through a resident call with first argument `0xd`; the `music.ap` resident
stub `FUN_bfc16534` calls a resident function with `(0, param, 0x32a)`. The
single 32-bit `0x32a` word in each of the eleven modules is therefore probably
the literal of that resident stub, not eleven independent users (INFERENCE,
two instances checked).

### Store scan for `0x9fc156cc` in `music.ap` (static, 2026-12-10)

VERIFIED: `0x9fc156cc` occurs 9 times in `music.ap` and 8 times in `setting.ap` pool blocks, and a scan of the `music.ap` decompile for assignments through any pool pointer that resolves to this address (`*p = `, `p[n] = `, `*(T *)(p + n) = `) finds no store. `music.ap` therefore only reads the block; the writer must be outside `music.ap` (`setting.ap` was not scanned for stores in this pass). This agrees with the earlier note that the block is not written by the status wrapper or MEngine visible code. UNKNOWN: the writer.

### `setting.ap` use of `0x9fc156cc` (static, 2026-12-10)

VERIFIED from the `setting.ap` decompile: the same address is used as the base of an **array of `0x14`-byte records** (`index * 0x14 + base`) in `FUN_40c14c00` (tests the word at record `+0xc` for non-zero), `FUN_40c94c00` and `FUN_487d44b0` (index from `*(ushort *)(param_1 + 0x14)`) and `FUN_487945bc` (copies the short at record `+2` into a six-short output row, stride 6). No store through this base was found (only reads and pointer loads), so `setting.ap` does not write the block either. INFERENCE: the block read by `music.ap` and `setting.ap` at `0x9fc156cc` is a shared table of `0x14`-byte entries filled outside both applets, not a single status word; whether it is related to the status-block reading in the section above is UNKNOWN. The writer stays UNKNOWN.

### Where `0x9fc156cc` lives (static, 2026-12-10)

VERIFIED from the `music.ap` header words: the file has a `0x14`-byte initialized data segment at `0x9fc15400` (`ffff0000 ffffffff 00b80000 9fc1d600 0000000a`) and a `0x6d8`-byte zero-initialized region starting at `0x9fc15414`, which covers `0x9fc156cc` (offset `0x2b8`). So the `0x14`-byte record table starts as zeros at each applet launch and is filled at runtime; the stores seen in the decompile do not include direct writes. INFERENCE: the fill goes through a call with the table address as destination. The bank functions `FUN_48594510`, `FUN_48594574` and `FUN_48594610` (same bytes in `music.ap` and `setting.ap`) seek (`op 0xf`) to `offset + index * 0x14` in a file handle and then read (`op 0x11`) `0x14` bytes into a stack buffer, so records of exactly this size are read from a file by the shared code; a link between those file records and the RAM table at `0x9fc156cc` is not shown. The earlier broad address-range scan of calls is too noisy to use as evidence. UNKNOWN: the filler and the file that holds the records.

Cross-reference (2026-12-10): `FUN_48594510` is already documented as the in-AP 20-byte name provider of the browser path ([findings-browser-marquee-bridge.md](findings-browser-marquee-bridge.md), [findings-browser-names-sort.md](findings-browser-names-sort.md)); `FUN_48594574` searches the same record section for a short id at record `+2` (loop over `*(ushort *)(header + 2)` records starting at file offset `*(ushort *)(header + 4)`), and `FUN_48594400` opens the file (op `0xd`) and reads a `0x10`-byte header. So the `0x14`-byte records read through these functions are library name records, not a settings table. This does not show that the RAM table at `0x9fc156cc` holds those records; that link stays UNKNOWN and the table's role remains open.

### Reconciliation of the `0x9fc156cc` notes (static, 2026-12-10)

Corrects my three 2026-12-10 notes above. The earlier 2026-12-01 section already records that `music.ap` `FUN_40155350(0x9fc156cc)` sends message `0x32d` with this address as its argument, so the message service (not applet code) writes the block; that is why no applet store exists and the "writer UNKNOWN" result is the same open item, not a new one. The pool resolution for `setting.ap` was re-checked against the header bank map (window `0x40c14c00` -> file `0xa100` base, pool `0x40c14ebc` = `0x9fc156cc`, VERIFIED): `setting.ap` indexes this address with stride `0x14` (`index * 0x14 + 0x9fc156cc + 0xc` tested for non-zero). INFERENCE: `0x9fc156cc` is record 0 of an array of `0x14`-byte status records (index unknown), of which `music.ap` uses record 0 as the play-status block (byte 0, `+2`, `+3` as documented above). The remark that the library name-record readers (`FUN_48594510` family) might fill this table is withdrawn: they read into stack buffers, and no link was shown. UNKNOWN: the index domain of the array and what message `0x32d` writes besides record 0.

### Correction: `0x9fc156cc` in `setting.ap` is a different object (static, 2026-12-10)

Corrects the reconciliation above. Applets are loaded one at a time and each has its own zero-initialized region at `0x9fc15400`+ (`music.ap`: `0x6d8` bytes from `0x9fc15414`; `setting.ap`: `0x4ac` bytes from `0x9fc15408`, header words `ac040000 0854c19f`), so the same RAM address names different objects in different applets. VERIFIED: in `setting.ap` the literal `0x9fc156cc` lies inside its own region and is used as a base of `0x14`-byte records (`FUN_40c14c00`, `FUN_40c14ffc`, `FUN_40c94c00`, `FUN_40c95044`, `FUN_487945bc`, `FUN_487d44b0`; the short at record `+2` is copied into six-short output rows). That is a `setting.ap` array, not the `music.ap` play-status block. The inference that the status block is record 0 of a `0x14`-byte array is withdrawn; the `setting.ap` array and the message `0x32d` block share only the address.

VERIFIED readers of the `music.ap` status block (pool = `0x9fc156cc`): `FUN_40154ddc` (7 uses: refresh and the `0x32d` send), `FUN_400d4edc` (5, copies block fields to its output), `FUN_400d4c30` (3, reads byte `+3` for the open-error message), `FUN_40194fa8` (2), `FUN_4011508c` (byte 0 equal to 4 with the counters), `FUN_40614cc4` (byte 0 equal to 4 with a launch-parameter test `0xf2`/`0x82`), `FUN_40494e94` and `FUN_405151a0` (byte `+2`). No store in any of them, consistent with message `0x32d` being filled by the message service. UNKNOWN: the layout beyond bytes 0, `+2`, `+3`.

### How `FUN_400d4edc` consumes the `music.ap` status block (static, 2026-12-10)

VERIFIED from the decompile (pool `0x400d507c` = `0x9fc156cc`): on each call, if a guard word is zero it saves byte 0 of the block into `*param_2` (the previous state); it then calls a block-refresh service (`_FUN_400d5080`, the `0x32d` wrapper). If byte `+3` is zero it clears the guard word, otherwise it calls `FUN_400d4c30(previous state)` (the open-error mapping). If byte 0 differs from the saved state it sets bit `0x20` in one flag word and bit `8` in another (a "state changed" request). It then reads a time value (`_FUN_400d508c`) and, when bit `0x4000` of the second flag word is set, computes an elapsed time as `time - base`; if block byte `+2` is zero and the new elapsed value is more than 2000 above the stored one, the stored value advances by only `0xfa` (250) instead of jumping, otherwise it takes the new value; when it changes it sets flag bits `0x80` and `0x400`. INFERENCE: the stored value is the on-screen playing time in milliseconds, the 250 step limits visible time jumps, and block byte `+2` toggles that smoothing (it is also what `FUN_40494e94` and `FUN_405151a0` read). UNKNOWN: the unit of the time service and the meaning of the flag bits in the UI.

### Time source and stored cells of `FUN_400d4edc` (static, 2026-12-10)

VERIFIED from the `music.ap` bank pool words: the refresh service `_FUN_400d5080` is the resident stub `0xbfc164b0` (message `0x32d` sender), and the time service `_FUN_400d508c` is `0xbfc164dc`, the neighbor stub that the 2026-12-01 section identifies as the message `0x32e` sender. So the elapsed value comes from message `0x32e` (an answer into a stack buffer), not from a local counter. The base value is the word at `0x9fc15730`, the flag words are `0x9fc15418` (bit `0x4000` selects the elapsed-time branch, bit `8` and `0x10` are set on state change) and the stored time cell is `0x9fc15420`; the compared copy is `0x9fc15424`. These are the same `0x9fc15420`/`0x9fc15424` cells that the end-of-track note above lists as the "equal pair", so the equal-pair test compares the current and the previously shown elapsed value. INFERENCE for that reading; UNKNOWN: who answers message `0x32e` and in which unit (the `2000`/`250` constants suggest milliseconds, not shown).

Correction (2026-12-10, byte audit): in the note "Where `0x9fc156cc` lives" the data-segment contents were printed with mixed byte order. The five little-endian words at `music.ap` file `0x800` are `0x0000ffff`, `0xffffffff`, `0x0000b800`, `0x9fc1d600`, `0x0000000a` (raw bytes `ff ff 00 00 ff ff ff ff 00 b8 00 00 00 d6 c1 9f 0a 00 00 00`). The segment header (`0x14` bytes from file `0x800` to `0x9fc15400`) and the `0x6d8`-byte zero-initialized region at `0x9fc15414` were read correctly. The `setting.ap` header words quoted in the later correction (`ac040000 0854c19f`) are raw bytes and decode to size `0x4ac`, address `0x9fc15408`.

### Who sends `0x318` and when (static p-code, 2026-12-17)

* VERIFIED (stock `music.ap`, probes `RunNextKeyProbe`, `RunEofPathAProbe`): the next key (`FUN_bfc16614`) and the end-of-item branch of `FUN_40494e94` (play mode `0x9fc15719` equal to 0, `elapsed >= total`, plain item with `idx+1 > count`) both clear `0x4000` in `0x9fc15418` and send `0x318` through the resident stub. In `mengine.ap` this is `FUN_6009134c` → `FUN_600912cc(…, 2)` (force next). The engine poll `FUN_bfc11504` instead calls `file_switch(0,4,0)` directly. Details and the hook discussion are in [findings-play-counter-feasibility.md](findings-play-counter-feasibility.md).
* The sender of the `0x311` PLAY after an end of track (the item above at line 312) is still UNKNOWN.
