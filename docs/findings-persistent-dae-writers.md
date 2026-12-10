# Persistent settings and DAE writers (A3)

## Reproduction and scope

Run `bash tools/ghidra/run_persistent_dae_writers_probe.sh`. The wrapper checks
SHA-256 before mapping five community overlays with `LoadAP.java`, decompiles
named persistence functions, then scans every mapped prologue function for
decompiled `+0x18/+0x19` stores and `0xf0`-byte op-`0x13` calls. It writes the
full logs and decompilations to a temporary output directory printed on the
first line. The completed scan covered `config` 342, `mengine` 218, `music`
819, `setting` 390, and `mainmenu` 531 functions, with zero decompile failures
and a 1200-function cap per overlay. The probe is static; **no synthetic
services** are used. It does not execute a device, ROM service, or AP lifecycle.

Input SHA-256 values verified with `shasum -a 256 analysis/community/fw/{config,mengine,music,setting,mainmenu}.ap analysis/community/fw/config.bin`:

| Input | SHA-256 |
| --- | --- |
| `config.ap` | `5b5687c00880e691500c7abbfba43dab51ae0f95d2203f74aced2e8d56357580` |
| `mengine.ap` | `b569605e9f66ef94023cf82d665ae119f6bbb7ed0c9d8f5e6c5be867ce91be49` |
| `music.ap` | `662e379602707a9c4b0dcd6b94b591dd77c2b5f7a557fcb03b8c2a5c9b1baac3` |
| `setting.ap` | `ad46a92fc0b12f58fdad3a7885502ef5e7481c7b2913fd7e28d46216d22a9ed7` |
| `mainmenu.ap` | `1ef9b7a466a0f3a6bec8ce8654422c372fd68105ff94739077bfe34b435a1105` |
| `config.bin` | `900f814711f50446802ee36bcc2d1560df55b9d2fb4e2d964bb35004517b6d19` |

## Target byte stores

**VERIFIED:** `config.ap` `FUN_40dd4c00` seeds settings `+0x18` from item
`0x96` and `+0x19` from `0x97`. The same initializer code is mapped in other
overlays. This is the default path, not evidence of a later UI write.

**VERIFIED:** The post-initialization direct stores found for settings `+0x19`
are:

| Overlay | Function(s) | Store and pool-resolved base |
| --- | --- | --- |
| `music.ap` | `FUN_403d4cec`, `FUN_403d4d18`, `FUN_403d4d44`, `FUN_403d4d70`, `FUN_403d4d9c`, `FUN_403d4dc8`, `FUN_403d4df4` | Write selector `0..6` respectively to `0x9fc156f4+0x19`. |
| `mainmenu.ap` | `FUN_40154cec`, `FUN_40154f44` | Restore a saved selector or write `7` to `0x9fc155f4+0x19`. |
| `mengine.ap` | `FUN_601d0d58` | Mirror the message selector from its `+0x41` state byte to the loaded settings copy `0x9fc15d9c+0x19`; its builder reads copy `+0x18` as a gate. |

The output records each pool word used to resolve these bases. **VERIFIED
(bounded p-code):** `run_mainmenu_eq_save_probe.sh` invokes mainmenu's
`FUN_40014fac` with selectors `0..7` already present in its settings block.
The captured id-0/op-`0x13` call receives that selector unchanged at `+0x19`
and preserves the seven seeded bytes at `+0x2c..+0x32`; a menu-order write
precedes it. This does not execute the selector UI-to-exit lifecycle or the
resident flash implementation. The corresponding `music.ap` save path
(`FUN_40054ce8`) remains a static call-site finding. `setting.ap` has an id-0
save path but no identified direct target-block `+0x18/+0x19`
post-initialization store.

**UNKNOWN:** No target-block post-initialization `+0x18` store was identified
within the mapped prologue functions of these five overlays. This eliminates
direct decompiled offset stores in that bounded set only. Non-prologue code,
indirect pointer writes, whole-block copies, and other overlays or resident
code remain possible. The scan's other `+0x18/+0x19` candidates use generic
parameters or pool-resolved bases outside the target settings blocks, so they
are not attributed to the persistent settings bytes.

### Clarifying the two persistent-record offsets

The preceding `+0x18` unknown concerns the 0x38-byte settings record (id `0`),
where `+0x18` is the processing-active byte and `+0x19` is the EQ selector.
These offsets must not be conflated with the 0xf0-byte DAE record (id
`0xf0000`). In the DAE record, `+0x18/+0x19` are the 16-bit frequency word of
band 1: the 16-band array starts at `+0x10`, with 8-byte records. The config
factory copies item `0x87` into that band, the MEngine factory builds the same
layout, and its EQ builder rewrites the seven active band records in RAM.
Those code paths do not by themselves prove when the updated DAE image reaches
persistent storage; the save calls below are whole-record operations.

### Supplemental scan of the remaining community APs (2026-12-02)

`tools/ghidra/run_persistent_dae_writer_supplement_probe.sh` hash-pins and
scans `browser.ap` (449 functions), `manager.ap` (22), `playlist.ap` (386),
`udisk.ap` (95), `usound.ap` (87), and `upgrade.ap` (161). All six completed
with zero decompile failures. Combined with the original five-overlay scan,
the bounded scan covers all 11 community APs and 3,500 functions.

The additional `+0x18/+0x19` candidates do not resolve to either target
persistent settings-block base. Browser and upgrade candidates resolve to
runtime state `0x9fc1a1c8`; playlist candidates resolve to base `0x9fc15504`
or a stack-local expression. No supplemental decompile text matched the
literal id-`0xf0000`/length-`0xf0`/op-`0x13` save-call pattern; computed or
differently rendered operands remain unknown. This strengthens only the
bounded negative for direct decompiled stores: indirect writes, whole-block
copies, resident code, and unmapped code remain unknown. Per-AP logs are
written to the wrapper's temporary output directory.

## Record id `0xf0000`

**VERIFIED call sites and literal pool words:**

| Overlay and function | Branch | Service call |
| --- | --- | --- |
| `config.ap` `FUN_40054ccc` | Read failure or magic other than `0x55b9` during initialization | `(0x9fc15700, 0xf0000, 0xf0, 0x13)` through pool service `0xbfc16585` |
| `config.ap` `FUN_40054f38` | Normal save path, called by `FUN_40054f84` | `(0x9fc15700, 0xf0000, 0xf0, 0x13)` through `0xbfc16585`, after an id-0 `0x38`-byte call |
| `mengine.ap` `FUN_60050d00` | Read failure or magic other than `0x55b9` during initialization | `(0x9fc15dd4, 0xf0000, 0xf0, 0x13)` through pool service `0xbfc11cc9` |

**INFERENCE:** `0x13` is the persistent write operation by the established
service ABI and the existing synthetic service probe. This static run verifies
the calls and operands; it does not verify physical flash writes or ordering
across overlays. **UNKNOWN:** No other `0xf0`-byte op-`0x13` call appeared in
the 2300 mapped functions scanned across these five overlays. Calls with
different lengths, computed operands, or code outside this mapping are not
eliminated.

### Driver literal cross-check

The raw little-endian byte sequence `00 00 0f 00` also occurs in several
drivers. **VERIFIED:** the `cards.drv` matches at file `0x12d4` and `0x14e0`
map to data read by `FUN_bfc28f50` and `FUN_bfc29200`; the former is in the
controller setup path and the latter in the card-capacity calculation. Neither
match is a call argument to the persistent-write service. In `card.drv`, the
match at `0x1420` has no Ghidra reference in the mapped resident segments; the
match at `0x15f8` is referenced by the card-capacity routine `FUN_bfc28918`, but its
role as a record ID is not established. These results do not identify a
driver-side writer.

The `aud_dev.drv` byte match at `0x27b2` is unaligned and falls within a series
of 16-bit table values, so it is not evidence of a 32-bit record ID. The
aligned `kernel.drv` match at `0x1f4c` is in bank A7 (window address `0x924c`)
and has no Ghidra reference in the mapped resident segment and A7 bank; its
meaning remains **UNKNOWN**. These are bounded xref checks, not proof that no
other driver code can write the DAE record.

### Selector values now have names (static, 2026-12-10)

The selector written to `+0x19` of the per-applet play-state structure (`music.ap` `0x9fc156f4`, `mainmenu.ap` `0x9fc155f4`) is the EQ preset index. VERIFIED by the string resolution in [findings-now-playing-layout.md](findings-now-playing-layout.md#metadata-table-values-are-eq-preset-names-static-2026-12-10): `0` Off, `1` Rock, `2` Pop, `3` Soft, `4` Jazz, `5` Classical, `6` Techno, `7` Custom, the same order as the `mainmenu.sty` EQ labels. So the seven `music.ap` writers `FUN_403d4cec .. FUN_403d4df4` set Off..Techno, `FUN_403d4c1c` dispatches on the selector through a jump table (values `>= 7` take an error return `0x8202`, so `music.ap` itself has no handler for selector `7`, Custom), and the `mainmenu.ap` write of `7` is the Custom case. INFERENCE for the last remark: Custom is handled by the `mainmenu.ap`/framework path (`dae_cfg` custom table) and not by the `music.ap` jump table.
