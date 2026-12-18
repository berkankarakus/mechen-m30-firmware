# Folder-name marquee: static binary findings

This is an offline analysis of `drv_ui.drv` from stock V1.101.10 and
community V1.292.00. The files are byte-identical (SHA-256
`011f4e6a50738026ac641370f493c5df2e59adc435871d8a213e717604d2576a`). It is
not a device or real-LCD test.

The same SHA-256 and the same 24-entry bank layout were also observed in the
archived `v1.101.11`, `v1.101.12`, `v5`, and `first-pass-verify` images. That
means a UI-only fix targeting this driver would not distinguish those
firmware generations; the behavior difference seen on-device must come from
the caller/resource path or from another image component.

## What is confirmed

### Name preparation: `FUN_30009070`

- The text pointer is read from the list descriptor.
- The routine scans at most `0x66` bytes (102 bytes) for a terminator.
- On a terminator it writes two spaces and a second terminator before the
  marquee wraps.
- The browser callback provides a 50-byte destination slot and requests 25
  UTF-16 units from the filesystem helper. Whether that helper truncates or
  transforms long names is unknown.
- Slot overrun (VERIFIED in MIPS16 p-code, synthetic buffer): the routine's
  appended gap is six bytes (`20 00 20 00 00 00`) written at the terminator.
  `tools/ghidra/run_drvui_name_prep_overrun_probe.sh` runs the real function on
  a text buffer made of eight contiguous 50-byte slots (the browser's row page
  layout, see below) with the terminator at byte 20, 40, 44, 46 and 48. With
  the terminator at byte 44 or earlier all six bytes stay inside the slot. With
  the terminator at byte 46 the last two gap bytes overwrite the first unit of
  the following slot (a visible `N` becomes `00 00`); at byte 48 (a 24-unit
  name plus terminator) the following slot's first two units become `20 00 00
  00`. So a name of 23 or more UTF-16 units damages the start of the next row's
  slot whenever this preparation runs on it. Only the text buffer, parameter
  block, state structure and the copy stub are synthetic; whether the real
  provider ever returns a 23-24 unit name, and whether a later refresh rewrites
  the neighbor before it is painted, is UNKNOWN. This is a candidate for the
  unexplained row artifact, not an established cause.
  Device observation (user report, 2026-12-01; no names or lengths recorded):
  with hundreds of folders the following row was never seen corrupted. That
  weakens the hypothesis; it is not excluded until it is known that some of
  those names were long enough (with a leading BOM, a name of 22 or more
  characters puts the terminator at byte 46 or later). Possible reasons for no
  effect: the provider clips below that length, the marquee reads a different
  buffer than the row slot, or the neighbor row is repainted from fresh data
  before it is shown.
  Second device observation (user report, 2026-12-01): two test folders in
  `Music` with 22 characters (`Test22_` + 15 `A`) and 40 characters (`Test40_`
  + 33 `B`) showed no overflow or corruption of the following row. A 22-unit
  name with a leading BOM reaches byte 46, so this removes the "names were too
  short" explanation for those lengths and leaves the provider-clip, separate
  buffer, or repaint explanations. The row-slot overrun is not an observed
  defect on the device; the p-code result stays a synthetic-buffer fact only.
  Third observation (user report, same session): both folders scrolled to the
  end of the shown text and wrapped back to the start. This does not separate
  full display from provider clipping at 25 units: the names were uniform
  (`AAAA...`, `BBBB...`), so a clipped 25-unit name would scroll and wrap the
  same way. Correction of an earlier reading in this file: it is not shown that
  the 40-character name reaches the marquee in full. A discriminating folder,
  `T40_1234567890ABCDEFGHIJKLMNOPQRSTU_END` (39 characters, ending in `_END`),
  was added to `Music`; if the scroll reaches `_END`, nothing clips at 25 units,
  and if it stops near `...MNOP`, the provider clips.
  Result (user report, 2026-12-01): the text is cut at `...GHI` while the
  marquee keeps scrolling. Counting `T40_1234567890ABCDEFGHI` gives 23
  characters; with a leading BOM and the terminator that is 25 UTF-16 units,
  exactly the capacity requested from the provider. DEVICE OBSERVATION: the
  name is clipped at the 25-unit request, and the marquee scrolls over the
  clipped text. This reverses the reading of the third observation above: the
  provider (or its helper) does clip, which is why the 40-character names never
  reached the slot overrun. INFERENCE: the clipped 23-character name has its
  terminator at byte 48, the case the p-code probe shows writing `20 00 00` into
  the next slot; the user saw no damage to the following row, so either the
  next row is repainted from fresh data or the probe's synthetic row layout
  differs from the real one. Not resolved.

The host contract for this preparation step is `prepare_marquee_utf16()` in
`tools/sim/listbox.py`. Its tests preserve the byte-level boundary, leading
BOM removal, and the two-space gap without implying that the proprietary
font or LCD renderer has been emulated.

The relevant instructions are at flat addresses `0x300090e0`–`0x3000914e`:
the `sltiu ... 102` bound, the terminator test, and the three writes that add
the two-space gap.

The maintained flat-map decompile confirms the preparation details from the
real `drv_ui.drv`: in UTF-16 mode the routine walks at most `0x66` bytes in
two-byte units, appends two spaces and a UTF-16 terminator, then skips a
leading `FF FE` marker before handing the buffer to the scroll state. Non-
UTF-16 input is routed through a separate resource/string helper instead of
being widened here.

### Marquee state update: `FUN_30009674`

- The routine receives a scroll descriptor and reads the current text/layout
  state through indirect helper pointers.
- It updates 16-bit layout/state fields in its stack descriptor, including the
  fields later used as the current horizontal position and remaining width.
- The update path uses measured geometry and does not advance by complete
  characters. The existing simulator's old character-step model was therefore
  misleading; it has now been supplemented with a pixel-offset model.
- Several draw/measure/clear operations are indirect calls. The function does
  not contain an obvious full-viewport fill inline, so the red rectangle is
  most likely in one of those helpers or in the selected-item background path.

The new Ghidra flat-map decompile adds three useful constraints:

- the initial resident system-operation call receives `(buffer, 0, 0x7c, 1)`.
  Its shape matches the known copy/fill service's `(destination, value,
  length, operation)` form, making a fill of `0x7c` bytes the leading
  interpretation. The ROM stub body is unavailable here, so this remains an
  inference; `0x7c` is not evidence for a 124-pixel region;
- independent raw MIPS16 disassembly pins this call to `drv_ui.drv` file
  `0x96b4`: it loads destination `0x9fc0bd2c` and target `0xbfc09c01`, sets
  `a3=1` and `a1=0`, then uses the `li a2,124` instruction in the `jalr`
  delay slot. The literal pool is at file `0x9938` (`2c bd c0 9f 01 9c c0 bf`).
  `drv_ui.drv` stock/community SHA-256 is
  `011f4e6a50738026ac641370f493c5df2e59adc435871d8a213e717604d2576a`;
  `python3 tools/emu/drvui_clear_call_probe.py analysis/community/fw/drv_ui.drv`
  reproduces these byte and pointer checks. Its test also pins the stock copy
  and rejects changed instruction, pool, or stub bytes. The probe reports the
  service effect as unverified; it does not promote the fill hypothesis.
- a headless rerun of `run_drvui_runtime_probe.sh` confirmed that the indirect
  call pointer at runtime address `0x260e52bc` is `0xbfc09c01`. The extracted
  `drv_ui.drv` also contains the raw module-`0x10` syscall stub bytes
  `10 6b 05 e8` at file offset `0x1200`, followed by the module-`0x0f` stub.
  The resident call target's body is not in that extracted bank, and no edge
  ties it to the local module-`0x10` stub. Thus the raw stub bytes do not settle
  whether this call fills `0x7c` bytes;
- the same `0x7c` value is stored in the temporary region descriptor passed to
  later text/background helpers. Whether this is a descriptor byte size or a
  field consumed as geometry is unresolved; do not label it a pixel width;
- the routine consumes two 8-byte string records per pass (`param_3` selects
  the first record and the next record is selected from the state byte),
  measures each record, and then draws it through separate indirect helpers;
- when measured width is smaller than the available width, the code adjusts
  the x origin by the remaining width before drawing. This could leave a stale
  right edge if the helper's background restore is incomplete, but the missing
  provider prevents attributing the red artifact to that cause.

The public reference implementation gives one possible comparison for that
indirect path: its `clear_remain_pixel_sdimage()` restores the remaining
rectangle from the saved selected-row bitmap before issuing LCD DMA. No M30
function-pointer match establishes that it uses the same operation.

The helper addresses are runtime-initialized resident pointers, not file
literals, so their exact LCD/resource semantics are still unresolved. The
resident helper at `0xbfc09e34` is now also decompiled: it conditionally
forwards a three-argument call to the raw target stored at `0xbfc09e70`
(`0x164490a1`, candidate A17 + `0xa1`) only for the relevant display-mode
range and state. A17 is absent from the extracted M30 driver, so this target
must remain an unresolved external/provider entry; the forwarder is not the
clear implementation. The host test now explicitly records that absence. The
B3 runtime probe now also binds the literal envelope: the initial system
operation is the resident wrapper `0xbfc09c01`, the three-argument background
operation goes through the conditional resident forwarder `0xbfc09e35`, and
the text-side SD-image call target is the B16-qualified pointer `0x26409401`.
These are exact pointer values, not yet names for the underlying LCD/resource
operation. The resident probe asserts the forwarder shape. The flat loader used for this result is
`tools/ghidra/FlatLoad.java`; the complete temporary decompile was generated
from the stock/community-identical `analysis/community/fw/drv_ui.drv`
without modifying it.

### B3 marquee branch: p-code execution with measured-width inputs

`bash tools/ghidra/run_drvui_marquee_dynamic_probe.sh` executes the extracted
`FUN_260e4ff4` instructions from a hash-pinned `drv_ui.drv`. It runs with a
synthetic 120-unit region and injected width-helper results (80 and 180). The
branch byte at `0x9fc0be9d` is set to `0x16` or `0x17`; the `0x164c9001` width
helper, resident UI calls, Arabic transforms, resident forwarder, and B16-qualified
external target `0x26409401` are stubbed. No pixels or LCD effects are inferred.

Observed result: for `0x16`, the real B3 path makes no width-helper call and
sends descriptors without the `0x7c` field. For `0x17`, it calls the width
helper twice and sets descriptor offset `+8` to `0x7c` on both calls through `0x26409401`.
With injected width 80, the first returned region's X coordinate moves from 5 to 45
(`120 - 80`); with injected width 180, it remains 5. The B16-qualified target
is not present in this extracted driver, so the probe only records its call
arguments; its renderer role is not executed or confirmed. This establishes B3's response to injected branch state and width;
it does not establish that the browser folder callback invokes B3, what `0x7c`
means in hardware coordinates, or why red residue appears.

### B3 trailing table: local B08 renderer is a separate path

The adjacent table after the second B3 function contains `0x26209401`, not
`0x26409401`. The former maps through the public bank formula to the local B08
candidate `0x26225400`; the latter is the separate B16-qualified pointer used
by the marquee descriptor path and has no payload in the extracted M30 driver.
Conflating these two values would incorrectly turn a local candidate into a
claimed B16 recovery.

The B08 candidate decompiles to a descriptor/line renderer. Its observed shape
is useful but narrower than a complete provider proof: it reads a short string
descriptor, normalizes the `~` marker, derives alignment/clipping flags from
the descriptor, clamps rendered width to the available width, computes the
remaining-space offset for centered text, and submits the final region through
an indirect renderer helper. This confirms that width/clipping decisions exist
in a local renderer, but it does not identify the image-backed tail restore
operation. The B08 mapping and decompile are reproducible with:

```sh
bash tools/ghidra/run_drvui_b3_table_probe.sh analysis/community/fw/drv_ui.drv
bash tools/ghidra/run_drvui_b3_candidate_probe.sh analysis/community/fw/drv_ui.drv
```

The red folder-name artifact therefore remains split into two independently
testable paths: the local B08 renderer can account for clipping/alignment
behavior, while the missing B16/A17 provider chain is still required to prove
the image-backed tail restore that should remove the stale red rectangle.

### Dated-corpus forwarder cross-check

As a hypothesis test for the red marquee rectangle, the resident probe was
run with the nine hash-verified dated `drv_ui.drv` files available outside
Git. All nine passed with the same resident boundary:

```text
DRV_UI RESIDENT PASS syscall=bfc09c00 mode_forwarder=bfc09e34 state_setters=bfc0a8bc,bfc0a8c8
```

This makes the shared forwarder/state-setter envelope a stable cross-version
fact. It does not resolve the external A17 provider at `0x164490a1`, so the
“incomplete background restore” explanation remains a medium-confidence
hypothesis rather than a patch justification.

### Real `music.ap` scroll probe

The Ghidra p-code probe was run against the persistent
`2025-06-26/fw/music.ap` copy with generated MIPS stubs. The firmware AP was
not modified. The full renderer passed after 359 emulator steps and exposed
this dispatcher order:

```text
clear-color, clear-rect, clear-color, clear-rect,
draw-control(0x1012), draw-control(0x1013),
draw-text(style 0x2005), draw-dynamic(a2=6), draw-text(style 0x2001)
```

The event entry point independently passed all three tested modes: `next`
produced `active=1, previous=0, status=2, y=40`; `previous` produced
`active=2, previous=0, status=2, y=40`; and `redraw` produced
`active=0, previous=0, status=1, y=50`. The host dispatcher replay now keeps
this exact call order, while event state and unresolved LCD/resource helper
semantics remain separate.

### Text alignment: `FUN_30008600`

The existing static finding remains: for multi-line centered text the routine
computes the x-coordinate from the pre-line-break `true_length`, then calls the
word/line splitter without recomputing x. This explains why a first line can
look left-aligned while a later line is centered. It is a separate issue from
the folder-name truncation.

## Current conclusion

### Host clipping comparison

The host model records renderer clipping separately from an optional
slot-layout assumption. The binary proves a 50-byte destination slot and a
25-unit request to the filesystem helper, but not the provider's output
encoding, terminator policy, or long-name handling. The preview's 46-byte
payload (23 BMP characters) assumes a two-byte BOM and terminator; it is not
evidence that the device loses the name at that boundary. Provider output is
the default input to the host marquee.

Now-playing uses the full metadata value and clips it at the real 129px
TextBox. The same long value is therefore marked `renderer-viewport` and
remains eligible for scrolling. The comparison can be reproduced without a
device using the existing folder and now-playing renderers; their JSON traces
now expose `clip_stage`, both measured widths, and the scroll input source.

The folder renderer has two host-only inputs: `--scroll-source provider-output`
uses the supplied text as returned by the filesystem provider, while
`--scroll-source slot-assumption` applies the candidate BOM-and-terminator
reserve. The latter is a visualization hypothesis, not a recovered firmware
truncation rule.

The lowest-risk fix is not to change the four `50 -> 52` length immediates.
The browser's shared buffer is still only statically proven to be 50-byte
slots, and enlarging the lengths without moving the buffer can overwrite the
next item. The next binary investigation must resolve the indirect helpers
used by `FUN_30009674`, especially the clear/background operation, and then
find whether a larger name can be rendered directly from the filesystem
without using the truncated slot.

### New static lead: 64-byte slots

The bank map gives a stronger layout clue, and also rules out the first naive
expansion: the caller passes `0x40cd4c00` as the list buffer and
`0x40cd4d90` as `path_info`. Eight 50-byte slots end exactly at that second
address. Although eight 64-byte slots fit the surrounding `0x200` page, they
would overwrite `path_info`. The controlled experiment is documented in
[`findings-scroll-reference.md`](findings-scroll-reference.md); it remains
outside the safe candidate and is now explicitly marked unsafe.

## Next investigation

The former “map the indirect runtime pointers” step is now covered by the B3
candidate probes and the browser AP name probe. The exact browser callback
entry points and their copy limits are reproducible with:

```sh
bash tools/ghidra/run_browser_name_probe.sh analysis/community/fw/browser.ap
```

The refresh-to-row-format path is now joined in one p-code run: the real
`FUN_40cd5218` refresh invokes `FUN_48714a20`, which reads its 20-byte row
record and writes the converted text into the row's 50-byte name slot. The
provider and converter remain synthetic leaves, and the probe stops before
the list paint callback. See [`findings-browser-marquee-bridge.md`](findings-browser-marquee-bridge.md)
for the executed result and the next framework boundary.

The remaining high-value work is:

1. Resolve the provider behind the conditional resident forwarder
   (`0x164490a1`) and the B2/B16 far-call candidates used by the descriptor
   envelope; only that mapping can distinguish a solid-color clear from an
   image-backed restore.
2. Capture the framework/list paint callback that consumes a formatted row
   slot, then follow its active-string descriptor into the driver marquee
   updater. The browser AP has no direct call edge to B3, so the callback or
   runtime function pointer is the missing bridge.
3. Resolve ownership of the list buffer and adjacent `path_info`; only then
   consider a binary patch. Any candidate must show that adjacent list entries
   and listbox state remain intact.

## Driver bank layout recovered

The `yqhx` header is not just a signature.  For `drv_ui.drv`, header words at
`0x48`, `0x4c`, and `0x50` point to the file starts of the A/B/C overlay
groups: `0x1600`, `0x6600`, and `0x10600`.  The tables at `0x80`, `0x100`, and
`0x180` contain pairs of byte-order 16-bit `(start16, end16)` offsets
relative to those group starts.  The non-zero entries describe ten A banks of
`0x400` bytes, ten B banks of `0x800` bytes, and four C banks of `0x400`
bytes.

There is one useful boundary detail: `FUN_30009674` begins at file offset
`0x9674`, while the fourth B window starts at `0x9680`.  The 12-byte lead-in
is consistent with a bank entry/prologue kept immediately before the payload
window; it is why a simple “function offset must be inside the table range”
check would incorrectly discard the real marquee routine.  The public SDK bank
formula maps B3 to `0x260e5000`; remapping the B3 bytes at that address gives
the marquee entry at `0x260e4ff4`, which decompiles cleanly and retains the
`0x7c` clear call and the two-record text path. This is strong static
confirmation, not a physical-device trace. See
[`findings-kernel-loader.md`](findings-kernel-loader.md).

This explains why the earlier flat map was useful for decompilation but not a
runtime address map: the `0x30000000 + file_offset` names are analysis
coordinates.  The bank payloads are overlaid at their linker-selected
addresses after the driver loader has installed the resident image.  The
structure is now decoded by [`tools/inspect_drv.py`](../tools/inspect_drv.py),
which deliberately reports file ranges first and only prints the public SDK
runtime comparison addresses when `--runtime-base` is requested.

For the public ATJ2127 linker layout, the bases are A
`0x16024c00`, B `0x26025000`, and C `0x36021a00`, with `0x40000` spacing per
bank index. The M30 `kernel.drv` loader and the public linker description now
agree on the driver format and bank geometry, so these are high-confidence
M30 candidates. They are still not a direct hardware observation; the
indirect bank-window lookup must be resolved before using an exact callable
address in a patch.

### Neighbor-row test (device observation, 2026-12-01)

Folders `Z9_1234567890ABCDEFGHIJ` (23 characters) and `Z9_NEXTROW` (immediate
next row) were added to `Music`. The user reported no truncation and no
corruption of the neighbor row. A 23-character name with a leading BOM puts the
terminator at byte 48, the case where the p-code probe overwrites the first
units of the next slot. DEVICE OBSERVATION: the real device shows no such
damage. The slot overrun is therefore not a defect on the device in this case;
the synthetic-buffer p-code result does not carry over, and the cause (repaint
of the next row, a differently laid out real buffer, or the real provider
returning no BOM) is UNKNOWN. This candidate for the row artifact is closed as
an observed defect.

## Folder-list message handler and what a first-letter jump would need (2026-12-10)

Scope: static, stock 2025-06-26 `browser.ap` (decompile in the session scratchpad). No patch, no HEX change.

* VERIFIED: the folder-list message handler is `FUN_40d14f14` in the bank `0x40d14e00` (file `0x12500`, size `0x600`). Its parameters are the control state pointer (`param_1`), the list-state record (`param_2`), the message (`param_3`) and an extra argument. It switches on message values:
  * `0x2701` calls the function in pool slot `0x40d15238`, `0x2702` the one in `0x40d1523c`. The pool (file `0x12934..0x12938..`) holds `0x9fc155a4` (list state), `0x487144a9` and `0x487146cd`. These are the MIPS16-tagged (low bit set) addresses of the one-step next and previous routines `FUN_487144a8` and `FUN_487146cc` that the scroll patch hooks. So `0x2701` is next and `0x2702` is previous.
  * `0x2703` clears one byte (`*0x40d15240 = 0`).
  * `0x2704`, `0x2705`, `0x2706` read the current row's directory entry through the entry-provider call in pool slot `0x40d15250` (first argument `1` = get entry at a row relative to the list base, `2` = go to the parent, `0` = reset). INFERENCE: `0x2704` is open/select of a folder or file, `0x2705` is back/parent, `0x2706` is play. Not run on the player.
  * every other message goes to the shared handler in slot `0x40d15268`.
* VERIFIED: the list-state record layout used by both stock step routines (offsets from `param_2`): `+2` rows per page (byte), `+8` first visible index, `+0xa` last visible index, `+0xc` total, `+0xe` active index (1-based), `+0x10` row slot of the highlight (1 to 7; the handler rejects 0 and above 7), `+0x12` previous slot, `+0x14` redraw status (1 = row move, 4 = page reload), `+0x15` update mode. A step routine updates these numbers only; it reads no names. The names for a page come from the later reload call `FUN_487148f8`.
* INFERENCE (from the `0x2704` path, which fetches one entry per call by row index; the whole directory reader was not traced): the directory is read by index through the provider, one entry per call, and the list-state record holds no name array. A first-letter jump therefore has to call the provider once per skipped entry, and each call parses a directory entry (and an exFAT entry set) from the card.
* UNKNOWN: which physical key and event type generate `0x2701/0x2702/0x2703` (the key-to-message mapping is in the application's message table, not in the pool; no `0x2701` literal exists in any extracted file except as these `switch` cases). Therefore I cannot say yet which key is free for a jump.
* UNKNOWN: the time cost of one provider read. A host-side estimate does not exist; the earlier tag-reading measurement (about 0.1 s per song) is a different path.
* Consequence for the two proposals: both can reuse the existing multi-step reload (status 4, update 2 as in the accelerator). A page jump needs no name reads. A first-letter jump needs a bounded forward scan that stops at the first name whose first character differs; its worst case is one folder length times one provider read.

### Key-to-message table of the folder list (2026-12-10, same session)

* VERIFIED (bytes, stock `browser.ap`): a table of 6-byte records `[key code][event mask][message]` (three little-endian halfwords) sits at file `0x15b30..0x15bb0` (bank file `0x15b00`, VA base `0x48554600`, table at bank offset about `+0x30`). The same layout, at similar offsets, also exists in `mainmenu.ap`, `music.ap`, `config.ap`, `setting.ap`, `playlist.ap`, `upgrade.ap`, `udisk.ap`, `usound.ap`. Event mask values match the key filter's event types: `0x2000` key down, `0x1000` long press, `0x0800` hold, `0x0400` release (`tools/sim/key_filter.py`). Records read in the browser table:

| key | mask | message | reading |
|---|---|---|---|
| `0x02` | `0x3800` (down, long, hold) | `0x2702` | previous key, repeats while held |
| `0x0b` | `0x2000` | `0x2701` | down only: INFERENCE wheel step toward next |
| `0x02` | `0x0400` | `0x2703` | release of key 2 |
| `0x03` | `0x3800` | `0x2701` | next key, repeats while held |
| `0x0a` | `0x2000` | `0x2702` | down only: INFERENCE wheel step toward previous |
| `0x03` | `0x0400` | `0x2703` | release of key 3 |
| `0x07` | `0x0400` | `0x2704` | release of key 7 |
| `0x80` | `0x0400` | `0x2705` | release of key 0x80 |
| `0x01` | `0x0400` | `0x2706` | release of key 1 (the play key) |

* VERIFIED: the browser table has no record for key codes `0x05` and `0x06` (volume up and down, as named in `key_filter.py`); the folder list does not translate them into a list message. INFERENCE: they take the default path (`FUN_40d14f14` default case, shared handler), probably the global volume handling.
* INFERENCE: key `0x07` is the "enter" key and `0x80` the "back" or menu key. The assignment of codes `0x0a`, `0x0b` to the scroll wheel is not proven; only that they emit next/previous with a down event and no repeat mask.
* Consequence for next-letter jump: a new message (for example `0x2707`) needs one new table record and one new `case` in `FUN_40d14f14`. The table is followed directly by the next table (its first record starts at `+0x4c`, `0004 0400 0000`), so a record cannot be appended in place: the table would have to be moved to free space, or an existing record's message changed. UNKNOWN: which key is free. A long press of key `0x07` or `0x01` would be a candidate only if the owner confirms those keys keep their short-press meaning; keys `0x05/0x06` are free in this table but are the volume keys.
* Owner preference (2026-12-10): "next letter" jump is the useful one; page jump is not needed.

### Menu-key long press as the jump key (2026-12-10)

* Owner statement: the menu key is the only key they would give up for the jump (the other keys all have a needed meaning).
* INFERENCE: the menu key is key code `0x80`. Its release record in the folder-list table maps to `0x2705`, which `FUN_40d14f14` handles as "go to the parent" (calls provider operation 2 and reloads). Evidence for the code assignment is only this behaviour; no document names the key.
* VERIFIED (bytes): the next table in the same bank (message family `0x26xx`, file `0x15bb0..`) carries the record `[0x80][0x1000][0x0108]`, a long press of key `0x80` that produces message `0x0108`; the handler (`browser.c` line 8506 in the scratch decompile) answers `0x0108` by returning `0x8015` after posting a message (`0x201, 9, 2`). INFERENCE: a long press of the menu key leaves a screen (return or exit). The folder-list table (`0x27xx`) has **no** long-press record for key `0x80`, so a long press there currently only produces the release message `0x2705` (to be confirmed on the player: the owner can try a long press of the menu key in a folder list).
* A jump on the menu-key long press therefore needs: a new record `[0x80][0x1000][0x2707]` in a moved copy of the table, a `case 0x2707` that scans forward for the next first letter, and protection against the release that follows the long press (the existing `0x2705` record would still fire on release and step to the parent folder). UNKNOWN: whether the shared key pre-filter (`FUN_48694658`) drops the release after a long press. Its else-branch stores the pressed key and, for a repeated release of the stored key (other than `0x0a`/`0x0b`), clears it and returns 0 without delivering, which would suppress the release; this was not run and the branch also depends on a screen-state byte (`+0x18`), so it stays UNKNOWN until tested.
* Owner test that decides feasibility (add to `docs/user-todo.md`): in a folder list, press and hold the menu key for two seconds, then release. Report (a) whether anything happens while holding, (b) whether the list goes to the parent folder on release.

### Decision and guard for the release after the long press (2026-12-10)

* Owner decision: put the next-letter jump on the menu-key long press, and accept the behaviour whichever way the stock release handling turns out.
* INFERENCE (not run): the shared key pre-filter `FUN_48694658` keeps a "pending key" byte (`FUN_4869484c` stores it, `FUN_48694864` reads it, `FUN_4869487c` stores a value taken from a RAM cell). It drops a release of the pending key (except `0x0a`/`0x0b`) when the pending key equals it. Who sets that byte, and in which screen state, was not traced; it may belong to the key-tone or key-lock path (messages `0x105/0x106`). Result: UNKNOWN whether the release after a long press reaches the list.
* Design consequence: the jump patch must not depend on the filter. Plan: the new `case 0x2707` sets a one-byte "just jumped" flag; the `0x2705` case (parent) clears the flag and returns without changing folder when the flag was set; a later key-down message (`0x2701/0x2702/0x2704/0x2706`) also clears it. The flag needs one byte of RAM that no firmware file references (the scroll patch already claims 12 bytes at `0x9fc15bf4`; a free byte must be found the same way, with `tools/findconst.py`). This keeps the stock back behaviour for a normal short press.

### Design notes for the next-letter jump (static, no code written, 2026-12-10)

Inputs already established: message handler `FUN_40d14f14` (this file), list-state record layout, key table (menu key `0x80` long press as trigger), existing scroll patch (`tools/scroll/accel.c`, bank tail at `0x48714a80`, 12 bytes of RAM at `0x9fc15bf4`).

1. **Trigger.** New 6-byte record `[0x0080][0x1000][0x2707]` in a copy of the browser key table. The table has no spare room (the next table starts right after its terminator), so the copy goes into the free tail of the same bank and the table pointer literal is changed. UNKNOWN: which literal holds that table pointer (not yet traced: find the function that walks the table and the pool word that points at file `0x15b30`, VA about `0x48554630`).
2. **Handler.** New `case 0x2707` in `FUN_40d14f14`. The switch is a jump table or compare chain inside the stock function; adding a case means either patching the `default` branch to test `0x2707` first (one extra compare, reached before the shared handler call) or hooking at the function entry like the scroll patch does for `FUN_487144a8`. The entry-hook way needs only the replaced first instruction to be copied, as in `tramp.S`.
3. **Name read.** The page reload already reads one name per row with the filesystem request `(1, row, ...)` through pool slot `0x40d15250` and the row descriptor slot (`0x32` bytes, 25 UTF-16 units, see `findings-browser-names-sort.md`). The jump scan would call the same request for rows `active+1 ..` into a private 12-byte descriptor and compare the first UTF-16 unit (case-folded for ASCII only) with that of the active row. UNKNOWN: whether the request returns UTF-16 (long name) or the 8.3 form on this device; for a first-letter compare both work, but accented and non-Latin first letters would not fold.
4. **Redraw.** After setting `ACTIVE`, set `MODE = 4` and `UPDATE = 2` as the accelerator does; the stock reloader positions the page for any index (VERIFIED in the accelerator notes, device-tested for steps up to 100).
5. **Release guard.** One byte of RAM for "just jumped" (see the previous entry). Free-byte options: (a) high bit of the accelerator's `dir` halfword at `0x9fc15bf8` (the accelerator only compares `dir` with 1 or 2 and a mismatch restarts a burst, which is harmless); (b) four new bytes at `0x9fc15bf0..bf3`: the literal scan over all stock files found no literal in `0x9fc15b80..0x9fc15bff`, but a field accessed as base plus offset from a lower base would not appear, so (b) needs the same check the scroll patch had. Option (a) couples the two patches; option (b) is cleaner if (b)'s check passes.
6. **Bounds.** Stop at the last row (no wrap) and at a fixed scan limit (for example 2000 rows) so one press cannot lock the UI; show nothing special when the letter does not change before the limit (leave the selection at the last scanned row).
7. **Test plan (home computer).** The QEMU harness `tools/scroll/harness.c` already runs the real stock step routines on a synthetic list; extend it with a synthetic provider that returns names so the scan can be unit-tested in QEMU. The provider call itself (`0x40d15250`) must be stubbed as `tools/scroll/testbank.py` does for the timer stub.

### Key lookup order, table pointer and global fallback table (static, 2026-12-10; corrects two earlier statements)

* VERIFIED (decompile + bytes): the folder-list front end is `FUN_40cd50bc(ctx, list)` (bank `0x40cd4e00`, file `0x11f00`). It fetches one input event through the resident call at pool slot `0x40cd5164`, then calls the lookup `FUN_485547ec(event, &message, table)` with **`table = 0x48554644`**, the literal at file `0x12268` (pool slot `0x40cd5168`), then calls the message handler `FUN_40d14f14` (pool `0x40d14f15`). If the event is not a key event the same function takes a second path through slots `0x40cd5174..0x40cd5180`.
* VERIFIED: `FUN_485547ec` requires `event[0] == 0` (key event class), key code in `event[2]`, type bits in the halfword at `event[4]`. It scans 6-byte records `[key][mask][message]` until a record whose key byte is `0`; a record matches when the key byte is equal and `mask & type != 0`. A match returns the record's message; a message value `0` means "swallow" (returns 0). If the app table has no match, it scans a second, shared table whose pointer is in the cell `0x4855489c` (file `0x15d9c`), pointing to VA `0x485547c0` (file `0x15cc0`). Its records:

| key | mask | message |
|---|---|---|
| `0x7f` | `0x3f00` | `0x0024` |
| `0x05` | `0x0400` | `0x0021` |
| `0x06` | `0x0400` | `0x0021` |
| `0x09` | `0x1800` | `0x2202` |
| `0x08` | `0x1800` | `0x2201` |
| `0x80` | `0x1000` | `0x0108` |

* **Correction 1:** the earlier statement that the folder list has no long-press behaviour for the menu key (`0x80`) was wrong. The shared table maps long press of `0x80` to `0x0108`, which the common handler (`browser.c` line 8506) answers with a message post and the return value `0x8015`. INFERENCE: on the stock firmware a long press of the menu key in the folder list leaves the folder list (probably to the main menu). Binding the jump to this gesture therefore **replaces** that exit in the folder list, because the app table is searched first. The owner accepted this on 2026-12-10 ("if it happens on the menu key long press, so be it"); the stock exit would remain available by the short press of the menu key (back) and the other app screens.
* **Correction 2:** the keys `0x05` and `0x06` (volume) are not "free": their release maps to `0x0021` in the shared table (INFERENCE: global volume step), and they are not available for the jump.
* VERIFIED: the app table is packed back to back with the neighbouring tables (browser table `0x15b44..0x15b7a` plus terminator, then another table at `0x15b80`), so a record cannot be appended in place. The way is a longer copy of the 10-record table (11 records plus terminator, 72 bytes) in free bank space, and the pool literal at file `0x12268` changed to point at it. Because matching is first-hit in table order, the new `[0x80][0x1000][0x2707]` record can sit anywhere before the terminator; no existing record matches key `0x80` with type `0x1000` (the release record has mask `0x0400`).
* Next: the owner test in `docs/user-todo.md` is now a check of this reading (a long press of the menu key in a folder list should leave the list), not a discovery.

### Free bank space, handler entry and directory-iterator calls (static, 2026-12-10)

* Tool note: `mipsel-linux-gnu-objdump -D -b binary -m mips:16 -EL --adjust-vma=<VA> file` disassembles raw MIPS16 bytes (installed with `mipsel-linux-gnu-binutils`); it was used for the listing below.
* VERIFIED (zero-filled bank tails, stock `browser.ap`): bank `0x48554600` (key lookup, file `0x15b00`) has 864 free bytes (`0x485548a0..0x48554c00`), bank `0x40d14e00` (message handler) 186 free bytes (`0x40d15346..0x40d15400`), bank `0x40cd4e00` (front end) 92 bytes, bank `0x48714400` (scroll patch bank) 385 bytes (the scroll code already occupies its start). The new 72-byte key table and the scan code fit in `0x48554600`'s tail.
* VERIFIED (disassembly): `FUN_40d14f14` starts with the 2-byte `save 56,ra,s0-s1` (`64f7`) followed by `addiu s1,sp,16`; the message switch is `lhu v0,48(s1)` / `addiu v0,-0x2701` / `sltiu v0,6` / `bteqz default` / jump table of six halfwords at `0x40d14f4c` added to a base from pool slot `0x40d1526c`. Messages `0x2701..0x2706` use the table; `0x2707` would fall to the default path at `0x40d151e6`, which calls the shared handler in slot `0x40d15268` with the message only (no list pointer).
* Design consequence (INFERENCE): the entry-hook way fits: replace the 2-byte `save` at `0x40d14f14` with a 2-byte `B` to a stub in the same bank's free tail (reach is about 2 KB; the tail is 0x432 bytes away), exactly the pattern of `tools/scroll/tramp.S`. The stub tests `a2 == 0x2707`; if so it calls the new scan code (list pointer is `a1`, the list context `a0`) and returns 0; otherwise it replays `save 56,ra,s0-s1` and branches back to `0x40d14f16`. This keeps the list pointer available, which the default-case path would not.
* VERIFIED (decompile of `FUN_71352820`, the row-descriptor callback): the directory is traversed through three in-AP/bank helpers: `FUN_780db49c(handle, index)` positions the iterator at an entry index (handle `1` or the value at `*(0x...a60 + 4)`), the call through slot `0x71352a68` (`(fs_handle, rowbuf, 25 UTF-16 units, 0, 2)`) reads the current entry's name into the row buffer, `FUN_71352ab0` formats it as 8.3 text, and `FUN_780db460(0x80, handle)` advances to the next entry (with `0x82` variants at the active row). Each row costs one name read plus one advance. A first-letter scan can therefore use the same three calls with a private 50-byte buffer, positioning once at the active index and advancing until the first character changes, with no index and no stored state.
* UNKNOWN: the time cost of one advance plus one name read on the card (the page reload does this for seven rows per redraw), and whether `FUN_780db49c` or `FUN_780db460` disturb the iterator state that the page reload expects (the scan must end by positioning the iterator at the new active index so the following reload (`MODE 4`) starts from a consistent state; the stock reload seeks again with `FUN_780db49c(1, start)` in its first branch, which suggests it does not rely on the iterator state).

### Directory iterator calls and state cells (static, 2026-12-10)

* Bank map note: bank `0x71352500` (holds `FUN_71352820`, `FUN_71352ab0`) is file `0xbb00` size `0x800` in the full header table (`0x100..0x1000`); `tools/apinfo.py` lists only its first `0x800` bytes of table and does not show it. Pool cells were read at file `0xbb00 + (VA - 0x71352500)`.
* VERIFIED: all file-system calls go through one resident stub `0xbfc16a2c` (pool values `bfc16a2d` in both `FUN_71352820` and `FUN_780db460`) with the call shape `(handle, argument, count/flags, handle2, function)`, the last argument selecting the function: `function 1` with `argument 0x80` = step to the next directory entry, `argument 0x82` = step to the first entry of the directory with the given handle; `function 2` = read the current entry's name `(handle, buffer, 25 UTF-16 units, 0, 2)`.
* VERIFIED: `FUN_780db49c(handle, n)` is a **relative** seek: it steps once with `0x82` then `n - 1` times with `0x80`, returning `1` on success and `0` (also setting the error byte `0x9fc15735`) on the first failed step; `n == 0` returns `0` without stepping (`uVar2 = 0`). The result of the last step is kept at `0x9fc1573c`.
* VERIFIED: the file-system handle value is read from `0x9fc15748`; `*(0x9fc1574c + 4)` is a second handle used when the row window lies after the iterator; `FUN_71352820` compares the requested first row with the halfword at `0x9fc157fc` (`*_UNK_71352a5c`) and chooses one of three branches: iterator behind the window (relative seek by the difference with the second handle), window overlapping the iterator (seek with handle `1` to the first row, stepping the iterator row by row), or window before the iterator (absolute re-seek from the top: `FUN_780db49c(1, first_row)`, then per row `0x80` steps).
* VERIFIED: names come back either as 8.3 text or, when the first two bytes are `FF FE` (a byte-order mark), as UTF-16; `FUN_71352ab0` rewrites only the 8.3 form into `NAME.EXT` and leaves a BOM-prefixed name untouched. The first character of a name is therefore `byte[0]` for 8.3 or the UTF-16 unit at byte offset 2 when the BOM is present.
* UNKNOWN: who maintains the halfword at `0x9fc157fc`. It has 15 literal references in `browser.ap` (file `0x43bc`, `0x4e94`, `0xb3c0`, `0xb5a4`, `0xb860`, `0xbcf0`, `0xc05c`, `0xc448`, `0xc6dc`, `0xd664`, `0xd96c`, `0xdb98`, `0xddf4`, `0xdf84`, `0xf5fc`), so it is a shared position cell. The jump scan moves the iterator and must leave the cell consistent. (Superseded by the next section: the cell is the folder count.) Two ways, both unproven: (a) restore the iterator to where it was (step relative from the new position is not possible backwards, so a rewind with function `1`/`0x82` and a forward seek back to the old index), which doubles the scan cost; (b) after the scan, store a value in the cell so that the stock reload takes its third branch (absolute re-seek from the top) and ignores the iterator: for example `0xffff`, which is larger than any window start. Option (b) has an unknown side effect on the 14 other readers.
* Next static step: decompile the readers of `0x9fc157fc` (file offsets above) to see whether `0xffff` or any sentinel is already used (a "not positioned" value) before relying on option (b).

### Correction: `0x9fc157fc` is the folder count, not an iterator position (static, 2026-12-10)

* VERIFIED (decompile of the bank `0x71312500` counter `FUN_71312500` and the callback `FUN_71352820`): `FUN_71312500` resets two counters and counts directory entries twice: first by stepping handle `1` (function `1`, `0x82` then `0x80`), incrementing `*0x713125c0`; then by stepping the second handle `*(0x713125d8 + 4)`, incrementing `*0x713125c4`. The cell `*0x713125c0` is the same RAM halfword `0x9fc157fc` that `FUN_71352820` reads as `*_UNK_71352a5c` (the literal `0x9fc157fc` appears at file `0xb3c0` in the counter's bank and `0xc05c` in the callback's bank). So `0x9fc157fc` is the **number of entries in the first list** (handle `1`, the sub-folders), and rows beyond that index belong to the second list (handle `*(0x9fc1574c + 4)`, the files). This replaces the statement in the previous section that the cell is an iterator position; the "three branches" are: first requested row after the folder count (rows are files, seek in the file list by `row - folder_count`), window straddling the boundary, window inside the folder rows (seek handle `1` by `row`).
* VERIFIED: `FUN_780db49c(handle, n)` always starts from the first entry (`0x82`) and steps `n - 1` times (`0x80`), so every call positions **absolutely** inside its list. The stock page reload therefore re-seeks from the top of the list at every call and does not depend on where an earlier traversal left the iterator. This removes the consistency concern of the previous section: a jump scan that moves the iterator needs no restore step, as long as the next action is a page reload (`MODE 4`), which seeks again. INFERENCE: the other consumer of the iterator (the open/select path `0x2704`) is called with a row index and presumably seeks the same way; not traced.
* INFERENCE (consequence): the folder view shows **all sub-folders first, then the files**, regardless of the on-disk order, because the two lists are enumerated separately. On-disk order therefore matters inside each list only. The sort tool's `--dirs first` default matches this and `--dirs mixed` would have no visible effect on the player.
* Scan pseudocode for the jump (not code, no patch): given `active` (1-based row), `folder_count = *0x9fc157fc`, `total`: if `active <= folder_count`: `handle = 1`, `index = active`, `limit = folder_count`; else `handle = *(0x9fc1574c + 4)`, `index = active - folder_count`, `limit = total - folder_count`. Position with `FUN_780db49c(handle, index)`; read the name (function `2`, 25 units) into a private buffer and take its first character; then repeat: step (function `1`, `0x80`), read the name, stop at the first row whose first character differs (case folded for ASCII), at `limit`, or at a scan cap. New active = `active + steps`. Set the list record as the accelerator does (`ACTIVE`, `MODE = 4`, `UPDATE = 2`, plus the window fields `+8/+0xa/+0x10/+0x12` that the stock step routine updates: the accelerator avoids this by calling the stock one-step routine in a loop, so the jump can reuse it as well: call the stock next routine `n` times after the scan has found `n`, which keeps the record consistent at the price of `n` extra calls and no new field logic).

### Decisions for the jump scan: buckets, borders, scan cap (design only, 2026-12-10)

* **Bucket of a name** (first-character class), computed on the first UTF-16 unit `c` (after skipping the BOM when present; for 8.3 names `c = byte[0]`): digits `0..9` are one bucket (`#`); ASCII letters are folded (`a..z` to `A..Z`); every other unit is its own bucket by raw value. Turkish letters therefore get their own buckets (`C`, `Ç`, `G`, `Ğ`, `I`, `İ`, `O`, `Ö`, `S`, `Ş`, `U`, `Ü` stay separate, as the stock sort treats them as raw bytes, see `findings-browser-names-sort.md`); `ı` and `İ` are not folded to ASCII. The jump moves to the first row whose bucket differs from the active row's bucket (forward only).
* **Borders.** The scan stays inside the active row's list (folders or files). If no later row has a different bucket, the selection moves to the last row of that list and stops (no wrap, no crossing from folders to files). A press on the last row of a list does nothing. No backward jump is planned (the menu key long press is the only trigger; a backward letter jump would need a second gesture).
* **Cap.** The scan reads at most 512 names per press (about two redraws of work at the stock cost, UNKNOWN in seconds); when the cap is reached the selection moves to the last scanned row so a second press continues. A larger cap is decided only after the per-name cost is measured.
* **Hidden companion files.** The sort tool keeps macOS `._X` files next to `X`. UNKNOWN whether the player lists `._X.mp3` as a normal entry (they carry no exFAT hidden attribute by default). If it does, each `._X` has bucket `.` (raw `0x2e`) and would add extra stops between letters; the owner can see this in any folder that contains them. If they are visible, the right fix is to delete the `._*` files from the card (`dot_clean` or `find ... -name '._*' -delete` on the mounted card, after a dry listing), not a firmware change.
* **Right to test before code**: all of the above is static; no step has run on the player.

Update (2026-12-17): the claim in "Hidden companion files" that `._X` entries carry no exFAT hidden attribute is refuted for the owner's card: all dumped `._` entries have attribute `0x22` (hidden plus archive), and none of the 92 `._` files with audio extensions is a record of the card's `MUSIC.LIB`. Details: `findings-sdk-libc-vfs-match.md` section 37. The player-side listing of these entries stays a device check.

Update (2026-12-18): owner report that `._X` style entries have never been seen in the player's folder lists. INFERENCE: the player hides entries with the exFAT hidden attribute (all dumped `._` entries carry `0x22`, see section 37 of `findings-sdk-libc-vfs-match.md`), so the extra letter stops described under "Hidden companion files" are unlikely and the bucket rule needs no `.` special case. This is an observation without a stated folder, not a test: it stays INFERENCE until a folder that contains `._` files is opened on the player. Static counterpart still open: where the directory iterator (`function 1`, steps `0x82`/`0x80`) filters the hidden attribute (not located).

### Next-letter jump: core logic as source with a host test (2026-12-18)

Owner decision of 2026-12-10 (next-letter jump, menu-key long press) and the design rules above are now code in `tools/letter_jump/`: `jump.h` and `jump.c` (pure logic: first unit of a name with the BOM rule, bucket rule, bounded forward scan, borders, cap of 512 names per press) and `test_jump.c` with `run_tests.sh` (host `clang`, 9 test cases, PASS). The directory is reached through a provider callback, so the same code can be built for the player later.

* What the test covers (VERIFIED on the host): case folding of ASCII letters; digits `0..9` as one bucket; Turkish letters as separate buckets (`C`, `Ç`); stop at the last row without wrapping; no read when the active row is the last; cap behaviour (second press continues from the last scanned row; a change exactly at the cap is found).
* Not done, with reasons: (1) no MIPS16 cross compiler exists on this Mac (`mipsel-linux-gnu-binutils` only), so `jump.c` was not compiled for the player and no machine code exists; the home computer's gcc builds it as `tools/scroll/accel.c` is built. (2) The provider glue that calls `FUN_780db49c` and the name-read function through the resident stub `0xbfc16a2c` is not written; it needs the stub call shapes of "Directory iterator calls" above to be checked on p-code. (3) The key-table copy (11 records, pool literal at file `0x12268`), the handler entry hook for message `0x2707` and the release guard byte are not written. (4) The per-name read time on the card stays UNKNOWN, so the cap of 512 is a placeholder.

### `FUN_780db49c` on p-code: the file-system call shape (2026-12-18)

`tools/ghidra/RunDirSeekProbe.java` with `run_dir_seek_probe.sh` (hash-locked to stock `browser.ap`, PASS) runs the real `FUN_780db49c(handle, n)` with the resident stub `0xbfc16a2c` intercepted and its result synthetic.

* VERIFIED (p-code): `n = 1` issues one call `(a0=0, a1=0x82, a2=0, a3=handle, fifth argument at sp+16 = 1)`; `n = 2` adds one `0x80`; `n = 10` issues 10 calls (one `0x82`, nine `0x80`); handle 5 is passed in `a3` unchanged; `n = 0` returns 0 with no call; when the stub fails at the 4th call the function stops there and returns 0. So the positioning cost is exactly `n` stub calls, and a scan that positions once and then steps one entry per row pays one call per row. This also corrects the shape written in "Directory iterator calls" above (`(handle, argument, count, handle2, function)`): the handle is the fourth argument (`a3`), `a0` is 0, the function number is the fifth argument.
* Consequence for the provider glue: step 1 `FUN_780db49c(handle, active)`; for each later row one stub call `(0, 0x80, 0, handle, 1)` then the name read; the name-read shape `(handle, buffer, 25 units, 0, 2)` is from `FUN_71352820` and is covered by the existing `run_browser_directory_name_probe.sh` (community image). The jump logic of `tools/letter_jump/jump.h` calls its provider with rows `active, active+1, ...` in this order, which fits a sequential cursor.
* Not done: the glue itself; the stock `FUN_71352820` third branch re-seeks from the top, so after a scan the stock reload does not depend on where the iterator stopped (section "Correction: `0x9fc157fc` is the folder count").

### Letter-jump entry hook: source and p-code test (2026-12-18, nothing built into an image)

`tools/letter_jump/entry_hook.S` (with `entry_hook.ld`) is the entry hook of the folder-list message handler `FUN_40d14f14`; `tools/ghidra/RunLetterJumpHookProbe.java` and `run_letter_jump_hook_probe.sh` (hash-locked to stock `browser.ap`, assembles with binutils, PASS) run the real handler with and without it.

* Handler signature (VERIFIED, disassembly): `(a0 = context, a1 = list control, a2 = message)`; the entry stores `a0`, `a1` at `s1+40`, `s1+44` and the message at `s1+48`, dispatches `message - 0x2701 < 6` through the halfword table at `0x40d14f4c`, and any other message goes to `0x40d151e6`, which calls the shared handler (pool `0x40d15268`) with the message and returns the halfword it stores at `s1+4` (initially 0).
* Hook (source): at `0x40d15350` in the zero tail of bank `0x40d14e00` (the bank unit is `0x600` bytes, tail `0x40d15346..0x40d153ff`): `cmpi a2, 0x2707`; on a match it calls the scan routine through a pool word (placeholder `0x40d153c1`) with `a0`, `a1` unchanged and returns 0; otherwise it replays `save 56, ra, s0-s1` and branches to `0x40d14f16` (pre-encoded `B`, `0x15d8`). The entry itself would change the 2 bytes at `0x40d14f14` to `B 0x40d15350` (`0x121d`); the probe writes that into emulator memory only, no patch file exists.
* Test (VERIFIED on p-code): for messages `0x2701..0x2706`, `0x2100` and `0x2708` the sequence of calls that leave the bank, their first three arguments and the return value are identical with and without the hook (8 of 8 EQUAL); for `0x2707` the stock path calls the shared handler while the hooked path makes exactly one call `scan(context, list)` and returns 0. Calls outside the bank are synthetic (answer 0), so the test shows routing, not what the callees do.
* Not covered: the scan routine (not written; it needs the C build at home and the provider glue from the sections above), the key-table copy that makes the menu-key long press produce `0x2707`, the release guard, and the device. The hook adds about 12 bytes of work to every other message (one `cmpi` and one branch plus the replay).
* Probe note: the Ghidra emulator caches decoded instructions per address, so the hooked and the stock run must use separate emulator instances (an instance that already ran the stock `save` ignores a later write to it).

### Letter-jump key table copy on p-code (2026-12-18, nothing built into an image)

`tools/ghidra/RunLetterJumpKeyTableProbe.java` with `run_letter_jump_key_table_probe.sh` (hash-locked to stock `browser.ap`, PASS) runs the real key lookup `FUN_485547ec(event, &message, table)` with the stock folder-list table (`0x48554644`, 9 records) and with a copy that has one more record, key `0x80`, mask `0x1000`, message `0x2707`, placed in emulator memory at `0x485548a0` (zero tail of bank `0x48554600`). Nothing is written to a file or image.

* Record format (VERIFIED, bytes and disassembly): 6 bytes `[key byte][pad][mask u16][message u16]`; the lookup matches when `event[2] == key` and `mask & event.half[4] != 0`, stores the message and returns 1 when it is non-zero; a key byte 0 ends the table; if the app table has no match the global table (pool `0x4855489c`) is scanned. The stock record `80 00 00 04 05 27` maps the menu key release (mask `0x0400`) to `0x2705`; the long press (mask `0x1000`) is only in the global table (`0x0108`).
* VERIFIED (p-code): over 256 keys times 22 type masks (all 16 single bits plus six combinations; 5,632 lookups per table) the two tables differ in exactly 3 cases, all key `0x80` with a type containing `0x1000` (`0x1000`, `0x1800`, `0x1004`): stock `0x0108`, copy `0x2707`. The menu short release stays `0x2705`; every other key and type gives the same result and return value. The copy therefore needs no other change, and the first-hit order does not matter because the masks differ.
* VERIFIED (pool word): the front-end pool word at `0x40cd5168` (file `0x12268`) holds `0x48554644`; it is the one wiring point that selects the table.
* Combined with the entry-hook probe above, the stock-side chain for the jump is covered on p-code: menu long press produces message `0x2707`, the hook routes `0x2707` to a scan call and passes all other messages through. UNKNOWN: whether the menu key's long-press event reaches this lookup with type `0x1000` while the key is still held (the stock behaviour decides this, see the owner test in `docs/user-todo.md`), the release guard, and the scan routine and glue (to be built on the home computer, `docs/user-todo.md`).

### Letter-jump release guard added to the entry hook (p-code, 2026-12-18)

`tools/letter_jump/entry_hook.S` now also carries the release guard of "Decision and guard for the release after the long press". The probe `RunLetterJumpHookProbe.java` and `run_letter_jump_hook_probe.sh` (PASS) were rewritten for it; this replaces the layout of the previous hook subsection (the replay stub now sits first at `0x40d15350`, the entry target is `0x40d15354`, the entry `B` is `0x121f`, the hook is 80 bytes, the scan entry is a placeholder pointer into the zero tail of bank `0x48554600` at `0x48554900`).

* Behaviour (VERIFIED on p-code, real `FUN_40d14f14` with and without the hook, guard byte preset per case): `0x2707` sets the guard byte (to 1) and makes exactly one call `scan(context, list)`, returning 0; `0x2705` with the byte set clears it and returns 0 with no call (the stock `0x2705` makes the call into `0x48754514` and returns `0x8014`); `0x2705` with the byte clear is identical to stock; `0x2701`, `0x2702`, `0x2703`, `0x2704`, `0x2706` with the byte set clear it and are identical to stock; `0x2100` and `0x2708` are identical to stock and leave the byte unchanged (13 cases).
* Guard byte placement (VERIFIED by scan): no 4-byte literal in `0x9fc15b80..0x9fc15bff` (or its physical form `0x1fc15b80..`) exists in any file of `analysis/stock/fw` or `analysis/community/fw`, and `browser.ap` holds no literal in `0x9fc15a00..0x9fc15c3f` at all; the scroll accelerator takes `0x9fc15bf4..0x9fc15bff`. So `0x9fc15bf0` is unreferenced by literal. Not excluded: addresses built with `lui`/`addiu`, base-plus-offset access from a base below the range (none of the files has a pool literal there that would serve as such a base for `browser.ap`), and mengine data starting at `0x9fc15c00`.
* Corrections for `docs/user-todo.md` (home-computer list): the entry `B` is `0x121f` (not `0x121d`) and targets `0x40d15354`; the hook occupies `0x40d15350..0x40d1539f`, leaving about 96 bytes of that tail, so the scan routine will not fit there and goes to the bank `0x48554600` tail through the pool pointer (the key table copy takes 66 bytes at `0x485548a0`; the scan placeholder is `0x48554900`).
* UNKNOWN: whether any message between the long press and the release other than `0x2701..0x2706` and `0x2705` clears the byte in a way that matters; the choice to clear on all of `0x2701..0x2706` (including `0x2703`) follows the earlier plan and was not checked against a real key sequence on the device.
