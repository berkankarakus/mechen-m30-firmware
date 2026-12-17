# Play counter in a sidecar file on the SD card: feasibility (static, 2026-12-17)

Scope: can the firmware keep a per-track play count in a separate file on the SD card, with no UI? Method: stock `music.ap` (`analysis/stock/fw/music.ap`, SHA-256 `faa6b68a…`) and stock `mengine.ap`, decompiled with `tools/ghidra/export_local_ap_decomp.sh`, and real MIPS16 p-code probes in disposable Ghidra projects. The probes were kept in the session scratchpad and are not in the repository. Nothing was run on a device, and no firmware, HEX or SD card content was changed.

Decision: **conditional**. The write path, the key and the hook points exist in the stock code. Nothing has been tried on the device, and there is no free-space or flush evidence for the SD write during playback.

## 1. File write API (VERIFIED)

* `music.ap` resident file-system stub `0xbfc16bb5` (`li v1,0x11; break`, read from the resident segment). Call shape `(handle, a, b, c, op)`. Ops seen in the decompile: 5 open, 6 create, 7 close, 8 change directory, `0xb` seek, `0xd` read, `0xe` write, `0x13` set size.
* Real write example: `music.ap` `FUN_40694ee0` (bank `0x40694e00`): `fs(*0x9fc15404, 0x3a, 0, 0, 0)` selects the root, `fs(…, name, 1, 0, 8)` changes directory, `h = fs(…, name, size, 0, 6)` creates the file, `fs(…, 2, h, 0, 0x13)` sets the size, `fs(…, buf, 0x200, h, 0xe)` writes one 512-byte sector (ending `55 AA`), `fs(…, h, 0, 0, 7)` closes. If the create returns `0`, nothing is written and no error is reported. Which file name the literal holds was not read (INFERENCE: an album-picture or playlist header).
* Read side: `FUN_7805b370` opens (op 5) and closes (op 7); `FUN_71092500` seeks and reads (ops `0xb`, `0xd`).
* VERIFIED earlier on the device (`library-builder.md`): a file cannot grow past the size it was created with; a file created with size 0 cannot be written; calls must be sector aligned and inside one 4 KB block; a create on an existing name adds a second directory entry on exFAT (delete first); about 10 ms per call.
* Consequence (INFERENCE): the sidecar must be a fixed-size file created in advance and updated in place by whole sectors.
* UNKNOWN: number of simultaneously open handles, whether an SD write during decoding interrupts audio, failure codes of create/write.

## 2. Track key (VERIFIED chain, INFERENCE for stability)

* `FUN_40394ca0` copies the `0x70` bytes returned by the reader `FUN_7805b370` to `0x9fc15588`, so the 8-byte file key (`+0xf4..0xfb` of the MUSIC.LIB record, compared by `FUN_71092500` against the request `+8`) sits at `0x9fc15590`. When the record type byte changes it copies `0xa4` bytes from `0x9fc15584` to the active record `0x9fc15628` (key at `0x9fc15634`). Probe `RunPlayKeyProbe` (stock, real code, synthetic reader result and memcpy stub `0xbfc16400` mode 0): changed type gives the key at both places, same type only at `0x9fc15590`.
* The key is `cluster_no` + `dir_entry` (`findings-library-record-locations.md`): a location, not the content. It survives a re-index at the same position, and changes when a file is moved or renamed, or when the directory entry is reused. `tools/sort_card_folders.py` renames folders into a new directory, which is expected to change the keys of the sorted folders (INFERENCE).

## 3. Where a track change happens (correction included)

* VERIFIED: `FUN_40094dd4` runs only when a play session starts: `FUN_40014c30` (AP entry, header word `0x40`) starts a task `FUN_40014c00` → `FUN_400552a0` → `FUN_40054ff4` (state machine, retries with `0x8616`/`0x861e`/`0x8617`) → `FUN_40095130` → `FUN_40094dd4`. `FUN_40095130` then runs the whole play loop `FUN_4011508c(0x9fc15584)`. Direct-call and literal scans found no other caller of `FUN_40094dd4`, `FUN_40095130` or `FUN_40054ff4`. Earlier statements in this session that it runs at every track open were wrong.
* Probe `RunOpenFileSetupProbe` (stock `FUN_40094dd4`, helpers synthetic): the 0xa4-byte copy to `0x9fc15628` runs on the success path only, except that a changed type with `FUN_40614db4` returning 0 still copies and returns failure.
* Inside the loop, a new track is detected in the tick wrapper `FUN_400d4edc(record, &state)`: with `0x9fc15418 & 0x4000` clear and the status byte (snapshot `+9`) bit 0 set, it requests the new record with `FUN_bfc16458` (message `0x302`) into the record at `0x9fc15584`, runs `FUN_400d4e40`, sets `0x9fc15580 |= 0xcec`, and clears the total time `0x9fc1541c`. Probe `RunTrackChangeProbe`: at that moment `param_1+0xc` still holds the old key and `0x9fc1541c` the old total; `0x9fc15420`/`0x9fc15424` are already overwritten by the new position, but at function entry they still hold the old position.

## 4. Natural end versus skip

* Next key (`FUN_bfc16614`) and previous key (`FUN_bfc16718`): VERIFIED probe `RunNextKeyProbe` (plain item, modes 0, 1, 2): clears `0x4000` and `0x2000` in `0x9fc15418`, sends `0x318` (previous: `0x319`), calls `FUN_40394eb4(0)`, sets `0xcec`. These map in `mengine.ap` to `FUN_600912cc(…, 2)` (next) and `(…, 3)` (previous) (`findings-artwork-start.md`). CUE sub-track cases were not valid in this probe (stub error) and are not claimed.
* Natural end, path A: probe `RunEofPathAProbe` on stock `FUN_40494e94` (plain item `idx=0`, `count=1`, `thr=total=200000`): mode 0 sends `0x318` when `elapsed >= total` (and not at `total-1000`); modes 1 and 2 call `FUN_405151a0(0)` and send no `0x318`; mode 3 calls `FUN_40194c00`. The handler works on the sub-item index `0x9fc15738` and count `0x9fc15739`. Their writer for plain files was not found (`FUN_40514fe8` writes `+8` from a `0x2206` message; `count` is also used as a pointer argument).
* Natural end, path B: probe `RunEofPathBProbe` on stock `mengine.ap` resident `FUN_bfc11504` (state 2): status 0 with `last == total` or `last < total-5000` calls `file_switch(0,4,0)` (`FUN_60191368`); `last` in `[total-5000, total)` only steps the stored position by `0xfa` per poll until it reaches `total`; a stall (status 1 with the same position for 13 polls) calls `FUN_6011114c`, not `file_switch`; the intro branch (`state+4 == 3`, position at least 11000) also calls `file_switch(0,4,0)`. Stock and community differ in this branch (community adds `(*0xbfc117c8 & 8)` and swaps the condition).
* Key skips and natural end therefore enter the same tick-wrapper branch. The only observed discriminator is `elapsed` versus `total` at the entry of `FUN_400d4edc`.

## 5. Proposed hook (INFERENCE, nothing built)

* At the entry of `FUN_400d4edc` keep one flag: `ended = (total != 0 && elapsed + tol >= total)`. In the new-track branch, before `FUN_bfc16458`, if `ended` copy the 8 key bytes at `0x9fc15590` and add one to the count in the sidecar. About 16 bytes of RAM. `tol` must be measured on the device. A key press in the last `tol` milliseconds is counted as a finish.
* Free space in stock `music.ap` banks (zero tails, computed from the file): `0x400d4c00` bank `0x400d50b8..0x400d5400` (840 B), `0x40094c00` bank `0x400951e4..0x40095400` (540 B), `0x40494c00` bank `0x40495178..0x40495400` (648 B), `0x40394c00` bank `0x40395097..0x40395400` (873 B). In `mengine.ap`: bank `0x60190d00` has 140 B (`0x60191474..0x60191500`); the resident segment `0xbfc11500` has no free tail.
* Sidecar format (proposal): fixed-size file created in advance; header with magic, version and sequence number; 16-byte entries (8-byte key, 4-byte count, CRC16, padding), two alternating copies with sequence and CRC, newest valid copy wins. The firmware gives no atomicity or flush guarantee, so only CRC and sequence are relied on. A firmware update and a stock MUSIC.LIB rebuild do not touch the file (INFERENCE, not measured).

## 6. Blocking items

* Device: create and update of the sidecar, audio dropouts during the write, power loss, `tol`, a repeated track.
* UNKNOWN: handle limit, order of path A and path B at the real end, repeat modes 1 and 2 and end of list, sub-item writers for plain files.
* The key is a location, so moving or renaming files (and the folder sort tool) loses or misattributes counts unless a second identity is added; which record field could serve is UNKNOWN.

## 7. Follow-up checks (static p-code and disassembly, 2026-12-17)

Corrections to sections 3 and 5 are marked. The probe `RunTrackRepeatProbe` was kept in the session scratchpad, not in the repository.

### 7.1 Does the new-track branch run once per track? (VERIFIED, probe)

* In `FUN_400d4edc`, while the status bit (snapshot `+9`, bit 0) stays set and `0x9fc15418 & 0x4000` stays clear, the new-track branch runs again on every tick: three ticks gave three calls to `FUN_bfc16458`.
* The first pass sets the total time `0x9fc1541c` to 0. Passes after the first therefore see `total == 0` at the fetch (first pass: `total=200000`; later passes: `0`). A guard `total != 0` before counting prevents double counting.
* INFERENCE: a skip leaves `elapsed` far below `total`; the intro switch happens near 11 s, also far below `total` for normal tracks. Neither sets the finished flag.
* UNKNOWN: whether the engine reports the new-track bit when repeat-one restarts the same file. If it does not, repeat-one adds no count. Modes 1 and 2 of `FUN_40494e94` send no `0x318` (section 4), which does not matter for a hook in `FUN_400d4edc`.

### 7.2 Opening an existing file and updating one sector (VERIFIED arguments, not executed)

* Volume handle for the playing track: `H = *0x9fc15404`, written by `FUN_40614db4` (the storage open for the record type, called from `FUN_40094dd4`). File-system stub `0xbfc16bb5`, call shape `(H, a, b, c, op)`.
* Exists check, real code `FUN_40694e64`: `fs(H, 0x3a, 0, 0, 0)` selects the root; the name is built as UTF-16 with a `FF FE` byte-order mark (`FUN_40694e00`); `h = fs(H, name, 0, 0, 5)` opens (0 means missing); `fs(H, h, 0, 0, 7)` closes.
* Read and seek, real code `FUN_71092500` (with `H2 = *0x9fc15980`, see below): `fs(H2, byte_offset, 0, h, 0xb)` with `byte_offset = sector << 9`; `fs(H2, buffer, 0x200, h, 0xd)` reads one sector and advances the position by 512.
* Write and create, real code `FUN_40694ee0`: `fs(H, buffer, 0x200, h, 0xe)`; create `h = fs(H, name, size, 0, 6)` after two name calls `fs(H, buffer, 1, 0, 8)` (short name, then long name); `fs(H, 2, h, 0, 0x13)` sets the size; close `fs(H, h, 0, 0, 7)`.
* The create is the stock `ALBUM.PIC` writer: names `ALBUM.PIC` and `ALBUM   PIC` (read from the file), size `0x12c00`, called from `FUN_40054d88` when the storage type changes (after `FUN_40614db4` returns 1). So stock already creates and writes a file in the root of the playing drive from inside the music application.
* INFERENCE (update sequence): open, seek, read, seek back, write, close. No stock function contains the whole sequence; each step exists in the code above. `library-builder.md` already records the device rules (whole sectors, inside 4 KB blocks, no growth past the created size).
* The library reader uses a second handle `H2 = *0x9fc15980` (82 users). `FUN_7801b200` opens it per record type (record byte `+3`: below 8 internal, `0x10` card, `0x20` other) through fs op `0x0a`; `FUN_7801b468` closes it (ops 7 and `0x2a`) and is called when the type byte changes. Stock opens and closes handles per use; there is no permanent open file.
* **Correction to section 1 (error handling):** `FUN_40694ee0` writes nothing and reports nothing when the create returns 0, and the write result is not checked. A counter should open, update, close, and drop silently on error.
* UNKNOWN: simultaneous handle limit, whether an SD write during decoding interrupts audio, failure codes of the file-system ops.

### 7.3 Key stability (INFERENCE: exFAT behaviour plus `findings-library-record-locations.md`)

* The key is (directory cluster, byte offset of the entry set inside it): records 0 and 1 of the sample library share cluster `0x134d9f` with offsets `0` and `0x80`.
* A re-index of unchanged files gives the same keys. A move to another directory gives new keys. A rename that fits the same number of directory entries can stay in place; a longer name that needs more entries moves the set to a free slot and changes the key. A deleted entry's slot can be reused by a new file, which would inherit the old count.
* `tools/sort_card_folders.py` renames folders into a new directory, so all keys in a sorted folder are expected to change.
* A second identity is needed to avoid wrong attribution; which record field can serve is UNKNOWN.

### 7.4 Hook placement and free space (VERIFIED bytes, design only)

* **Correction to section 5:** the hooks belong in the `FUN_400d4edc` bank `0x400d4c00` (840 free bytes at `0x400d50b8..0x400d5400`), not in the bank of `FUN_40494e94`. The function starts with `save 48,ra,s1` (2 bytes); a `B` from there to the tail reaches (distance `0x1dc`, limit about 2 KB).
* Cleaner than patching code: redirect two literal-pool words, each read by exactly one `lw` in the bank (`0x400d4f42` for `0x400d508c`, `0x400d4ffa` for `0x400d50a0`; the decompile also shows one use each). `0x400d508c` holds the snapshot call `0xbfc164dd`, called before `elapsed` is overwritten: a stub there reads the old `elapsed` and `total`, sets the finished flag, then tail-jumps to the real call. `0x400d50a0` holds `0xbfc16459` (record fetch): a stub there reads the key at `a0+0xc`, records the pending increment if the flag is set and `total != 0`, then tail-jumps. Stubs may use only `v0,v1,a2,a3`, and must leave `a0`, `a1` and `ra` untouched. Not executed.
* RAM: the `music.ap` data segment is `0x9fc15400..0x9fc15a78`; `playlist.ap` references words up to `0x9fc15af8`; `mengine.ap` data starts at `0x9fc15c00`. No stock member holds an absolute pointer word into `0x9fc15b00..0x9fc15bff` (INFERENCE: free, struct-offset use is not excluded). The planned scroll accelerator already uses `0x9fc15bf4`; the counter must not share it.
* Remaining device checks: audio dropouts during the write, power loss, the tolerance `tol`, repeat-one, and whether the SD write should be deferred out of the tick.

### 7.5 Probes are now in the repository (2026-12-17)

The probes named above were copied to `tools/ghidra/` (`RunPlayKeyProbe`, `RunOpenFileSetupProbe`, `RunEofPathAProbe`, `RunEofPathBProbe`, `RunTrackChangeProbe`, `RunNextKeyProbe`, `RunTrackRepeatProbe`). `bash tools/ghidra/run_play_counter_probes.sh` runs them against the hash-pinned stock `music.ap` (`faa6b68a…`) and `mengine.ap` (`1340bac3…`) and checks the key result lines; it passed on 2026-12-17. The statements in sections 1 to 7.4 that the probes were kept only in the scratchpad no longer apply. `RunNextKeyProbe` covers plain items only; the CUE sub-item cases were removed because the stub for `FUN_40494c8c` returned a wrong value.

## 8. Who sets `0x9fc15418 & 0x4000` (static, 2026-12-17) — correction to sections 3 and 4

* VERIFIED (decompile of stock `music.ap`, all 29 literal-pool copies of `0x9fc15418` scanned for `|= 0x4000`): the only code that sets bit `0x4000` is `FUN_405151a0`. It is called from exactly two places (pool words `0x4049514c`/`0x40515190` hold `0x405151a1`): `FUN_40494e94` (the tick handler, repeat branches) and `FUN_40514fe8`.
* VERIFIED: `FUN_405151a0` reads a start and end time pair for sub-item `param_1 + 1` (`0x9fc15730` start/end, window length into the total word), then sets `0x4000` and flag word bits `0xcec`. This is the sub-item (CUE-style range) setup, not a general "playing" bit. Bit `0x4000` is cleared (together with `0x2000`, mask `0xffff9fff`) in `FUN_40054ff4`, `FUN_40094c00`, `FUN_400d4e40` and `FUN_40494e94`, and by the next/previous key stubs (`0xffffbfff`).
* VERIFIED: `FUN_40514fe8` is a message loop for ids `0x2203..0x2207` (`FUN_40514e00` builds a `0x6000`-type dialog); `0x2206` leads to `FUN_405151a0`. INFERENCE: this is the sub-item selection UI; its callers were not traced here.
* Consequence (INFERENCE from the two points above): for a plain file in normal playback `0x4000` stays clear. `FUN_400d4edc` then never calls the handler pointer `0x400d509c` (`FUN_40494e94`), so the path-A `0x318` of section 4 does not run for plain files. Section 4's path-A probe results hold for the state "`0x4000` set" (sub-item active), not for ordinary files. For ordinary files the natural end is path B (engine `file_switch`), which reaches the music application as the snapshot status bit that the new-track branch in `FUN_400d4edc` handles. This agrees with the hook placement in 7.4, which does not depend on path A.
* Consequence for the counter: the "finished" test at the new-track branch (`elapsed + tol >= total`) must be the only criterion for plain files; there is no `0x318` event to rely on. For sub-item playback the same branch runs only if the engine reports a new track, so counting inside one CUE file is not covered.
* UNKNOWN: whether the engine ever reports the new-track bit when it advances inside a single file; callers of `FUN_40514fe8`; behaviour on a real device.

Callers of `FUN_40514fe8` (static, same day): VERIFIED that its only literal reference is the one-line wrapper `FUN_40294fd8` (calls it through pool word `0x40294ffc`); no other AP member holds the address. VERIFIED that `FUN_40294fd8` appears only as a pointer word `0x40294fd9` at `0x406d527c`, inside a table of word groups in bank `0x406d4c00` (neighbouring entries `0x402d4e05`, `0x40294c41`, `0x402d4c01`, `0x40354c01`, each followed by small numbers such as `0x3f00`, `0x4000`, `0x4100`). INFERENCE: the table is a menu or action table, so the sub-item dialog is started from the UI, not from the play loop. The table layout and the label of the `0x43` entry were not decoded.

### 8.1 Producer of the new-track status bit (static, 2026-12-17)

* VERIFIED (decompile and bytes): the snapshot that `FUN_400d4edc` reads through pool word `0x400d508c` is `FUN_bfc164dc`, a one-call wrapper that sends message `0x32e` with the buffer pointer (`(0, buffer, 0x32e)` through the sender pointer `0xbfc16504`); the record fetch `FUN_bfc16458` sends `0x302` the same way. The status byte that `FUN_400d4edc` tests (`snapshot +9`, bit 0) is therefore filled by the receiver of `0x32e`.
* VERIFIED earlier (`findings-mmm-bp-music-bridge.md`, 2026-12-01 and 2026-12-08): MEngine's dispatcher `FUN_60090d64` has no `0x32e` case and no module holds the id as a 32-bit word. So the writer of the bit is outside the community and stock member code (INFERENCE: ROM or resident message service).
* Consequence: the "engine reports a new track" condition (including repeat-one and engine-side switches inside one file) cannot be read from member code. It stays UNKNOWN without the ROM or a device observation. The counter hook must therefore be treated as "count when the music application itself sees a new track after an end-of-track position", and repeat-one needs the device test already listed in 7.1.

## 9. Audit corrections (2026-12-17)

Re-checks of earlier statements in this document against the stock decompile.

* Correction to 7.2 (when `ALBUM.PIC` is written): `FUN_40054d88` is the play-session initialiser, not a storage-type-change handler. Its only caller is `FUN_400552a0` (the same play start chain as `FUN_40054c30`/`FUN_40054ff4` in section 3). It calls `FUN_40614db4` unconditionally and, when that returns 1, calls `FUN_40694ee0`. `FUN_40614db4` has eight callers (`FUN_40054d88`, `FUN_40094dd4`, `FUN_40254c00`, `FUN_40294c50`, `FUN_40294dc0`, `FUN_402d4e54`, `FUN_40394ca0`, `FUN_405d4e34`); it opens the volume and stores the handle at `0x9fc15404`.
* VERIFIED (decompile of `FUN_40694ee0`): it first runs the exists check `FUN_40694e64`; only when the file is missing does it create `ALBUM.PIC` (size `0x12c00`), set the size, write one 512-byte sector at file position 0 (bytes `NO` at `+0x10`, `55 AA` at `+0x1fe`, name fields copied from a literal) and close. There is no seek and no update of an existing file in this routine. So stock has a once-per-play-session "create if missing, write the first sector" precedent in the playing application, but still no "open existing, seek, rewrite one sector" example; the update sequence in 7.2 stays INFERENCE.
* VERIFIED (bytes): the free tails quoted in section 5 and 7.4 were recomputed from the bank images: last non-zero byte of bank `0x400d4c00` is `0x400d50b7` (840 free bytes to `0x400d5400`), bank `0x40494c00` `0x40495177` (648), bank `0x40094c00` `0x400951e3` (540), bank `0x40394c00` `0x40395096` (873). All four banks are `0x800` bytes long in the bank table.

* Correction to 7.2 (library reader handle): the 4-argument stub used in `FUN_7801b200` and `FUN_7801b468` for ops `0x0a`, `0x29`, `0x2a` and `0x0b` is `0xbfc16bb1` (pool words `0x7801b3f4`, `0x7801b560`), not the 5-argument file-system stub `0xbfc16bb5`. Only the close call `(H2, file, 0, 0, 7)` in `FUN_7801b468` uses `0xbfc16bb5`, with `H2 = *0x9fc15980` as the volume handle and the file handle taken from `*0x9fc1597c`. VERIFIED (pool words resolved from the bank images). So `H2` is a second volume handle of the same kind as `H = *0x9fc15404`, and ops `0x0a`/`0x29`/`0x2a`/`0x0b` belong to the neighbouring stub `0xbfc16bb1`, whose module and meaning are UNKNOWN. The read-side call shape `fs(H2, offset, 0, h, 0x0b)` and `fs(H2, buffer, 0x200, h, 0x0d)` in 7.2 comes from `FUN_71092500` and was not re-checked in this audit.
* Re-check of the read-side shape (same audit): `FUN_71092500` calls the 5-argument stub (`0x7109276c` resolves to `0xbfc16bb5`) as `(*0x9fc15980, buffer, 0x200, *fileHandleCell, 0xd)` for a sector read and `(*0x9fc15980, sector << 9, 0, *fileHandleCell, 0xb)` for the seek (the sector number is a halfword from the record header at `+10`). VERIFIED; the shapes in 7.2 stand, with the file handle read from a cell (pool word `0x71092768`, resolves to `0x7805b4b0`) instead of being a local variable.

## 10. Label corrections from the SDK match (2026-12-17)

In sections 1, 7.2 and 9 above, file-system op `8` is called "change directory" and op `0x13` "set size". Both labels are wrong: op `8` removes a file or directory entry by name (`vfs_file_dir_remove(name, FS_FILE)`) and op `0x13` sets the hidden attribute on the file just created (`vfs_file_attralter(ATTR_HIDDEN, handle)`). Argument positions in the call sequences stay as written. The SDK music application also shows the same fixed-size hidden file life cycle that the counter needs, including `OPEN_MODIFY` (mode 2) for updates; M30's own use of that mode is UNKNOWN. Details: [`findings-sdk-libc-vfs-match.md`](findings-sdk-libc-vfs-match.md).

## 11. Stock in-place update examples (2026-12-17)

Addition to 7.2 and 9: the stock `music.ap` contains an open with mode 2 (`USERPL*.PL`, `FUN_710d2610`), a fixed-size hidden file with a `55 AA` header sector (the same shape as the counter file), and a write-back one-sector cache on the library handle (`FUN_7815b4d8`: seek `sector << 9`, write `0x200`, seek, read). Details and the open questions (open mode of the writable library handle, callers of `FUN_710d2610`) are in [`findings-sdk-libc-vfs-match.md`](findings-sdk-libc-vfs-match.md) section 7. The "no existing-file update example" wording in section 9 is superseded.

## 12. Stock user playlists store the same 8-byte track key on the card (static, 2026-12-17)

* VERIFIED (pool scan and decompile): `FUN_710d2610` (the `USERPL1.PL`..`USERPL3.PL` creator, see section 11) is called through literal-pool words in bank `0x7809b200` of `music.ap` (file offsets `0xfeec`, `0x10034`, `0x10110`, `0x10170`; the same four pool words exist in `mainmenu.ap`). The four users are the playlist API functions `FUN_7809b328` (add an entry: first argument is a pointer to the entry data, second the list number `9..11`), `FUN_7809b504` (clear a list), `FUN_7809b644` (remove an entry) and `FUN_7809b720` (entry count). List numbers outside `9..11` set the error byte to `0x0f`; an entry count above `100` is refused (`< 100` test). So there are three user lists of up to 100 entries each.
* VERIFIED (`FUN_710d2564`, `FUN_710d2610`): each file is 51 sectors: one header sector (`55 AA` at `+0x1fe`, 16-byte head with list name copy and counters) followed by 100 nodes of 256 bytes, two per sector, forming a doubly linked list (node `+4` previous, `+6` next index).
* VERIFIED (`FUN_7121269c`, `FUN_712d2a9c`): the library-side functions copy 8 bytes between a caller buffer and a library record at `+0xf4`, the key field of section 2 (`FUN_7121269c` copies the caller's 8 bytes into the list node at `+0x10`). So the stock firmware already stores the MUSIC.LIB key of a track (cluster plus directory entry) in a file on the card to identify the track later, and it re-resolves it by searching the library for that key (`FUN_712125f4`, `FUN_712d27f4`: a failed lookup sets error `9` and the operation reports failure).
* INFERENCE for the counter: (1) the key is accepted by stock as a persistent identity across power cycles and library rebuilds of unchanged files; (2) stock has no second identity next to the key, so stock favourites have the same exposure to moved, renamed or reused entries described in 7.3; a lookup that finds no record fails, but a reused slot would match a different file; (3) the 100-node, 256-byte-per-node, 51-sector layout is a working design for a fixed-size card file and the counter file can follow the same header and `55 AA` validity convention.
* UNKNOWN: how the stock UI picks the list number and the entry (callers of `FUN_7809b328` are not in the decompiled set); whether a rebuilt MUSIC.LIB keeps the keys of unchanged files stable (INFERENCE only, section 7.3).

### 12.1 Stock "add to user list" reads the same key location (static, 2026-12-17)

* VERIFIED (pool scan, decompile): the playlist API functions of section 12 are used by three UI-side functions in `music.ap`: `FUN_40554d4c` (add the current track to list `param_1`, calls `FUN_7809b328` through pool word `0x40554e30` and the count function through `0x40554e20`), `FUN_40594c8c` (add several entries in a loop, list full is detected with count `100`), `FUN_40714c00` (clear a list) and `FUN_405d4e34`/`FUN_405d5038` (remove). When the list is full (`count == 100`) they return `-0x7cfa` (the "full" code that the callers handle) and the add path continues only after `FUN_40554c30` (a confirmation helper, behaviour not decoded).
* VERIFIED (pool words `0x40554e1c`, `0x40554e24`, `0x40554e28`): `FUN_40554d4c` copies from the play record at `0x9fc15588` (with `0x9fc15584` as the length source) into a local buffer through the stub `0x780db2e1` and passes that buffer to `FUN_7809b328`. The 8-byte key of that record sits at `0x9fc15590` (record `+8`), the location that the counter hook of 7.4 reads. So the stock firmware itself reads the key of the current play record from RAM to build a persistent list entry; it is a stock-proven source of the key, not only a layout inference.
* The callers of `FUN_40554d4c` and its siblings are menu handlers (calls from the functions at decompile lines 5764, 5934 and 6961); which menu item picks which list was not traced (UNKNOWN).

## 13. SDK-based reading of the new-track bit and the key (2026-12-17)

Details and sources: [`findings-sdk-libc-vfs-match.md`](findings-sdk-libc-vfs-match.md) section 8. Summary with labels:

* INFERENCE (SDK shape matched to M30 ids and behaviour): the new-track bit is a one-shot flag. In the SDK the engine sets it when it switches file (next key, previous key or natural end, with no distinction between them) and clears it when the application reads the play information. If M30 follows this, the repeated pass of section 7.1 (bit staying set across ticks) does not occur in practice and the `total != 0` guard is a second safety net. The probe of 7.1 stays valid for its stated question (what the code does if the bit stays set).
* INFERENCE: because the flag does not separate natural end from a key press, the counter needs the `elapsed + tol >= total` test of section 5 (as designed); there is no "ended" flag to read.
* INFERENCE: the SDK `enhanced.h` and `common_ui.h` define the pair `cluster_no` ("cluster that holds the file's directory entry") and `dir_entry` ("offset of the directory entry inside that cluster") for the file location, and `music_playing_playdeal.c` contains a commented-out switch test by that pair. This agrees with the key layout of section 2 and with the stability rules in 7.3 (the key is a directory-entry location, not content).

### 13.1 Update: the one-shot property is verified for M30 (2026-12-17)

Section 9 of [`findings-sdk-libc-vfs-match.md`](findings-sdk-libc-vfs-match.md) locates the answerer of message `0x32e` in the stock engine: the handler copies the 12-byte snapshot and then clears bit 0 of its status byte at `0x9fc15c99`. The bit is set by `FUN_601911b4` (every file switch, including natural end and key skips), `FUN_6009112c` and the engine initialisation. VERIFIED, replacing the INFERENCE wording in section 13 first bullet: the new-track bit is read-and-clear on M30. Consequences: (1) one switch gives one new-track event at the music application; (2) the counter should still keep the `total != 0` guard; (3) the previous tick's `elapsed` and `total` remain the correct "end of the old track" values because the snapshot returned with the flag already belongs to the new track. The question of repeat-one (whether `FUN_601911b4` runs when the same file restarts) stays open.

### 13.2 Repeat modes and end of list (SDK shape, 2026-12-17)

See [`findings-sdk-libc-vfs-match.md`](findings-sdk-libc-vfs-match.md) section 10. INFERENCE: repeat-one, repeat-all and the end-of-list wrap are decided inside the file-selector library, so every natural end produces one new-track event whose key is the same file (repeat-one) or the next file (otherwise); at the end of the list in normal mode one event is produced for the wrap and playback stops. For the counter this means: count when the previous tick's `elapsed + tol >= total`, with the key read from the record fetched before the refill; repeat-one then increments the same entry once per loop. Still UNKNOWN until a device test: which loop value the player's repeat-one setting maps to, and the library behaviour itself.

## 14. Stale-key rule for a sidecar counter (design note, 2026-12-17)

Nothing here is built; it records what the evidence of `findings-sdk-libc-vfs-match.md` sections 19 to 23 implies for the sidecar design. Labels as elsewhere.

* VERIFIED: the track key (`cluster_no`, `dir_entry`) is the physical location of the file's directory entry set: in one folder of the owner's card the offsets of 11 of 11 consecutive files equal the exFAT entry-set sizes (section 23), and the key stored in `USERPL1.PL` equals the key of the same file in the card's `MUSIC.LIB` (section 22). The stock user-playlist node stores, next to the key, the long file name as UTF-16 (section 20).
* INFERENCE: the key can change when the entry set moves (re-copy, rename to a different name length, folder rewrite by the sort script) and can be reused by another file after a delete. A counter record that holds only the key would then credit plays to the wrong file.
* Rule for a counter record (design, not built): store the key and the file name (or a short hash of the name and size); on every update compare the name of the playing record with the stored name; if they differ, treat the key as stale: start a new record and keep the old one flagged, never add to it. A rebuilt library (`MUSIC.LIB` hash changed, section 22) does not by itself invalidate keys; only a changed entry-set location does.
* Consequence for reports: counts are per (key, name) pair; a re-copied file may restart from zero, and the offline merge tool (a computer-side script reading the sidecar and `MUSIC.LIB`) can rebuild the pairing by name when the key changed. Those merge rules are open and need an owner decision.
* UNKNOWN: whether the music application can read the file name of the playing track cheaply at the update point (the engine snapshot carries the key; the name sits in the library record, `+0x00..0x3f` title field, which for tagged files is the ID3 title and not the file name, section 22); a name check may need the file-system name instead.

### 14.1 Measured key stability (2026-12-17)

`findings-sdk-libc-vfs-match.md` section 24: between two snapshots of the owner's card library, 0 of 3,998 keys survived (the card was re-copied in between). So a key-only counter loses all history at the next mass re-copy; the offline merge tool must pair by tags or file name to carry counts over. No change to the stale-key rule of section 14.

## 15. Counting rules collected (design note, 2026-12-17)

Nothing here is built. The rules follow from `findings-sdk-libc-vfs-match.md` sections 32 to 36; labels as there.

A counter update runs when the snapshot hook sees the new-track bit (counter doc section 8). It should count the **previous** track, not the one that has just started, and only if a rule set says that track was played.

1. **Count the previous track.** The bit means "a new file was opened"; the snapshot of that tick describes the new file (elapsed time about 0, `FUN_601911b4` zeroes it, sdk-match section 33). The hook therefore keeps its own copy of the last key and the last elapsed time seen at its previous calls (the snapshot call of `0x400d508c` fires every tick, sdk-match section 36), and uses that copy when the bit appears (INFERENCE: the hook design is not built; the copy has to live in the hook's own free RAM).
2. **Skip when the status is stop.** If byte 0 of the status block at `0x9fc156cc` is 0 when the bit appears, the switch was the wrap at the end of the list in normal mode (sdk-match sections 34 and 36); the new track is not playing and nothing is counted for it (INFERENCE for the exact tick; the previous track's own end is counted by the previous bit).
3. **Elapsed-time threshold.** Count a track only if its last seen elapsed time reached a limit (a fraction of its duration or a fixed number of seconds); this separates a skip from a play and also stops a second count of the same file after a quick restart. The limit is the owner's policy decision (not chosen).
4. **Repeat-one.** The selector returns the same location (sdk-match section 32) and the engine raises the bit again at each natural end (section 33); with rule 3 each full loop counts once. Whether repeat-one should count every loop is the owner's policy decision.
5. **Same key twice in a row.** Rule 3 already prevents the false count of a track that is restarted at once; no extra rule is needed unless the owner wants repeats of one file not to count.
6. **Stale keys.** Section 14 and 14.1: store the key together with extension and title, and let the offline tool re-pair after a re-copy or a sort.
7. **Sub-item playback (CUE).** The path with `0x4000` set uses a different branch (section 8); the rules above do not cover it; the counter should ignore sub-item playback or be checked separately (UNKNOWN, no sample on the card).

Open points that need the device (owner has none now): the tick in which the status shows stop at the list end (rule 2), the real timing between the end of a track and the bit (the 58 s test in `docs/user-todo.md`), and the effect of the sidecar write on decoding.

### 15.1 Correction to rule 1 (2026-12-17)

`findings-sdk-libc-vfs-match.md` section 40: the application's file-path buffer is at `0x9fc15584` (type byte) and `0x9fc15588` (location block; key at `0x9fc15590` and `0x9fc15594`); the refill call of the new-track branch (pool `0x400d50a0`) overwrites it, so a hook on that pool word can read the previous track's key directly. The hook still has to remember the previous play's elapsed time itself.

### 15.2 Rule 1 restored (2026-12-17)

`findings-sdk-libc-vfs-match.md` section 42: a library-list selection writes the new location into `0x9fc15584` before the engine switch, so the hook must keep its own remembered key and elapsed time from the previous tick (rule 1 as written in section 15); section 15.1 is withdrawn for list selections and stays valid only for engine-driven switches.
