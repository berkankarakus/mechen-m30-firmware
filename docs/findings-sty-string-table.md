# `.sty` string table layout and settings-menu string ids

Static findings from `analysis/community/fw/setting.sty` (434,176 bytes).
Labels: VERIFIED = read directly from the file bytes, INFERENCE = deduced,
UNKNOWN = not established. No firmware or analysis file was modified.

## Layout

* **VERIFIED:** The header starts with `RU3 0x19`. The 32-bit word at offset
  `+0x4` is `0xdd` (221), the number of strings.
* **VERIFIED:** A table of 221 entries of `{u32 offset, u32 size}` starts at
  file offset `0x5c0` and ends at `0xca8`. Offsets are absolute file offsets;
  the first string is at `0xca8`. `size` is in bytes and includes the
  terminating NUL. Offsets increase with the entry index.
* **VERIFIED:** Strings are UTF-16LE. The entry index is the string id
  (`0x00..0xdc`). The array of entries is dense and there are no gaps.
* **UNKNOWN:** Whether the code looks strings up by this index directly. The
  `setting.ap` string-id constants were not matched against the table in this
  pass.

## Notable id ranges in `setting.sty`

| Ids | Content |
| --- | --- |
| `0x34` | `Language/Jazyk` heading |
| `0x35..0x52` | 30 language names in native script (Arabic first, Turkish last at `0x52`) |
| `0xbf..0xdc` | the same 30 languages named in Chinese |
| `0x78`, `0x79`, `0x7a`, `0x7c`, `0x7d` | repeat modes: Repeat, Repeat all, Repeat Folder, Repeat off, Repeat 1 |
| `0x90` | `Náhodné` (shuffle) |
| `0x2b..0x2e` | `...this album`, `...all tracks`, `...this artist`, `...this genre` |
| `0x65..0x67` | "not currently playing any album / artist / genre" messages |
| `0x5e` | `Přehrát hudbu...` ("Play music...") |
| `0x1c..0x24` | equalizer preset names and the `Ekvalizér` heading |

The file is a Czech build: most strings are Czech, a few remain English
(for example `Auto upgrade`, `Default volume`) and a few are Chinese
(for example id `0x21`, `0x30`).

## What this adds to earlier findings

* **VERIFIED:** There are exactly 30 language names (`0x35..0x52`), matching the
  30 language setter functions in `setting.ap` that write field `+0xe`
  (see `findings-config-item-inventory.md`). The setters write 28 distinct values
  (`0..27`, value 19 three times), so the menu entry and the field value are not
  one-to-one; several entries share a value.
* **INFERENCE:** The `+0x25` values `0..4` (and `+0x26` value `0x10`) match the
  five repeat-mode strings (`0x78`, `0x79`, `0x7a`, `0x7c`, `0x7d`) and the
  shuffle string (`0x90`). The play-mode byte discussed in
  `findings-config-item-inventory.md` therefore most likely encodes repeat mode
  in the low nibble and shuffle in the high nibble. The value-to-string mapping is VERIFIED
  in the section on `setting.mcg` below.
* **VERIFIED:** The `0xc0000` three-way setting (settings `+0x1f`, record
  `+0x17`) is the **line level** menu item (node 17 under the music settings
  node; handler A `0x402d4cf1`, `FUN_402d4cf0`). Its string ids are `0x5a`
  "Volume synchronization" (value 0), `0x5b` "-6db" (value 1) and `0x5c` "0db"
  (value 2), taken from `setting.sty`; the setters `FUN_402d4d4c`,
  `FUN_402d4d74` and `FUN_402d4d9c` store 0, 1 and 2 to `+0x1f` and copy the
  value to `+0x17` of the `0xc0000` record. The earlier guess that it was an
  album/artist/genre choice (including the PD196 `S_NO_ALBUM/ARTIST/GENRE`
  hint) is refuted: the M30 ids `0x5a..0x5c` are not those strings.
* **VERIFIED:** Each menu node's string ids are listed in the `setting.mcg` section below.

## `setting.mcg` menu tree, handler addresses and setter values (static, 2026-12-08)

Inputs: `setting.mcg` (19,456 bytes), `setting.sty` and the `setting.ap`
decompile used earlier in this series.

### Format

* **VERIFIED:** The word at `+0xc` is `0x10`, `+0xe` is `0x12`. 18 node records
  of 12 bytes start at `0x10`: `{u16 string id, u16 child count, u32 offset of
  child array, u32 parent/position}`. The parent/position word is `0xffffffff`
  for the first eight nodes and otherwise `(position << 16) | parent node`.
* **VERIFIED:** Each child entry is 20 bytes: `{u16 submenu node or 0x7fff
  (leaf) or 0xffff (option), u16 string id (bit 15 set on some), u32 extra,
  u32 handler A, u32 0, u32 handler B}`. Handler B is `0x40154c01` in every
  entry (the common default handler). Handler A is the per-item function
  address in `setting.ap` (bit 0 is the MIPS16 mode bit; clear it to get the
  decompile address, for example `0x40155099` is `FUN_40155098`).
* **VERIFIED:** Entries whose string id has bit 15 set (`0x8027`, `0x8028`,
  `0x8011`) index `common.sty`, not `setting.sty` (see below). The names printed
  in the node listing above for those ids were read from `setting.sty` and are
  wrong; `0x8027/0x8028` are Off/On.

### Tree (nodes reached from the root list, node 0, 10 children)

Root: Language (node 9), Date setting, Brightness, Backlight timer (node 10),
Power-off timer (nodes 11/12), Information (node 13), Auto upgrade, Format
device, Factory settings.
A second `0x8f` node (node 5, 5 children) holds the music-related items:
Shuffle (node 14), Repeat (node 15), Default volume (node 16), Line level
(node 17) and Volume limit (leaf).

### Setter values tied to the menu (VERIFIED, decompile of the handler A functions)

| Menu option | Handler A | Effect |
| --- | --- | --- |
| Repeat off (`0x7c`) | `0x40155099` | settings `+0x25 = 0` |
| Repeat 1 (`0x7d`) | `0x401550c5` | settings `+0x25 = 1` |
| Repeat all (`0x79`) | `0x401550f1` | settings `+0x25 = 2` |
| Repeat folder (`0x7a`) | `0x4015511d` | settings `+0x25 = 4` |
| Shuffle off | `0x401551c9` | settings `+0x26 = 0` (low nibble of the played-mode byte kept) |
| Shuffle on | `0x40155201` | settings `+0x26 = 0x10` |
| Backlight 10 s / 20 s / 30 s / 60 s / always | `0x40094d9d..0x40094e0d` | settings `+5 = 0x14 / 0x28 / 0x3c / 0x78 / 0` |

Each Repeat handler then calls `FUN_40154cd4` and returns `0x8201`. The
Shuffle handlers read the engine byte with `FUN_40154c3c`, change bit 4 and
store it with `FUN_40154c88`.

* **VERIFIED:** `+0x25` is the repeat mode (0 off, 1 repeat one, 2 repeat all,
  4 repeat folder; 3 is not used by this menu). `+0x26` is the shuffle flag
  (`0x10` on). The earlier statement that they form one play-mode byte is
  confirmed: shuffle is bit 4, repeat is the low nibble.
* **VERIFIED:** `setting.ap` function `FUN_40155174` (the Shuffle node's display
  handler) returns `0x8028` when `+0x26 == 0x10` and `0x8027` otherwise, so the
  bit-15 strings `0x8027` and `0x8028` are the shuffle off/on labels and must be
  looked up outside `setting.sty`. This resolves the string-id doubt above for
  that node; the same ids also label the other `0x8027` entries.
* **VERIFIED:** Settings `+5` is the backlight timeout in half-second units
  (`0x14` = 10 s, `0x78` = 60 s, `0` = always on).
* **VERIFIED:** The language list (node 8) has 31 entries for 30 languages
  because French (`0x3c`, handler `0x400d4da5`) appears twice (indices 1 and
  11). In each language entry the extra field holds the Chinese-name string id
  of the same language (for example English `0x3a` with `0xc4`).
* **VERIFIED:** Language handler to settings `+0xe` value (menu order, handler A
  decompiled): English 2, Francais 6 (listed twice), Deutsch 4, Italiano 7,
  Espanol 5, Japanese `0x15`, Simplified Chinese `0x13`, Russian `0xe`, Czech 0,
  Greek 1, Danish 3, Magyar 8, Nederlands 9, Norsk `0xa`, Polski `0xb`,
  Portugues `0xc`, Portugues Brasileiro `0xd`, Slovensky `0xf`, Suomi `0x10`,
  Svenska `0x11`, Turkish `0x12`, Traditional Chinese `0x14`, Korean `0x16`,
  Hebrew `0x17`, Arabic `0x18`, Thai `0x19`, Romanian `0x1a`, Indonesian `0x1b`,
  Croatian `0x13`, Slovenian `0x13`. Simplified Chinese, Croatian and Slovenian
  share value `0x13` (the value used three times). The config.bin default `2`
  is therefore English. This closes the "mapping of each value to a named
  language is UNKNOWN" point in `findings-config-item-inventory.md`.
* **VERIFIED:** Ids with bit 15 set index the string table of `common.sty`
  (id `0x8000 | n` is entry `n`). In `common.sty` the `{offset,size}` table
  starts at `0xcee14`; the group record at `0x20` (`{0xce0, 0x1c, 'S'}`) points
  to the same area. Entry `0x27` is `Vyp` ("Off") and entry `0x28` is `Zap`
  ("On"); entries `0x24..0x26` are "Battery is low. It will shut down soon.",
  "No playlists found." and "Now playing", and `0x29` is the album-art button
  hint. The Shuffle display handler therefore shows Off (`0x8027`) or On
  (`0x8028`). This resolves the earlier UNKNOWN. The same Off/On pair labels the
  power-off timer option nodes.
* **VERIFIED:** The PD196 hint ids (`S_OFF 0x8024`, `S_ON 0x8025`,
  `S_SECOND 0x8027`, `S_TIME_10S 0x8028`) are shifted by 3 relative to the
  M30 table (Off at `0x27`), so the SDK header numbers must not be reused for
  `common.sty` ids.

### Remaining menu items tied to settings fields (static, 2026-12-08)

Handler A functions of the other `setting.mcg` leaves, decompiled from
`setting.ap`:

| Menu item (string id) | Field written | Value |
| --- | --- | --- |
| Default volume: Memory (`0x4`) / Custom (`0x5`) | settings `+0x1d` | 0 / 1 |
| Timed shutdown node (string `0x96`), option "Off" (`0x8027`) | `+0xb` = 0, u16 `+0xa` = 0 | off |
| Timed shutdown node, "Set shutdown time..." (`0x93`) | `+0xb` = chosen minutes, u16 `+0xa` = minutes * 60 | seconds counter |
| Power-saving shutdown node (string `0x71`), option "Off" | `+0x21` = 0, u16 `+8` = 0 | off |
| Power-saving shutdown node, "Set shutdown time..." (`0x6f`) | `+0x21` = chosen minutes, u16 `+8` = minutes * `0x78` | half-second counter |
| Factory settings (`0x27`) handler `0x402550b5` | writes `0x27` and `0x23` into a request block | UNKNOWN effect |

* **VERIFIED:** Two separate shutdown timers exist, each with an "Off" option and
  a minutes picker. The `+0xa/+0xb` pair stores minutes and a seconds counter
  (`* 0x3c`); the `+8/+0x21` pair stores minutes and a half-second counter
  (`* 0x78`, the same half-second unit as the backlight timeout at `+5`).
* **INFERENCE:** The `0x96` node is the sleep (timed shutdown) timer and the
  `0x71` node is the idle power-saving shutdown. Both nodes use the Czech label
  "Casovac vypnuti" in `setting.sty`; the Chinese strings `0x95` ("turn off
  timed shutdown") and `0x70` ("turn off power-saving shutdown") separate them.
* **VERIFIED:** Settings fields `+0x6` and `+0x14..+0x16` have no handler in the
  menu tree and no access in any of the nine decompiled APs (the per-field access
  map shows none); they stay UNKNOWN (possibly padding or reserved bytes).

### Play scope `+0x24` (VERIFIED, `setting.ap` decompile, 2026-12-08)

Four small functions in `setting.ap` set `+0x24` and call `FUN_40154da4`, which
sends the value in a `0x70`-byte record request:

| Function | `+0x24` | Condition | Message when the condition fails |
| --- | --- | --- | --- |
| `FUN_40154e10` | 0 | two state bytes both 1 | none (returns `0x8014`) |
| `FUN_40154ef0` | 1 | same | string `0x65` "not playing any album" |
| `FUN_40154e68` | 2 | same | string `0x66` "not playing any artist" |
| `FUN_40154f78` | 3 | same | string `0x67` "not playing any genre" |

On success each returns `0x8010` (Now playing). `music.ap` `FUN_40394ca0` writes the
same field. The matching menu strings in `setting.sty` are `0x2b` "...this
album", `0x2c` "...all tracks", `0x2d` "...this artist" and `0x2e` "...this genre"
(heading `0x5e` "Play music...").

* **VERIFIED (file bytes):** The four functions are referenced from a menu table
  embedded in `setting.ap` itself (file offset `0x6c60..0x6d08`, 20-byte child
  entries, handler words `0x40154e11`, `0x40154e69`, `0x40154ef1`, `0x40154f79`),
  not from `setting.mcg`. The table starts with heading string `0x5e` "Play
  music..." and pairs strings with handlers as follows:

  | String | Handler | `+0x24` |
  | --- | --- | --- |
  | `0x2c` "...all tracks" | `FUN_40154e10` | 0 |
  | `0x2b` "...this album" | `FUN_40154ef0` | 1 |
  | `0x2d` "...this artist" | `FUN_40154e68` | 2 |
  | `0x2e` "...this genre" | `FUN_40154f78` | 3 |

  The table continues with the repeat entries (`0x78` Repeat, `0x7c`, `0x7d`,
  `0x5f`, `0x60`), so `setting.ap` holds menu tables in code as well as in
  `setting.mcg`.
* **INFERENCE:** `+0x24` is the play scope chosen by the "Play music..." entries
  (0 all tracks, 1 this album, 2 this artist, 3 this genre). This replaces the
  earlier statement that `+0x24` is only internal state.
* **VERIFIED (decompile):** The consumer is `music.ap` `FUN_40394ca0(scope)`. It
  runs only if a lookup (`FUN_40394c00`, a kernel call that finds the current
  playing object) succeeds; it then passes the scope to a helper that builds a
  `0x70`-byte block from the `0x70000` resume record buffer, sets the record
  state byte to `3`, and, if the state byte changed, calls `FUN_40614db4` and
  rewrites the `0x70000` record (`0xa4` bytes, op `0x13`). It stores the scope in
  `+0x24` of the music settings block, sets a flag byte to 1 and copies two
  halfwords from `+0x60/+0x62` of the resume buffer.
* **INFERENCE:** The play scope (all tracks, this album, this artist, this genre)
  is therefore stored through the `0x70000` resume record, so it also survives a
  power cycle (compare the reported device observation for `0x70000` in
  `findings-persistent-record-inventory.md`). The exact meaning of the helper's
  output block was not read.

### Direct index lookup, partial evidence (static, 2026-12-10)

Partial answer to the "whether the code looks strings up by this index directly" item above. VERIFIED for `music.ap`: the eight-value table at `0x4015535c` (read by `FUN_40154ddc`) holds ids that resolve, as direct indices into the English table of `music.sty` plus bit 15 for `common.sty`, to the EQ preset names Off, Rock, Pop, Soft, Jazz, Classical, Techno and Custom, in the same order as the `mainmenu.sty` EQ labels (details in [findings-now-playing-layout.md](findings-now-playing-layout.md#metadata-table-values-are-eq-preset-names-static-2026-12-10)); the `2024-04-24` image, whose `music.sty` has one more string, carries shifted ids (`0x4f`, `0x5e`) for Rock and Techno. A table whose values follow the insertion of a string shows that the ids are the table indices, not independent keys. INFERENCE: the consumer looks strings up by entry index in the language table selected by the language byte `+0xe`; the lookup routine itself (resident UI service) is not decompiled, so this is not proven. The `setting.ap` constants were still not matched in this pass.

### `setting.ap` menu entries resolved against `setting.sty` (static, 2026-12-10)

Method: `setting.ap` file `0x7440` holds 24 five-word entries `[handler][0][draw 0x40154c01][node id << 8 | flag][string pair]`, where the string pair packs two string ids (low and high halfword; bit 15 = `common.sty`). Each id was used as a direct index into the English table of `setting.sty` (language directory at `0x400`, 221 strings) or `common.sty` (directory at `0xce0`, 48 strings), language index 2. VERIFIED results (node id, handler, string pair):

| node | handler | English strings |
| ---: | ---: | --- |
| `0x66` | `0x40255219` | "Disable" / "Disable autorun" |
| `0x67` | `0x4025525d` | "Enable" / "Enable autorun" |
| `0x68` | `0x40255279` | "Key tone" |
| `0x69` | `0x40214c71` | `common` "On" / (Chinese `0xbe`) |
| `0x6a` | `0x40214d69` | `common` "Off" / (Chinese key-tone-off string) |
| `0x6b` | `0x40214d8d` | "Auto upgrade" |
| `0x6c` | `0x40294cf9` | "Default volume" |
| `0x6d`, `0x6e` | `0x402d4c01`, `0x402d4c45` | "Memory", "Custom" |
| `0x6f` | `0x402d4c61` | `common` "Update Playlist" |
| `0x70`, `0x71` | `0x402d4ce1`, `0x402d4cf1` | "The line level", "Volume synchronization" |
| `0x72`, `0x73` | `0x402d4d4d`, `0x402d4d75` | "-6db", "0db" |
| `0x74`..`0x76` | `0x402d4d9d`, `0x40194e85`, `0x40194cf9` | "Off timer", `common` "Off" / Chinese power-save-off, "Set off timer…" |
| `0x77`..`0x79` | `0x40194d59`, `0x40214cc5`, `0x40214d41` | "Car mode", `common` "Off" / "car mode off", `common` "On" / "car mode on" |
| `0x7a` | `0x40214d19` | "Repeat Folder" |
| `0x7b` | `0x4015511d` | "60 seconds" |

Every id lands on a label that fits its menu role (key tone, autorun, line level, volume synchronization, off timer, car mode), and the key-tone On/Off nodes `0x69`/`0x6a` match the settings item `0xde` finding in [findings-eq-usound.md](findings-eq-usound.md). This turns the previous "UNKNOWN: setting.ap constants not matched" into VERIFIED for these 24 entries (direct index lookup, English table). Whether the resident UI service indexes the table exactly this way at runtime stays INFERENCE. UNKNOWN: entry `0x65` (empty pair) and `0x7c` (empty pair), and the entry node-id to `setting.mcg` node mapping.
