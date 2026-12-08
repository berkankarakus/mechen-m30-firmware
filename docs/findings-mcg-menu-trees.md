# `.mcg` menu trees and `.sty` string tables of browser, music and others

Static findings from `analysis/community/fw/*.mcg` and `*.sty`. Labels:
VERIFIED = read from file bytes, INFERENCE = deduced, UNKNOWN = not
established. No firmware or analysis file was modified. The format of the node
records and the child entries is documented in `findings-sty-string-table.md`
(section on `setting.mcg`).

## String tables found by pointer search

A `{u32 offset, u32 size}` table was located in each `.sty` by following a
pointer to the first UTF-16 text run and walking along entries whose strings are
laid out one after another (padding up to 3 bytes). Table positions and counts of
the contiguous run (VERIFIED, file bytes):

| Member | Table offset | Contiguous entries |
| --- | ---: | ---: |
| `setting.sty` | `0x5c0` | 221 |
| `common.sty` | `0xcee14` | 48 contiguous (ids up to `0x29` read) |
| `music.sty` | `0x1b94c` | 107 |
| `mainmenu.sty` | `0x1b6b10` | 34 |
| `playlist.sty` | `0x11948` | 11 |
| `browser.sty` | `0x5c0` | 13 |
| `udisk.sty` | `0x2cf80` | 3 |
| `usound.sty` | `0x48e8` | 4 |
| `upgrade.sty` | `0x27f0` | 4 |

The header word at `+4` is not the string count (for example `music.sty` has 147,
`browser.sty` 13). UNKNOWN: whether it counts every resource, including
bitmaps. `config.sty`, `end.sty` and `logo.sty` yielded no table with this
search. The counts for `common.sty` are only the contiguous run; the real string
count may be higher.

## `browser.mcg` (4 nodes)

Node records have the same 12-byte layout as `setting.mcg` and the header
nodes count `4` at `+0xe`. The node name ids are menu identifiers; the child
strings come from `browser.sty` and `common.sty` (ids with bit 15).

| Node | Children (string, handler A) |
| --- | --- |
| 0 | Play (`0x40094de9`), Delete (`0x40094e09`), Delete all (`0x40094da1`) |
| 1 | Now playing (`0x40094dd9`), Play, Delete, Delete all |
| 2 | Recently played (`0x40094df9`), Play, Delete, Delete all |
| 3 | Main directory (`0x40094cd1`), Card catalog (`0x40094cf1`) |

* **VERIFIED:** `browser.ap` context menus consist of Play / Delete / Delete all,
  with optional leading "Now playing" or "Recently played" entries; node 3 holds
  the directory and card catalog entries. Handler A values are `browser.ap`
  function addresses (bit 0 is the MIPS16 flag).

## `music.mcg` (60 nodes)

* **VERIFIED:** Node 0 is the library root list: All tracks (`0xa`), Artists
  (`0x11`), Albums (`0x8`), Genres (`0x25`) with handlers `0x40294c01`,
  `0x40294c11`, `0x40294c21`, `0x40294c31`.
* **VERIFIED:** Node 1 is the top menu: the same four entries plus Playlists
  (`0x3f`), Create playlist (common `0x11`), Main directory (common `0x22`) and
  Card catalog (common `0x0a`).
* **VERIFIED:** Nodes 2..5 hold "Now playing" or "Recently played" shortcut
  entries (child extra values `0x3a` and `0x48`). Nodes 6..20 are track-list
  popups for playlist slots 1, 2 and 3 (strings `0x40`, `0x41`, `0x42`),
  with Play (`0x44`) and optional Now playing / Recently played variants.
  Nodes 21..25 add "Add to playlist" (`0x5`, child pointing to nodes
  `0x36..0x3a`), nodes 26..40+ add "Remove from playlist" (`0x1d`) and
  "Clear playlist" (`0x18`).
* **INFERENCE:** The many near-identical nodes are the same menu in different
  contexts (with or without the Now playing / Recently played entry and with
  the playlist slot 1/2/3 title), selected by `music.ap` by node index.

## `music.mcg` handler return codes (VERIFIED, `music.ap` decompile)

Most handler A functions are 8-line stubs that return one result code to the
menu framework. Read from the decompile of `analysis/community/fw/music.ap`:

| Menu entry (string) | Handler | Returns |
| --- | --- | --- |
| All tracks (`0xa`) | `FUN_40294c00` | `0x860a` |
| Albums (`0x8`) | `FUN_40294c20` | `0x860b` |
| Artists (`0x11`) | `FUN_40294c10` | `0x860c` |
| Genres (`0x25`) | `FUN_40294c30` | `0x860d` |
| Playlists (`0x3f`) | `FUN_40294cf8` | `0x860f` |
| Create playlist (common `0x11`) | `FUN_40294db0` | `0x861c` |
| Play (`0x44`) | `FUN_40315208` | `0x8601` |
| Playlist slot 1 / 2 / 3 (`0x40/0x41/0x42`) | `FUN_4031523c/4c/5c` | `0x8605 / 0x8606 / 0x8607` |
| Remove from playlist (`0x1d`) | `FUN_4031526c` | `0x8608` |
| Clear playlist (`0x18`) | `FUN_4031527c` | `0x8609` |
| Now playing (common `0x26`), first variant | `FUN_402d4e14` | `0x8603` |
| Recently played (common `0x1f`), first variant | `FUN_402d4e24` | `0x8603` |
| Now playing / Recently played, second variant | `FUN_402d4e34` / `FUN_402d4e44` | `0x8010` / `0x800f` |
| "Add to playlist" (`0x5`) | `FUN_40315218`, `FUN_40454f38` | `0x8202` |

* **VERIFIED:** The state values `0x8010` and `0x800f` that `browser.ap` and
  `music.ap` return are the menu actions "Now playing" and "Recently played".
  This agrees with the earlier finding that they are not USB events (see
  `findings-persistent-record-inventory.md`) and names what they select.
* **VERIFIED:** The create-playlist entry returns `0x861c`, the same code that the
  card event `0xb0` returns in the shared event mapper (`findings-index-guards.md`).
  `0x861c` is therefore a generic "switch to the playlist/create-list screen"
  result, not a card-specific code.
* **INFERENCE:** Codes `0x8601..0x8609` and `0x860a..0x860f` are menu-result codes
  consumed by the `music.ap` or `browser.ap` state machine. The mapping of the
  codes to the screens that consume them was not traced.
* **VERIFIED:** Longer handlers (`FUN_40294d08/40/78`, 20 lines) call
  `FUN_40294c50` and `FUN_40294f14` (35 lines) calls `FUN_40294dc0`,
  `FUN_40294eb0` and `FUN_40294fc0`; their effects were not read.

## `browser.mcg` handler return codes (VERIFIED, `browser.ap` decompile)

| Menu entry | Handler | Returns |
| --- | --- | --- |
| Now playing | `FUN_40094dd8` | `0x8010` |
| Recently played | `FUN_40094df8` | `0x800f` |
| Play | `FUN_40094de8` | `0x801e` |
| Delete all | `FUN_40094da0` | result of a helper (`FUN_40094d4c`) |
| Delete | `FUN_40094e08` (76 lines) | computed result |
| Main directory / Card catalog | `FUN_40094cd0` / `FUN_40094cf0` | computed via `FUN_40094c00` |

The same `0x8010` and `0x800f` codes appear in `music.mcg` for the same two
entries, so both applications return the same menu-action codes for Now
playing and Recently played.

## `mainmenu.mcg` text part (VERIFIED, file bytes)

Besides three binary node records, `mainmenu.mcg` carries an INI-style text block
at the end: `[NODE1]` name `d6f7cce2`, `[NODE2]` name `d2f4c0d6`, `[NODE3]` name
`b2a5b7c5c9e8d6c3`, each with `index`, `id` (0, 1, 2) and `layer=1`, then
`[INFO] filesum=3`. The name bytes decode as GBK to "Theme" (`主题`), "Music"
(`音乐`) and "Play settings" (`播放设置`). This assigns the encoding that
`findings-ui-resources.md` left open: node names in `mainmenu.mcg` are GBK
(INFERENCE for other `.mcg` files, which have no such text block). The
binary part of the node records is analyzed in the next section.

## `music.mcg` nodes 41 to 59 (VERIFIED, file bytes and decompile)

* Node 41: "Add to playlist" (child pointing to node `0x3b`, handler
  `FUN_40454f38`) and "Delete" (`FUN_40454df4`, 56 lines).
* Node 42 (name `cue setmenu`): one entry "cue playlist" (string `0x43`, handler
  `FUN_40294fd8`, 13 lines). The English node names are the only non-localized
  names in the file.
* Node 43 (string `0x57`): shutdown timer with "Off" (common `0x27`,
  `FUN_40454cd0`, returns `0x8201`) and "Set shutdown time..." (string `0x52`,
  `FUN_40454d10`, 61 lines). So the timed shutdown can be set from the music
  menu as well as from `setting.mcg` (see `findings-sty-string-table.md`).
* Node 44: "Shuffle all" (string `0x56`, `FUN_4025520c`, which calls
  `FUN_40614f30`, the play-mode sender described in
  `findings-config-item-inventory.md`).
* **VERIFIED (decompile):** "Shuffle all" (`FUN_4025520c`) sets the play-mode byte
  to `0x10` through `FUN_40614f30(0x10)` (shuffle bit set, repeat 0), picks a
  start track as `kernel op 0x35 mod track count + 1` (op `0x35` is `RANDOM` in
  the kernel op table, an SDK-hint name), stores the resume record (`0xa4`
  bytes) and sets `+0x26 = 0x10`, `+0x25 = 0`. It returns `0x8602`. This
  confirms bit 4 of the play-mode byte as the shuffle flag.
* Node 45: "All tracks" (`FUN_402552b4`, returns `0x8601`).
* Nodes 46 and 47: the single "Now playing" and "Recently played" shortcuts.
* Node 48: "Playlists" with the three slot entries (`FUN_40294d08/40/78`).
* Nodes 49 to 53: Play with optional Now playing / Recently played entries.
* Nodes 54 to 59: "Add to playlist" with the three slot targets; nodes 54 to 58
  use `FUN_4031523c/4c/5c` (returns `0x8605..0x8607`), node 59 uses
  `FUN_40454f5c/7c/9c`, which call `FUN_40555270`.
* **INFERENCE:** Nodes 54 to 59 are the same slot-selection menu reached from
  different parent positions (parent/position words `0x10015`, `0x20016`,
  `0x20017`, `0x10018`, `0x10019`, `0x29`); which application state selects which
  copy was not traced.

## `mainmenu.mcg` binary records (VERIFIED, file bytes)

After the marker `ACTMCGGM01` (file offset `0x10`) and a count word `3`, three
records of `0x2a` (42) bytes follow (parent word `0xffffffff` at file offsets
`0x40`, `0x6a`, `0x94`). Each record holds: `0x0145e088`, a stack-like word
(`0x0013fe44`, then `0x00183f58`, `0x00183fa0`), `0x00406edf`, `0x23`, a
pointer-like word (`0x00e90e90`, `0x00e90e40`, `0x00e90df0`), a 16-bit index
(`0`, `1`, `2`), a value (`0x1b`, `0x0a`, `7`), the parent word `0xffffffff`
and a trailing index (`0`, `1`, `2`).

* **INFERENCE:** The words `0x0145e088`, `0x0013fe44`/`0x00183f58`/`0x00183fa0`,
  `0x00406edf` and `0x00e90xxx` look like host-process addresses (heap, stack
  and code of a PC tool) written by the tool that produced the file, not
  data the player uses; they are identical in layout across the three records
  and differ only in the stack and pointer words. The fields the file
  actually distinguishes are the index (0..2), the value (`0x1b`, `0x0a`, `7`)
  and the text block (`Theme`, `Music`, `Play settings`).
* **VERIFIED:** The value is a `mainmenu.sty` string id: `0x1b` "Motiv" (Theme),
  `0x0a` "Music" and `7` "Play Settings" (see `findings-sty-string-ids.md`), so
  the three records name the three main-menu entries in the order Theme, Music,
  Play settings, matching the GBK node names.

## Not decoded

* The mapping of each `music.mcg` handler A address to the `music.ap` function
  effect was not done (only for `setting.mcg`).

## Related

The id tables of all decoded `.sty` members are listed in
`findings-sty-string-ids.md`.
