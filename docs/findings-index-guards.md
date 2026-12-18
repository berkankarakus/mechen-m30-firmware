# Automatic-index guard: stock versus community

This is an offline Ghidra comparison of stock V1.101.10 and community
V1.292.00. It does not prove behavior on every M30 unit, but it resolves what
the two one-byte community changes do in the surrounding control flow.

## Reproduction

```sh
bash tools/ghidra/run_index_guard_probe.sh \
  analysis/stock/fw analysis/community/fw
```

The probe decompiles the same entry locations from both AP sets and checks the
raw bytes at the patch offsets.

## What the comparison shows

### `config.ap + 0x1e0c..0x1e0d`

The community patch changes bytes `0d 22` to `0d 10`. The decompiler's
`in_v0 == 0` description is an artifact and should not be used as the semantic
condition. The automatic-index startup decision is a separate four-byte
persistent record with ID `0x2f0000`: `config.ap` tests bit `0x10000` and,
when set, starts `playlist.ap` (application 10, parameter `0x4e`). Its
boot-time writer is now identified below. The powered-card event path remains
unresolved.

### `udisk.ap + 0x1908..0x1909`

The community patch changes a conditional branch to an unconditional branch.
This removes that particular dirty-state path; it does not prevent another
component from setting or consuming the `0x2f0000` flag, or from starting the
playlist builder directly.

`playlist.ap` clears bit `0x10000` in its library-update finalization path.
These two community changes affect only their specific guard paths. They do
not establish a general automatic-index bypass or identify what produces the
powered-card event.

### Dated official-corpus control check

The two instruction bytes were checked in the nine newly extracted official
corpora. Every dated official file retained `0d 22` at `config.ap+0x1e0c` and
`08 22` at `udisk.ap+0x1908`; the community baseline has `0d 10` and `08 10`,
respectively. This supports the hypothesis that these byte changes are
community-specific rather than a general property of the M30 firmware line.
It still does not identify the separate powered-card event path observed on
the device.

## Interpretation of the recent device test

The reported powered-card test used a V1.292.00-based image with the two
community guard changes. Its exact device image hash was not recorded in the
evidence supplied here, so record the firmware version separately from a
byte-verified image identity.

## Physical result on this M30

User-reported test on 2026-11-15: with the two guard changes present in the
V1.292.00-based image, removing and reinserting the card while powered still
started indexing.

This is a device observation, not a static inference. It shows that those two
guard changes do not prevent indexing after powered card reinsertion on the
tested unit. The music AP's `0x861c` dispatcher may send app ID 10 with
`0x42`, `0x82`, or `0xc2`. In a controlled p-code probe, `0x42` and `0xc2`
reach both MUSIC.LIB and M3U.LIB callbacks when synthetic resident op 9 returns
0; `0x82` reaches neither. Returning `-1` from op 9 suppresses both for `0x42`.
This makes the AP route a stronger candidate for indexing, but the device
observation does not prove that the resident event launches this route or that
it accounts for the observed card-insertion behavior.

The host model keeps these outcomes separate: the static guard contract uses
`CardChangePolicy.MANUAL_UPDATE_REQUIRED`, while the tested powered-card
removal-and-reinsertion observation is represented explicitly by
`CardChangePolicy.AUTOMATIC_REBUILD`. The latter requires a file count and
enters the normal bounded update state; it does not claim that every card or
startup trigger behaves this way.

## Next discriminating observation

If a read-only device flash read is available, compare the four-byte word at
`0x2f0000` before and after powered card reinsertion. A newly set `0x10000`
bit would direct the search toward its setter; an unchanged word would favor a
direct app launch or another trigger. A static candidate is the
`0x2f0000` reference in `kernel.drv` at file `0x33b8`; `card.drv` and
`cards.drv` contain
no known index call or flag literal. A main-menu event path involving message
`0xf2` carries the value `0x10000`, but no link from that event to card
detection, the flash-word setter, or playlist launch has been established.
Treat it only as a candidate for the powered-card path. A boot-time setter
has been verified. `udisk.ap` registers a callback-style resident request for
message `0xb0` and polls resident event codes `0xb0`/`0xb1`. A hash-pinned
p-code probe of `key.drv` export slot 6 verifies a caller-side path that
submits `0xb0` through module `0x0f`, operation `0x18`, for input mask `0x82`
when the synthetic operation-9 result is zero. This identifies code in the
available driver corpus that can submit the message; it does not prove that
this is the event observed by `udisk.ap`'s resident subscription, or that the
path is triggered by card insertion.

### Boot-time flag writer and main-menu address reuse

Ghidra decompilation of `config.ap` `FUN_40054ccc` shows it reads the flag
using `(0x9fc155d0, 0x2f0000, 4, 0x12)`. It also reads a separate 0x14-byte
record `(0x9fc156ec, 0x20000, 0x14, 0x12)` and checks magic `0x55ac`. If that
record is unreadable or its magic is invalid, it sets the flag word at
`0x9fc155d0` to `0x10000`, persists it with
`(0x9fc155d0, 0x2f0000, 4, 0x13)`, then rebuilds and writes the 0x20000
record. The startup check launches `playlist.ap`; `playlist.ap` clears the
bit only after successful indexing. This proves the boot trigger after the
0x20000 record becomes invalid, but does not show why an updater would
invalidate that record.

An additional hash-pinned p-code matrix ran this initializer with 27 synthetic
record cases for both stock and community `config.ap`. With a successful
0x14-byte read, the firmware accepts magic `0x55ac`; tested alternative magic
words are rejected. Changing each byte from `+0x02` through `+0x13` while
preserving the magic leaves the record valid, so no other field validation was
observed. A stored 0x13-byte record triggers the invalid-record path in the
probe, while 0x14- and 0x15-byte records are accepted. The short-record result
depends on the synthetic persistence service modeling reads shorter than the
requested length as failures; the actual flash service's length semantics
remain UNKNOWN. Probe: `tools/ghidra/run_config_boot_flag_probe.sh`.

The same numeric RAM address in `mainmenu.ap` is a different persistent
record: `(0x9fc155d0, 0x10000, 0x22)`, magic `0x55ab`, used for menu order.
Different IDs and lengths establish distinct stored records. RAM address
reuse alone does not imply shared data between overlays.

### Other AP readers

Focused decompiles of community `usound.ap` and `udisk.ap` show callback
functions `FUN_40054de0` and `FUN_40054fd0` reading the four-byte record with
ID `0x2f0000`. The usound callback checks mask `0x10000`; when the callback
state is set, both functions prepare message `0x0201` with payload flags
including `0x4000 | 0x0f0a`, send it, and return status `0x861c`. Neither
callback writes the persistent flag. This is consistent with the
USB-removal/update path in `udisk.ap`, but the event-dispatcher-to-callback
and callback-to-builder edges still need proof.

`playlist.ap` `FUN_48094400` reads the same record, clears bit `0x10000`,
and writes it back. Its caller `FUN_48094658` places the clear in the
library-update finalization path. `config.ap` remains the only identified AP
setter: it sets the bit when the separate ID-`0x20000` settings record is
missing or invalid. A corpus-wide literal scan also reported occurrences in
`music.ap` and filesystem/kernel drivers; the music occurrence has no known
decompiled user, and driver literals alone do not prove access to this
record. A raw byte hit in `setting.ap` at file `0x6d82` crosses adjacent
16-bit values and is not a decoded `0x2f0000` immediate; the focused Ghidra
scan found no such instruction operand there. Hashes and focused decompile
logs are in
[`index-flag-users evidence`](evidence/index-flag-users-2026-11-24/README.md).

`udisk.ap` `FUN_40015150` passes event code `0xb0`, callback pointer
`0xbfc169a1`, and length 8 to resident entry `0xbfc16a59`. Its event loop
queries resident entry `0xbfc16549` and branches on codes `0xb0`/`0xb1`.
The shared AP handler maps message `0xb0` to return `0x861c`; the music AP
return dispatcher passes that code to app ID 10 with a parameter selected
from state byte `0x9fc15588`: state `0x10` → `0x42`, state `0x07` → `0x82`,
other values → `0xc2`. `FUN_40054d88` defaults that byte to `0x10`; its saved
state path can replace it, and `FUN_40054ff4` sets it to `0x07` after inner
return `0x861e`. `manager.ap` confirms app ID 10 is `playlist.ap`. This
identifies how the three parameters are selected, but not what they mean or
whether any starts indexing; the known boot index-update parameter remains
`0x4e`. The resident event producer is outside the corpus, and whether its
event means card insertion is still unknown. Reproduce the return mapping
with `bash tools/ghidra/run_music_index_return_probe.sh <hash-matching-music.ap>`;
the retained outputs are in the linked evidence directory.

### Additional reported `0xb0` consumers and producer search

A later static-analysis report identifies two more consumers: `config.ap`
`FUN_40054f84` has an `aiStack[0] == 0xb0` branch, and the resident event
resolver in `mainmenu.ap` calls the shared handler for `0xb0` before another
resident routine. The report also says `udisk.ap` subscribes through
`kernel_call(0, 0xb0, callback, 8)` and waits for `0xb0`/`0xb1`. These details
were not accompanied by raw logs or input hashes in the report, so they are
recorded as reported findings, not independently reproduced evidence.

The aligned-immediate scan of 12 drivers found no `li ...,0xb0` instruction;
that negative result still holds. The caller-side producer above constructs
the payload through a memory store, so it is not found by that scan. The
operation-9 result, input-mask source, resident dispatch path, and relationship
to the schematic's SD_DET/LRADC1 connection remain unresolved. In particular,
the schematic is only a candidate physical route: the board match and the
firmware's ADC channel mapping have not been established, so neither the
message's meaning nor its connection to card insertion is proven.

The `manager.ap` table also clarifies the application IDs in the `0x0201`
launch messages: ID 10 is `playlist.ap`, ID 9 is `mainmenu.ap`, ID 4 is
`setting.ap`, ID 3 is `radio.ap`, and ID 1 is `browser.ap`. The table does not
define the launch parameters. The complete 19-entry mapping and verified
`manager.ap` hash are recorded in the evidence README.

The currently decoded MIPS16 import calls in `mainmenu.ap` contain no
`a3` import selector `0x4e` (59 calls scanned). This does not test for an
application-launch argument `0x4e`; the import selector and app parameter
are different call fields. No conclusion about a main-menu app launch can
be drawn from this scan. The card-insertion-to-indexing path remains
unresolved beyond the AP/resident route above. Several other raw pointer hits
overlap decoded instruction addresses, so the bytewise pointer scan is not a
call-reference list; the remaining hits need instruction-level classification.

The driver-side follow-up is bounded in
[`findings-card-reinsert-trigger.md`](findings-card-reinsert-trigger.md): the
exported `card.drv` vector contains block-I/O/control functions, while the
`cards.drv` probe helpers are only called from that driver's entry/setup
function. The outer event dispatcher and powered-reinsert route remain open.

### Event codes `0xb0`/`0xb1`/`0xf0`/`0xf1` in `udisk.ap` (static, 2026-12-08)

Input: `analysis/community/fw/udisk.ap`, SHA-256
`a7c5a1fe9b73601bfad849fc71cff7f5c919b39f740e92d5e1864435f0c1cae4`,
decompiled with `tools/ghidra/export_local_ap_decomp.sh` (95 functions). Search
of the decompiles of all 11 community APs for a call with first argument `0xb0`
or `0xb1`: only `udisk.ap` matches.

* VERIFIED (decompile): the main routine registers `(0, 0xb0, callback, 8)`
  through a resident function pointer, then loops: it calls `FUN_40014ccc`,
  polls a resident status call, and breaks when that returns `1` or `2`.
* VERIFIED (decompile): `FUN_40014ccc` reads one event code from a resident
  call. Code `0xb1` sets flag A to `1` and flag B to `0`; code `0xb0` sets flag
  A to `0` and flag B to `1`; code `0xf0` calls `FUN_40014dbc(1)` and `0xf1`
  calls `FUN_40014dbc(0)`, which stores that value at offset `+0xe` of a RAM
  block. Neither flag is consumed in this function.
* INFERENCE: `0xb0`/`0xb1` and `0xf0`/`0xf1` are complementary pairs of a
  two-state input, consistent with attach/detach. Which physical event they
  report is UNKNOWN. The producer location is also UNKNOWN; the previously
  found `key.drv` export slot 6 has not been tied to these codes.
* VERIFIED (bounded pattern search): the scanned AP decompiles contain no
  additional call with `0xb0` or `0xb1` as the first literal argument. This
  does not rule out a producer using a computed argument or another call path,
  and does not locate the producer in ROM/kernel code.

### Event `0xb0` maps to status `0x861c` in nine APs (static, 2026-12-08)

Input: decompiles of the 11 hash-pinned community APs (same inputs as
`findings-persistent-record-inventory.md`).

* VERIFIED (decompile): `browser`, `config`, `mainmenu`, `playlist`, `setting`
  and `upgrade` each contain the same event-mapping shape: for event codes below
  `0xf3`, code `0xb0` returns status `0x861c`. `udisk` and `usound` produce
  `0x861c` from the `0x2f0000` flag path (`0x4000 | 0xf0a`, previous section);
  `music` handles it in `FUN_40614fc0`.
* VERIFIED (decompile): the `0x861c` handlers call app `10` with an AP-specific
  parameter: `browser` `(10, 0x41)`, `setting` `(10, 0x4c)`; `music` sends
  message `0x201` with `{10, 0x42/0x82/0xc2}`. Existing p-code probes already
  cover the `music` path. Meaning of the parameter values is UNKNOWN.
* INFERENCE: in the nine observed AP paths, `0xb0` maps to an app-`10` handoff.
  Its physical source and whether it represents card/USB activity are UNKNOWN;
  the event producer is also UNKNOWN (ROM/kernel).

Check (2026-12-08): `0xf2` does not share the `0xb0` path. In the `browser.ap`
event mapper, `0xf2` runs a UI reset sequence (calls with `0x18c3`, messages
`0x1008` and `0x1007`) and returns `0x8014`; `0x102` returns `0x8015`; `0x103`
sends message `0x201` with state `0` or `3` and app code `0x10`, then returns
`0x8015`. Only `0xb0` returns `0x861c`. The `0xb0`/`0xf2` common-source
hypothesis is not supported at AP level. App ids come from `manager.ap`'s name
table (VERIFIED earlier): `9` = `mainmenu`, `10` = `playlist`.

Check (2026-12-08): the event mapper `FUN_48bd4600` (file-local address
`0x48bd4600`) has the same decompiled body, after replacing pool and function
names, in seven APs: `browser`, `config`, `mainmenu`, `music`, `playlist`,
`setting` and `upgrade`. It handles codes `0x20`, `0x21`, `0x25`, `0x82`,
`0x90`, `0x91`, `0xa0`, `0xa1`, `0xb0`, `0xf2`, `0x102`, `0x103`, `0x105`,
`0x106` and `0x108`. `0x102` returns `0x8015` in the one body checked
(`browser`). So the `0xb0` to `0x861c` mapping is one shared library function,
not seven separate implementations (INFERENCE: pool values were not compared).
`udisk`, `usound`, `manager` and `mengine` do not contain it.

Check (2026-12-08): the first `0x400` bytes at file-local address `0x48bd4600`
(the event mapper `FUN_48bd4600`) are byte-identical in `browser`, `config`,
`mainmenu`, `music`, `playlist`, `setting` and `upgrade` (SHA-256 of the
hex dump matches in all seven, read through `LoadAP.java` and a byte dump
script). This upgrades the earlier "same decompiled body" note to VERIFIED for
that range, including its pool words.

## Shared event pre-handler clears the "library valid" byte (static, 2026-12-10)

Method: community `music.ap` decompile; shared common-bank function `FUN_48694898` (bank file `0x2c600`, window `0x48694600`, the same bytes in the other applets), pool words read from the file. All pool references below resolve to the shared state structure at `0x9fc1a1c8`, except `0x9fc1593c` (a pending flag) and `0xc008041a` (USB status halfword).

* VERIFIED: `FUN_48694898(event_word_ptr)` switches on `(event & 0xffff) - 0x82`. Event `0xb0` (case `0x2e`) and `0xb1` (case `0x2f`) both clear byte `0x9fc1a1c8+0x11` (`FUN_48694b2c(0)`) and byte `+0x12` (`FUN_48694b14(0)`); `0xb0` additionally sets byte `+0x0b` to 1 when it was 0 (`FUN_48694b5c` / `FUN_48694b44`), `0xb1` clears `+0x0b`. Both then set the pending flag `0x9fc1593c`. Events `0xc0`/`0xc1` only set the pending flag; `0x82`/`0x84` set it too.
* VERIFIED: byte `+0x11` of that structure is the value of config item `0xd3` (copied at load, default `1` in `config.bin`; see [findings-config-item-inventory.md](findings-config-item-inventory.md)). Its only writer in the applets besides the load copy and the clear above is `playlist.ap` `FUN_40055050(1)`, called at the end of a successful scan step of its build routine (`FUN_40054c00` region), so `+0x11 == 1` means "library built for the present card".
* VERIFIED: `music.ap` entry `FUN_40294f14` first calls kernel op 9 with object `1` (`-1` returns status `0x861e` with the not-ready message `0x800c`). Otherwise, when byte `+0x11` is **nonzero** it returns through `FUN_40294dc0(0x10)`, which stores mode `0x10` and returns `0x860a` (open the browser) with no prompt. When `+0x11` is **zero** it shows a confirmation dialog (`FUN_40294eb0`: message `0x8001`, resource `0x801e`, value `0x7e`); answer `0x8306` stores mode `0x10` in both records and returns `0x861c`, which the music dispatcher routes to app 10 (`playlist.ap`) with parameter `0x42` (mode byte `0x10`); answer `0x8307` goes to `FUN_40294dc0(0x10)` (`0x860a`).
* INFERENCE: this is the mechanism behind the observed powered-card reinsertion indexing. A card event `0xb0`/`0xb1` handled by the shared pre-handler clears the valid byte, so the next music entry (or the dispatcher on the following message) finds `+0x11 == 0` and starts the playlist update, independent of the two community guard bytes (`config.ap+0x1e0c`, `udisk.ap+0x1908`), which only guard the boot-time `0x2f0000` path. A change that would stop this is to keep byte `+0x11` at 1 (for example by neutralizing the store in `FUN_48694b2c`'s callers at event `0xb0`/`0xb1`), but that was **not designed or tested**. Not proven: which of the stock confirmation dialog and an automatic start the device showed in the 2026-11-15 test (a dialog answer path exists; user reported indexing "started").
* UNKNOWN: the text of resource `0x801e` in the string tables (whether it is a rebuild prompt), and whether other applets (browser, mainmenu) apply the same clear and act on it (they contain the same shared function, but their start-up code was not read here).

### Resource text for the dialog (static, 2026-12-10)

Method: `common.sty` (community), directory at `0xce0`, English entry (language index 2) table at `0xcff88`, 48 strings, entries `[absolute offset, byte length]`, UTF-16LE. VERIFIED: `0x801e` = "Create list or not"; `0x800c` = "Removed TF card"; `0x801d` = "Please insert card!". So the `music.ap` entry path above shows a create-list confirmation dialog (answer `0x8306` starts `playlist.ap`, `0x8307` declines), and its card-absent branch shows "Removed TF card". This settles the UNKNOWN about the text of `0x801e`: it is a rebuild prompt. Whether the 2026-11-15 device showed this prompt or started indexing silently is still a user observation; another start path (`udisk.ap` message `0xb0` handler returning `0x861c`, previous sections) does not use this dialog.

### Device observation 2026-12-10 and revision of the inference above

User report (2026-12-10, no firmware hash recorded): the "Create list or not" dialog has never been seen; indexing starts at the moment the card is inserted. The settings menu shows no Key tone row (see [findings-ui-resources.md](findings-ui-resources.md)).

* REVISION: this observation does not fit the `music.ap` dialog route (`FUN_40294f14` with byte `0x9fc1a1c8+0x11 == 0`), which would show a prompt. That route is therefore not the trigger the user sees on insertion; it may only apply to a fresh music entry when the byte is 0, which was not observed. The INFERENCE in the section above that it explains the powered-card indexing is withdrawn as the primary explanation.
* Remaining candidate (INFERENCE): the unprompted start comes from the `udisk.ap` callback route. Its message-`0xb0` handler `FUN_40054fd0` (resolved pools in the community file: record buffer `0x9fc155c0`, record id `0x2f0000`, flag byte `0x9fc155c7`, stub `0xbfc16401` = kernel) returns `0x861c` with event word `0xf0a | 0x4000` when `*0x9fc155c7 == 1`, and the music dispatcher turns `0x861c` into app 10 (`playlist.ap`) with parameter `0x42` / `0xc2` (both reach the MUSIC.LIB and M3U.LIB callbacks in the earlier p-code probe) without a dialog. What sets `0x9fc155c7` on a card event is UNKNOWN. A card-event path that bypasses `config.ap` startup is consistent with the two community guard bytes not preventing it.
* Discriminating test (needs a modified image, not designed): none yet. A read-only variant is the device flash word `0x2f0000` before and after insertion.

### `udisk.ap` flag bytes and the `music.ap` menu table (static, 2026-12-10, follow-up)

* VERIFIED: the literal `0x9fc155c7` occurs in exactly one place in the community corpus (`udisk.ap` file `0x19f0`, the read in `FUN_40054fd0`). No store to that byte or to a containing word write was found. `udisk.ap`'s main loop (`FUN_40014ccc`) uses the bytes of the word at `0x9fc155c4`: `c4` = USB-session-found flag (set when a reply of `0x2d01` is matched), `c5` is set by event `0xb1` (clearing `c6`), `c6` is set by event `0xb0` (clearing `c5`); the loop then calls kernel op `6` with `(7,0,0)` for `c5` or `(7,1,0)` for `c6` and clears the byte. Events `0xf0`/`0xf1` store to byte `0x9fc1a1c8+0xe` (`FUN_40014dbc`). INFERENCE: since byte `c7` has no visible writer, the `0x861c` branch of `FUN_40054fd0` is not reached from this AP's own code, which weakens the udisk route proposed in the previous section; the trigger of the unprompted indexing at card insertion therefore remains UNKNOWN.
* VERIFIED: `music.ap` holds a menu table at file `0xdb68` (window `0x406d4c00` bank; 20-byte entries `[handler][0][draw][index<<8][string pair]`). The entries with common-string pairs are: `0x40294d79` "Update Playlist" (string `0x8011`; `FUN_40294d78` runs `FUN_40294c50(pool, 0xb)` and returns `0x8612` on success, `0x8014` otherwise), `0x40294db1` "Local folder" (`0x8022`; returns `0x861c`, app 10, unconditionally), `0x40294e95` "Card folder" (`0x800a`; `FUN_40294dc0(7)`), `0x40294f15` "Now playing" (`0x8026`). The entry `0x40294d41` (`FUN_40294d40`: `FUN_40294c50(pool, 10)`, returns `0x8611`) has an unresolved string pair. The create-list dialog function `FUN_40294f14` sits at the handler slot next to these entries; the pairing of handler addresses with the string pairs is not proven (the entry columns may be offset by one), so which menu row calls the dialog is UNKNOWN.
* Next discriminating observation (read-only): the device flash word at `0x2f0000` before and after card insertion, or the on-device behavior when choosing "Update Playlist" (does it prompt?).

### Every applet routes event `0xb0` to app 10 (static, 2026-12-10, supersedes the two candidates above)

Method: scan of the regenerated community decompiles for comparisons with `0xb0`/`0xb1` in the applet event handlers.

* VERIFIED: the top-level event handler of **`music.ap`** (`FUN_..` near decompile line 15040), **`browser.ap`**, **`mainmenu.ap`**, **`setting.ap`**, **`config.ap`**, **`playlist.ap`** and **`upgrade.ap`** each contain the branch `if (event == 0xb0) return 0x861c;` (decompile lines: music 15040, browser 8468, mainmenu 8181, setting 9810, config 7623, playlist 9169, upgrade 3717). `usound.ap` and `udisk.ap` return `0x861c` through their own `FUN_40054de0` / `FUN_40054fd0` callbacks. The music dispatcher maps `0x861c` to app 10 (`playlist.ap`); the parameter `0x42` / `0x82` / `0xc2` follows the state byte `0x9fc15588` (earlier section). `music.ap`'s `0xb1` handler (`FUN_40614cc4`) goes a different route (a callback, no `0x861c`).
* INFERENCE (now the best-supported explanation of the 2026-12-10 observation): when the resident producer submits event `0xb0` (a card event from `key.drv`/kernel), whichever applet is on screen returns `0x861c` and the manager starts `playlist.ap` at once, with no dialog. This matches "indexing starts the moment the card is inserted" and explains why the two community guard bytes (`config.ap`, `udisk.ap`) and the `0x2f0000` boot flag did not stop it. The dialog route via byte `0x9fc1a1c8+0x11` and the `udisk.ap` byte `0x9fc155c7` route are not needed to explain it.
* UNKNOWN: whether `0xb0` is insertion or removal (the removal message "Removed TF card" `0x800c` belongs to the dialog route, so `0xb1` may be removal); what the playlist app does with parameter `0x42` / `0xc2` once started (earlier p-code: reaches both library callbacks when resident op 9 returns 0, and `-1` from op 9 suppresses both for `0x42`); and whether an incremental check exists before the full rebuild.
* Test design (not implemented, not a patch): the candidate change is the `0xb0` branch of each applet's handler, but the producer's events also feed other behaviors, so a patch needs a plan for card-present-at-boot and for removal first; it also changes seven files (one per applet), which raises the brick-risk review bar.

### `playlist.ap` update entry has no "library already current" test (static, 2026-12-10)

Method: decompile of community `playlist.ap` `FUN_40054c54(param)` (the update entry whose p-code gate probe is `tools/ghidra/run_playlist_param_gate_probe.sh`).

* VERIFIED: the entry reads only two inputs before it starts scanning: the parameter bits (`param & 0x1f` selects a mode where `0xe`/`0xf` also request the second pass; `param & 0x40` is the scan-enable bit, because `((param & 0x40) * 0x100 + 1) >> 8` equals `param & 0x40`) and kernel op 9 with object `1` (a result of `-1`, card absent, clears the scan request). With the scan bit set it opens the progress UI, walks the scan passes through the callback tables (`FUN_40055068`, the per-pass function-pointer table at pool `0x40055020`) and at the end writes `1` to byte `0x9fc1a1c8+0x11` (`FUN_40055050(1)`), then rewrites the two library records (`(buffer, 0x200, 0x12/0x13)`).
* VERIFIED by absence: the entry itself performs no comparison with a stored card identity, file count, timestamp or the previous library, so no "already current" short-circuit exists at this level. Whether a callee inside a pass (the pass callbacks themselves were not read here) skips unchanged data is UNKNOWN.
* INFERENCE: together with the previous section, a card event `0xb0` leads to a full scan unless a callee short-circuits; this matches the user's report that indexing starts at once at card insertion.

### Scan passes and library-file creation (static, 2026-12-10)

Method: community `playlist.ap`; pool words read from the `0x40054c00` bank (file `0x2400`).

* VERIFIED: the two scan-pass functions are `FUN_40055194` (music pass; table entry `0x40055195`) and `FUN_400551d0` (m3u pass; `0x400551d1`) from the table at `0x40055204`. Each only calls a resident or banked helper, and when that returns nonzero runs further helpers; it returns `1` unconditionally, so a pass never reports failure by itself. Their callee bodies (the pool targets in banks `0x401d4c00`, `0x40254c00`, `0x40214c00`, `0x48054400`) were not read in this pass.
* VERIFIED: the library-file creator `FUN_40194c78(kind)` (kind 0 = music library, other = m3u) opens the existing library file (resident function-pointer table op `5`), and if it exists reads its size (op `9`); only when the existing size is **smaller** than the required size from a per-kind size table does it close and recreate the file (op `6`). Then, whichever case applies, it clears a `0x200`-byte header buffer, fills the header from the constants and the name table, and writes it (`FUN_40194fe4` is the finalize/write). So the library file is reused in place when large enough, but its header and content are rewritten every time the update runs.
* INFERENCE: with the entry-level result in the previous section, there is no incremental update of the library at the playlist level: every `0xb0`-triggered start re-initializes and rebuilds the library; the only reuse is the file allocation. Not proven for the helpers inside the passes.

### Device observation 2026-12-10: "Update Playlist" shows no prompt

User report: choosing "Update Playlist" in the music menu starts the update without any question. This matches the static reading that its handler (`FUN_40294d78`: `FUN_40294c50(pool, 0xb)` then returns `0x8612` on success) has no dialog, and it is consistent with the `0xb0` -> `0x861c` route having no dialog either. It does not exercise the "Create list or not" function `FUN_40294f14`, which is only reached from a different entry; that dialog has still never been seen on the device.

### `0xb0` is the card-present edge (static, 2026-12-10)

* VERIFIED (text evidence added now): `music.ap` `FUN_40294f14` calls the same status call `(1, 0, 0, 9)` that `key.drv` uses for `0xb0`/`0xb1`, and on result `-1` shows message `0x800c`, which `common.sty` resolves to "Removed TF card" (English table). `playlist.ap` `FUN_40054c54` also clears its scan request when the call returns `-1`. So in the applets the object-`1` status call is the **card-presence** query, and `-1` means the card is absent. This closes the open question in [findings-key-driver.md](findings-key-driver.md) (status-call object: SD card or USB) in favour of the card; the call's body is still ROM and not read.
* VERIFIED: `key.drv` `FUN_29009998` sends `0xb0` when that call returns `0` (with `mask & 2`) and `0xb1` for `-1`.
* INFERENCE (strong): event `0xb0` = card inserted or ready, `0xb1` = card removed. Together with the previous sections: card insertion -> `0xb0` -> every applet returns `0x861c` -> `playlist.ap` full rebuild, with no dialog. This fully matches the observations of 2026-11-15 and 2026-12-10. It also explains the weak USB-attach reading in the key.drv notes as wrong; the `0xb0`/`0xb1` pair is a card event.
* Design consequence (not a patch): the cleanest place to stop automatic indexing is the single producer branch in `key.drv` (`FUN_29009998`, the `0xb0` send), not the seven applet handlers. It also sets bit `0x80` of byte `0x9fc09f71` and pulses bit 3 of `0xc0000000` in that branch, whose effects (card power/reset?) are UNKNOWN, so simply suppressing the whole event is not safe without understanding them; suppressing only the applets' reaction (changing `0x861c` to the no-op return) is the alternative, at the cost of touching seven files.

### Byte `0x9fc09f71`: readers (static, 2026-12-10)

Method: literal scan of the community corpus plus a decompile of `card.drv` (`LoadAP.java`, `DumpC.java`).

* VERIFIED: the literal `0x9fc09f71` occurs in `card.drv` (4 places), `cards.drv` (4), `exfatn.drv` (2), `fat_32n.drv` (2), `kernel.drv` (3), `key.drv` (1, the `0xb0` branch of `FUN_29009998`) and `manager.ap` (1). It is therefore a shared card/filesystem state byte, not a key.drv private flag. No applet other than `manager.ap` references it.
* VERIFIED: in `card.drv` `FUN_bfc17724` the byte's bit 0 selects between two register-mask variants when programming the card interface registers (`*byte & 1` chooses `_UNK_bfc179a8/179ac` or `179a0/179a4`), and bits `0x18` are tested before a retry path. INFERENCE: bit 0 and bits `0x18` describe the card bus mode or detected card type; bit `0x80`, set by key.drv in the `0xb0` branch, is a "card present/ready" style mark read by the same drivers. The role of the `0xc0000000` bit 3 pulse next to it (key.drv) is UNKNOWN; `0xc0000000` is also referenced by `card.drv`, `cards.drv`, `udisk.drv` and the DSP-side modules, so it is a general clock/reset control word, which supports reading the pulse as a card-interface reset.
* Design consequence: the `0xb0` branch of `key.drv` both announces the card and prepares the card interface (reset pulse, state mark). Suppressing the event there would likely leave the card unusable; so the safer way to stop the automatic scan is at the consumers (applet `0x861c` returns), not at the producer. This reverses the preference stated in the previous section. Still a design note, no patch made or tested.

### Where the `0xb0` -> `0x861c` branch lives in each applet (static, 2026-12-10)

* VERIFIED: in `music.ap`, `browser.ap`, `mainmenu.ap`, `setting.ap` and `playlist.ap` the branch is in the applet's own event-handler function `FUN_48bd4600`, the first function of the bank window `0x48bd4600` (bank file offsets `0x34800`, `0x1ff00`, `0x21d00`, `0x16900`, `0x1e600`, each `0x600` bytes). `config.ap` has it in `FUN_40054f84` instead (bank window `0x40054c00`), and `upgrade.ap` in a function near decompile line 3717 (no `0x48bd4600` bank, different layout).
* VERIFIED: the five `0x48bd4600` banks have five different SHA-256 values (`9d7e6a85...`, `bf178e3f...`, `819d3d8f...`, `e1467096...`, `7a3c55f2...` prefixes), so the handlers are separate per-applet code at the same address, not one shared copy. The literal halfword bytes `1c 86` do not occur inside those banks, so the return value is loaded from a literal pool word or built by an instruction sequence, not stored as a halfword constant.
* INFERENCE / design consequence: stopping the automatic scan at the consumers means seven different byte edits in seven handler variants (one per applet, plus `config.ap` and `upgrade.ap` layouts), each needing its own disassembly and checksum update. Nothing was designed or tested; the review bar for such a change (seven files, brick risk) is higher than the benefit of avoiding the card-insert rebuild, unless the user decides otherwise.

## Keeping the "library valid" byte across a card event (p-code, 2026-12-18; nothing built into an image)

Design check for the open item of "Shared event pre-handler clears the 'library valid' byte". `tools/ghidra/RunCardEventClearProbe.java` with `run_card_event_clear_probe.sh` (hash-locked to stock `music.ap`, PASS) runs the real `FUN_48694898` of the common bank `0x48694600` for card events with and without a variant in which the two clear calls are replaced by NOPs. The variant exists in emulator memory only; no patch file or constant for an image was produced.

* VERIFIED (disassembly): in the pre-handler, event `0xb0` runs `li a0,0; jal 0x48694b2d; nop; li a0,0; jal 0x48694b15; nop` at bank offsets `0x35a..0x366` and event `0xb1` runs the same pair at `0x37a..0x386`. `0x48694b2d` stores the argument in `state+0x11` (the "library valid" byte, config item `0xd3`), `0x48694b15` stores it in `state+0x12`.
* VERIFIED (p-code, real function, state preset `+0x11 = 1`, `+0x12 = 1`): stock `0xb0` and `0xb1` leave `+0x11 = 0` and `+0x12 = 0` (`+0x0b` becomes 1 for `0xb0`, stays 0 for `0xb1`); with the two `jal 0x48694b2d` replaced by NOPs, `+0x11` stays 1, while `+0x12` is still cleared and `+0x0b` is the same as stock. Events `0xc0` and `0x82` change nothing in either case. No call leaves the bank in any run.
* VERIFIED (bytes): the bytes of the function (`0x48694898..0x486949cf`) are identical in the seven-bank copies of `browser.ap`, `config.ap`, `mainmenu.ap`, `music.ap`, `playlist.ap` and `setting.ap` (the sixth copies differ elsewhere in the bank, at `0x38` and `0x490`-ish, which is outside the function); `udisk.ap` and `usound.ap` do not carry this bank, and `upgrade.ap` does not either. So the same two edits at the same bank offsets would apply to six files; the bank file offsets are `browser 0x17d00`, `config 0x11a00`, `mainmenu 0x1b700`, `music 0x2c600`, `playlist 0x18000`, `setting 0x10300`.
* Effect to expect (INFERENCE from "Shared event pre-handler clears..."): with `+0x11` kept at 1, the music entry `FUN_40294f14` takes its "open the browser" branch instead of showing the rebuild dialog after a card event; the manual "Update Playlist" menu entry stays the only way to rebuild. A card swap would then keep showing the old `MUSIC.LIB` state until the owner rebuilds. UNKNOWN: what `+0x12` is for and whether anything else reads `+0x11` in the six applets (not scanned here), whether the boot-time path of `udisk.ap`/`config.ap` (the two community guard bytes) is enough for "no automatic index at power-on", and the device behaviour (the 2026-11-15 test could not tell dialog from automatic start).

Wording correction (same day): in the third bullet above, "seven-bank copies" and "the sixth copies" are wrong. Six applets carry the bank `0x48694600` (`browser`, `config`, `mainmenu`, `music`, `playlist`, `setting`). The bytes of `FUN_48694898` (`0x48694898..0x486949cf`) have the same hash in all six; the banks differ elsewhere (bank offsets `0x38..0x491`: 16 bytes in `browser`, `config`, `mainmenu`, `setting`, 11 in `playlist`, none in `music`, which is the reference), so only the function body, not the whole bank, is shared byte for byte.

## Readers and writers of state bytes +0x11 and +0x12 (literal scan, 2026-12-18; no image work)

Method: for every segment of every `analysis/stock/fw/*.ap` listed in the file's segment table (12-byte records at `0x100..`), find pool words equal to `0x9fc1a1c8`, then look in the next 8 instructions after the `lw reg,pool` for `lbu/lb/lhu/sb reg,0x11(base)` or `0x12(base)` on the same register (binutils MIPS16 disassembly). Scratch script only, not committed.

* VERIFIED (scan hits): the only reader of `+0x11` is `music.ap` `0x40294fc6` (`lbu v0,17(v0)` in `FUN_40294f14`, the entry check described above). Writers of `+0x11`: the common-bank setter at bank offset `0x538` (`sb v0,17(v1)`, called from the pre-handler), `playlist.ap` `0x4005505c` (the "library built" store). No other `+0x11` access was found in `browser`, `config`, `mainmenu`, `setting`, `upgrade`, `udisk`, `usound`.
* VERIFIED (scan hits): no reader of `+0x12` was found. Writers: the common-bank setter (`sb v0,18(v1)`, bank offset `0x520`), `udisk.ap` `0x40055104` and `usound.ap` `0x40054f14` (each a store of the setter argument in an applet-private routine). So `+0x12` is written in several places and read nowhere by this scan.
* Limit (UNKNOWN): the scan sees only a pool load followed within 8 instructions by an access with the same register. Accesses through a register that was loaded earlier, through `state+N` pointers computed by `addiu`, or through the setter called with a variable argument are not seen; ROM code and the `manager.ap` hits (its segment addresses decode as `0x7f21xxxx` and were not reviewed) are not covered. "No other reader" is therefore a scan result, not a proof.
* INFERENCE: keeping `+0x11` at 1 across card events would change only the `FUN_40294f14` entry decision; `+0x12` is not needed for that. The NOP variant of the previous section leaves `+0x12` clearing intact, which this scan shows no reader for.

Correction to the two sections of 2026-12-18 above (same day): the "keep byte +0x11 at 1" variant only changes the dialog route of `FUN_40294f14`. The owner never saw that dialog and the supersession section ("Every applet routes event `0xb0` to app 10") names the per-applet `0xb0 -> 0x861c` branch as the best-supported cause of the unprompted start. The NOP variant therefore does not address the observed behaviour and is not a candidate for "no index at card insertion". The `+0x11`/`+0x12` scan results stay valid as stated, as facts about those two bytes.

## Stock check of the `0xb0 -> 0x861c` branch (static, 2026-12-18; no patch bytes produced)

Method: stock `music.ap` bank `0x48bd4600` (file `0x34800`, identical to the community bank) disassembled with binutils; the existing probe `run_music_b0_app10_handoff_probe.sh` already runs this handler on p-code (community file; its bank bytes equal stock).

* VERIFIED: the handler `0x48bd4600` compares the event with a binary-search chain of `cmpi`; the case for `0xb0` (176, test at `0x48bd46c8`) jumps to `0x48bd49df`, which executes `li v0,34332` (`0x861c`), stores it in the result slot and jumps to the common epilogue. No byte of state (card present, file count, flags, mode) is read on that path before the store.
* VERIFIED (bytes): the same 4-byte instruction (`10f6 1c6a`, little-endian halves of `li v0,34332`) occurs at the same offset inside a 0x600 bank (`...de`) in `music.ap` `0x34bde`, `browser.ap` `0x202de`, `config.ap` `0x183de`, `mainmenu.ap` `0x220de`, `playlist.ap` `0x1e9de`, `setting.ap` `0x16cde`, `upgrade.ap` `0xcdde`. `udisk.ap`, `usound.ap`, `mengine.ap` and `manager.ap` have no hit (udisk/usound return `0x861c` from their own callbacks, earlier section). This matches the seven applets named in the supersession section.
* INFERENCE: an "no index at card insertion" change would have to alter that branch in seven files (or the producer of event `0xb0`); a stateless change (for example "never return `0x861c`") would also remove the start for a card inserted at the moment the owner expects the library to be built, so it needs a policy (manual update only) and a test of what the applets do with the replacement result. What an applet does with a different result for event `0xb0` is UNKNOWN (the default path of the handler was not traced here). No variant was built or run, because the earlier NOP variant showed that a variant answers only the question it is built for and the open question here is the producer and the seven-file brick-risk review bar, not the branch bytes.

Correction to the previous section (same day): its last bullet calls the producer of event `0xb0` an open question. It is not: `key.drv` `FUN_29009998` is the producer, and the earlier section "Byte `0x9fc09f71`: readers" already concluded that it also prepares the card interface (state byte, `0xc0000000` bit 3 pulse), so suppressing it is unsafe and the consumer side is the design direction. The per-applet locations of the branch were also listed earlier ("Where the `0xb0` -> `0x861c` branch lives in each applet"); the new facts of the previous section are only the byte-level confirmation of the instruction (`li v0,34332`) and its repeat at the same offset in seven files. The open items are therefore not "who produces `0xb0`" but (a) whether one central place exists after the applet returns `0x861c` where a start of app 10 with the card-event parameter could be refused, and (b) what the applets do with another result.

## Owner report 2026-12-18: card inserted while powered off

User report (2026-12-18, firmware image and hash not recorded; presumably the device's current image): inserting the card while the device is off and then powering on does **not** start indexing. Only a card event while powered starts it.

* Device observation (not a static result): boot with the card present did not index. This fits the reading that the automatic start comes from the runtime `0xb0` path (`key.drv` `FUN_29009998` -> per-applet `0xb0 -> 0x861c` -> app 10) and not from the boot-time `0x2f0000` flag path. It does not say which image carried the community guard bytes; if the tested image was stock, the boot path also stays quiet for an unchanged card, which would make the two community guard changes unnecessary for that case. Both cases are UNKNOWN until the image identity is recorded.
* Practical consequence for the owner (no firmware change): swap the card with the device off. Indexing then runs only through the manual "Update Playlist" entry or when the boot record check (`config.ap` `FUN_40054ccc`: invalid `0x20000` record) sets the flag.
* UNKNOWN: whether a swap to a different card (other file set) while off leaves a stale `MUSIC.LIB` that the player then shows, and what the player does on a changed file set without an index update.
