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
