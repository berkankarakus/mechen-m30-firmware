# MEngine message routes: `0x32a` and `0x330`

Read-only static audit, 2026-12-18. Labels: **VERIFIED** = bytes/decompile/table; **INFERENCE** = interpretation; **UNKNOWN** = not resolved. No firmware, image, or device was changed or run.

## Inputs and method

* **VERIFIED:** stock `music.ap` SHA-256 `faa6b68a68de78ef45c2a9d9ad664b6b6310a93f21f9a07b29467827abd49193`; community `music.ap` `662e379602707a9c4b0dcd6b94b591dd77c2b5f7a557fcb03b8c2a5c9b1baac3`.
* **VERIFIED:** stock `mengine.ap` SHA-256 `1340bac3cb68043f7a9651ee7959c2f502e6759c7debe0626f07ef9231896d4d`; community `mengine.ap` `b569605e9f66ef94023cf82d665ae119f6bbb7ed0c9d8f5e6c5be867ce91be49`.
* **VERIFIED:** stock and community `setting.ap` hashes are `c0693d3750e1b92ad18b0ed741e893e5cffe3bc4517abdc086c54d539e2eb7d5` and `ad46a92fc0b12f58fdad3a7885502ef5e7481c7b2913fd7e28d46216d22a9ed7`; `adhifi.al` is byte-identical in both (`101f148c3410583e4bbf050a0cd90d2707f65c63c42c139b97be5617baffc744`).
* **VERIFIED:** the source audit covers the exact MEngine resident message loop/table and `FUN_60090d64` banked dispatcher, as well as the existing whole-bank MEngine decompile survey (33 bank entries and 12 resident functions). A raw scan of the 31 `.ap/.al/.drv` members in each stock/community `fw` directory was also made for little-endian 32-bit IDs and candidate MIPS16 extended-`li` encodings. Sorted `filename<TAB>SHA256<LF>` manifests hash to stock `f4c45b01347bf16424f0a8e75bd6d333be90de40234613c872e96f426681f27a`, community `1d92f5247c6a7c8e6f9636b46589ea9b076c57892ed24e6e89fa658b96c36f44`.
* **UNKNOWN / scope:** the raw scan is a candidate finder, not a proof against computed IDs, transformed values, unrecognized tables, callbacks, or ROM dispatch. The control loop and MEngine dispatcher are statically inspected; no live message delivery or fixed-ROM code was executed.

## `0x32a`

* **VERIFIED (sender):** `music.ap` has a resident MIPS16 stub at `0xbfc16534` (`li v1, 0x32a; break`) reached through pointer `0xbfc16535`; it calls the resident message service with `(0, param, 0x32a)`. `setting.ap` `FUN_40154c3c` also constructs `{0x32a, param}` and sends it through its resident interface. The message payload's meaning is not established here.
* **VERIFIED (MEngine route):** resident `FUN_bfc117d0` handles message IDs in `[0x302, 0x32f)` by a 45-entry halfword table at `0xbfc1183c`. The `0x32a` entry points to resident stub `0xbfc11897`, which passes the message pointer to banked target `FUN_600d0e1c` (bank window `0x600d0d00`; pool location `0xbfc11948`). Thus a responder route exists; `0x32a` is not an unhandled-table hole.
* **UNKNOWN (handler behavior):** the banked target's data/call relationship is not resolved by the existing decompile: the associated pool word is `0x010464d4`, not a plain mapped code pointer. Do not assign `0x32a` a SEEK, bookmark, or other operation based on this route alone.
* **VERIFIED (corpus scan limit):** the raw `0x32a` word occurs in many AP files, while the extended-`li` sender stub is identified in `music.ap` and the `setting.ap` sender is independently identified by decompile. Those raw words are not independent receiver evidence.

## `0x330` (`SET_VOLUME` name is an SDK hint)

* **VERIFIED (sender):** stock and community `music.ap` contain the sender site `FUN_40614f74`; its message ID is `0x330`. The `0x330` SDK label is not used as proof of M30 semantics.
* **VERIFIED (MEngine route):** `FUN_bfc117d0`'s resident table covers through `0x32e`; `0x330` falls through to banked dispatcher `FUN_60090d64`. The decompiled `FUN_60090d64` has no explicit `0x330` case (the value appears as a range/boundary operand, not a case body).
* **UNKNOWN:** this rules out an explicit case in those two inspected dispatch stages, not every possible responder. Generic/default handling, a callback or indirect table outside that case chain, a different resident service, or ROM behavior has not been excluded. The audit therefore cannot conclude “no `0x330` handler exists.”

## Consequence for SEEK/bookmark inference

* **VERIFIED:** the stock `music.ap` engine-message sender inventory contains no sends for `0x315` (SDK hint: SEEK), `0x320` (MAKE_BOOKMARK), `0x321` (SET_LAST_FILE), or `0x332` (PLAY_BOOKMARK). The inspected MEngine resident table/banked case chain also has no explicit case for those IDs. The UI menu table has no bookmark row; bookmark strings and `MUSICBMK.BMK` storage evidence are documented in `findings-feature-survey.md` and `findings-device-artifacts.md`.
* **INFERENCE:** stock user-facing SEEK/bookmark support is unlikely in the observed music-app/MEngine path. This is a practical feature inference, not proof that the MEngine lacks the capability: `0x32a` demonstrably has an out-of-main-dispatch route, `0x330` has an unresolved default/indirect response possibility, and ROM or unrecognized dispatch may exist.
* **UNKNOWN:** whether `FUN_600d0e1c` or the unresolved `0x330` route exposes seek/bookmark behavior; whether any hidden UI or alternate app invokes it; and whether fixed ROM handles additional messages.

Evidence pointers: `docs/findings-sdk-libc-vfs-match.md` §§8–10; `docs/findings-feature-survey.md` message inventory/correction; `docs/findings-mmm-bp-music-bridge.md` resident `0x32a` stub note. These are existing repo findings; this file narrows their conclusion and records the unresolved routing boundary.
