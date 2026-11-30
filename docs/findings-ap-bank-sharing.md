# Reused code banks across M30 AP overlays

This is a raw-byte comparison of the AP bank tables, not a claim that every
similar bank has identical behavior. The read-only scanner is
`tools/emu/compare_ap_bank_copies.py`; it groups entries by virtual base and
size, then counts byte positions that match across every listed copy.

## Result

The primary scan used the nine community AP files `browser.ap`, `config.ap`,
`mainmenu.ap`, `music.ap`, `playlist.ap`, `setting.ap`, `udisk.ap`,
`upgrade.ap`, and `usound.ap`. The stock/community cross-check used the
matching nine stock files as well. Input SHA-256 values:

| AP | Stock SHA-256 | Community SHA-256 |
| --- | --- | --- |
| `browser.ap` | `b6e25204d0844b3731292016936b327d70c958e8f2ba46c59216c7633eb8f2f4` | `10b0e5d8ed725a76ebce0bfa6e843427115d55b59216fd461a22703e3fed34b3` |
| `config.ap` | `118c7f7af839901b803e331da19359ddf842fd956b4186290c727eb31bbc5470` | `5b5687c00880e691500c7abbfba43dab51ae0f95d2203f74aced2e8d56357580` |
| `mainmenu.ap` | `260294b3d7ce422c1d6f936be5111e5100ac15e511f7a1fad3b65c7e8cc5e708` | `1ef9b7a466a0f3a6bec8ce8654422c372fd68105ff94739077bfe34b435a1105` |
| `music.ap` | `faa6b68a68de78ef45c2a9d9ad664b6b6310a93f21f9a07b29467827abd49193` | `662e379602707a9c4b0dcd6b94b591dd77c2b5f7a557fcb03b8c2a5c9b1baac3` |
| `playlist.ap` | `7b1971f1496318a9682b0abc7681c058ded702aa533c97a32e428f5088b77b64` | `184f2c201537e6657024a2a5a054d12fe4a7f134e06205f0786a8d71d2a29403` |
| `setting.ap` | `c0693d3750e1b92ad18b0ed741e893e5cffe3bc4517abdc086c54d539e2eb7d5` | `ad46a92fc0b12f58fdad3a7885502ef5e7481c7b2913fd7e28d46216d22a9ed7` |
| `udisk.ap` | `0cc4c679d956f56e29d9fd3f9d5fe53e2134b072db07eba8e542468d63a56548` | `a7c5a1fe9b73601bfad849fc71cff7f5c919b39f740e92d5e1864435f0c1cae4` |
| `upgrade.ap` | `fdcf3a4facf1321b2727614dc6be4340adf0b555428af1fc274dde084d1876d7` | `fdcf3a4facf1321b2727614dc6be4340adf0b555428af1fc274dde084d1876d7` |
| `usound.ap` | `e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf` | `e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf` |

The scan found 85 bank groups with at least two copies. Of these, 34 groups
have at least three copies and at least 95% byte agreement. Examples:

| Virtual base | Size | Copies | Bytes common to every copy | Result |
| --- | ---: | ---: | ---: | --- |
| `0x48414600` | `0x600` | 9 | 1502 / 1536 (97.79%) | 34 differing bytes in six small ranges |
| `0x48494600` | `0x600` | 9 | 1502 / 1536 (97.79%) | same agreement count |
| `0x48514600` | `0x600` | 9 | 1527 / 1536 (99.41%) | 9 differing bytes |
| `0x48554600` | `0x600` | 9 | 1536 / 1536 (100%) | byte-identical |
| `0x40dd4c00` | `0x800` | 6 | 2042 / 2048 (99.71%) | 6 differing bytes |
| `0x48c54600` | `0x600` | 6 | 1536 / 1536 (100%) | byte-identical |
| `0x71252500` | `0x800` | 3 | 2048 / 2048 (100%) | byte-identical |

Running the same scanner over all 18 stock/community inputs found the complete
`0x48554600` bank byte-identical across all 18 copies. Bank `0x48c54600` is
byte-identical across its 12 copies. The `0x48414600` bank remains 1502/1536
common across all 18, and each app's stock/community pair is byte-identical.

For `0x48414600`, the function `FUN_48414600` is the state-byte writer
documented in [`findings-kernel-op-table.md`](findings-kernel-op-table.md).
Its bank is present at header entry `0x4c0` in all nine APs. The 34 differing
bytes fall at relative ranges `0xe4..0xe6`, `0xec..0xee`, `0xf0..0xf2`,
`0xfc..0x103`, `0x1d0..0x1de`, and `0x1ec..0x1ee`. These ranges are consistent
with overlay-specific pool/data values, but the scanner does not classify them
as code or data.

The corresponding `0x48414600` segment is byte-identical between stock and
community variants for each of the nine APs. This confirms the shared bank
layout survived those firmware changes; it does not prove every runtime call
edge or service effect.

## Why this helps

The M30 corpus itself provides near-matching implementations across overlays.
When a function is understood in one AP and unresolved in another, compare the
same-address bank and its differing bytes before searching unrelated devices.
Exact copies can transfer the static decompile directly; near-copies can
prioritize review of the changed ranges. Neither result by itself proves that
the differing bytes are harmless relocations or that an external device's
behavior matches M30.

## Reproduction

```sh
python3 tools/emu/compare_ap_bank_copies.py \
  analysis/community/fw/browser.ap \
  analysis/community/fw/config.ap \
  analysis/community/fw/mainmenu.ap \
  analysis/community/fw/music.ap \
  analysis/community/fw/playlist.ap \
  analysis/community/fw/setting.ap \
  analysis/community/fw/udisk.ap \
  analysis/community/fw/upgrade.ap \
  analysis/community/fw/usound.ap
```

Add the matching `analysis/stock/fw/*.ap` paths to the command to reproduce
the cross-version comparison.

The output threshold defaults to three copies and 95% common bytes. Use
`--min-common-ratio 1` to list only byte-identical groups.
