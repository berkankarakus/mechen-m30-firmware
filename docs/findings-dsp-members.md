# `.dsp` members: container format and instruction-set tests (static, 2026-12-08)

Inputs: the 18 `.dsp` members in `analysis/community/fw` (and `jpeg.dsp`).
Labels: VERIFIED = read from file bytes or from a counted test, INFERENCE =
deduced, UNKNOWN = not established. No firmware or analysis file was modified.
No chip identity is assumed.

## Container header (VERIFIED, file bytes)

Every member starts with the magic `0x78687179` (`yqhx`), followed by:

| Word | Content |
| --- | --- |
| 1 | `0x2004XXYY`; the second byte `XX` is a group number (see below) |
| 2 | file offset of the last segment (or a size) |
| 3 | `0x120` for most members; `0x3240`, `0x8`, `0x2fd8` for `adppdrc`, `adppext`, `audiopp` |
| 4 | `0x20000` (`0x34200` for `adppdrc`, `adppext`, `audiopp`) |
| 5.. | segment triplets `{file offset, size, DSP address}` where present |

Examples of the triplets: `aewav.dsp` `{0x400, 0x1a8, 0x2a000}` and
`{0x800, 0xd88, 0x29000}`; `aemp3.dsp` `{0x400, 0x4f64, 0x30000}` and
`{0x5600, 0x5cb8, 0x29000}`; `jpeg.dsp` `{0x400, 0xbde, 0x2f800}` and
`{0x1200, 0x5af8, 0x29000}`; `adogg.dsp` `{0x400, 0x1008, 0x2aae0}` and
`{0x1700, 0x1a28, 0x29000}`. The first segment (file offset `0x400`) is data;
the second, loaded at DSP address `0x29000`, is code. Bytes `0x200..0x3ff` are
zero in `aewav.dsp` (not checked in every member). Members without a parsed triplet (for example `adaac.dsp`, `admp3.dsp`)
use the same header layout but the triplet table was not decoded.

* **VERIFIED:** The group number `XX` is `0` for `admp3`, `1` for `adwma` and
  `adwmal`, `2` for `adwavh` and `jpeg`, `3` for `adaac` and `adaax`, `4` for
  `adalac` and `adape`, `5` for `addsd`, `adflac` and `adtta`, `6` for `adogg`,
  `0x28` for `aewav` and `0x29` for `aemp3`. `adppdrc`, `adppext` and `audiopp`
  also have `XX = 2` but a non-zero low byte (`0x20040201`, `YY = 1`).
* **INFERENCE:** Members that share a group number are alternatives for one
  slot, and the `ad*` / `ae*` prefixes mean decoder and encoder. The names
  suggest the formats (MP3, WMA, WAV, AAC, ALAC, APE, DSD, FLAC, TTA, Ogg,
  JPEG), but the code was not read to confirm them.

## Data segment example (VERIFIED, bytes)

The data segment of `aewav.dsp` (file offset `0x400`) holds values `7, 8, 9, 10,
11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31, ...` stored one per 32-bit unit
with the value in the low halfword (starting at file offset `0x402`). This is
the standard IMA ADPCM step-size table, which fits a WAV (ADPCM) encoder.

## Instruction-set tests on the code segments (VERIFIED counts)

Code segments tested: `aewav.dsp` (file `0x800`), `jpeg.dsp` (`0x1200`),
`aemp3.dsp` (`0x5600`) and `adogg.dsp` (`0x1700`).

* No known return encoding appears: MIPS32 little- and big-endian `jr ra`,
  MIPS16e `jrc ra` (`0xe8a0`, zero hits against 517 in a `music.ap` sample),
  ARM `bx lr`, Thumb `bx lr`, Xtensa `ret` and ARC `j [blink]` give zero or only
  chance counts. MIPS16e `SAVE` (`0x64xx`) is also absent. So the code is not in
  a MIPS, ARM, Thumb, Xtensa or ARC encoding.
* Byte entropy by position modulo 4 is about `6.5, 5.5, 6.5, 5.5` in every tested
  segment: the second and fourth bytes of each 32-bit word carry the opcode
  information. Whole 32-bit words repeat often (`0xfcb01180`, `0xfcb01580`,
  `0xfcb01588`, `0xfb72d588` in `jpeg.dsp`; `0xfe1005c0`, `0xfe1001c0`,
  `0xfcb01d88` in `aemp3.dsp`), and halfwords `0xfcb0`, `0xfb72`, `0xfe19`,
  `0xf980`, `0xfe10` dominate the upper halves.
* **INFERENCE:** The code is a proprietary instruction set of 32-bit
  little-endian words with the opcode in the upper halfword and register or
  immediate fields in the lower halfword (for example the family
  `0xfcb0xxxx`). The set is not defined in this repository's Ghidra environment
  and no public specification was found in the checked-out references
  (the `.dsp` files in the PD196 tree are Visual C++ project files, not DSP code).
* **UNKNOWN:** The exact instruction set, its register model and how the
  DSP address space (`0x29000` code, `0x2a000..0x37e00` data) maps to the
  CPU's memory. A disassembler or a Ghidra processor module would have to be
  written from the data above; there is no way to validate it without a
  reference or a hardware trace.

## What this means for decompilation

A decompile of the `.dsp` members is not possible with the tools in the
repository. The usable results are the container layout, the segment
load addresses, and the identification of tables (such as the ADPCM step
table) in the data segments.

## Post-processing DSP MIPS16 disassembly check (2026-12-08)

The `adppdrc.dsp` and `audiopp.dsp` code sections were also passed through
GNU `mipsel-linux-gnu-objdump` as little-endian MIPS16, using the destinations
from the parsed `yqhx` section records:

| Member | File range | DSP destination | Length |
| --- | --- | --- | --- |
| `adppdrc.dsp` | `0xf00..0x413f` | `0x34200` | `0x3240` |
| `audiopp.dsp` | `0x600..0x35d7` | `0x34200` | `0x2fd8` |

The decoder emits plausible-looking MIPS16 mnemonics and many in-range branch
destinations, so a successful disassembly alone is not an ISA identification.
It also emits calls to addresses far outside each section (for example,
`adppdrc` at `0x34338` decodes as `jal 0x04a0c125` and `audiopp` at `0x34372`
as `jalx 0x00b70004`); neither section contains the familiar MIPS16e
`jrc ra` halfword `0xe8a0`. These results do not prove the bytes are not MIPS16,
because the DSP address map and call convention are unknown. They leave MIPS16
unsupported as a working decode and do not improve the proprietary 32-bit-word
inference above.

A separate alignment/entropy check compared 3-byte and 4-byte grouping across
the six code sections listed here and in the earlier instruction-set sweep.
All six code lengths are multiples of four; `aewav`, `jpeg`, and `audiopp` have
two-byte remainders when divided by three. For every section, modulo-3 byte
entropy lanes are nearly flat (about 6.4-7.0 bits), while modulo-4 lanes 1 and
3 are consistently lower than lanes 0 and 2 (about 5.3-6.1 versus 6.3-6.9
bits). That supports 4-byte word organization over a naively packed 24-bit
stream. It does not establish a 32-bit instruction width: 24-bit instructions
could be padded or accompanied by metadata, and the actual DSP memory/packing
rules remain unknown.

The IMA ADPCM step-size table in `aewav.dsp` remains a data-table
identification only. It does not reveal the encoder instructions or DSP ISA.
