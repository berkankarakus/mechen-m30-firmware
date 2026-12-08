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

## Data segment example (VERIFIED bytes; algorithm use is INFERENCE)

In `aewav.dsp` (SHA-256
`70e531f2a196c6c895717b28fd7194f7886e7ee35f850026b7ef0ddd267caebc`), the
data section starts at file offset `0x400` and is `0x1a8` bytes long. Its
89 low halfwords, at `0x402 + 4*i` for `i = 0..88`, exactly match the standard
IMA ADPCM step-size sequence. Two 8-element signed tables at file offsets
`0x568` and `0x588` both contain `[-1, -1, -1, -1, 2, 4, 6, 8]`, the standard
IMA ADPCM index-adjust sequence.

This is a byte-level identification of data tables. It supports the inference
that `aewav.dsp` contains IMA ADPCM-related data, but does not establish which
code path consumes the tables, prove the full encoder algorithm, or reveal
the DSP instruction set.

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

## Cross-image byte matches (VERIFIED bytes, ISA remains UNKNOWN)

`tools/emu/dsp_code_alignment.py` compares exact runs in sections selected by
their YQHX destination. On the `0x34200` sections of `adppdrc.dsp` and
`audiopp.dsp`, the four-byte-unit comparison reports a shared `0x3e8`-byte
run at section-relative offsets `0x584` and `0x554`. Those offsets are
four-byte aligned by construction because this comparison tokenizes from
section offset zero into four-byte units. Raw-byte comparison finds a slightly
longer `0x3e9`-byte match starting at `0x583` and `0x553` (both `mod 4 = 3`).
This establishes byte-identical content in the two sections; it does not
establish instruction boundaries, code reuse, or a 32-bit instruction width.
`SequenceMatcher` reports blocks from one selected alignment, not every
possible shared run; a missing block is not evidence that no other match
exists.
At fixed section offsets, only 409 bytes are equal and the longest run is
`0x28` bytes at `0x388`, so the long exact match is shifted between images.
For the `0x3e9`-byte region, relative phase 1 corresponds to 4-byte aligned
section addresses (`0x584` and `0x554`). That phase has 73 word slots whose
32-bit values repeat, versus 23, 17, and 27 slots for phases 0, 2, and 3.
Immediately after the region, all four compared words have equal upper 16 bits;
three complete words are equal. In the aligned `aewav.dsp` code section at
`0x29000`, three of those four upper-halfword values occur (`0xde9b`: 12,
`0xfb71`: 10, `0x4580`: 7); `0xfcb0` occurs zero times. These counts are
**INFERENCE only**: repeated words and partial upper-halfword overlap suggest
an alignment/encoding pattern, but do not identify opcodes or prove a shared
instruction format. Aligned-word high-byte distributions also vary: the most
common high bytes are `0xf9`/`0xfb` (220/216 of 3216 words) in `adppdrc`,
`0x00`/`0xf9`/`0x01` (217/206/194 of 3062) in `audiopp`, and
`0x00`/`0xf9`/`0xff` (99/77/60 of 866) in `aewav`. This simple histogram is
not sufficient to infer an opcode field.
Input SHA-256: `adppdrc.dsp`
`41ded2070af79c2741d601ec1c68f5b4b2b7a2d2312b1a1df147f51c0e2c62e2`;
`audiopp.dsp`
`18aea575682ea8e1ea7fb354ced3a24a02a5893480035b642ada24a9cf7e3036`.

Reproduce:

```sh
PYTHONPATH=tools/emu python3 tools/emu/dsp_code_alignment.py \
  --destination 0x34200 --minimum-length 32 \
  --reference analysis/community/fw/aewav.dsp --reference-destination 0x29000 \
  analysis/community/fw/adppdrc.dsp analysis/community/fw/audiopp.dsp
```

This provides a reproducible byte-comparison aid for future DSP work. A
candidate parser could be checked against these identical regions, but the
current result does not justify promoting the 32-bit-word organization
hypothesis to VERIFIED or implementing an ISA model.
