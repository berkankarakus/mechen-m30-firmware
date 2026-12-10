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
* **INFERENCE (weakened, see "Instruction unit and address encoding" below):**
  The code is a proprietary instruction set. An earlier reading took it as
  32-bit little-endian words with the opcode in the upper halfword and register
  or immediate fields in the lower halfword (for example the family
  `0xfcb0xxxx`); the cross-image measurements below do not support that as a
  general rule. The set is not defined in this repository's Ghidra environment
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

## Instruction unit and address encoding (2026-12-08)

All numbers come from `python3 -I tools/dsp_format_probe.py` over the hash-pinned
`analysis/community/fw` members (17 code segments: 15 decoders at `0x29000`
plus `adppdrc.dsp` and `audiopp.dsp` at `0x34200`). The probe makes no
instruction-set assumption. Labels: VERIFIED is a reproducible byte statistic;
INFERENCE is a reading of it; UNKNOWN is untested.

* **VERIFIED:** Byte entropy by position has a period of 2 bytes. Over 288,608
  decoder-code bytes the high byte of each 16-bit unit has 6.06 bits and the low
  byte 6.94 bits; periods 3 and 5 show no spread (0.00 to 0.04) and periods 4, 6
  and 8 add no structure beyond the 2-byte period. Bit probabilities over 39,215
  eight-byte aligned packets repeat every 16 bits and are the same for all four
  halfwords, so there is no packet header or parallel-issue bit at bit level.
* **VERIFIED:** Frequent halfwords occur about equally in both 16-bit slots of
  a 32-bit grouping: `admp3.dsp` `0xfcb0` 166 even / 160 odd, `0xfb7f` 84/94,
  `0xfe10` 60/56; `adppdrc.dsp` `0xde9b` 33/49; `audiopp.dsp` `0xfcb0` 47/60.
  The `de9b` count of 49 quoted for upper halves is only the odd-slot part.
* **VERIFIED:** 959 maximal common blocks of at least 48 bytes exist across 131
  member pairs. The offset difference between the two images is a multiple of 8
  in all 959 (mod 16: 632 are 0, 327 are 8); none is 2 mod 4 or 4 mod 8. The
  `0x30` shift of the `adppdrc`/`audiopp` block is one of them. Block starts mod
  4: 643/65/135/116 for 0/1/2/3; ends: 729/11/218/1.
* **INFERENCE:** Code blocks are placed on 8-byte boundaries (function alignment
  or an 8-byte fetch unit; the data cannot tell which). Nothing shows that an
  instruction itself is 8 bytes wide.
* **VERIFIED:** At block boundaries where only one half of a 32-bit word
  differs, the low half differs in 582 cases and the high half in 577. Treating
  the differing half as a 16-bit value, `delta * 2` equals the image shift in 96
  of the 577 high-half cases (16.6%; shuffled baseline 0.6%) and in 22 of the
  582 low-half cases (3.8%; baseline 0.2%).
* **VERIFIED:** The 0x120-byte segment at DSP `0x20000` of `admp3.dsp` holds 12
  words of the form `XXXX 0e00` (`52bb`, `52bf`, `52b7`, `5385`, `5389`, `538d`,
  `53eb`, `5479`, `54fa`, `54fe`, `5502`, and `008a`), and a halfword `0x4800` at
  halfword index 142. `(0x29000 - 0x20000) / 2` is `0x4800`.
* **INFERENCE:** These are 16-bit pointers in 2-byte units relative to DSP
  address `0x20000`; `0x4800` is the start of the code segment and the other
  values land inside the code segment (for example `52bb` is DSP `0x2a576`,
  which holds repeated 8-byte units `4580 5e67 58f5 0000`). The meaning of the
  constant `0x0e00` and of `0x58f5` is UNKNOWN.
* **VERIFIED:** In `aewav.dsp` the IMA step table starts at DSP `0x2a002` and the
  first index-adjust table at `0x2a168`. The code contains `0x5001` at code
  offsets `0x1ea` and `0x23e` and `0x50b4` at `0x1c4`, exactly
  `(address - 0x20000) / 2` for the two tables. Context in memory order:
  `f852 50b4 0002`, `f858 45b0 5001 0002`, `fcd8 5001 5189`. Several candidate
  encodings were tried, so these two hits alone are not proof; together with the
  entry table and the shift test they agree on one rule.
* **INFERENCE:** The instruction stream is aligned to 16 bits (branch targets
  occur at both 0 and 2 mod 4, for example `52bb` gives code offset `0x1576`),
  with address operands that are 16-bit values in 2-byte units. Instruction
  lengths and the opcode field are UNKNOWN.
* **Not conclusive:** the share of halfwords falling inside the segment's own
  address range (adaac 14.9%) cannot be separated from baseline windows
  (5.5% to 39%); the signed-branch reading of the `de9b` family was not tested.

* **VERIFIED:** Inside the `aewav.dsp` region that references the IMA tables
  (code offsets `0x1b8..0x250`) the saturation constants appear as
  `fc48 8000` (code offset `0x1bc`, before the first table operand) and
  `fb70 7fff` (`0x1dc`, between the two table operands). `0x8000` and `0x7fff`
  occur nowhere else in the 1,732 halfwords of that code segment. This fits the
  IMA clamp of the predicted sample to -32768..32767. The index maximum `0x58`
  (88), the table size `0x59` and the nibble mask `0x0f` do not occur as
  standalone halfwords, so the index clamp is encoded some other way (UNKNOWN).
  Each of the two table operands `50b4` and `5001` (at `0x1c4` and `0x1ea`) is
  followed by `0002`; the tables hold 32-bit entries, so `2` may be a shift
  count, which is only an INFERENCE.
* **INFERENCE (moderate):** The `f8xx`..`fexx` families are the first halfword
  of two-halfword instructions whose second halfword is an operand. The
  halfword after `fb70`, `fb71`, `fb7f`, `fc48`, `fcd8`, `fcb0`, `fe10`, `fe19`
  and `de9b` is drawn from the 128 most frequent halfwords only 20% to 28% of
  the time (40% overall) and takes 272 to 1,228 distinct values, as an
  immediate or address would. Examples in memory order: `fc48 8000`, `fb70 7fff`,
  `f852 50b4`, `fcd8 5001`. This explains why the families occur in both 16-bit
  slots of a 32-bit grouping: instruction starts are 16-bit aligned, so the
  slot parity varies. Instructions that repeat the opcode (`fcb0 fcb0` 49
  times, `fe10 fe10` 34, `fb7f fb7f` 24) and the three-halfword context
  `f858 45b0 5001` show that this is not the full length rule.

* **VERIFIED (negative):** The MIPS-side code that parses a `.dsp` header and
  starts the DSP is not in the extracted corpus. The magic `0x78687179` occurs
  in the non-`.dsp` members only as their own YQHX header at file offset 4; no
  member holds the literal `0x00029000`, and `0x00034200` occurs only in a
  descriptor table of `music.ap` (file offset `0x628`: triples of
  `00000600`, `00033c00`, `00034200`, `00034800`, `00034e00` with a `0x600`
  stride, which looks like a list of 0x600-byte buffers, role UNKNOWN) and in
  font data. `mmm_mp.al` only selects the member name (see
  `findings-mmm-dsp-loader.md`); open and fill go through resident pointers, so
  the entry address, mailbox and start register writes are not available
  statically.
* **INFERENCE:** DSP byte addresses live in the same RAM window the MIPS code
  sees at `0x9fc00000 + address` (the settings block base `0x9fc15408` and the
  buffer pointer `0x9fc29000` in `kernel.drv` are in the same window as the
  DSP load addresses `0x20000..0x37e00`). This matches the byte-address reading
  of the `0x4800` entry operand, but no code ties a MIPS write to a DSP start.

* **VERIFIED:** Walking each common block's diagonal outward (until six of eight
  halfwords differ) finds 128 operands whose difference times 2 equals the image
  shift. The halfword immediately before such an operand takes only 38 distinct
  values: `f920` (21), `4380` (15), `5e00` (15), `7f60` (13), `7795` (8), `07ea`
  (6), `5e0c` (5), `da9b` (4). Example pairs (memory order, image A to image B):
  `f920 7961 -> f920 7469`, `5e00 7a65 -> 5e00 5be5`, `7f60 7705 -> 7f60 56dd`,
  `4380 ff95 -> 4380 ffb5`. So absolute-address operands follow a small set of
  opcode halfwords, in the second halfword of the pair.
* **INFERENCE:** Those opcode halfwords are absolute call, jump or data-address
  forms; the common `de9b`, `fcb0` and `fb7x` families are not among them. A
  relative-branch reading failed: the halfword after `de9b`, `d4b6`, `fb71`,
  `fe19` or `fcb0` has `|value| < 64` in only 2% to 8% of cases, so it is not a
  small signed offset. Which families are relative branches (identical in both
  images by construction) remains UNKNOWN.

* **VERIFIED:** `adflac.dsp` holds a run of constant loads for sample rates at
  file offsets `0x2190..0x2200` (memory-order halfwords, the known constants
  marked): `b1b3 ee00 0002 0180` (192000 = `0x2ee00`), `b183 1f40 5e00` (8000),
  `5622 5e00` (22050), `b153 3e80` (16000), `b0f3 5dc0 5e00` (24000),
  `b0c3 7d00 5e00` (32000), `b083 ac44 0380` (44100), `b043 bb80 0380` (48000),
  `58c2 7700 0001 0180` (96000 = `0x17700`). Constants of more than 16 bits are
  stored low halfword first, then the high halfword (`7700 0001`, `ee00 0002`).
* **INFERENCE:** This is a constant-load form, an operation halfword followed by
  an immediate halfword (and a second halfword for 32-bit values); it is the
  first operand layout checked against values known from outside the file. The
  operation halfwords differ per slot (`b1b3`, `b183`, `b153`, `b0f3`, `b0c3`,
  `b083`, `b043`) and may encode a destination slot or register; that mapping,
  the trailing `5e00`/`0380`/`0180` halfwords and the missing `b123`/`b093`
  slots are UNKNOWN. A mnemonic is still not assigned.
* **VERIFIED (for the H14 question):** The only 96000 and 192000 constants in
  `adflac.dsp` are inside that load run, next to the 8000..48000 rates; no
  comparison against 48000 was identified. So no evidence of a 48 kHz ceiling
  exists in the FLAC DSP bytes, and none of a rejection either (UNKNOWN). The
  48 kHz boundary seen elsewhere is on the MIPS side (the second DSP is
  `adppdrc.dsp` up to 48 kHz and `audiopp.dsp` above).

Candidate summary: fixed 32-bit words with the opcode in the high half are
contradicted by the slot-parity counts, by relocation differences in both
halves and by branch targets at 2 mod 4. A free-running 16-bit stream is
contradicted only by the absence of 2 mod 4 image shifts, which an 8-byte
block alignment explains. A 64-bit packet format has no bit-level support. The
least contradicted model is a 16-bit aligned stream of unknown lengths with
8-byte aligned blocks.

Missing evidence: an instruction-set reference or a hardware trace, the meaning
of `0x0e00` and `0x58f5`, an IMA reference loop aligned against the `aewav.dsp`
code (constants `0x58`, `0x0f`, `0x08` near the table operands), and the MIPS-side
code that starts the DSP (entry address, mailbox, register writes).

## Immediate-load family test (2026-12-08, negative)

Hypothesis: in the `b0xx`/`b1xx` family with low nibble `3` (used by the adflac
sample-rate run, for example `b1b3 ee00 0002` and `b183 1f40`), bits 4-5 of the
first halfword say whether an extra halfword follows. Test over all decoder
code (781 occurrences): the distribution of the following halfword's top nibble
is the same for all four values of bits 4-5 (top nibble `0` most common, then
`5`, `2`/`1`/`15`). The hypothesis is **not supported**; no instruction-length
rule was found. The DSP instruction set stays UNKNOWN and this investigation is
closed unless a DSP reference or device access becomes available.

## Idiom `xx8a f818` across decoders (2026-12-08)

Lead from `aewav.dsp` code `0x16c..0x1b8`: three similar blocks
(`458a f818`, `058a f818`, `058a f818`) that might be the three diff-bit steps
of IMA ADPCM. Cross-checks over all 17 code segments (`tools/dsp_format_probe.py`
helpers):

* The halfword pair (`?58a`/`?18a`, `f818`) occurs in 15 of 17 members, not only
  in IMA decoders (for example `adwavh` 3, `adwmal` 3, `aemp3` 3, `adape` 2,
  `adaac`, `adaax`, `admp3`, `adogg`, `addsd`, `jpeg` 1 each). `adflac`,
  `adalac`, `adtta` and `adwma` have none. `f818` appears 265 times in the
  corpus. So the idiom is generic, **not** IMA-specific; the three-diff-bit
  reading is not supported.
* `adwavh.dsp` (`0x4d78..0x4dc4`) and `aewav.dsp` share the triple order
  (`458a`, `058a`, `058a`) and other fragments: `ef81 ff8f` / `cf81 ff8f`
  (first halfword differs in bit `0x20`, second identical) and
  `83c6 f8a2` / `83c6 f89a` against `81c7 f8a2` / `81c7 f89a` (first halfword
  differs, second identical). 9 of 38 halfwords match in an aligned
  difflib comparison.
* Observation (not a decode): in these repeated pairs the second halfword is
  the conserved part (`f818`, `ff8f`, `f8a2`, `f89a`) and the first halfword
  carries the varying part (`058a`/`458a`, `ef81`/`cf81`). That fits a
  two-halfword unit whose second halfword holds the operation and whose first
  holds a modifier or register field, but equally fits other splits.
  UNKNOWN; no mnemonic is assigned.

## Web search log for the DSP instruction set (2026-12-08, negative)

So that these searches are not repeated: no public source for the ATJ2127 DSP
instruction set, the `.dsp` format or the `0x78687179` magic was found.

* English and Chinese queries on ATJ2127/ATJ2157/ATJ213x with "DSP",
  "instruction set", "decoder firmware", "PD196 SDK dsp": no relevant hit.
* `ilyakurdyukov/actions_flash` README: describes MIPS, ADFU payloads and
  firmware file names only; no DSP, `.dsp` or codec format. It has no
  `RE_NOTES.md`. Its README links `atj2127decrypt`, `PD196_ATJ2127` and
  `atjboottool` (not opened for DSP content).
* Sibling chips: the ATJ2085/ATJ2091N briefs mention a programmable DSP
  (up to 72 MIPS) next to a Z80-compatible MCU, and an "ATJ209X Program Guide
  v1.4" (137 pages) exists on Scribd. Fetched pages show only the cover blurb;
  the body is not readable without a login/download. Whether that DSP is the
  ancestor of the ATJ2127 DSP is UNKNOWN.
* Unrelated hits (TI, NXP, Espressif, Jieli, National Semiconductor patent
  US6282631) were not used.

## Sibling-chip documents: ATJ209X Program Guide v1.4 and ATJ2091N datasheet (2026-12-08)

Source: two PDFs supplied by the owner (Actions Semiconductor, 2006-2007; the
repository stores only the facts below, not the documents). They describe the
older ATJ209X/ATJ2091N family, whose MCU is Z80-compatible; the ATJ2127 is MIPS.
Whether the ATJ2127 DSP is a descendant of this DSP is UNKNOWN.

* **VERIFIED (documents):** The DSP is called a 24-bit core (`DSP24`, `RDSP24`).
  It has 16K x 24-bit program memory (IPM, `0000h-3FFFh`) and 16K x 24-bit data
  memory (IDM). The MCU sees each as 16K x 3 bytes at `4000h-7FFFh`, with a
  page register (`05h`) selecting the low, middle or high byte lane. Speed is
  stated as up to 72 MIPS.
* **VERIFIED (documents):** The documents give the host side only: DMA1/DMA2
  have a "DSP mode" bit used "when transmitting DSP code or data" and a "DSP
  BOOT" bit; register `2Eh` holds DSP reset, clock enable and an IRQ line to
  the DSP; register `2Fh` selects boot (`10b` boot through the host interface,
  `11b` no boot, start at `0x000` of internal IPM); registers `30h-35h` are
  host-interface data bytes and `36h-37h` status bytes (the mailbox). **No
  instruction set, opcode table or assembler is in either document.**
* **INFERENCE for the ATJ2127 files:** If the ATJ2127 DSP kept 24-bit program
  words, a three-byte period would show in the `.dsp` bytes. The measured byte
  statistics show period 2 and flat periods 3 and 5, and no 32-bit structure,
  so the ATJ2127 members do not look like packed 24-bit words. This weakens the
  descendant idea; it does not settle it (the DMA "DSP mode" may rearrange
  bytes on load, which the documents do not describe).
* **Use:** The host-interface register model (reset, boot mode, eight HIP
  bytes) is the likely shape of the missing MIPS-side start path, but the
  ATJ2127 registers and the loader are not in the corpus. UNKNOWN.

## Known-architecture decode test (2026-12-08, negative)

Question: is the DSP code a known instruction set? Method: capstone 5.0.7
(installed in a scratch directory, not part of the repository) decoded the
code segments of `aewav`, `adwavh`, `adflac` and `admp3` (first 20000 bytes)
sequentially, skipping 2 bytes on an invalid decode, and compared the share of
valid instructions with the same-size byte sample drawn from the same byte
histogram. A real match should be clearly more decodable than the random
sample.

| Architecture | Valid (code) | Valid (random) |
|--------------|--------------|----------------|
| ARM Thumb/Thumb-2 | 0.83 | 0.90 |
| ARM | 0.77 | 0.83 |
| MIPS32 LE | 0.44 | 0.53 |
| RISC-V 32 + C | 0.84 | 0.77 |
| SuperH | 0.40 | 0.65 |
| TriCore | 0.72 | 0.69 |
| M68K | 0.86 | 0.82 |

No architecture is clearly better than random (the RISC-V, TriCore and M68K
differences are small, and valid-decode share alone is a weak test because
dense encodings accept most bit patterns). Xtensa is not supported by this
capstone build and was not tested. VERIFIED: none of the tested architectures
is the DSP instruction set under this metric. This does not exclude a
proprietary set that merely resembles one of them.

## Address-first operand pairs: a control-flow family and a data family (2026-12-08)

Method: `tools/dsp_format_probe.py` (`report_operand_family`). For every
halfword in the decoder/post-processing code segments it measures how often the
previous halfword is a unit address (2-byte units from `0x20000`) inside the
image's own code range or inside any of its segments. Counts over all 17 images,
values with at least 12 occurrences.

* **VERIFIED (measurement):** The halfwords `0e00`, `0e01`, `0e02`, `0e04`,
  `0e05`, `0e10`, `0f20` and `0f30` are preceded by a code-range address in
  75-92 percent of their occurrences (`0e00`: 817 occurrences, 78 percent;
  `0e01`: 82, 77 percent; `0e02`: 67, 75 percent; `0f30`: 28, 86 percent).
  For comparison, the most frequent halfwords in the corpus are preceded by a
  code-range address in 5-20 percent. In the `admp3` entry table the same
  pairs are the twelve `XXXX 0e00` words, and a run such as `4c99 0e00 5294 0e00`
  occurs in code. The address comes first and the `0eXX`/`0fXX` halfword second.
* **VERIFIED (measurement):** A separate group is preceded by a **data-range**
  address and almost never by a code-range one: `03c5` (94 percent any, 6 percent
  code), `6186`, `1380`, `fc08`, `5c03`, `5d00`/`5d21`/`5d2f` (0 percent code),
  and `ff48` (255 occurrences, 87 percent any, 10 percent code).
* **VERIFIED (measurement):** The `0e00` address operands (595 in-range cases in
  the `0x29000` segments) land on both even and odd unit addresses (329 / 266)
  and on all four residues modulo 4, and the pairs themselves start at both even
  and odd halfword positions (367 / 228). So the targets are not 32-bit aligned
  and the stream mixes lengths at 16-bit granularity.
* **INFERENCE:** `0e0x`/`0f0x` pairs are control-flow instructions with a 16-bit
  absolute unit-address operand (call or jump family, sub-opcode in the low bits
  of the second halfword), and the `03c5`/`ff48`-type pairs are data-address
  instructions. The shape (operand halfword first, opcode-carrying halfword
  second) is what a little-endian 32-bit instruction word with the opcode in its
  top half looks like. It does not tell which of the family is a call and which a
  jump. No mnemonic is assigned. The earlier statement that a fixed 32-bit
  opcode-high-half model is contradicted still stands for the whole stream; this
  result applies to the subset of 32-bit forms only.
* **UNKNOWN:** The length rule that decides where a 32-bit form begins, the
  meaning of the low byte of `0e0x`, and the function of the `0xxxx0003` family
  (`0003` is preceded by a code-range address 72 percent of the time in
  `admp3`).

### Follow-up tests on the address-first pairs (2026-12-08)

* **VERIFIED (measurement), second control-flow-like halfword:** `0003` follows
  a code-range unit address in 594 of 877 occurrences (68 percent), a data-range
  one in 47 and an out-of-range value in 236. The halfwords `0001`, `0002` and
  `0004` are mostly preceded by out-of-range values (immediates), so they are not
  address-taking in the same way. Together `0e00` (817 occurrences) and `0003`
  (877) are the two largest address-taking halfwords.
* **Targets are not plain function entries (negative):** The first halfword at
  the code-range targets of `0eXX/0f30` pairs shows no single prologue; the most
  common values are `0000` (22 of about 540), `5f74` (12, lift 51 over the
  corpus rate), `fe19`, `5e73`, `5e63`, `b013`, and each is a small share. The
  halfword before a target is `0e00` in 14 cases (lift 5) and `0000` in 20. So
  many targets are inside functions (loops, branches), which fits jump and
  branch use as well as calls.
* **Fall-through test (negative):** The position after an address-first pair is
  itself a target of another pair in only 2 percent of cases for `0e00`
  (12 of 638; random positions 4 of 827), so the family does not show the
  "unconditional jump is followed by a new entry" signature. This test cannot
  separate call from jump because targets are sparse.
* **UNKNOWN (still):** Which halfwords are call, jump, branch or return, and the
  length rule. The next informative step would be a return signature (a
  halfword that ends functions) found by comparing function bodies across
  images; none was identified yet.

### Neighbours of the address-first pairs (2026-12-08)

Method: for each pair `[address][family halfword]` whose address lies in the
image's own code range, count the halfword before the address and the halfword
after the pair, and divide by the corpus rate of that halfword (lift). Counts
are over the `0x29000` and `0x34200` code segments of all 17 images.

| Family (pairs) | Before the address (count, lift) | After the pair (count, lift) |
|----------------|----------------------------------|------------------------------|
| `0e00` (638) | `d4b6` (95, 32), `ff80`, `da9b` | `5900` (29, 25), `2302` (11, 41) |
| `0e01/02/04/05` (140) | `0e00` (7, 10) | `590c` (26, 339), `c401`/`c402` (4 each) |
| `0f20/0f30/0e10` (49) | `5903` (9, 73) | `5903` (4, 32), `5866` (3) |
| `0003` (594) | `fc50` (84, 21), `fc38` (34, 17), `fc00` (18, 20) | `058c` (133, 88), `01c0` (84, 36), `0180` (54, 13) |

* **VERIFIED (measurement):** Each family has a strongly preferred neighbour.
  The sequence `fc50 [addr] 0003 058c` accounts for about 14 percent of the
  `0003` pairs by itself, and `d4b6 [addr] 0e00` for 15 percent of the `0e00`
  pairs; `590c` follows 19 percent of the `0e01/02/04/05` pairs.
* **INFERENCE:** These are idioms (setup before, follow-up after), as in the
  earlier `xx8a f818` finding, and they suggest the pairs are parts of longer
  multi-halfword instructions rather than stand-alone ones. They are also
  consistent with `[addr]0003` being a 32-bit value whose high halfword is
  `0003` (for example `4fd6 0003` is `0x00034fd6`) rather than an opcode; the
  measurements here cannot separate those two readings. The earlier reading of
  `0e0x` as a control-flow family rests on the 20 percent of cases where the
  target is not a prologue-like location, which already argues for jumps or
  branches, but is not proven either.
* **UNKNOWN:** Instruction length, the role of `d4b6`, `590c`, `058c`, and
  whether any of these pairs transfer control.

### Correction: `0003` pairs do not share addresses with `0e0x` pairs (2026-12-08)

Test: per image (decoders with a `0x29000` segment), the set of addresses that
precede `0003` and the set that precede `0e00`/`0e01`/`0e02`, both limited to
values inside the code range.

* **VERIFIED (measurement):** The two address sets are disjoint in 12 of 13
  images (intersection 0; `adwmal` 1 shared value). The `0003` side uses few
  distinct addresses (11-26 per image) for hundreds of occurrences, while the
  `0e0x` side uses more (5-69 per image). The earlier statement that `0003` might
  be a second control-flow halfword is therefore **not supported**.
* **INFERENCE:** `[address] 0003` refers to a small set of frequently used
  cells (variables or state words), not to code locations, even though the
  numeric values fall inside the code range. That fits a separate data address
  space whose numbers overlap the code numbers, as in the Harvard layout of the
  sibling-chip DSP (separate program and data memories). The `0e0x` family keeps
  the call/jump/branch reading, now with a cleaner separation from `0003`.
  Neither is proven; the load addresses in the `.dsp` headers do not say which
  space a segment belongs to.
* **Effect on earlier text:** Where this file or its earlier sections lists
  `0003` among address-taking control-flow halfwords, read it as a data-cell
  operand family instead. The code-range share in the earlier table is a
  numeric overlap, not evidence of code targets for `0003`.

### Coupling around `0003` pairs (2026-12-08)

Test: for the 594 `0003` pairs (address in code range) in the `0x29000`
segments, the mutual information between the halfword before the address and the
halfword after the pair, against a null made by shuffling the "after" halfwords
across occurrences 20 times (this controls the upward bias of the estimate on a
small sample).

* **VERIFIED (measurement):** Observed 3.21 bits; shuffled null mean 2.34, max
  2.40. The excess of about 0.9 bits is above the null range, so the halfwords
  on both sides of a `0003` pair are coupled more than chance. Typical joint
  pairs: `fc50`/`058c` (20), `5e67`/`01c0` (20), `fc38`/`0180` (15),
  `058c`/`058c` (13), `ff40`/`058c` (13). The following halfword's high byte is
  `05` (218) or `01` (207) in 72 percent of cases and its low byte is `8c`, `c0`,
  `80` or `c8` in 94 percent of the 594 pairs, so it looks field-structured
  (a bit in the high byte, a small set in the low byte).
* **INFERENCE:** The coupling fits a short multi-halfword idiom (an instruction
  group or two dependent instructions); it does not identify which halfwords
  are one instruction. The effect is modest and the estimate is sensitive to the
  sample size, so no length rule is drawn from it.
* **UNKNOWN:** Load versus store, the role of the `01`/`05` high-byte bit, and
  the instruction boundaries.

### The `01`/`05` bit after `0003` pairs follows the cell (2026-12-08)

Population: the 425 `0003` pairs (address in code range, `0x29000` segments)
whose following halfword has high byte `01` or `05`; the bit is bit 10 of that
halfword (`01` = 0, `05` = 1). It is balanced: 207 zeros, 218 ones (entropy
1.000 bit).

* **VERIFIED (measurement):** Conditioned on the cell (image and address before
  `0003`), the entropy of the bit falls to 0.303 bits over 227 groups. Shuffling
  the bits across occurrences with the same grouping gives a mean of 0.479 and a
  minimum of 0.421 over 30 runs, so the observed value is well below the null:
  the same cell tends to carry the same bit value. Conditioning on the halfword
  before the address gives 0.373 bits (full value, 129 groups) and 0.719 bits
  (high byte only, 62 groups); the latter is a weak dependence.
* **INFERENCE:** The bit describes a property of the cell or of its use (for
  example a direct versus indirect access, or one of two data banks) rather than
  of the instruction that precedes it. Not shown which; no read/write meaning
  can be assigned from this.
* **UNKNOWN:** Whether the bit is part of the same instruction as the `0003`
  pair or of a following one.

## Bytes after the header segments (2026-12-08)

Method: `tools/dsp_format_probe.py` (`report_unlisted_tails`) compares each
member's file size with the end of its last header segment rounded up to `0x200`.

* **VERIFIED (measurement):** Most members carry much more file data than the
  header segment table lists. Non-zero tail bytes: `adwma` `0x105bb` (tail
  `0x13e00`), `admp3` `0x7b36`, `adogg` `0x72c2`, `adaax` `0x7287`, `adwmal`
  `0x6292`, `adaac` `0x3772`, `adppdrc` `0x30fd`, `adppext` `0x1873`, `audiopp`
  `0x1858`, `adflac` `0x4d4`, `adape` `0x1ac`, `adwavh` `0x1b8`. `aemp3`, `aewav`
  and `jpeg` have no tail. All statistics earlier in this file (entropy,
  common blocks, operand families) use only the header-listed segments.
* **VERIFIED:** In `adwavh.dsp` the tail starts at file `0x6bf8` with
  code-like halfwords and holds, at file `0x6dc8` and `0x6e04`, the IMA index
  table (16-bit entries `-1,-1,-1,-1,2,4,6,8`) and the IMA step table
  (`7,8,9,10,11,...` as consecutive 16-bit values). Unlike `aewav` (32-bit slots
  at DSP `0x2a002`), `adwavh` stores these tables as packed 16-bit values.
  Also in the tail the 16-bit tables appear in `jpeg.dsp`, `adwma.dsp` and
  `adogg.dsp` (matches of the first eight step values).
* **INFERENCE:** The tail is data or overlay content that the DSP gets some
  other way than the header segment loader (for example read through the
  file-fill service that the MIPS side provides), or it is a continuation of the
  code segment whose size field does not include it.
  A contiguous mapping (`0x29000` + file offset - `0x600`) was tested for the
  `adwavh` step table: unit address `0x7c02`; no halfword in the listed code
  equals it or its neighbours, so the contiguous mapping is **not** supported.
* **UNKNOWN:** How the tail is loaded and at which DSP addresses. This is the
  largest unexamined part of the DSP members (for example about `0x105bb`
  bytes in `adwma`). Next step: structure of the tail (section markers, address
  fields, code versus data) per member.

### The tails are listed in a second header table (2026-12-08)

Method: `tools/dsp_format_probe.py` (`overlay_pages`, `report_overlay_pages`).
The header words from `0x100` to `0x3ff` hold a second table of 12-byte entries
`(file offset, size, tag)` with `tag = 0x40xx0000`. The first table (header
`0x08..0xff`) lists the segments with DSP addresses; this one does not carry an
address.

* **VERIFIED (header):** Entries sit at header `0x100`, `0x10c`, `0x118`,
  `0x124` (tags `4003`, `400b`, `4013`, `401b`) and at `0x190`, `0x19c`,
  `0x1a8`, `0x1b4` (tags `4063`, `406b`, `4073`, `407b`). The tag's low byte
  rises by 8 per entry inside each group. Members with a tail have 1 to 4
  entries; `adppdrc`, `adppext`, `audiopp`, `aemp3`, `aewav` and `jpeg` have
  none. This explains the large tails (for example `adwma`: four pages of
  `0x3fb8`, `0x37b8`, `0x2898`, `0x3c50` bytes).
* **VERIFIED (content, measurement):** Pages with tags `4003` and `400b` are
  code-like: their most common halfwords are the code idioms of the main
  segments (`fcb0`, `fe19`, `fc18`, `fe10`, `fb70`, `d4f6`), with low zero share
  (1-15 percent). Pages with tags in the `4063..407b` group are data-like (most
  common halfwords `0000`, `0001`, `ffff`, `7fff`, up to 94 percent zeros),
  except `adaax` `4063`/`406b`, which show `0000 7fff 0008` and `0074 0073`
  (small constants). Tag `4013`/`401b` is mixed: code-like in `admp3` (`fc18`,
  `d4f6`), data-like in `adwma` and `adogg` (`0001 0002 0004`, many `0003`).
  The IMA tables of `adwavh` are in its single `4063` page (`0x1080` bytes at
  file `0x6c00`).
* **INFERENCE:** The `400x` pages are code overlays that the decoder pulls in
  by index, and the `406x` pages are data tables, so about 70 KiB of further DSP
  code (`adwma` 2 pages, `admp3` 3, `adogg` 2, `adaax` 1, `adwmal` 2) has not
  entered any statistic in this file. The 20 percent of `0e00` operands that
  fall outside the main code range may point into these overlays; this was not
  tested because the overlay load addresses are not known.
* **UNKNOWN:** Where each page is loaded and how it is selected (tag meaning,
  mailbox or file-fill request). The tags `0x4003..` do not look like plain
  addresses. Next step: run the operand-family and idiom statistics on the code
  pages, and test whether the out-of-range `0e00` operands cluster in a fixed
  range that could be the overlay window.

### Overlay-window test for out-of-range `0e0x` operands (2026-12-08, negative)

Test: in the `0x29000` segment of eight decoders, list the operands before
`0e00`/`0e01`/`0e02` that lie outside the segment's own unit-address range
(`0x4800` to the segment end), and check whether they gather in a window that
could belong to the overlay pages.

* **VERIFIED (measurement):** The out-of-range operands do not form a window.
  Their values are spread over `0000..0fff` (about 40 percent, small values such
  as `0182`, `01ca`, `07c8`) and `f000..ffff` (about 35 percent, values such as
  `fb7f`, `fc38`, `ff80` that are common code halfwords), with isolated values
  elsewhere. `aemp3` and `jpeg`, which have no overlay pages, show the same
  share (5 and 16 outside values, against 34 and 64 inside). So the outside
  cases are better explained by `0e00` appearing in another role (the halfword
  before it being an opcode or an immediate, not an address) than by calls into
  overlay pages. The overlay-pointer hypothesis stated above is **not
  supported**.
* **VERIFIED (measurement):** The code-like overlay pages (`4003`, `400b`) contain
  no `0e00` at all (0 occurrences per thousand halfwords in `adwma`, `admp3`,
  `adogg`, `adaax`, `adwmal`), while the main code segments contain about 5.5 per
  thousand. Their most common halfwords are the same idioms as in the main
  segments (`fcb0`, `fe19`, `fc18`). So these pages are straight-line kernels
  that do not call through the `0e00` form, or they use a different call form;
  this was not resolved.
* **UNKNOWN:** How control reaches an overlay page and what the tags mean.

### A PC-relative form: `[rel16] dffb` in the `400b` overlay pages (2026-12-08)

Source: periodicity scan of the code-like overlay pages (autocorrelation of equal
non-trivial halfwords up to lag 200) and a block comparison in `admp3.dsp` page
`400b`.

* **VERIFIED (measurement):** `admp3` page `400b` contains an unrolled run with
  period 164 halfwords (starting at page halfword 1110; three full blocks and a
  fourth that diverges). Across the three blocks only six halfwords change: four
  fall by exactly `0xa4` (164) per block (`f2df`, `f23b`, `f197`; `f554`,
  `f4b0`, `f40c`; `f296`, `f1f2`, `f14e`; `f509`, `f465`, `f3c1`) and two rise
  by `0x40` per block (`037e`, `03be`, `03fe`; `02fe`, `033e`). A value that
  falls by exactly the block length while the block moves forward by that length
  is a PC-relative displacement to a fixed target; a value that rises by `0x40`
  is a stride into a table.
* **VERIFIED (measurement):** Each of the four falling values is followed by the
  halfword `dffb` (`5941 f2df dffb`, `ff88 f554 dffb`, `5941 f296 dffb`,
  `ff88 f509 dffb`). Computing `target = index_of_operand + signed(operand)` for
  all `dffb` sites in the `400b` pages gives targets that repeat far more than
  chance: adogg 56 of 97 sites share a target (random positions with the same
  operands: mean 1.0, max 4), adwma 33 of 67 (null 0.2), adwmal 73 of 121 (null
  1.0), adaax 24 of 42 (null 0.3), admp3 15 of 22 (null 0.2). Almost all targets
  fall before the page (negative page coordinate); adwmal's most used targets are
  `-7277` (14 sites), `-7275` (10), `-1511` (6). Targets two apart (for example
  `-2219`/`-2221`) differ because the operand sits at different offsets inside
  the instruction in different contexts, so the exact base (operand position or
  instruction end) is not fixed by this test.
* **VERIFIED (measurement):** `dffb` does not occur in any main `0x29000` segment
  and not in the `4003` pages; the main segments use the absolute `[addr] 0e00`
  form for the same kind of transfer. The `400b` pages hold `dffb` at 349 sites
  in five members.
* **INFERENCE:** `[rel16] dffb` is a relative call or jump (operand first, opcode
  halfword second, as for the absolute `0e0x` family), used by the overlay pages
  to reach routines located before them, most likely in the `4003` page loaded
  ahead of the `400b` page or in the main segment. Which of call or jump is not
  shown. No mnemonic assigned.
* **INFERENCE:** The `+0x40` stride operand and the `fc5b`/`f718`/`10d2` idioms in
  the same block are table or coefficient accesses of the unrolled kernel; not
  decoded.
* **UNKNOWN:** The load addresses of the pages (so which routines the targets
  are), the exact displacement base, and why the divergence after three blocks
  occurs.

### Periodic-run scan for more relative forms (2026-12-08, small)

A scan for unrolled runs (lag 12-259 halfwords, at least 75 percent equal
non-trivial halfwords over two block lengths) in all code segments and code
overlay pages found 356 runs but only 7 halfwords that change by exactly minus
the block length between three consecutive blocks; 3 of those 7 are followed by
`dffb` (the rest by `dd9b`-type values). This agrees with the `dffb` reading but
is too small a sample to add a second relative form. The method is exhausted for
this corpus; further relative forms need a different handle (for example the
targets of the `dffb` sites once the load addresses of the pages are known).

### Runtime data addresses and the `coeffi.bin` window (2026-12-08, negative)

Question: do the DSP images address the RAM window that `mengine.ap` fills from
`coeffi.bin` (MIPS `0xbfc0e000` and `0xbfc0f000`)? Test: operands before the
data-address halfwords (`0003`, `ff48`, `03c5`, `6186`, `5d00`) that lie in
`0x4000..0xffff` but outside every listed segment of the same image.

* **VERIFIED (measurement):** Few such operands exist (about 190 over all
  images) and they do not cluster at unit addresses `0x7000`/`0x7800` (the
  offsets `0xe000` and `0xf000` from `0xbfc00000` read as 2-byte units). The one
  clear cluster is `0x4fxx` in `aewav.dsp` (22 operands), just after its code
  segment (`0x29d88`) and before its data segment (`0x2a000`): runtime variables
  placed in the unlisted gap of the same address window. The other values are
  spread over `0xf8xx..0xffxx` and look like opcode halfwords, not addresses.
* **INFERENCE:** The DSP images keep code, constants and variables in one unit
  address space starting at `0x20000`; no DSP image in the community firmware
  addresses the `coeffi.bin` destination in a way this test can see. A linear
  map `MIPS 0xbfc00000 + x = DSP 0x20000 + x` would put `0xbfc0e000` at DSP
  `0x2e000`, inside the code segments of the large decoders (`0x29000..0x2f878`
  for `admp3`), so that map is not consistent with the loader and the window
  is a different bank or the map has another base. The load addresses of the
  overlay pages and the MIPS-to-DSP address map remain UNKNOWN.

### Layout search for the `dffb` targets (2026-12-08, negative)

Test: assume the `400b` page calls routines in code that precedes it (the main
segment, the `4003` page, or both in either order), shift the unknown gap by
every value from -3000 to +3000 halfwords, and score each shift by how routine-
start-like the halfwords at the `dffb` targets are. The routine-start model is
the log-lift of first halfwords at the targets of main-segment `0e00` pairs
(see above). Only layouts that cover at least 60 percent of the targets were
scored.

* **VERIFIED (measurement):** No shift stands out. The best z-score of any
  layout is 3.3-4.3 over about 6000 shifts, which is what the maximum of 6000
  null values gives, so no gap or order was identified. `adogg` has no layout
  that covers its targets (they lie 11000 to 12500 halfwords before its `400b`
  page, farther than the main segment plus the `4003` page, which is
  `0x1a28/2 + 0x25f0/2` halfwords). That points to a page order or
  a load layout that this file does not show.
* **UNKNOWN:** The overlay load addresses and order. The relative-call reading
  of `dffb` stays supported by the target repetition, but the targets cannot be
  placed in any known image region.


## The `[addr][0003]` cells are the shared parameter block (2026-12-08)

Hypothesis from the MIPS side (see [module selection](findings-mmm-module-selection.md)): the 64-byte block `0x9fc09f80..0x9fc09fc0` that every `mmm_*` module clears before the DSP start, and that `adhifi.al` fills with ring-buffer data, is addressed by the DSP in halved units: `(0x9f80 .. 0x9fc0) / 2 = 0x4fc0 .. 0x4fe0`.

Test (all DSP code segments at unit `0x4800` / `0x34200`):

- Halfwords in `0x4fc0..0x4fdf` occur 5-97 times per value, in 12-15 of the 16 decoder images; the median count over the surrounding range `0x4f00..0x4fff` is 0. The unhalved range `0x9f80..0x9fbf` has 1-4 hits per value (background level).
- Of 877 `[addr][0003]` pairs in all images, 566 (65%) have an address inside `0x4fc0..0x4fdf` (per image: adaac 40/63, adaax 44/56, addsd 52/63, admp3 52/85, adwavh 39/92, jpeg 27/48). The post-processing images `adppdrc` / `audiopp` have two `0003` pairs and none in the block; `adppext` none.
- The address distribution is peaked: `4fd8` 77, `4fd0` 59, `4fdf` 55, `4fd4` 49, `4fd6` 48, `4fc6` 30, `4fda` 30, `4fcf` 29, `4fca` 24, `4fc0` 23.
- Common left neighbours of the block addresses are `fc50`, `fc38`, `fe10`, `fc00`; the common right neighbour is `0003` (566 of about 700 occurrences). This fits the earlier idiom `fc50 [addr] 0003 058c`.

VERIFIED (counts): the DSP images reference `0x4fc0..0x4fdf` far above background and mostly as `[addr][0003]` pairs. INFERENCE: this is the MIPS-to-DSP shared block seen through the halved address map (`unit = (cpu_address & 0xfffff) / 2` for this region); `0003` is then the access form for an operand in the shared block (read or write not distinguished). It also explains why the `0003` pairs use only a few addresses per image and why their addresses are disjoint from the `0e0x` control-flow targets.

Cross-check with the buffer descriptor: `adhifi.al` stores the ring-buffer base at `0x9fc09f88` (unit `0x4fc4`), index `0x9fc09f90` (`0x4fc8`), count `0x9fc09f8c` (`0x4fc6`), and the converted base at `0x9fc09fa8` (`0x4fd4`). Units `0x4fc6`, `0x4fd4` are among the most used; `0x4fc4` has 1 hit, `0x4fc8` 1 hit, so the DSP does not read every field the MIPS side writes (or reads them through another form). UNKNOWN: which field is the DSP's read pointer, which are status/handshake cells.

### Access word after `[addr][0003]` per shared-block cell (2026-12-08)

The halfword that follows a `[addr][0003]` pair (`01xx` or `05xx`; only block cells followed by one of these two families are counted here) depends strongly on the cell. Counts over the 0x29000 code segments of all decoder images:

| cell (unit) | MIPS address | following word |
|---|---|---|
| `4fc0 4fc1 4fc2 4fcf 4fd1 4fd2 4fd3 4fdc 4fdd 4fde` | `0x9fc09f80/82/84/9e/a2/a4/a6/b8/ba/bc` | almost always `058c` (or `059c`, `05xx` with low byte `8c`/`9c`); never `01xx` |
| `4fc6 4fd4 4fd6 4fd8 4fda` | `0x9fc09f8c/a8/ac/b0/b4` | `01c0`, `01c8`, `01c1`, `05c0`, `05c8`: low byte `c0`..`c8` |
| `4fdf` | `0x9fc09fbe` | `0180` (28), `018c` (10); never `05xx` |
| `4fd0` | `0x9fc09fa0` | mixed: `01c0` 15, `058c` 13, `0180` 12 |

VERIFIED counts: the low byte of the following word separates two groups of cells (`8c`/`9c`/`80` versus `c0`..`c8`), and the high byte (`01` versus `05`, bit 10) separates cells that are always `05` (the first group) from cells that are `01` (`4fc6`, `4fdf`). Cells with odd unit addresses (`4fc1`, `4fcd`, `4fcf`, `4fd1`, `4fd3`, `4fdd`) are only ever followed by `058c`.

INFERENCE (not verified, no mnemonics claimed): the low byte may encode the operand width or access mode of the cell, and the high-byte bit 10 may encode direction (read versus write) or a per-cell variant; the first group matches the small flag/status fields in the MIPS block, the second group matches the 32-bit counters that `adhifi.al` and the mmm modules write (`0x9fc09f8c` count, `0x9fc09fa8` converted base). UNKNOWN: the exact meaning of each bit.

### Ring-buffer cells: MIPS usage versus DSP usage (2026-12-08)

`adhifi.al` `FUN_bfc27008` / `FUN_bfc27428` (decompile) use these block fields for the file ring buffer; the right column is the number of `[addr][0003]` pairs plus other halfword hits for the halved unit address in all decoder images (hits from the cell table above):

| MIPS field | role in `adhifi.al` (VERIFIED decompile) | DSP unit | DSP hits |
|---|---|---|---|
| `0x9fc09f88` | CPU pointer to the ring buffer (`base | 0x9fc00000`) | `4fc4` | 1 |
| `0x9fc09f90` | CPU-side write index (in sectors) | `4fc8` | 1 |
| `0x9fc09f8c` | sectors written so far (advances on each read) | `4fc6` | 30 |
| `0x9fc09fa8` | buffer base converted to DSP units | `4fd4` | 49 |
| `0x9fc09fac` | sectors consumed (compared with `9f8c`; MIPS never advances it in this module) | `4fd6` | 48 |
| `0x9fc09fb0` | cleared to 0 at start | `4fd8` | 77 |

VERIFIED: the available data is computed on the MIPS side as `9f8c - 9fac` against the buffer size, and `9fac` is only initialised (not advanced) by `adhifi.al`, so another writer must advance it. INFERENCE: that writer is the DSP; the DSP therefore uses `9fa8` (its own base), advances `9fac` and reads `9f8c`, and never uses the CPU pointer or CPU index (1 hit each, background level). This fits the two hottest second-group cells (`4fd4`, `4fd6`) and `4fc6`. It does not prove direction for individual bits. `4fd8` (`0x9fc09fb0`), the most used cell, is only cleared by MIPS here; its role (a DSP-owned counter or status) is UNKNOWN.

### Handshake constant `0x55aa` on both sides (2026-12-08)

MIPS side (VERIFIED decompile of banked `mmm_mp.al` code): `FUN_68112ddc` writes the 32-bit value `0x55aa` to `0x9fc09f80` (pool word at file `0x18f0` is `0x9fc09f80`; the cell is DSP unit `0x4fc0`). `FUN_68112dc4` returns the signed halfword at `0x9fc09fa0 + 4` (`0x9fc09fa4`, unit `0x4fd2`). `FUN_68112e00` calls `FUN_68112ddc`, then `FUN_68112db4(0xffffeeee)` and `FUN_68112df4`, then a service call with selector `0x3b`. In this build `FUN_68112db4`, `FUN_68112da8` and `FUN_68112df4` are empty (`return`), so the argument `0xffffeeee` is passed to a stub.

DSP side (VERIFIED counts): the halfword `55aa` occurs in all 14 decoder images and in `jpeg.dsp` (not in `adppdrc`, `adppext`, `audiopp`), 2-5 times each, and the occurrences have identical neighbours across images:

- `fc00 4fd4 fc50 55aa 5e0c ... 2101 4fd0 0003` (or `fc00 058c fc50 55aa 5e0c fc50 2101 4fd0 0003`), once near the start of the code;
- `dd80 fb7f 23ff fc50 55aa 5e0c ... 2102 4fd0 0003`;
- `fc38 4fd0 0003 0180 fc50 b0a0 55aa 0000 ... 4fdf 0003 0180` (the pair that uses cells `4fd0` and `4fdf`);
- a data run `0000 ffff 0000 0000 0000 55aa` in every decoder image.

The idiom `fc50 55aa` is the same `fc50 <value>` prefix form that precedes block addresses in the cell table (`fc50 [addr] 0003 058c`), so `fc50` followed by a 16-bit word looks like a "load a 16-bit constant or address" form (INFERENCE, no mnemonic claimed). Almost every `55aa` use sits within 6 halfwords of `4fd0` (`0x9fc09fa0`) or `4fdf` (`0x9fc09fbe`); exceptions are one use each in `addsd`, `adwavh` and `jpeg`.

INFERENCE: `0x55aa` is a mailbox magic. MIPS stores it into the first cell of the block before a DSP request; the DSP code compares or stores the same constant on cells `4fd0` and `4fdf`. The empty stubs with `0xffffeeee` (compare the `eeff` and `ff40 b7f3 4fcf` neighbours of cell `4fcf`) are probably debug hooks or removed commands. Which side writes which magic, and the request/acknowledge order, are UNKNOWN.

Correction to the interpretation above (2026-12-08): `0x55aa` is a general "initialised" marker in this firmware. `config.ap`, `mainmenu.ap`, `browser.ap`, `setting.ap` and `music.ap` each test `value != 0x55aa` on a settings cell and write `0x55aa` after resetting it to defaults (VERIFIED decompile). The MIPS write of `0x55aa` into `0x9fc09f80` therefore most likely marks the shared block as initialised or valid (INFERENCE), not a request code, and the DSP code that compares the same constant would be validating the block. "Mailbox magic" is withdrawn as a specific claim; the request/acknowledge protocol is UNKNOWN.

Reproduce the shared-block counts with `python3 -I tools/dsp_format_probe.py` (section "Shared-block cells"). The probe counts only the `0x29000` code segments: 873 `[addr][0003]` pairs, 566 of them in the block; the 877 quoted above also include 4 pairs from the post-processing images' `0x34200` segments. The 566 block hits and the top cells are identical.

### Test: the low byte of the access word encodes operand width (2026-12-09)

Hypothesis: the low byte of the word after `[addr][0003]` (`c0..c8` versus `80..9c`) encodes the width of the cell. Prediction from the MIPS decompile (field types in `adhifi.al` and the event handler): 32-bit fields (`0x9fc09f8c`, `0x9fc09fa8`, `0x9fc09fac`, `0x9fc09fb0`, `0x9fc09fb4`, `0x9fc09f94`; units `4fc6 4fd4 4fd6 4fd8 4fda 4fca`) take the `c0` family; 16-bit fields (`0x9fc09f98/9a/9c`, `0x9fc09fa4`, `0x9fc09fb8`, `0x9fc09fbc`; units `4fcc 4fcd 4fce 4fd2 4fdc 4fde`) take the `80` family.

Result (VERIFIED counts, all `0x29000` segments): 32-bit fields: 170 of 184 words in the `c0` family; 16-bit fields: 59 of 61 in the `80` family. Odd unit addresses (only possible for 16-bit cells) are only ever followed by `058c`, consistent with this. The hypothesis is supported; it is a correlation with MIPS field types, not a decode.

Consequence: the earlier reading "high byte `05` = DSP write, `01` = read" is NOT supported. The MIPS-written 16-bit cells `4fdc` and `4fde` (format code and DSD flag, written by the event handler) are `05` in 16 of 16 and 12 of 15 uses, so `05` cannot mean "written by the DSP". The `01`/`05` byte is some other per-access property (UNKNOWN). The statement about `4fd2` in the event-handler section stands only as "13 of 13 uses are `05`", not as a direction rule.

### Test: `fc50 <value>` as a 16-bit constant form (2026-12-09)

Counts over the `0x29000` code segments of all images except `jpeg.dsp` (halfword following each prefix halfword; base rates per 10,000 halfwords from the whole code):

| prefix | followed (n) | share that is a block cell `4fc0..4fdf` | constants seen after it |
|---|---|---|---|
| `fc50` | 876 | 11% | `55aa` 24, `0003` 12, `0001` 1, `0008` 1, `0200` 1 |
| `fc38` | 435 | 12% | `0003` 6, `0008` 4, `0001` 1 |
| `fe10` | 1721 | 2% | `0200` 8, `0003` 6, `0001` 2 |
| `fc00` | 220 | 14% | `55aa` 2 |
| `ff40` | 368 | 7% | none of the candidates |

Base rate of `55aa` is 4.1 per 10,000 halfwords; after `fc50` it is 24 of 876 (270 per 10,000), about 65 times higher. So `fc50 55aa` is a real pairing (VERIFIED count), which supports "`fc50` is followed by a 16-bit operand, and that operand can be a constant". The other MIPS-side constants tested (`0020`, `0013`, `0070`, `0583`, and the event codes `0010`, `0011`, `001f`) never follow `fc50`, `fc38`, `fe10`, `fc00` or `ff40`. The prediction that the DSP loads these constants with the same form is therefore NOT supported (the constants may be produced differently, or the DSP may not use them). The event codes written to `4fd2` cannot be recovered this way. UNKNOWN.

### Test: what determines the `01`/`05` high byte (2026-12-09)

406 block-cell `[addr][0003][01xx|05xx]` windows (all `0x29000` segments). Conditional entropy of "high byte is `05`" given a context, compared with a label-shuffle null (200 shuffles, same grouping):

| context | observed H (bits) | null mean | null 5th percentile |
|---|---|---|---|
| cell | 0.498 | 0.958 | 0.937 |
| left neighbour (word before `addr`) | 0.375 | 0.703 | 0.672 |
| word after the access word | 0.628 | 0.837 | 0.812 |
| cell + left | 0.099 | 0.568 | 0.527 |
| left + right | 0.213 | 0.565 | 0.530 |

All are below the null 5th percentile (VERIFIED), so the byte depends on both the cell and the word before the address. The left word is nearly deterministic for the common cases: `fc38` is followed by `01` in 16 of 16, `5e67` 13 of 13, `5900` 12 of 12; `ff40` by `05` 13 of 13, `b7f3` 9 of 9, `058c` 13 of 14, `eeff` 7 of 7; `fc50` is mixed (30 `01`, 39 `05`), `fe10` mixed (8/6).

INFERENCE: the access word is selected by the preceding opcode-like halfword, so `01`/`05` is part of that operation's encoding, not a property of the cell alone. If the left halfword families are a load family (`fc38`, `5e67`, `5900`) and a store family (`ff40`, `b7f3`, `eeff`, `058c`), the direction reading would hold at the instruction level, but this is not shown: `fc50` and `fe10` appear with both, and no mnemonic can be assigned. UNKNOWN: what distinguishes the two families.

### The `01`/`05` byte is partly sticky between nearby accesses (2026-12-09)

Splitting the mixed `fc50` windows by the halfword two places left of the address (the access word of the previous access when accesses follow each other) gives: previous `058c` then `05` in 13 of 14; previous `01c1` or `01c2` then `01` in 12 of 12; previous `05c8` then `01` in 6 of 7; previous `05c0` mixed (6 `01`, 3 `05`). For `fe10` the sample is 10 windows and shows no pattern.

Direct test: for consecutive `[addr][0003][01xx|05xx]` accesses at most 8 halfwords apart (183 pairs), the high byte is the same in 129 (70.5%); the independence expectation from the overall `05` share is 50.1% (VERIFIED counts; the difference is about 5 standard deviations). So the byte tends to keep its value along a short run of accesses.

INFERENCE: the byte is not only part of a single opcode but behaves like a mode that stays set across consecutive accesses and changes at certain boundaries (the left halfwords `fc38`, `5e67`, `5900` versus `ff40`, `b7f3`, `eeff` described above). No mnemonic or bit meaning is claimed. UNKNOWN: what the mode is.

## Cross-image alignment of shared code (2026-12-09)

Method: align the `0x29000` code segments of related decoder images as halfword sequences (`difflib.SequenceMatcher`, no junk heuristic) and study the places where aligned code differs. The DSP images are byte-identical in all twelve releases (hashes compared), so this is the only differencing source available. The script is not kept in the repo (scratch only); the counts below are reproducible with `difflib` on the segments returned by `tools/dsp_format_probe.py`'s `read_segments`.

| pair | halfwords | matched in blocks of 8 or more | blocks | equal-length gaps of 1 / 2 halfwords |
|---|---|---|---|---|
| `adaac` / `adaax` | 13612 / 12368 | 2634 | 88 | 757 / 202 |
| `adwmal` / `adwma` | 14204 / 9600 | 340 | 14 | 61 / 29 |
| `admp3` / `adtta` | 13372 / 4052 | 899 | 13 | 35 / 2 |
| `adalac` / `adflac` | 8020 / 9936 | 1220 | 13 | 40 / 53 |
| `adape` / `adogg` | 9832 / 3348 | 947 | 19 | 57 / 21 |

VERIFIED: related decoders share long identical code blocks, interrupted mostly by single-halfword differences (591 isolated one-halfword gaps with at least three matching halfwords on both sides, over the five pairs). Only 51 of these 591 changed values have both old and new value in the unit range `0x4800..0x7fff`, so most differences are not code-to-code addresses; they look like data addresses, immediates or table offsets.

The word right after a differing halfword is concentrated: the twelve most common right neighbours cover 26% of the 591 gaps (`0000` 41, `de9b` 20, `0003` 13, `fcb0` 13, `0e00` 10, `da9b` 10, `5e00` 8, `fe19` 8, `4580` 8, `5e08` 8, `d29b` 6, `fe10` 6), while the twelve most common left neighbours cover only 15% (`0000` 17, `fc50` 10, `fc18` 9, `fb7f` 7, ...).

INFERENCE: the changing halfword is an operand that comes before the opcode-like word that uses it, the same "address first" structure found earlier with a different method (target-position statistics). The right neighbours `de9b`, `da9b`, `d29b` (a common `xx9b` family) and `fcb0`, `5e00`, `5e08`, `fe19` are candidates for opcode-like words that take one preceding operand. No instruction length or mnemonic is established.

Gap size: isolated gaps with at least three matching halfwords on both sides number 591 (1 halfword), 13 (2 halfwords), 4 (3 halfwords) and 0 (4 halfwords). VERIFIED: relocation-like differences between related images are almost always a single halfword, so address or immediate operands are one 16-bit word wide in the shared code. (The larger equal-length gaps seen in the table are mostly adjacent differing words, not isolated wider operands.)

### Spacing between changed operands in aligned code (2026-12-09)

For consecutive isolated one-halfword differences in the same aligned code run (five image pairs, 709 consecutive pairs), the distance between them is: 2 halfwords 101, 3: 21, **4: 449 (63%)**, 5: 15, 6: 14, 8: 19, others at most 8 each. VERIFIED counts. So in shared code the changing operand repeats most often every four halfwords, less often every two. The three halfwords between two such operands are varied (444 distinct sequences in 459 cases); about a third contain a word of the `fc??` family (`5e00 fc5a 5aa0`, `1189 fcb0 58c0`, `19aa fcc0 5808`, `6fe0 09a2 fce0`, `0000 0198 fc18`).

INFERENCE: instruction-like units of four halfwords with one 16-bit operand are the dominant shape in the shared code, with a two-halfword shape as the next most common. This matches the block-cell access `fc50 [addr] 0003 058c` (four halfwords, one operand). Not established: where each unit starts, whether the `fc??` words are prefixes of the unit, and the content of the fixed words. UNKNOWN.

### Test: fixed four-halfword grid (2026-12-09, negative)

Prediction if the code were a fixed grid of four-halfword units starting at multiples of 4 from the segment start: `fc??` words, `fc50`, `0003`, `0e00`, `058c` and `4fd0` would cluster at one position modulo 4. Observed shares for positions mod 4 (all `0x29000` segments): `fc??` 24.5/24.6/25.4/25.5%, `0003` 26.1/26.6/25.7/21.6%, `0e00` 26.3/20.6/25.1/28.1%, `058c` 20.0/26.3/26.6/27.1%, `4fd0` 21.0/29.6/22.2/27.2% (n=81). No fixed phase (VERIFIED).

Local spacing: distances between consecutive block-cell `[addr][0003]` pairs (n=414, within 40 halfwords) are 2: 16, 3: 29, 4: 70, 6: 9, 7: 43, 8: 14, and never 1 or 5; modulo 4 the share of distance 0 is 35.5% (null 25%). For consecutive `0e0x` pairs (n=232) the 0-modulo-4 share is 34.9%. So distance 4 (and multiples of 4) is favoured, but distances 3 and 7 are common too.

Result: the four-halfword unit is the most common local shape but the code is not a fixed four-halfword grid; units of other lengths (3 halfwords and probably 2) alternate with it. The instruction stream is variable-length with no global alignment, consistent with the earlier result that call targets are uniform modulo 2 and 4. UNKNOWN: the rule that determines each unit's length.

### Test: insertion and deletion sizes in aligned code (2026-12-09, inconclusive)

If instructions have a few fixed lengths, whole-instruction insertions or deletions between related images should have sizes made of those lengths. Only 44 pure insertions or deletions with at least three matching halfwords on both sides exist over the five image pairs: sizes 1 (4 cases), 2 (4), 4 (3), 5 (2), 6 (5), 8 (2), 9 (1), 13, 16 (2), 18, 29 (2), 30 (2) and larger. Sizes 1, 5 and 9 occur, so either one-halfword instructions exist or the aligner placed boundaries inside instructions. The sample is too small to separate these (INFERENCE only); no length rule follows. UNKNOWN.

### First words at `0e0x` targets (2026-12-09)

Treat each target of an address-first `[addr][0e00..0e05]` pair (address inside the same segment, 475 distinct targets over all images, `0x29000` segments) as a probable instruction start and compare the top byte of the word there with the overall share of that top byte.

VERIFIED counts, observed at targets versus expected from the overall share of that top byte (ratio in brackets). Enriched: `5f` 21 vs 2.3 (9.1x), `b0` 25 vs 5.5 (4.5x), `19` 15 vs 6.1 (2.4x), `d4` 9 vs 5.3 (1.7x), `1d` 8 vs 5.0 (1.6x), `5e` 24 vs 16.5 (1.5x), `59` 12 vs 10.7 (1.1x). Depleted: `fc` 10 vs 25.9 (0.4x), `01` 14 vs 28.3 (0.5x), `f9` 14 vs 25.7 (0.5x), `ff` 19 vs 28.3 (0.7x), `58` 10 vs 14.5 (0.7x), `fb` 15 vs 21.0 (0.7x). The most enriched whole words are `5f74` (10 hits, 48 times its overall rate), `b013` (25 times), `5e63` (12 times), `c001` (11 times) and `5e73` (7.6 times).

INFERENCE: the words at probable instruction starts come from a different set than the words that follow operands or serve as `fc??` prefixes, so instruction starts are statistically distinguishable. This supports a variable-length model where an initial word of class `5e`/`59`/`b0`/`19`/`d4`/`1d` tends to begin an instruction, but the effect is moderate (the words at targets still have 7.98 bits of entropy). No length rule or mnemonic follows. UNKNOWN.

### Distance from start-class words to operands (2026-12-09, weak)

For 448 isolated operand positions in aligned shared code, the distance back to the nearest word with a start-class top byte (`5e 5f 59 b0 19 d4 1d`, within 6 halfwords) is 1: 131, 2: 87, 3: 66, 4: 62, 5: 54, 6: 48, a smoothly decaying distribution, as expected when start-class words are common. Per top byte, distance 1 is clearly preferred only for `d4` (16 of 29) and `5e` (42 of 111); `b0`, `59`, `19`, `1d` have no fixed offset. VERIFIED counts. Result: no fixed operand offset per start word, so the "start word determines operand position" rule is not supported by this data; the `d4` and `5e` cases only match the known idiom `d4b6 [addr] 0e00`. UNKNOWN: the length rule.

### IMA ADPCM anchor in `adwavh.dsp` (2026-12-09, blocked)

VERIFIED bytes: `adwavh.dsp` has one data page (second header table, file `0x6c00`, size `0x1080`, tag `0x40630000`). The IMA index-adjust table (`-1 -1 -1 -1 2 4 6 8`) is at file `0x6dc8` (page offset `0x1c8`) and the 16 first entries of the IMA step table (`7 8 9 10 11 12 13 14 16 17 19 21 23 25 28 31`) at file `0x6e04` (page offset `0x204`), 16-bit values. The step table starts 0x3c bytes (0x1e units) after the index table.

Attempt: find halfword pairs in the `0x29000` code that differ by `0x1e` and sit close together (the two table base addresses). The best pair candidates (`0x5905`, `0x1a2`/`0x1c0`, `0x182`) are ordinary words: `01c0` and `01a2`..`01b9` are members of the broad `01xx` word family that occurs everywhere in the code (for example `fc50 01c0`, `0000 01c0`), not only after `[addr][0003]`. No candidate stands out from the noise, so the table references could not be located.

Blocker: the load address of the data page in DSP data space is UNKNOWN (the tag `0x4063` is not shown to be an address; the copy code is in the ROM service, selector 3). Without it the absolute addresses of the two tables are unknown and the IMA loop cannot be anchored. Correction to the earlier wording: the `01xx` word after `[addr][0003]` is not a cell-specific access word only; the same word values occur as common code words elsewhere.

## The `0x20000` segment is a vector table of `[target][0e00]` entries (2026-12-09)

The 0x120-byte segment at address `0x20000` (header first table, file `0x400`) was not decoded before. VERIFIED bytes: in all 15 images that have it (every decoder image and `jpeg.dsp`; `adppdrc`, `adppext`, `audiopp` have no such segment), exactly twelve `[unit address][0e00]` pairs sit at the same halfword indices `0x0, 0x2, 0x4, 0x6, 0xc, 0x14, 0x22, 0x42, 0x52, 0x62, 0x72, 0x82`; all other halfwords of the segment are zero. The pairs are the address-first form already seen in code (`[addr][0e00]`), so the table is a list of jump-style entries, probably the DSP's reset and interrupt vectors (INFERENCE: the layout is identical in all images and the spacing is irregular, which fits fixed hardware vector slots).

Targets (example `adwavh.dsp`; the same shape in `admp3.dsp`, offsets differ by relocation): index `0x0` → unit `0x4f0c`, `0x2` → `0x008a` (outside the code segment; the same value in every image), `0x4` → `0x4f10`, `0x6` → `0x4f08`, `0xc` → `0x4fe6`, `0x14` → `0x4fea`, `0x22` → `0x4fee`, `0x42` → `0x504d`, `0x52` → `0x50e5`, `0x62` → `0x5166`, `0x72` → `0x516a`, `0x82` → `0x516e`. The last three are four units apart (`516a`, `516e`), as are `4f08/4f0c/4f10` and `4fe6/4fea/4fee`.

The code at most targets is made of repeated two-halfword units: `58f5 5e47`, `4580 5e67`, `ff48 0000` (for example target `0x4f0c`: `58f5 5e47 4580 5e67 58f5 5e47 ff48 0000 ff48 0000`; targets `0x516a` and `0x516e`: `58f5 5e47 4580 5e67` repeated). The same sequences occur at the vector targets of `admp3.dsp`. INFERENCE: these are default or placeholder handlers (for example filler or no-operation sequences) made of two-halfword instructions, so two-halfword instructions exist and are the unit at these targets; the targets `0x4f08/0x4f0c/0x4f10` and `0x4fe6/0x4fea/0x4fee` being four units apart suggests an instruction slot of four halfwords there. No mnemonic or function of the handlers is established. The target `0x008a` of vector 1 lies below the code base and is UNKNOWN (possibly ROM or internal memory).

### The vector target area is an initialisation sequence of one-halfword words (2026-12-09)

Dump of `adwavh.dsp` units `0x4f00..0x5000` (the area that the vector table points into; same structure in the other images). VERIFIED bytes: after the repeated filler units (`4580 5e67`, `58f5 5e47`, `ff48 0000` at `0x4f08..0x4f17`) the code is a long run in which one fixed word, `f9c8`, alternates with words that step through consecutive values:

- `5e40 5e41 5e42 5e46 5e54 5e56 5e57 5e58 5e59 5e5a 5e60 5e61 5e62 5e66 5e67 5e74 5e76 5e77 5e78 5e79 5e7a`: a fixed high byte with an ascending low byte;
- `37c8 37c9 37ca 37cb 37d0 37d1`, `07e3 07e5 07e6 07e7 07e8 07e9 07ea 07ed 07ee`, `01e3 01e5 01e7 01e8 01e9 01ea 01ed 01ee`, and `3188 3189 318a 318b 3190 3191`: four parallel ascending families that use the same low-byte indices `e3..ee` / `88..91` (shifted), each paired with `f9c8` (for example `f9c8 37c9 f9c8 37c8 5e54 37cb f9c8 37ca 37d1 f9c8 37d0 f9c8`).

INFERENCE: the area is a setup sequence that touches about a dozen numbered items (registers or table slots) four times, once per family, and the words are one-halfword items whose low byte is an index; `f9c8` is a frequent separator or companion word (pairs `f9c8 xxxx` and `xxxx f9c8` both occur). This shows that one-halfword words appear next to the two-halfword units, so the code mixes at least one-halfword and two-halfword forms, in line with the variable-length result. Not established: whether `f9c8` is an instruction of its own or a modifier of the adjacent word; the meaning of the index; any mnemonic. UNKNOWN.

Counts for the `f9c8` word over all `0x29000` code segments (VERIFIED): 970 occurrences (67 per 10,000 halfwords). The top byte of the word before it is `07` (371), `01` (307), `5e` (69), `37` (62), `f9` (50), `31` (36); the top byte of the word after it is `07` (238), `5e` (186), `01` (182), `f9` (54), `37` (47), `5f` (44), `31` (30). So `f9c8` is a frequent companion of the `07xx`, `01xx`, `37xx`, `31xx` and `5exx` word families seen in the setup sequence, not only a local pattern there. Of 5,002 `5e??` words, 210 have a neighbour with the consecutive low byte (ascending runs are a minority outside the setup area).

### Which side of a word varies between related images (2026-12-09)

In the five aligned image pairs, isolated one-halfword differences (at least three matching halfwords on both sides) were counted by whether the varying halfword stands directly after or directly before a given fixed word (VERIFIED counts, small samples):

| fixed word | varying word right after it | varying word right before it |
|---|---|---|
| `fc50` | 13 | 3 |
| `0e00` | 8 | 24 |
| `0003` | 4 | 15 |
| `5e47` | 5 | 1 |
| `f9c8` | 11 | 9 |

`0e00` and `0003` take their operand before them (matches the address-first pairs); `fc50` and `5e47` take it after them (prefix-like, so `fc50 [addr] 0003 058c` is a prefix, operand, operand-taking word, variant sequence). `f9c8` shows no side preference (11 versus 9), so the data does not make it a prefix or a suffix of a neighbouring operand: it behaves as an independent word (INFERENCE; the sample is small). UNKNOWN: its meaning.
