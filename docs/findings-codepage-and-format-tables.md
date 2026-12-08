# Code-page tables and the exFAT format template (static, 2026-12-08)

Inputs: the hash-pinned members in `analysis/community/fw`. Labels: VERIFIED =
read from file bytes, INFERENCE = deduced, UNKNOWN = not established. No
firmware or analysis file was modified. Firmware use of these tables (which
function reads which table) was not traced here.

## Single-byte code pages

* **VERIFIED (bytes):** `v1250.tbl`, `v1251.tbl`, `v1252.tbl`, `v1253.tbl`,
  `v1254.tbl`, `v1255.tbl`, `v1256.tbl`, `v1257.tbl` and `v874.tbl`-class
  single-byte members are 512 bytes: 256 little-endian 16-bit UTF-16 values
  indexed by the byte value (code page to Unicode). For `v1254.tbl` bytes
  `0x00..0x7f` map to themselves and `0x80..0xff` equal Python's `cp1254`
  decoding except seven undefined positions (`0x81, 0x8d, 0x8e, 0x8f, 0x90,
  0x9d, 0x9e`) that map to themselves. The Turkish letters are present:
  `0xd0 -> U+011E`, `0xdd -> U+0130`, `0xde -> U+015E`, `0xf0 -> U+011F`,
  `0xfd -> U+0131`, `0xfe -> U+015F`.
* **VERIFIED (bytes):** `1250l.tbl` .. `1257l.tbl` and `874l.tbl` are 8,704 bytes =
  4,352 16-bit words (U+0000 to U+10FF) in the reverse direction: indexed by the
  Unicode value, holding the code-page byte, with `0x20` (space) for
  characters that have no mapping. In `1254l.tbl` the entries at `U+011E`,
  `U+011F`, `U+0130`, `U+0131`, `U+015E` and `U+015F` hold `0xd0`, `0xf0`,
  `0xdd`, `0xfd`, `0xde` and `0xfe`.
* **INFERENCE:** `v*.tbl` converts text read from tags or file names into
  UTF-16 and `*l.tbl` converts UTF-16 into the code page. The Turkish code page
  (1254) is therefore fully tabled in both directions; whether the player picks
  it for Turkish text is the `+0xe` selector value `0x12` described in
  `findings-sty-string-table.md`.

## Double-byte tables

* **VERIFIED (spot checks, one character each):** `v936gbk.tbl`, `v932jis.tbl`,
  `v949kor.tbl` and `v950big.tbl` are 131,072 bytes (65,536 16-bit words).
  The index is the two bytes of the code read as a little-endian word
  (second byte high), the value is UTF-16: GBK `B0 A1` (index `0xa1b0`)
  gives `U+554A`, Shift-JIS `82 A0` (`0xa082`) gives `U+3042`, CP949 `B0 A1`
  gives `U+AC00` and Big5 `A4 40` (`0x40a4`) gives `U+4E00`.
* **VERIFIED (spot checks):** `ftbl_gb.$$$`, `ftbl_jp.$$$`, `ftbl_kr.$$$` and
  `ftbl_b5.$$$` are also 131,072 bytes and are the reverse tables: indexed by
  the Unicode value, the word holds the two code bytes in the same
  little-endian order (`ftbl_gb[U+554A] = 0xa1b0`, `ftbl_jp[U+3042] = 0xa082`,
  `ftbl_b5[U+4E00] = 0x40a4`, `ftbl_kr[U+AC00] = 0xa1b0`).
* **UNKNOWN:** Whether every entry is correct (only one character per table
  was checked) and how unmapped entries are marked.

## `fmtdata.bin` (7,168 bytes): exFAT format template

* **VERIFIED (bytes):** The file contains the text `EXFAT   ` (the boot-sector file
  system name field), the boot-code messages `Remove disks or other media.`,
  `Disk error` and `Press any key to restart`, and a UTF-16 up-case table
  (runs such as `A`..`Z` mapped to capitals) that fills most of the file.
  The first non-zero bytes at offset `0x1bf` are `01 01 00 0b fe ff ff 3f ...`,
  a partition-table style entry, followed by the usual `0x55` signature
  region.
* **INFERENCE:** The file is the template that the exFAT format path writes
  (boot sector and up-case table). It belongs to the format function `FORMAT_DISK`
  (kernel op `0x2c`, SDK-hint name) used by the format routines in
  `findings-persistent-record-inventory.md`. Not verified by tracing a read of
  `fmtdata.bin`.

## DSP member headers (VERIFIED, file bytes)

All 18 `.dsp` members start with the same magic word `0x78687179` (`yqhx`, also
used by the `.drv` and `.ap` members). The next words, read as little-endian 32-bit
values, are listed below. Their meaning is UNKNOWN; only the equal magic and the
sizes are established.

| Member | Size | word 1 | word 2 | word 3 | word 4 | word 5 |
| --- | ---: | --- | --- | --- | --- | --- |
| `adaac.dsp` | 45568 | `0x20040300` | `0x400` | `0x120` | `0x20000` | `0x0` |
| `adaax.dsp` | 67072 | `0x20040300` | `0x1c00` | `0x120` | `0x20000` | `0x400` |
| `adalac.dsp` | 18432 | `0x20040400` | `0x400` | `0x120` | `0x20000` | `0x0` |
| `adape.dsp` | 30720 | `0x20040400` | `0x400` | `0x120` | `0x20000` | `0x0` |
| `addsd.dsp` | 18432 | `0x20040500` | `0x400` | `0x120` | `0x20000` | `0x0` |
| `adflac.dsp` | 26624 | `0x20040500` | `0x400` | `0x120` | `0x20000` | `0x0` |
| `admp3.dsp` | 70144 | `0x20040000` | `0x400` | `0x120` | `0x20000` | `0x0` |
| `adogg.dsp` | 48128 | `0x20040600` | `0x1500` | `0x120` | `0x20000` | `0x400` |
| `adppdrc.dsp` | 31232 | `0x20040201` | `0xf00` | `0x3240` | `0x34200` | `0x400` |
| `adppext.dsp` | 9216 | `0x20040201` | `0x500` | `0x8` | `0x34200` | `0x400` |
| `adtta.dsp` | 13824 | `0x20040500` | `0x400` | `0x120` | `0x20000` | `0x0` |
| `adwavh.dsp` | 32256 | `0x20040200` | `0x400` | `0x120` | `0x20000` | `0x0` |
| `adwma.dsp` | 102400 | `0x20040100` | `0x500` | `0x120` | `0x20000` | `0x400` |
| `adwmal.dsp` | 60416 | `0x20040100` | `0x400` | `0x120` | `0x20000` | `0x0` |
| `aemp3.dsp` | 46080 | `0x20042900` | `0x5400` | `0x120` | `0x20000` | `0x400` |
| `aewav.dsp` | 5632 | `0x20042800` | `0x600` | `0x120` | `0x20000` | `0x400` |
| `audiopp.dsp` | 21504 | `0x20040201` | `0x600` | `0x2fd8` | `0x34200` | `0x400` |
| `jpeg.dsp` | 28160 | `0x20040200` | `0x1000` | `0x120` | `0x20000` | `0x400` |

See `findings-dsp-members.md` for the container format and the instruction-set
tests of these members.

## Files in the corpus not analyzed

* The DSP codec members `adaac.dsp`, `adaax.dsp`, `adalac.dsp`, `adape.dsp`,
  `adflac.dsp`, `adogg.dsp`, `adtta.dsp`, `adwavh.dsp`, `adwma.dsp`,
  `adwmal.dsp`, `aemp3.dsp` (and `jpeg.dsp`) have no dedicated notes in `docs`.
  No decompile exists: the instruction set of these members is not set up in this
  repository's Ghidra environment (UNKNOWN which one). Their file names and the codec each name suggests are INFERENCE only.
