# REA review of the M30 kernel-init member

## Scope

REA/Ghidra 12.2 analyzed the locally extracted ker_init.bin whose SHA-256 is
f4c62848fb06ccbe6fba4323c4e29e46791c1abb25af648f0518eb0747492ec8. The
analysis ELF maps the original member at its documented runtime base
0xbfc32000; only ELF wrapper metadata was added. The firmware bytes were not
changed. Ghidra used MIPS:LE:32:default; the ELF does not declare an ABI, so
o32 is only an analysis assumption.

Auto-analysis reported 26 procedures, but its own discovery coverage is
unknown. At least 20 non-entry procedures had no references in the existing
docs/tools search. This is a useful review queue, not proof that the entire
member was discovered or decoded.

## Entry sequence

The decompile of 0xbfc32000 records this order:

1. Set bit 0 at 0xc012001c.
2. Call FUN_bfc32224, then a fixed-ROM service at 0xbfc045f5 with
   (0x9fc13d00, 0, 0xe0).
3. Call FUN_bfc322f8, FUN_bfc32440, FUN_bfc32bc8, and
   FUN_bfc329a0 (the last receives the preserved entry $a0).
4. Call further local initialization procedures, then pass the string
   kernel.drv to FUN_bfc33418.
5. Make additional indirect/fixed-ROM calls, call FUN_bfc321c8, set bit 0 at
   0xc012001c again, and enter an infinite loop.

Some indirect targets in the decompile are unresolved or implausible under
this raw-member ELF mapping. Treat the order and direct local calls as
Ghidra observations; do not infer the external loader ABI or bootloader
handoff from them.

## manager.ap dispatch boundary

REA decompiles 0xbfc321c8 as calling FUN_bfc33500, then calling a computed
target with (pointer-to-"manager.ap", 6, *(uint32_t *)0xbfc32fc4), followed by
FUN_bfc334b0. The hash-matched ker_init.bin bytes at 0xbfc32fc4 are zero, so
the observed arguments are ("manager.ap", 6, 0).

Binutils independently decodes the target construction at 0xbfc321f4:

    lui v0, 0x2f01
    addiu v0, v0, -0x6bf7
    jalr v0

The computed pointer is 0x2f009409 (tagged MIPS16 entry 0x2f009408). This
matches bank 0/window 0x9400 operation 0 in the extracted kernel.drv operation
table. That entry points to MIPS16 function 0x9408; its decompile is recorded
in docs/evidence/kernel-op-table-2026-11-27/kernel-bank-b0-a2-loaders.c and
shows a real YQHX AP loader: open by name, read/check the 0x4c-byte header,
copy nonempty sections, clear BSS, close, then call the AP entry. The
independent ker_init caller therefore statically calls the loader to request
manager.ap with loader slot 6 and entry parameter 0. This upgrades the bank-0
target identity from an address-shape guess to a cross-artifact code match;
it does not show that the device executes this path during natural boot. The
SDK label EXECE_AP is consistent with the loader behavior but remains only an
SDK label.

The loader body confirms that slot 6 selects a compact 4-byte-stride handle
table entry (the code uses 4-byte stride for slot values 6 and 7, 12-byte
stride otherwise). The broader meaning of slot 6 remains open. The loader
decompile is static; no natural boot or hardware execution was observed.

## Post-manager state selection at 0xbfc334b0

REA recovered the following behavior for the function called after the
computed manager loader returns:

- It reads a byte at `0x9fc1a491`; if nonzero, it returns immediately. This
  function does not set that byte.
- Otherwise it reads an index byte at `0x9fc1a490`, uses it to index bytes in
  the fixed-ROM table rooted at `0xbfc05bc8`, and computes an 8-bit selector
  as `(first_table_byte * 8) + second_table_byte`.
- It stores the selector at `0x9fc1a494` and `0x9fc1a495`, then reads a
  32-bit word from `0x9fc1a4bc + selector*4` and stores it at
  `0x9fc1a49c` and `0x9fc1a4ac`.
- It calls `FUN_bfc33024`, whose recovered body only creates/restores a stack
  frame and returns, then calls fixed-ROM address `0xbfc06180` via `jalx`.

The fixed-ROM table contents and `0xbfc06180` body are unavailable. The
selector/state preparation is therefore established at instruction level,
but its role and the post-manager service effect are unknown. The only
resolved caller in this mapped member is `FUN_bfc321c8`; Ghidra's reference
inventory does not prove there are no computed callers elsewhere.

## Newly reviewed register sequence at 0xbfc3282c

REA recovered a straight-line routine that:

- reads byte 0x9fc1a8a8; when it equals 0x28, substitutes 0x14;
- writes ((selected_byte * 1,000,000) + 50) / 100 to 0xc0120024, and that
  result divided by 10 to 0xc012002c;
- writes 0x26 to 0xc0120020 and 0xc0120028;
- ORs bit 2 into 0xc0120018, calls 0xbfc04fb9 with (1,0,0), then ORs
  bit 1 into 0xc0120018.

This is an exact decompiler-level description of the recovered instructions.
The address/value pattern is a clock/timing-setup hypothesis only;
register meanings, units, hardware effects, and the source/meaning of
0x9fc1a8a8 remain unknown. No peripheral model should be based on the
hypothesis yet.

## Newly found kernel.drv lookup and header gate

The kernel-init entry calls 0xbfc33418 with the string kernel.drv. REA
recovers 0xbfc33418 calling 0xbfc33170 first. The latter uppercases ASCII
lowercase letters, converts the dotted name into an 11-byte short-name key,
then asks the callback at 0x9fc1a8c8 for records beginning at offset 0x200
and advancing by 0x20. It compares the first 11 bytes, fetches a full 0x20
byte record on a match, and returns one of eight 0x10-byte state slots. This
strongly resembles a FAT-style 8.3 file lookup, but the callback's backing
store and exact record fields are still unknown.

The earlier initializer 0xbfc32bc8 assigns the callback slot
0x9fc1a8c8 = 0xbfc045a9. This pins the callback target, not its body or
semantics; the target remains in the unavailable fixed-ROM range.

After lookup, 0xbfc33418 clears a 0x58-byte stack buffer, calls resident
helpers with (handle,0,0) and (handle,buffer,0x58), then compares buffer+4
against four bytes at 0xbfc04140. A nonzero comparison returns -1. On zero,
it stores handle+4 plus byte-derived halfwords from header offsets 0x49 and
0x4d into the descriptor at 0x9fc1aac4, calls a final handle helper, and
returns zero. If lookup returns zero, this function loops forever. The
resident helper bodies are absent, so their names and full side effects are
not asserted.

The extracted kernel.drv agrees with the likely format: bytes +4..+7 are
ASCII yqhx. Its bytes at +0x49 and +0x4d are 0x0e and 0x24. This makes
0xbfc04140 a strong candidate for the yqhx signature expected by the
comparison, but those fixed-ROM bytes are unavailable, so literal equality
is not directly verified. The firmware reads 0x58 bytes although the
existing host parser models the 0x4c-byte YQHX structure. Offset +0x49 is
within the parser's entry-context field, while +0x4d is outside that
0x4c-byte structure; the meaning of the stored +0x4d byte and any later
segment copy remain unresolved. This function does not itself prove that the
payload was loaded or executed.

The previous finding that kernel.drv functions 0xbfc0a408/0xa578 are not
generic file loaders still stands. This newly recovered path is in
ker_init.bin and is a separate boot-time lookup/header-validation candidate.

Two local routines called immediately after this header gate do not expose
the missing copy step in their recovered bodies: 0xbfc33328 writes a set of
control values and makes unresolved external calls; 0xbfc333d4 fills selected
bytes in RAM tables with 0xff. The payload-copy routine may be in a fixed-ROM
helper or a later path and remains an open question.

## Other unlabelled routines worth preserving in the review queue

0xbfc329a0 branches on the byte at argument +4, writes one of four
mask/value pairs to 0x9fc1aa40/44, selects 0xc0090054 or 0xc0090058 in
0x9fc1aa3c, configures several 0xc000.../0xc002... registers, and seeds
0x9fc13fe0..0x9fc13fe4. Its caller is the kernel-init entry and passes the
entry $a0. This looks like mode-dependent hardware initialization, but the
argument structure and register roles are unknown.

0xbfc32bc8 loops through 32 table entries via FUN_bfc330a0, initializes
many kernel globals and pointers, clears several RAM ranges through
0xbfc045f5, sets the exception-stack top to 0x9fc1d9fc, optionally sets
bit 1 at 0xc012001c based on argument +2, and writes 0x6178 and
0xbf06560 to 0xc00a0024/0xc00a0004. This remains static analysis; actual
resident services and peripheral semantics were not observed.

The earlier Ghidra-p-code and QEMU Malta probes remain the evidence for
0xbfc32440 and 0xbfc340a4; this REA pass does not replace those dynamic
checks. In particular, none of these observations is a natural device boot
or a measurement of the hardware registers.
