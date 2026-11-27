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
