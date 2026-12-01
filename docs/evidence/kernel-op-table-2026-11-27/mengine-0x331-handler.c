/*
 * Input: analysis/community/fw/mengine.ap
 * SHA-256: b569605e9f66ef94023cf82d665ae119f6bbb7ed0c9d8f5e6c5be867ce91be49
 *
 * Static Ghidra 12.2 decompile, reproduced 2026-12-01 with LoadAP.java and
 * DumpAt.java. The MIPS16 probe is
 * tools/ghidra/run_mengine_331_dispatch_probe.sh. Its pointer-cell contents
 * and callback return are synthetic; the dispatcher and handler bytes are
 * from the hash-matched MEngine image.
 */

// ===== FUN_601d0d24 @ 601d0d24 =====

undefined4 FUN_601d0d24(int param_1)

{
  *(undefined1 *)(*_UNK_601d0d50 + 2) = **(undefined1 **)(param_1 + 4);
  (*_UNK_601d0d54)(param_1,1);
  return 0x8013;
}


// Relevant branch from FUN_60090d64 @ 60090d64.
// Pool value at 0x60091018 is the MIPS16 pointer 0x601d0d25.

if (uVar1 == 0x331) {
  (*_UNK_60091018)(param_1);
}
