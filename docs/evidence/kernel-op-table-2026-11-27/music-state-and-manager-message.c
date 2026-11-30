/*
 * Community music.ap SHA-256:
 * 662e379602707a9c4b0dcd6b94b591dd77c2b5f7a557fcb03b8c2a5c9b1baac3
 * Community manager.ap SHA-256:
 * d94d2406d5e88efee1ffacff2d399ce7d865410ac7458efdb9f185eae359af7a
 *
 * Pool values were resolved from the hash-matching AP bytes. This is static
 * decompiler evidence; the resident queue service was not executed here.
 */

// ===== FUN_48414600 @ 48414600 (music.ap) =====
// Pool 0x484146f4 contains 0x9fc1a1c8.

undefined4 FUN_48414600(byte param_1,byte param_2)

{
  bool bVar1;
  code *pcVar2;
  undefined1 *puVar3;
  undefined1 uVar4;
  bool bVar5;
  undefined4 uVar6;
  undefined4 uVar7;
  uint uVar8;
  undefined1 *puVar9;

  uVar8 = (uint)param_2;
  if (0x12 < param_1) {
    return 0;
  }
  bVar1 = uVar8 == 1;
  if (bVar1) {
    uVar6 = 10;
    uVar7 = 7;
LAB_4841462a:
    (*_UNK_484146e4)(uVar6,uVar7,0,5);
  }
  else if (uVar8 == 2) {
    uVar6 = 6;
    uVar7 = 2;
    goto LAB_4841462a;
  }
  puVar9 = (undefined1 *)(uVar8 * 0xc + _UNK_484146e8);
  (*_UNK_484146ec)(0,0,0,0x33);
  (*_UNK_484146f0)(puVar9,0,0xc,1);
  *puVar9 = 1;
  puVar9[2] = param_2;
  puVar9[1] = param_1;
  puVar3 = _UNK_484146f4;
  if (uVar8 == 0) {
    puVar9[3] = param_2;
  }
  else if (bVar1) {
    puVar9[3] = 1;
    puVar3[2] = 0;
  }
  else {
    puVar9[3] = 2;
    bVar5 = true;
    if (param_1 != 0xd) {
      if (param_1 == 0xe) {
        *_UNK_484146f4 = 2;
        goto LAB_48414690;
      }
      bVar5 = bVar1;
    }
    *_UNK_484146f4 = bVar5;
  }
LAB_48414690:
  uVar4 = (*_UNK_484146f8)(1);
  pcVar2 = _UNK_484146f8;
  _UNK_484146f4[8] = uVar4;
  uVar4 = (*pcVar2)(2);
  pcVar2 = _UNK_484146ec;
  _UNK_484146f4[7] = uVar4;
  (*pcVar2)(0,0,0,0x34);
  pcVar2 = _UNK_484146f0;
  *_UNK_484146fc = puVar9;
  (*pcVar2)(_UNK_48414700,1,0,0x12);
  (*_UNK_484146ec)(&UNK_484146d4,param_1,2,0x4b);
  return 1;
}


// ===== func_0x48494640 @ 48494640 (music.ap) =====
// Finds one of the three active app records by app id.

char * func_0x48494640(uint param_1)

{
  char *pcVar1;
  uint uVar2;

  if (param_1 < 0x13) {
    uVar2 = 0;
    do {
      pcVar1 = (char *)(uVar2 * 0xc + DAT_48494674);
      if ((*pcVar1 == '\x01') && ((byte)pcVar1[1] == param_1)) {
        return pcVar1;
      }
      uVar2 = uVar2 + 1 & 0xff;
    } while (uVar2 < 3);
  }
  return (char *)0x0;
}


// ===== FUN_48494678 @ 48494678 (music.ap) =====
// The pool at 0x48494754 contains 0xbfc16409; this call passes a3=0x18.

undefined4
FUN_48494678(undefined1 param_1,undefined4 param_2,undefined1 *param_3,undefined4 param_4)

{
  undefined4 *puVar1;
  code *pcVar2;
  int iVar3;
  undefined1 auStack_30 [8];
  undefined4 uStack_28;
  undefined1 *puStack_24;
  undefined1 auStack_20 [8];
  undefined4 uStack_18;
  undefined4 uStack_14;

  puVar1 = _UNK_48494748;
  uStack_14 = 1;
  (*_UNK_4849474c)(*puVar1,0,0,0x14);
  iVar3 = func_0x48494640(param_1);
  if (iVar3 == 0) {
    (*_UNK_4849474c)(*puVar1,0,0,0x16);
  }
  else if (*_UNK_48494750 == iVar3) {
    (*_UNK_4849474c)(*puVar1,0,0,0x16);
  }
  else {
    (*_UNK_4849474c)(auStack_30,param_2,8,0);
    (*_UNK_4849474c)(&uStack_18,0,0,0x12);
    uStack_28 = uStack_18;
    if (param_3 == (undefined1 *)0x0) {
      puStack_24 = auStack_20;
    }
    else {
      puStack_24 = param_3;
    }
    iVar3 = (*_UNK_48494754)(*(undefined1 *)(iVar3 + 3),auStack_30,0,0x18);
    pcVar2 = _UNK_4849474c;
    if (iVar3 != -1) {
      iVar3 = (*_UNK_4849474c)(uStack_18,param_4,0,0x14);
      if (iVar3 < 0) {
        uStack_14 = 0;
      }
      (*pcVar2)(&uStack_18,0,0,0x13);
      (*pcVar2)(*_UNK_48494748,0,0,0x16);
      return uStack_14;
    }
    (*_UNK_4849474c)(&uStack_18,0,0,0x13);
    (*pcVar2)(*_UNK_48494748,0,0,0x16);
  }
  return 0;
}
