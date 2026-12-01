// ===== FUN_40054f84 @ 40054f84

/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

short FUN_40054f84(uint param_1)

{
  undefined1 uVar1;
  int iVar2;
  int local_50 [4];
  short local_40;
  undefined2 local_38;
  undefined1 local_36;
  undefined1 local_35;
  undefined1 local_30;
  undefined1 local_2f;
  undefined1 local_2e;
  undefined1 local_28;
  char local_27;
  undefined1 local_26;
  undefined4 local_24;
  undefined1 auStack_20 [2];
  char local_1e;
  undefined4 local_18;
  
  local_40 = 0;
  (*DAT_400552fc)(10,7,0,5);
  FUN_40054ccc();
  iVar2 = (*DAT_40055300)(1);
  if ((iVar2 == 1) && (iVar2 = (*DAT_40055300)(2), iVar2 == 4)) {
    *DAT_40055304 = '\x01';
  }
  else {
    *DAT_40055304 = '\0';
  }
  FUN_40054ef4();
  if ((param_1 & 0xff) == 0) {
    local_24 = (*DAT_400552fc)(0,0,0,2);
    (*DAT_4005530c)(local_24,DAT_40055308,0x10,0);
    (*DAT_40055310)(7,0,"drv_lcd.drv",10);
    (*DAT_40055310)(6,0,"drv_ui.drv",10);
    (*DAT_40055318)(*(undefined1 *)(DAT_40055314 + 0xe),0,0,0x10);
    (*DAT_4005531c)(*(undefined1 *)(DAT_40055314 + 2));
    (*DAT_40055310)(0xc,0,"aud_dev.drv",10);
    if (*DAT_40055304 == '\x01') {
      local_18 = (*DAT_40055310)(0xb,0,"drv_dac.drv",10);
      (*DAT_40055320)(0,0,0,0);
      (*DAT_40055320)(0,0,0,3);
      (*DAT_40055320)(0,0,0,2);
    }
    (*DAT_40055324)(*(undefined1 *)(DAT_40055314 + 0x13));
    (*DAT_40055328)(*(undefined1 *)(DAT_40055314 + 0x17));
    (*DAT_4005532c)(1);
    (*DAT_40055330)(8);
    if ((*DAT_40055334 & 0x10) == 0) {
      local_38 = 0x7df;
      local_36 = 1;
      local_35 = 1;
      (*DAT_40055310)(&local_38,0,0,0x25);
      local_30 = 0;
      local_2f = 0;
      local_2e = 0;
      (*DAT_40055310)(&local_30,0,0,0x23);
    }
    if (*(char *)(DAT_40055338 + 2) == '\x03') {
      (*DAT_40055310)(0x32,0,0,0x31);
    }
    (*DAT_4005533c)();
    (*DAT_40055340)();
    (*DAT_40055348)(DAT_40055314,DAT_40055344);
    (*DAT_40055318)("common.sty",1,0,0);
    local_28 = 0;
    local_27 = '\0';
    local_26 = 0;
    while (iVar2 = (*DAT_4005534c)(local_50), iVar2 == 1) {
      if (local_50[0] == 0xb0) {
        local_28 = 1;
      }
      else if (local_50[0] == 0x90) {
        local_27 = '\x01';
      }
      else if (local_50[0] == 0x83) {
        (*DAT_40055310)(0x32,0,0,0x31);
      }
      else {
        local_40 = FUN_40054c00(local_50);
        if ((local_40 == -0x7feb) || (local_40 == -0x7fe3)) break;
      }
    }
    if (local_27 == '\x01') {
      local_50[0] = 0x90;
      local_40 = FUN_40054c00(local_50);
    }
    (*DAT_40055318)(1,0,0,1);
    if (local_40 == -0x7feb) goto LAB_400552a8;
    if (local_40 != -0x7fe3) {
      (*_FUN_40055350)(auStack_20);
      if (local_1e == '\x01') {
        (*DAT_40055354)();
      }
      FUN_40094d84(0);
      goto LAB_400552a8;
    }
  }
  else {
    uVar1 = (undefined1)(param_1 >> 0x10);
    if ((param_1 >> 8 & 0xff) == 3) {
      *(undefined1 *)(DAT_40055338 + 2) = 3;
      *(undefined1 *)(DAT_40055338 + 3) = uVar1;
    }
    else if ((param_1 >> 8 & 0xff) == 0) {
      *(undefined1 *)(DAT_40055338 + 2) = 0;
      *(undefined1 *)(DAT_40055338 + 3) = uVar1;
    }
    else {
      *(undefined1 *)(DAT_40055338 + 2) = 9;
    }
    iVar2 = DAT_40055314;
    if (*(char *)(DAT_40055314 + 0x1d) == '\x01') {
      *(undefined1 *)(DAT_40055314 + 0x13) = *(undefined1 *)(DAT_40055314 + 0x1c);
    }
    else {
      uVar1 = FUN_40055364();
      *(undefined1 *)(iVar2 + 0x13) = uVar1;
    }
    (*DAT_40055310)(DAT_40055314,0,0x38,0x13);
    (*DAT_40055310)(DAT_40055338,DAT_40055358,0x14,0x13);
  }
  if (*DAT_4005535c < '\0') {
    FUN_400d4e18();
  }
  else {
    FUN_40095014();
    FUN_400d4e18();
  }
LAB_400552a8:
  (*DAT_40055360)(0);
  FUN_40054f38();
  return local_40;
}


