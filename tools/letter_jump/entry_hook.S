/* Entry hook and release guard for the folder-list message handler FUN_40d14f14 of browser.ap
 * (source only, not built into any image).
 *
 * The handler starts with `save 56, ra, s0-s1` (2 bytes at 0x40d14f14) and takes
 * (a0 = list context, a1 = list control, a2 = message). A hook replaces those two bytes by a
 * branch (B, 0x121f) to `entry_hook` in the zero tail of the same bank (0x40d15346..0x40d153ff).
 *
 *   0x2707 (jump)   set the guard byte, call the scan routine scan(a0, a1), return 0.
 *   0x2705 (menu key release = parent folder) with the guard byte set: clear it, return 0 without
 *                   running the stock handler (swallows the release that follows the long press).
 *   0x2701..0x2706 other than 0x2705: clear the guard byte, run the stock handler.
 *   everything else: run the stock handler unchanged (the guard byte keeps its value).
 *
 * The scan routine is not part of this file: `.Lscan_entry` holds a placeholder address (MIPS16
 * bit set) in the free tail of the bank 0x48554600. The guard byte lives at 0x9fc15bf0: no stock
 * or community file holds a literal in 0x9fc15b80..0x9fc15bff, and the accelerator uses 0x9fc15bf4... */
	.set	mips16
	.text
	.globl	stock_replay
	.type	stock_replay, @function
stock_replay:				/* linked at 0x40d15350 */
	save	56, $31, $16-$17	/* replay of the replaced instruction */
	.half	0x15e1			/* pre-encoded B to 0x40d14f16, checked by the probe */

	.globl	entry_hook
	.type	entry_hook, @function
	.ent	entry_hook
entry_hook:				/* 0x40d15354: target of the entry B */
	cmpi	$6, 0x2707
	bteqz	.Ljump
	cmpi	$6, 0x2705
	btnez	.Lnot_release
	lw	$2, .Lguard_cell
	lbu	$3, 0($2)
	beqz	$3, stock_replay
	li	$3, 0
	sb	$3, 0($2)
	li	$2, 0
	jrc	$31
.Lnot_release:
	move	$2, $6
	addiu	$2, -0x2701
	sltiu	$2, 6			/* T = message in 0x2701..0x2706 */
	bteqz	stock_replay
	lw	$2, .Lguard_cell
	li	$3, 0
	sb	$3, 0($2)
	b	stock_replay
.Ljump:
	save	24, $31
	lw	$2, .Lguard_cell
	li	$3, 1
	sb	$3, 0($2)
	lw	$2, .Lscan_entry
	jalrc	$2			/* scan(a0 = context, a1 = list): moves the selection */
	restore	24, $31
	li	$2, 0
	jrc	$31
	.align	2
.Lguard_cell:
	.word	0x9fc15bf0
.Lscan_entry:
	.word	0x48554901		/* placeholder scan entry */
	.end	entry_hook
