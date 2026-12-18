/* Half-track detection for the play counter (source only, not built into any image).
 *
 * Replaces the stock call `jal 0x400d4edd` (FUN_400d4edc, the music.ap tick wrapper) at
 * 0x401150e2 inside the playing loop FUN_4011508c by a call to `tick_hook` in the zero tail of
 * bank 0x400d4c00 (same bank as the wrapper). The hook runs the stock wrapper unchanged, then:
 *
 *   - flag word 0x9fc15418 bit 0x01 set (the wrapper just detected a new track): clear the
 *     "already counted" bit 0x40 and finish;
 *   - bit 0x4000 (sub-item mode) or bit 0x40 set, or the play status byte 0x9fc156cc not 2:
 *     finish;
 *   - total cell 0x9fc1541c zero: ask the engine (resident stub 0xbfc16485, message 0x32c) into a
 *     stack buffer, take its first word and cache it in the cell as the now-playing painter does;
 *     still zero: finish;
 *   - 2 * elapsed (0x9fc15420) >= total: set bit 0x40 and call count_entry().
 *
 * The result of the stock wrapper is returned unchanged. count_entry (sidecar writer) is not part
 * of this file: `.Lcount_entry` holds a placeholder address. Bit 0x40 and the bits from 0x10000 up
 * of 0x9fc15418 are not used by music.ap and no other file holds the literal of the word
 * outside five applications (docs/findings-play-counter-feasibility.md, 16.3 and 16.7). */
	.set	mips16
	.text
	.globl	tick_hook
	.type	tick_hook, @function
	.ent	tick_hook
tick_hook:				/* linked at 0x400d5100 */
	save	48, $31, $16
	lw	$2, .Lstock
	jalrc	$2			/* stock wrapper, a0 and a1 unchanged */
	move	$16, $2			/* its result */
	lw	$2, .Lflags
	lw	$3, 0($2)
	li	$4, 1
	and	$4, $3
	bnez	$4, .Lnew_track
	li	$4, 0x4040
	and	$4, $3
	bnez	$4, .Ldone		/* sub-item mode, or already counted */
	lw	$2, .Lstatus
	lbu	$4, 0($2)
	cmpi	$4, 2
	btnez	.Ldone			/* not playing */
	lw	$2, .Ltotal_cell
	lw	$5, 0($2)
	bnez	$5, .Lhave_total
	addiu	$4, $29, 16		/* stack buffer for the status reply */
	lw	$2, .Lstub
	jalrc	$2
	lw	$5, 16($29)		/* first word: total time */
	lw	$2, .Ltotal_cell
	sw	$5, 0($2)
	beqz	$5, .Ldone
.Lhave_total:
	lw	$2, .Lelapsed_cell
	lw	$4, 0($2)
	sll	$4, $4, 1
	sltu	$4, $5			/* T = 2 * elapsed < total */
	btnez	.Ldone
	lw	$2, .Lflags
	lw	$3, 0($2)
	li	$4, 0x40
	or	$3, $4
	sw	$3, 0($2)
	lw	$2, .Lcount_entry
	jalrc	$2
	b	.Ldone
.Lnew_track:
	li	$4, 0x40
	not	$4, $4
	and	$3, $4
	sw	$3, 0($2)
.Ldone:
	move	$2, $16
	restore	48, $31, $16
	jrc	$31
	.align	2
.Lstock:
	.word	0x400d4edd
.Lflags:
	.word	0x9fc15418
.Lstatus:
	.word	0x9fc156cc
.Ltotal_cell:
	.word	0x9fc1541c
.Lelapsed_cell:
	.word	0x9fc15420
.Lstub:
	.word	0xbfc16485
.Lcount_entry:
	.word	0x400d5201		/* placeholder sidecar writer */
	.end	tick_hook
