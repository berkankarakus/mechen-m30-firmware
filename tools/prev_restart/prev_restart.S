/* Previous-key restart wrapper (source only, not built into any image).
 *
 * Reached through the pool word 0xbfc16810 of the stock music.ap handler FUN_bfc16718,
 * whose only use is the call sender(a0=0, a1=0, a2=0x319) at 0xbfc167da. Placement
 * target is the zero tail of bank 0x40494c00 (VA 0x40495178..0x40495400).
 *
 * Behaviour: when the message is 0x319, the sub-item exit marker is absent, the play
 * status byte 0x9fc156cc is 2 (SDK play_status_e PlaySta: playing, not paused or fast
 * scan) and the elapsed time exceeds 5000 ms, send STOP (0x312) then PLAY (0x311) instead of 0x319,
 * which restarts the current file at 0:00. Every other call is forwarded unchanged to
 * the resident sender 0xbfc16409.
 *
 * Sub-item exit marker: on the sub-item path that leaves the file, the stock handler has
 * already cleared flag 0x4000 and wrapped the index byte 0x9fc15738 to 0xff. */
	.set	mips16
	.text
	.globl	prev_restart
	.type	prev_restart, @function
	.ent	prev_restart
prev_restart:
	save	16, $31
	cmpi	$6, 0x319		/* a2 == message 0x319 ? */
	btnez	.Lforward
	lw	$2, .Lindex_cell
	lbu	$2, 0($2)
	cmpi	$2, 0xff		/* sub-item exit: leave the file as stock does */
	bteqz	.Lforward
	lw	$2, .Lstatus_cell
	lbu	$2, 0($2)
	cmpi	$2, 2			/* only a playing track restarts */
	btnez	.Lforward
	lw	$2, .Lelapsed_cell
	lw	$2, 0($2)
	lw	$3, .Llimit
	sltu	$3, $2			/* T = 5000 < elapsed */
	bteqz	.Lforward
	li	$4, 0
	li	$5, 0
	li	$6, 0x312		/* STOP */
	lw	$2, .Lsender
	jalrc	$2
	li	$4, 0
	li	$5, 0
	li	$6, 0x311		/* PLAY */
	lw	$2, .Lsender
	jalrc	$2
	restore	16, $31
	jrc	$31
.Lforward:
	lw	$2, .Lsender
	restore	16, $31
	jrc	$2
	.align	2
.Lindex_cell:
	.word	0x9fc15738
.Lstatus_cell:
	.word	0x9fc156cc
.Lelapsed_cell:
	.word	0x9fc15420
.Llimit:
	.word	5000
.Lsender:
	.word	0xbfc16409
	.end	prev_restart
