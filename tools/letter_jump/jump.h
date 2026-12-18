/*
 * Next-letter jump for the folder list of the MECHEN M30 browser (source only).
 *
 * Pure logic, no hardware access: the directory is reached through a provider callback so
 * the same code runs in a host unit test and, built with the MIPS16 cross compiler, in the
 * player. Rules come from docs/findings-scroll-static.md ("Decisions for the jump scan").
 */
#ifndef LETTER_JUMP_H
#define LETTER_JUMP_H

typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;

/* Largest number of names read by one press; a second press continues the scan. */
#define JUMP_SCAN_CAP 512

/*
 * Returns the first character of a directory-entry name as the list shows it: the UTF-16
 * unit after the byte-order mark when the name starts with FF FE, otherwise the first byte
 * of the 8.3 text.
 */
u16 jump_first_unit(const u8 *name);

/*
 * Bucket of a first character: digits share one bucket, ASCII letters are folded to upper
 * case, every other unit is its own bucket by raw value.
 */
u16 jump_bucket(u16 unit);

/* Provider: first unit of the name at 1-based row `row` of the active list. */
typedef u16 (*jump_provider)(void *context, u16 row);

/*
 * Row to select after one press. `active` and the result are 1-based rows inside one list of
 * `list_count` rows (folders and files are separate lists and are never crossed). The result
 * is the first later row whose bucket differs from the active row's; when there is none
 * the last row of the list; when the scan cap is reached first the last row scanned. A press
 * on the last row returns `active`.
 */
u16 jump_next_row(
    void *context,
    jump_provider provider,
    u16 active,
    u16 list_count
);

#endif
