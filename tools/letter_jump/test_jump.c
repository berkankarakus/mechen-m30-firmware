#include <assert.h>
#include <stdio.h>
#include <string.h>

#include "jump.h"

struct list
{
    const u16 *units;
    u16 count;
    u32 reads;
};

static u16 provider(void *context, u16 row)
{
    struct list *list = context;

    assert(row >= 1 && row <= list->count);
    list->reads++;

    return list->units[row - 1];
}

static u16 jump(struct list *list, u16 active)
{
    list->reads = 0;

    return jump_next_row(list, provider, active, list->count);
}

static void test_first_unit(void)
{
    const u8 plain[] = { 'a', 'b', 0, 0 };
    const u8 bom[] = { 0xff, 0xfe, 0xc7, 0x00 };
    const u8 bom_wide[] = { 0xff, 0xfe, 0x1e, 0x01 };

    assert(jump_first_unit(plain) == 'a');
    assert(jump_first_unit(bom) == 0x00c7);
    assert(jump_first_unit(bom_wide) == 0x011e);
}

static void test_bucket(void)
{
    assert(jump_bucket('a') == 'A');
    assert(jump_bucket('A') == 'A');
    assert(jump_bucket('z') == 'Z');
    assert(jump_bucket('0') == '0');
    assert(jump_bucket('9') == '0');
    assert(jump_bucket(0x00c7) == 0x00c7);
    assert(jump_bucket(0x00e7) == 0x00e7);
    assert(jump_bucket('_') == '_');
}

static void test_letter_change(void)
{
    const u16 units[] = { 'A', 'a', 'B', 'b', 'b', 'C' };
    struct list list = { units, 6, 0 };

    assert(jump(&list, 1) == 3);
    assert(jump(&list, 2) == 3);
    assert(jump(&list, 3) == 6);
    assert(jump(&list, 5) == 6);
}

static void test_digits_share_a_bucket(void)
{
    const u16 units[] = { '1', '2', '9', 'A' };
    struct list list = { units, 4, 0 };

    assert(jump(&list, 1) == 4);
}

static void test_turkish_letters_are_own_buckets(void)
{
    const u16 units[] = { 'C', 0x00c7, 0x00c7, 'D' };
    struct list list = { units, 4, 0 };

    assert(jump(&list, 1) == 2);
    assert(jump(&list, 2) == 4);
}

static void test_borders(void)
{
    const u16 units[] = { 'A', 'A', 'A' };
    struct list list = { units, 3, 0 };

    assert(jump(&list, 1) == 3);
    assert(jump(&list, 3) == 3);
    assert(list.reads == 0);
}

static void test_single_row_list(void)
{
    const u16 units[] = { 'A' };
    struct list list = { units, 1, 0 };

    assert(jump(&list, 1) == 1);
}

static void test_scan_cap(void)
{
    static u16 units[2000];
    struct list list = { units, 2000, 0 };
    u16 index;

    for (index = 0; index < 2000; index++) {
        units[index] = 'A';
    }

    assert(jump(&list, 1) == 1 + JUMP_SCAN_CAP);
    assert(list.reads == 1 + JUMP_SCAN_CAP);
    assert(jump(&list, 1 + JUMP_SCAN_CAP) == 1 + 2 * JUMP_SCAN_CAP);
}

static void test_cap_does_not_hide_a_change_at_the_limit(void)
{
    static u16 units[1000];
    struct list list = { units, 1000, 0 };
    u16 index;

    for (index = 0; index < 1000; index++) {
        units[index] = 'A';
    }

    units[JUMP_SCAN_CAP] = 'B';

    assert(jump(&list, 1) == 1 + JUMP_SCAN_CAP);
}

int main(void)
{
    test_first_unit();
    test_bucket();
    test_letter_change();
    test_digits_share_a_bucket();
    test_turkish_letters_are_own_buckets();
    test_borders();
    test_single_row_list();
    test_scan_cap();
    test_cap_does_not_hide_a_change_at_the_limit();

    puts("letter jump tests passed");

    return 0;
}
