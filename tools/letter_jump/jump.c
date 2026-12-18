#include "jump.h"

u16 jump_first_unit(const u8 *name)
{
    u16 unit;

    if (name[0] == 0xff && name[1] == 0xfe) {
        unit = (u16)(name[2] | (name[3] << 8));

        return unit;
    }

    unit = name[0];

    return unit;
}

u16 jump_bucket(u16 unit)
{
    if (unit >= '0' && unit <= '9') {
        return '0';
    }

    if (unit >= 'a' && unit <= 'z') {
        return (u16)(unit - 'a' + 'A');
    }

    return unit;
}

u16 jump_next_row(
    void *context,
    jump_provider provider,
    u16 active,
    u16 list_count
)
{
    u16 start_bucket;
    u16 row;
    u16 last_scanned;
    u32 scanned;

    if (active >= list_count) {
        return active;
    }

    start_bucket = jump_bucket(provider(context, active));
    last_scanned = active;
    scanned = 0;

    for (row = (u16)(active + 1); row <= list_count; row++) {
        if (scanned >= JUMP_SCAN_CAP) {
            break;
        }

        scanned++;
        last_scanned = row;

        if (jump_bucket(provider(context, row)) != start_bucket) {
            return row;
        }
    }

    return last_scanned;
}
