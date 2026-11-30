"""Bounded model of the shared M30 event-map helper at 0x485547ec.

The recovered helper compares a descriptor's type and mask against
six-byte, zero-terminated records. Its fallback pointer at 0x4855489c points
to a six-entry table at 0x485547c0. The mainmenu EQ screens pass the seven-entry
table at 0x485546bc. Both tables are in the byte-identical 0x48554600 bank.
Raw event types stay unnamed; the model does not infer device-key meanings.
"""

from __future__ import annotations

from dataclasses import dataclass


EVENT_DESCRIPTOR_BYTES = 6
EVENT_MAP_RECORD_BYTES = 6
SHARED_FALLBACK_EVENT_MAP = bytes.fromhex(
    "7f00003f2400"
    "050000042100"
    "060000042100"
    "090000180222"
    "080000180122"
    "800000100801"
    "000000000000"
)
SHARED_EVENT_MAPS_BY_ADDRESS = {
    0x48554618: bytes.fromhex(
        "020000380120"
        "0b0000200120"
        "030000380220"
        "0a0000200220"
        "070000040320"
        "800000040420"
        "000000000000"
    ),
    0x48554680: bytes.fromhex(
        "040000040000"
        "000000000000"
    ),
    0x4855468C: bytes.fromhex(
        "020000380226"
        "0b0000200126"
        "030000380126"
        "0a0000200226"
        "070000040326"
        "800000040426"
        "800000100801"
        "000000000000"
    ),
    0x485546BC: bytes.fromhex(
        "010000040129"
        "030000380329"
        "0a0000200429"
        "020000380429"
        "0b0000200329"
        "070000040529"
        "800000040629"
        "000000000000"
    ),
    0x485546EC: bytes.fromhex("000000000000"),
    0x485546F4: bytes.fromhex(
        "02000038022a"
        "03000038012a"
        "80000004072a"
        "07000004072a"
        "000000000000"
    ),
    0x48554714: bytes.fromhex(
        "020000380120"
        "0b0000200120"
        "030000380220"
        "0a0000200220"
        "070000040320"
        "800000040420"
        "810000100000"
        "7f00003f0000"
        "040000040000"
        "000000000000"
    ),
    0x48554750: bytes.fromhex(
        "050000380125"
        "0b0000200125"
        "060000380225"
        "0a0000200225"
        "010000040425"
        "070000040425"
        "800000040425"
        "040000180000"
        "000000000000"
    ),
}
MAINMENU_LOCAL_EVENT_MAPS_BY_ADDRESS = {
    0x40055004: bytes.fromhex(
        "02000028022c"
        "0a000020022c"
        "03000028012c"
        "0b000020012c"
        "07000004032c"
        "80000004052c"
        "000000000000"
    ),
}
# FUN_489146e8 supplies this table through the callback parameter structure.
MAINMENU_INDIRECT_EVENT_TABLES_BY_CALLBACK = {
    0x48A14600: 0x48554680,
}
MAINMENU_EQ_EVENT_MAP = SHARED_EVENT_MAPS_BY_ADDRESS[0x485546BC]


@dataclass(frozen=True)
class EventDecodeResult:
    """The helper's integer return and the output code after the call."""

    return_value: int
    output_code: int


def decode_shared_event(
    descriptor: bytes,
    output_code: int,
    caller_table: bytes | None,
    fallback_table: bytes = SHARED_FALLBACK_EVENT_MAP,
) -> EventDecodeResult:
    """Apply the observed descriptor and event-table lookup rules.

    Descriptor byte 0 must be zero. Byte 2 is the event type, and the
    little-endian u16 at byte 4 is the event mask. Each table record is
    ``{type:u8, reserved:u8, mask:u16, output:u16}`` and records end when
    their type byte is zero.

    A matching caller-table record with output zero returns zero immediately.
    A matching fallback-table record returns one even when its output is
    zero, matching the two distinct return paths in the recovered function.
    """
    if len(descriptor) < EVENT_DESCRIPTOR_BYTES:
        raise ValueError("event descriptor must contain at least six bytes")

    if not 0 <= output_code <= 0xFFFF:
        raise ValueError("output code must fit an unsigned 16-bit value")

    if descriptor[0] != 0:
        return EventDecodeResult(0, output_code)

    event_type = descriptor[2]
    event_mask = int.from_bytes(descriptor[4:6], "little")

    if caller_table is not None:
        caller_match = _find_event(caller_table, event_type, event_mask)
        if caller_match is not None:
            if caller_match == 0:
                return EventDecodeResult(0, 0)

            return EventDecodeResult(1, caller_match)

    fallback_match = _find_event(fallback_table, event_type, event_mask)
    if fallback_match is not None:
        return EventDecodeResult(1, fallback_match)

    return EventDecodeResult(0, output_code)


def _find_event(table: bytes, event_type: int, event_mask: int) -> int | None:
    offset = 0
    while offset < len(table):
        record_type = table[offset]
        if record_type == 0:
            return None

        record_end = offset + EVENT_MAP_RECORD_BYTES
        if record_end > len(table):
            raise ValueError("event-map table ends before a complete record")

        record_mask = int.from_bytes(table[offset + 2:offset + 4], "little")
        if record_type == event_type and record_mask & event_mask:
            return int.from_bytes(table[offset + 4:record_end], "little")

        offset = record_end

    raise ValueError("event-map table is missing its zero-type terminator")
