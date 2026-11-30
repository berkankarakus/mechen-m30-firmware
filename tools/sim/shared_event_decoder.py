"""Bounded model of the shared M30 event-map helper at 0x485547ec.

The recovered helper compares a descriptor's type and mask against
six-byte, zero-terminated records. The default table in the byte-identical
0x48554600 bank starts with zero, so it contains no fallback entries in the
inspected AP images. This model keeps caller-supplied tables explicit and does
not infer what any event code means to the UI.
"""

from __future__ import annotations

from dataclasses import dataclass


EVENT_DESCRIPTOR_BYTES = 6
EVENT_MAP_RECORD_BYTES = 6
EMPTY_EVENT_MAP = b"\x00"


@dataclass(frozen=True)
class EventDecodeResult:
    """The helper's integer return and the output code after the call."""

    return_value: int
    output_code: int


def decode_shared_event(
    descriptor: bytes,
    output_code: int,
    caller_table: bytes | None,
    fallback_table: bytes = EMPTY_EVENT_MAP,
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
