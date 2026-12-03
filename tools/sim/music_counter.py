"""Host model for the time fields prepared by the M30 music application."""

from __future__ import annotations


UINT32_MAX = 0xFFFFFFFF
_MILLISECONDS_TO_SECONDS_RECIPROCAL = 0x10624DD3
_MILLISECONDS_TO_SECONDS_SHIFT = 38


def firmware_milliseconds_to_seconds(milliseconds: int) -> int:
    """Apply the reciprocal-multiply conversion observed in music.ap."""
    if not 0 <= milliseconds <= UINT32_MAX:
        raise ValueError("firmware milliseconds must fit an unsigned 32-bit word")

    return (
        milliseconds * _MILLISECONDS_TO_SECONDS_RECIPROCAL
    ) >> _MILLISECONDS_TO_SECONDS_SHIFT


def firmware_time_components(milliseconds: int) -> tuple[int, int, int]:
    """Return the firmware's {u16 hours, u8 minutes, u8 seconds} fields."""
    total_seconds = firmware_milliseconds_to_seconds(milliseconds)
    hours, seconds_after_hours = divmod(total_seconds, 60 * 60)
    minutes, seconds = divmod(seconds_after_hours, 60)

    return hours, minutes, seconds


def firmware_progress_seconds(elapsed_milliseconds: int, duration_milliseconds: int) -> int:
    """Return elapsed seconds clamped to the firmware's duration value."""
    elapsed_seconds = firmware_milliseconds_to_seconds(elapsed_milliseconds)
    duration_seconds = firmware_milliseconds_to_seconds(duration_milliseconds)

    return min(elapsed_seconds, duration_seconds)
