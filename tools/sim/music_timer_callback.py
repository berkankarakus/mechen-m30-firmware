"""Observed state updates from music.ap's periodic resident callback."""

from __future__ import annotations

from dataclasses import dataclass


CALLBACK_PHASES_PER_STATUS_UPDATE = 4
EVENT_FLAG_CALLBACK = 0x200
STATUS_FLAG_PHASE_COMPLETE = 0x80 | 0x400
STATUS_FLAG_STATUS_QUALIFIED = 0x10


@dataclass(frozen=True)
class MusicPeriodicCallbackState:
    phase: int
    event_flags: int
    status_flags: int
    play_status: int
    status_qualifier: int
    counter: int


def advance_music_periodic_callback(
    state: MusicPeriodicCallbackState,
) -> MusicPeriodicCallbackState:
    """Apply one observed callback invocation; timer registration is external.

    The p-code probe covers phase values 0..3 with a counter value of 7. It
    does not model the ROM timer service or counter overflow.
    """
    _validate_byte(state.phase, "phase")
    _validate_uint32(state.event_flags, "event_flags")
    _validate_uint32(state.status_flags, "status_flags")
    _validate_byte(state.play_status, "play_status")
    _validate_byte(state.status_qualifier, "status_qualifier")
    _validate_byte(state.counter, "counter")

    if state.phase >= CALLBACK_PHASES_PER_STATUS_UPDATE:
        raise ValueError("phase must be in the range 0..3")

    next_phase = state.phase + 1
    next_status_flags = state.status_flags
    next_counter = state.counter

    if next_phase == CALLBACK_PHASES_PER_STATUS_UPDATE:
        if state.counter == 0xFF and state.play_status == 4:
            raise ValueError("counter overflow behavior is not modeled")

        next_phase = 0
        next_status_flags |= STATUS_FLAG_PHASE_COMPLETE

        if state.play_status not in (0, 1) and state.status_qualifier != 0:
            next_status_flags |= STATUS_FLAG_STATUS_QUALIFIED

        if state.play_status == 4:
            next_counter += 1

    return MusicPeriodicCallbackState(
        phase=next_phase,
        event_flags=state.event_flags | EVENT_FLAG_CALLBACK,
        status_flags=next_status_flags,
        play_status=state.play_status,
        status_qualifier=state.status_qualifier,
        counter=next_counter,
    )


def playback_start_counter(
    counter: int,
    *,
    file_setup_succeeded: bool,
) -> int:
    """Return the observed EOF counter result without modeling other state."""
    if not isinstance(file_setup_succeeded, bool):
        raise ValueError("file_setup_succeeded must be a bool")

    _validate_byte(counter, "counter")

    if file_setup_succeeded:
        return 0

    return counter


def _validate_byte(value: int, name: str) -> None:
    if not isinstance(value, int) or not 0 <= value <= 0xFF:
        raise ValueError(f"{name} must fit an unsigned byte")


def _validate_uint32(value: int, name: str) -> None:
    if not isinstance(value, int) or not 0 <= value <= 0xFFFFFFFF:
        raise ValueError(f"{name} must fit an unsigned 32-bit word")
