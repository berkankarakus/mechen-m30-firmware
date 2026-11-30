"""Bounded byte-state model of MEngine's play-mode transition callback."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class MengineModeTransition:
    initial_state_byte: int
    requested_mode: int
    final_state_byte: int
    system_helper_arguments: tuple[int, int, int, int] | None


def apply_mengine_mode_transition(
    state_byte: int,
    requested_mode: int,
    state_plus_7: int,
    state_plus_8: int,
) -> MengineModeTransition:
    """Model the observed +5 write and conditional system-helper call.

    The model covers requested modes 0..3, which were executed in the
    hash-pinned MIPS16 probe. It does not model callback side effects or the
    ROM helper's behavior; only the helper arguments are returned.
    """
    _validate_byte(state_byte, "state_byte")
    _validate_byte(state_plus_7, "state_plus_7")
    _validate_byte(state_plus_8, "state_plus_8")

    if not isinstance(requested_mode, int) or not 0 <= requested_mode <= 3:
        raise ValueError("requested_mode must be one of the probed values 0..3")

    old_state_is_not_mode_one = _is_not_mode_one(state_byte)
    final_state_byte = (state_byte & 0xF0) | requested_mode
    new_state_is_not_mode_one = _is_not_mode_one(final_state_byte)

    system_helper_arguments = None
    if (
        old_state_is_not_mode_one
        and not new_state_is_not_mode_one
        and requested_mode == 1
    ):
        system_helper_arguments = (state_plus_8, 0, 0, 1)
    elif (
        not old_state_is_not_mode_one
        and new_state_is_not_mode_one
        and requested_mode in (0, 3)
    ):
        system_helper_arguments = (state_plus_7, 0, state_plus_8, 0)

    return MengineModeTransition(
        initial_state_byte=state_byte,
        requested_mode=requested_mode,
        final_state_byte=final_state_byte,
        system_helper_arguments=system_helper_arguments,
    )


def _is_not_mode_one(state_byte: int) -> bool:
    return (state_byte & 0x80) != 0 or (state_byte & 0x0F) != 1


def _validate_byte(value: int, name: str) -> None:
    if not isinstance(value, int) or not 0 <= value <= 0xFF:
        raise ValueError(f"{name} must fit an unsigned byte")
