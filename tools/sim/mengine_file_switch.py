"""Decision model of MEngine ``FUN_60191368`` (``mengine_file_switch``).

Source: MIPS16 p-code probe of ``analysis/community/fw/mengine.ap`` function
``FUN_60191368`` (see ``docs/findings-mmm-bp-music-bridge.md``). The callee
results (stop helper, readiness check, track advance, idle check, ``_play``)
remain inputs because their bodies reach ROM services that are not in the
corpus. The model returns decisions and observed shared-state writes, not any
audio or message effect.
"""

from __future__ import annotations

from dataclasses import dataclass


SWITCH_MODE_END_OF_TRACK = 4
PLAY_MODE_RESUME_COPY = 3
STATUS_OK = 0
STATUS_STOP_OR_READY_FAILED = 1
STATUS_ADVANCE_FAILED = 2
STATUS_PLAY_FAILED = 3


@dataclass(frozen=True)
class FileSwitchCallees:
    """Results of the callees; each is the boolean the decompile tests."""

    stop_succeeded: bool
    engine_ready: bool
    advance_succeeded: bool
    idle_check_true: bool
    play_succeeded: bool


@dataclass(frozen=True)
class FileSwitchResult:
    status: int
    music_active_path: bool
    mode_cell_written: int | None
    shared_control_byte_value: int | None
    idle_fields_cleared: bool
    resume_position_copied: bool
    play_called_with: int | None
    advance_calls: int


def mengine_file_switch(
    switch_mode: int,
    requested_mode: int,
    music_active: bool,
    callees: FileSwitchCallees,
) -> FileSwitchResult:
    """Return the decisions of one ``file_switch(param_1, switch_mode, requested_mode)``.

    ``music_active`` is the byte at ``0x9fc1a1c8 + 2`` equal to 1.
    """
    _validate_byte(switch_mode, "switch_mode")
    _validate_byte(requested_mode, "requested_mode")

    if not callees.stop_succeeded or not callees.engine_ready:
        return FileSwitchResult(
            STATUS_STOP_OR_READY_FAILED, False, None, None, False, False, None, 0
        )

    advance_calls = 1
    mode = requested_mode

    if not callees.advance_succeeded:
        if switch_mode != SWITCH_MODE_END_OF_TRACK:
            return FileSwitchResult(
                STATUS_ADVANCE_FAILED, False, None, None, False, False, None, advance_calls
            )

        if requested_mode != 2:
            advance_calls = 2

        mode = SWITCH_MODE_END_OF_TRACK

    if music_active:
        idle_fields_cleared = not callees.idle_check_true
        resume_position_copied = mode == PLAY_MODE_RESUME_COPY

        return FileSwitchResult(
            STATUS_OK,
            True,
            mode,
            0,
            idle_fields_cleared,
            resume_position_copied,
            None,
            advance_calls,
        )

    play_called_with = None
    status = STATUS_OK

    if mode != SWITCH_MODE_END_OF_TRACK:
        play_called_with = mode

        if not callees.play_succeeded:
            status = STATUS_PLAY_FAILED

    return FileSwitchResult(
        status, False, None, 1, False, False, play_called_with, advance_calls
    )


def _validate_byte(value: int, name: str) -> None:
    if not isinstance(value, int) or not 0 <= value <= 0xFF:
        raise ValueError(f"{name} must fit an unsigned byte")
