"""Decision model of MEngine file-switch and end-position decisions.

The file-switch function ``FUN_60191368`` and resident poller
``FUN_bfc11504`` were executed as MIPS16 p-code from hash-pinned stock and
community images (see ``docs/findings-mmm-bp-music-bridge.md``). Inputs and
external service results remain explicit: the poller's status command, MMIO,
and file-switch callee are synthetic; file-switch helper results are scripted
because their ROM-facing effects are not in the corpus. The model returns
decisions and observed state writes, not an audio or device effect.
"""

from __future__ import annotations

from dataclasses import dataclass


SWITCH_MODE_END_OF_TRACK = 4
PLAY_MODE_RESUME_COPY = 3
STATUS_OK = 0
STATUS_STOP_OR_READY_FAILED = 1
STATUS_ADVANCE_FAILED = 2
STATUS_PLAY_FAILED = 3
UINT32_MAX = 0xFFFFFFFF
END_POSITION_STEP_MS = 250
END_POSITION_WINDOW_MS = 5000
END_OF_TRACK_SWITCH_CALL = (0, 4, 0)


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


@dataclass(frozen=True)
class EndPositionPollResult:
    """One execution of the poller's near-end position decision block."""

    position_after: int
    file_switch_arguments: tuple[int, int, int] | None


@dataclass(frozen=True)
class EndPositionPollSequence:
    """Repeated executions while the poller's outer gates remain satisfied."""

    positions: tuple[int, ...]
    transition_poll: int | None


def mengine_end_position_poll(
    firmware_variant: str,
    position: int,
    total_time: int,
    mmio_flags: int,
    selector: int = 0,
) -> EndPositionPollResult:
    """Model the stock/community difference in MEngine's near-end poller.

    This decision block runs only after the poller has received status 0, seen
    engine state 2 or 4, and passed its byte-6 gate. Those outer conditions,
    the status query, and the eventual transition handler are not modeled.

    The values come from the community and stock ``mengine.ap`` resident
    ``FUN_bfc11504`` p-code probes. Selector zero uses the stock/community
    position rule and may call ``FUN_60191368`` with ``(0, 4, 0)``; selector
    one sends ``(0, 4, 2)``, and other tested nonzero selectors send
    ``(0, 3, 3)``. The MMIO value is an input; its physical meaning has not
    been recovered.
    """
    if firmware_variant not in ("community", "stock"):
        raise ValueError("firmware_variant must be 'community' or 'stock'")

    _validate_uint32(position, "position")
    _validate_uint32(total_time, "total_time")
    _validate_uint32(mmio_flags, "mmio_flags")
    _validate_byte(selector, "selector")

    if selector == 1:
        return EndPositionPollResult(position, (0, 4, 2))

    if selector != 0:
        return EndPositionPollResult(position, (0, 3, 3))

    threshold = (total_time - END_POSITION_WINDOW_MS) & UINT32_MAX
    near_end = threshold <= position

    if firmware_variant == "community":
        pad_position = (mmio_flags & 0x08) == 0 and near_end
    else:
        pad_position = position != total_time and not (position < threshold)

    if not pad_position:
        return EndPositionPollResult(position, END_OF_TRACK_SWITCH_CALL)

    next_position = min(position + END_POSITION_STEP_MS, total_time)

    return EndPositionPollResult(next_position, None)


def mengine_end_position_poll_sequence(
    firmware_variant: str,
    position: int,
    total_time: int,
    mmio_flags: int,
    poll_limit: int,
    selector: int = 0,
) -> EndPositionPollSequence:
    """Repeat the near-end decision with unchanged status and MMIO inputs.

    This intentionally models only repeated executions of the already
    identified branch. It assumes the status, engine-state, and byte-6 gates
    continue to pass on every poll; it does not model the task loop or the
    file-switch callee's result.
    """
    if not isinstance(poll_limit, int) or poll_limit <= 0:
        raise ValueError("poll_limit must be a positive integer")

    positions = [position]
    transition_poll = None

    for poll_number in range(1, poll_limit + 1):
        result = mengine_end_position_poll(
            firmware_variant,
            positions[-1],
            total_time,
            mmio_flags,
            selector,
        )
        positions.append(result.position_after)

        if result.file_switch_arguments is not None:
            transition_poll = poll_number
            break

    return EndPositionPollSequence(tuple(positions), transition_poll)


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


def _validate_uint32(value: int, name: str) -> None:
    if not isinstance(value, int) or not 0 <= value <= UINT32_MAX:
        raise ValueError(f"{name} must fit an unsigned 32-bit word")
