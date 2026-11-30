"""Narrow M30 model for the music-app state byte and manager message request.

The numeric fields remain unnamed because their product meaning is unknown.
The model covers only the stores and message condition visible in the
hash-matched music.ap decompile; queue delivery and manager-side services are
outside this model.
"""

from __future__ import annotations

from dataclasses import dataclass


MUSIC_AP_MAX_APP_ID = 0x12
MENGINE_APP_ID = 0x0D
FMENGINE_APP_ID = 0x0E
MANAGER_APP_ID = 8
MANAGER_STATE_MESSAGE = 0x0204
MUSIC_PLAY_MODE_MESSAGE = 0x0304
MUSIC_PLAY_MODE_FLAG_WORD = 0x9FC15418
MUSIC_PLAY_MODE_FORCE_BIT = 0x4000


@dataclass(frozen=True)
class MusicAppStateBytes:
    """The two bytes written or read at offsets 0 and 2 of the state object."""

    primary: int | None
    secondary: int | None

    def __post_init__(self) -> None:
        self._validate_optional_byte(self.primary, "primary")
        self._validate_optional_byte(self.secondary, "secondary")

    @staticmethod
    def _validate_optional_byte(value: int | None, name: str) -> None:
        if value is not None and not 0 <= value <= 0xFF:
            raise ValueError(f"{name} must be an unsigned byte or None")


@dataclass(frozen=True)
class ManagerMessageRequest:
    """A message the extracted music code asks the app queue to deliver."""

    app_id: int
    message_id: int
    parameter: int


@dataclass(frozen=True)
class PlayModeMessageRequest:
    """Raw one-byte request emitted by music.ap ``FUN_40614f30``."""

    message_id: int
    payload_byte: int


def apply_music_app_state_update(
    current: MusicAppStateBytes,
    param_1: int,
    param_2: int,
) -> MusicAppStateBytes:
    """Apply the observed writes from music.ap ``FUN_48414600``.

    ``param_1`` and ``param_2`` intentionally keep their recovered argument
    names. Calls with ``param_1 > 0x12`` return before changing this state
    object. Other per-app record writes performed by the function are not
    represented here.
    """
    _validate_byte(param_1, "param_1")
    _validate_byte(param_2, "param_2")

    if param_1 > MUSIC_AP_MAX_APP_ID:
        return current

    if param_2 == 0:
        return current

    if param_2 == 1:
        return MusicAppStateBytes(current.primary, 0)

    if param_1 == MENGINE_APP_ID:
        return MusicAppStateBytes(1, current.secondary)

    if param_1 == FMENGINE_APP_ID:
        return MusicAppStateBytes(2, current.secondary)

    return MusicAppStateBytes(0, current.secondary)


def manager_message_request(state: MusicAppStateBytes) -> ManagerMessageRequest | None:
    """Return the observed ``0x204`` request when the primary byte equals 2."""
    if state.primary != 2:
        return None

    return ManagerMessageRequest(
        MANAGER_APP_ID,
        MANAGER_STATE_MESSAGE,
        FMENGINE_APP_ID,
    )


def play_mode_message_request(
    mode_byte: int,
    state_flags: int,
) -> PlayModeMessageRequest:
    """Build the observed 0x304 payload without assigning product semantics.

    ``FUN_40614f30`` ORs bit 0x40 into its input byte only when bit 0x4000
    is set in the word at ``0x9fc15418``. The message sender and its effect
    are outside this host model.
    """
    _validate_byte(mode_byte, "mode_byte")

    if not isinstance(state_flags, int) or not 0 <= state_flags <= 0xFFFFFFFF:
        raise ValueError("state_flags must fit an unsigned 32-bit value")

    payload_byte = mode_byte
    if state_flags & MUSIC_PLAY_MODE_FORCE_BIT:
        payload_byte |= 0x40

    return PlayModeMessageRequest(MUSIC_PLAY_MODE_MESSAGE, payload_byte)


def _validate_byte(value: int, name: str) -> None:
    if not 0 <= value <= 0xFF:
        raise ValueError(f"{name} must fit an unsigned byte")
