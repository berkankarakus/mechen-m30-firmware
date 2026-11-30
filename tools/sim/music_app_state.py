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


def _validate_byte(value: int, name: str) -> None:
    if not 0 <= value <= 0xFF:
        raise ValueError(f"{name} must fit an unsigned byte")
