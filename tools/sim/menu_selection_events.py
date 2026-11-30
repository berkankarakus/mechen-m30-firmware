"""Verified index-state changes from the M30 shared menu event handlers."""

from __future__ import annotations

from dataclasses import dataclass


PREVIOUS_SELECTION_EVENT = 0x2001
NEXT_SELECTION_EVENT = 0x2002


@dataclass(frozen=True)
class SelectionEventResult:
    previous_index: int
    selected_index: int
    refresh_flag: int
    return_code: int


def apply_wrapped_selection_event(
    event_code: int,
    item_count: int,
    selected_index: int,
) -> SelectionEventResult | None:
    """Model the selected-index fields written for event codes 0x2001/0x2002.

    Both recovered handlers save the old index, wrap at either end, set their
    caller's refresh byte to one, and return zero. UI redraw and timer calls are
    outside this state-only model.
    """
    if event_code not in (PREVIOUS_SELECTION_EVENT, NEXT_SELECTION_EVENT):
        return None

    if not 1 <= item_count <= 0xFF:
        raise ValueError("item_count must be a nonzero byte")

    if not 0 <= selected_index < item_count:
        raise ValueError("selected_index must refer to an existing item")

    if event_code == PREVIOUS_SELECTION_EVENT:
        next_index = item_count - 1 if selected_index == 0 else selected_index - 1
    else:
        next_index = 0 if selected_index == item_count - 1 else selected_index + 1

    return SelectionEventResult(
        previous_index=selected_index,
        selected_index=next_index,
        refresh_flag=1,
        return_code=0,
    )
