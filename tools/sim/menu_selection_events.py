"""State-only models for measured M30 shared menu event handlers."""

from __future__ import annotations

from dataclasses import dataclass


PREVIOUS_SELECTION_EVENT = 0x2001
NEXT_SELECTION_EVENT = 0x2002
NUMERIC_INCREMENT_EVENT = 0x2501
NUMERIC_DECREMENT_EVENT = 0x2502
NUMERIC_CANCEL_EVENT = 0x2503
NUMERIC_ACCEPT_EVENT = 0x2504
NUMERIC_CANCEL_RETURN = -0x7FEF
NUMERIC_ACCEPT_RETURN = -0x7FEC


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


@dataclass(frozen=True)
class NumericMenuEventResult:
    value_before: int
    value_after: int
    refresh_flag: int
    update_callback_value: int | None
    return_code: int


def apply_numeric_menu_event(
    event_code: int,
    mode: int,
    value: int,
    minimum: int,
    maximum: int,
    step: int,
    shared_limit: int,
) -> NumericMenuEventResult | None:
    """Model the measured 0x2501/0x2502 state writes from mainmenu.ap.

    Increment uses the shared byte limit in modes 0 and 2, and the row's
    maximum in mode 1. It checks the current value before adding one step, so
    the result can pass that limit. Decrement checks the row's minimum. The
    update callback receives the signed low byte after increments in all three
    modes, and after decrements only in modes 0 and 1.

    Community decompiles show mode 1 at music.ap ``FUN_40414c00`` and
    setting.ap ``FUN_40214c00``, plus mode 2 at setting.ap ``FUN_402d4c60``.
    A raw literal scan found the same target locations in stock AP images. This
    list records confirmed callers, not an exhaustive claim about computed
    call targets.
    """
    if event_code == NUMERIC_CANCEL_EVENT:
        return NumericMenuEventResult(value, value, 0, None, NUMERIC_CANCEL_RETURN)

    if event_code == NUMERIC_ACCEPT_EVENT:
        return NumericMenuEventResult(value, value, 0, None, NUMERIC_ACCEPT_RETURN)

    if event_code not in (NUMERIC_INCREMENT_EVENT, NUMERIC_DECREMENT_EVENT):
        return None

    if mode not in (0, 1, 2):
        raise ValueError("mode must be one of the observed values 0, 1, or 2")

    for field_name, field_value in (
        ("value", value),
        ("minimum", minimum),
        ("maximum", maximum),
        ("step", step),
    ):
        if not -0x8000 <= field_value <= 0x7FFF:
            raise ValueError(f"{field_name} must fit a signed 16-bit value")

    if not 0 <= shared_limit <= 0xFF:
        raise ValueError("shared_limit must fit an unsigned byte")

    value_after = value
    update_callback_value = None
    changed = False

    if event_code == NUMERIC_INCREMENT_EVENT:
        upper_limit = maximum if mode == 1 else shared_limit
        if value < upper_limit:
            value_after = _signed_short(value + step)
            update_callback_value = _signed_byte(value_after)
            changed = True
    elif value > minimum:
        value_after = _signed_short(value - step)
        if mode in (0, 1):
            update_callback_value = _signed_byte(value_after)
        changed = True

    return NumericMenuEventResult(
        value_before=value,
        value_after=value_after,
        refresh_flag=1 if changed else 0,
        update_callback_value=update_callback_value,
        return_code=0,
    )


def _signed_short(value: int) -> int:
    value &= 0xFFFF
    if value >= 0x8000:
        value -= 0x10000

    return value


def _signed_byte(value: int) -> int:
    value &= 0xFF
    if value >= 0x80:
        value -= 0x100

    return value
