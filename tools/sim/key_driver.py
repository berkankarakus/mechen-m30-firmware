"""Evidence-backed ADC classification from the resident M30 key driver.

The driver supplies the normalized value table from RAM, so this module keeps
those values caller-provided and does not assign physical button names.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Sequence

from key_filter import (
    KEY_DOWN,
    KEY_HOLD,
    KEY_LONG_PRESS,
    KEY_RELEASE,
    KeyEvent,
)


ADC_SAMPLE_MASK = 0x7F
ADC_THRESHOLDS: tuple[int, ...] = (0x03, 0x18, 0x2A, 0x3A, 0x4A, 0x5F, 0x6F)
UNMAPPED_KEY_VALUE = 0xFF
SPECIAL_RELEASE_INPUT = 0x30
SPECIAL_INPUT_32 = 0x32
SPECIAL_INPUT_34 = 0x34
SPECIAL_EVENT_KEY_0C = 0x0C
SPECIAL_EVENT_KEY_0D = 0x0D
EXPORT6_STATUS_QUERY_MASK = 0x80
EXPORT6_STATE_GATE_MASK = 0x01
EXPORT6_MESSAGE_GATE_MASK = 0x02
EXPORT6_MESSAGE_ID = 0x00B0
EXPORT5_ID_0C_OPERATION_VALUES: tuple[int, ...] = (
    0x00,
    0x01,
    0x02,
    0x04,
    0x06,
    0x08,
    0x0A,
    0x14,
    0x1E,
    0x28,
    0x3C,
)
EXPORT5_ID_0C_RAM_OFFSET = 0x358
EXPORT5_ID_0C_STATE_MAX = 0x0B


@dataclass(frozen=True)
class AdcClassification:
    """One normalized result without assigning a physical key name."""

    sampled_value: int
    normalized_value: int
    override_applied: bool


@dataclass(frozen=True)
class KeyDriverExport6Result:
    """Caller-visible status query and message from key.drv export slot 6."""

    queried_status: bool
    message_id: int | None


@dataclass(frozen=True)
class KeyDriverExport5Id0cResult:
    """Raw caller-side transition observed for export-5 key ID 0x0c."""

    operation_0x3a_argument: int
    ram_offset: int
    ram_value: int


def key_driver_export5_id0c_transition(value: int) -> KeyDriverExport5Id0cResult:
    """Model export-5's measured ID-0x0c value transform, without naming it.

    The hash-pinned MIPS16 probe swept all input bytes. Values 0 through 10
    index an observed operation-argument table; higher values pass 0x55 to
    operation 0x3a. The same path stores the input capped at 11 in driver RAM.
    The operation's device meaning and the semantics of its MMIO writes remain
    unknown and are deliberately outside this model.
    """
    if not 0 <= value <= 0xFF:
        raise ValueError("export-5 value must fit an unsigned byte")

    if value < len(EXPORT5_ID_0C_OPERATION_VALUES):
        operation_argument = EXPORT5_ID_0C_OPERATION_VALUES[value]
    else:
        operation_argument = 0x55

    return KeyDriverExport5Id0cResult(
        operation_0x3a_argument=operation_argument,
        ram_offset=EXPORT5_ID_0C_RAM_OFFSET,
        ram_value=min(value, EXPORT5_ID_0C_STATE_MAX),
    )


def key_driver_export6_transition(
    input_mask: int,
    state_byte: int,
    status_query_result: int,
) -> KeyDriverExport6Result:
    """Model the observed export-6 caller branches with an injected service result.

    The p-code probe showed that input bit 7 requests a status query; input bit
    0 requests one when the state byte is nonzero. A query result of zero plus
    input bit 1 emits message ``0xb0``. The meaning of these inputs and the
    synthetic status service are not modeled.
    """
    if not 0 <= input_mask <= 0xFF:
        raise ValueError("export-6 input mask must fit an unsigned byte")

    if not 0 <= state_byte <= 0xFF:
        raise ValueError("export-6 state byte must fit an unsigned byte")

    if not 0 <= status_query_result <= 0xFFFFFFFF:
        raise ValueError("status query result must fit an unsigned word")

    queried_status = bool(input_mask & EXPORT6_STATUS_QUERY_MASK) or (
        bool(input_mask & EXPORT6_STATE_GATE_MASK) and state_byte != 0
    )
    message_id = None

    if (
        queried_status
        and input_mask & EXPORT6_MESSAGE_GATE_MASK
        and status_query_result == 0
    ):
        message_id = EXPORT6_MESSAGE_ID

    return KeyDriverExport6Result(
        queried_status=queried_status,
        message_id=message_id,
    )


def classify_adc_sample(
    sample: int,
    normalized_values: Sequence[int],
    *,
    override: bool = False,
    override_value: int | None = None,
) -> AdcClassification:
    """Apply the recovered threshold loop to one hardware sample.

    The firmware masks the hardware value to seven bits, returns the first
    RAM-table value whose threshold is greater than the sample, and returns
    ``0xff`` when no threshold matches. Its override path replaces the sample
    with zero and returns a separate RAM-table value; that value is explicit
    here because the driver does not initialize the table itself.
    """
    if not 0 <= sample <= 0xFF:
        raise ValueError("ADC sample must fit an unsigned byte")
    if len(normalized_values) != len(ADC_THRESHOLDS):
        raise ValueError("key normalization table must contain seven values")
    if any(not 0 <= value <= 0xFF for value in normalized_values):
        raise ValueError("normalized key values must fit an unsigned byte")
    if override_value is not None and not 0 <= override_value <= 0xFF:
        raise ValueError("override key value must fit an unsigned byte")

    if override:
        if override_value is None:
            raise ValueError("override path requires an explicit table value")

        return AdcClassification(0, override_value, True)

    sampled_value = sample & ADC_SAMPLE_MASK
    for threshold, normalized_value in zip(ADC_THRESHOLDS, normalized_values):
        if sampled_value < threshold:
            return AdcClassification(sampled_value, normalized_value, False)

    return AdcClassification(sampled_value, UNMAPPED_KEY_VALUE, False)


@dataclass
class KeyDriverRepeatState:
    """Translate normalized driver values into application key events."""

    previous_value: int = 0
    repeat_count: int = 0

    def process(self, normalized_value: int) -> KeyEvent | None:
        """Emit the event proven by the resident repeat-state function.

        A new value emits ``KEY_DOWN`` immediately.  The fifth consecutive
        sample emits ``KEY_LONG_PRESS`` and each later sample emits
        ``KEY_HOLD``.  The three special values are kept explicit because the
        resident function handles them before the generic value path.
        """
        if not 0 <= normalized_value <= 0xFF:
            raise ValueError("normalized key value must fit an unsigned byte")

        if normalized_value == self.previous_value:
            self.repeat_count += 1

            if self.repeat_count == 5:
                return KeyEvent(self.previous_value, KEY_LONG_PRESS)

            if self.repeat_count >= 6:
                return KeyEvent(self.previous_value, KEY_HOLD)

            return None

        if normalized_value == SPECIAL_RELEASE_INPUT:
            event = KeyEvent(self.previous_value, KEY_RELEASE)
            self.previous_value = 0
            self.repeat_count = 0

            return event

        if normalized_value == SPECIAL_INPUT_32:
            self.previous_value = 0
            self.repeat_count = 0

            return KeyEvent(SPECIAL_EVENT_KEY_0C, KEY_DOWN)

        if normalized_value == SPECIAL_INPUT_34:
            self.previous_value = 0
            self.repeat_count = 0

            return KeyEvent(SPECIAL_EVENT_KEY_0D, KEY_DOWN)

        self.previous_value = normalized_value
        self.repeat_count = 1

        return KeyEvent(normalized_value, KEY_DOWN)
