import unittest

from key_driver import (
    ADC_THRESHOLDS,
    EXPORT5_RAM_OFFSETS,
    KeyDriverRepeatState,
    classify_adc_sample,
    key_driver_export5_transition,
    key_driver_export6_transition,
)
from key_filter import KEY_DOWN, KEY_HOLD, KEY_LONG_PRESS, KEY_RELEASE


class KeyDriverTests(unittest.TestCase):
    def setUp(self) -> None:
        self.normalized_values = (1, 2, 3, 4, 5, 6, 7)

    def test_thresholds_select_the_first_greater_entry(self):
        result = classify_adc_sample(ADC_THRESHOLDS[2] - 1, self.normalized_values)

        self.assertEqual(result.sampled_value, ADC_THRESHOLDS[2] - 1)
        self.assertEqual(result.normalized_value, 3)
        self.assertFalse(result.override_applied)

    def test_sample_is_masked_to_seven_bits_before_classification(self):
        result = classify_adc_sample(0x80 | 0x02, self.normalized_values)

        self.assertEqual(result.sampled_value, 2)
        self.assertEqual(result.normalized_value, 1)

    def test_unmatched_sample_returns_ff(self):
        result = classify_adc_sample(0x7F, self.normalized_values)

        self.assertEqual(result.normalized_value, 0xFF)

    def test_override_uses_an_explicit_external_table_value(self):
        result = classify_adc_sample(
            0x40,
            self.normalized_values,
            override=True,
            override_value=0x22,
        )

        self.assertEqual((result.sampled_value, result.normalized_value), (0, 0x22))
        self.assertTrue(result.override_applied)

    def test_new_value_emits_key_down_and_starts_repeat_count(self):
        state = KeyDriverRepeatState()

        event = state.process(0x12)

        self.assertEqual((event.key_code, event.event_type), (0x12, KEY_DOWN))
        self.assertEqual((state.previous_value, state.repeat_count), (0x12, 1))

    def test_fifth_and_later_identical_values_emit_repeat_events(self):
        state = KeyDriverRepeatState()

        self.assertIsNotNone(state.process(0x12))
        self.assertIsNone(state.process(0x12))
        self.assertIsNone(state.process(0x12))
        self.assertIsNone(state.process(0x12))

        long_press = state.process(0x12)
        hold = state.process(0x12)

        self.assertEqual(long_press.event_type, KEY_LONG_PRESS)
        self.assertEqual(hold.event_type, KEY_HOLD)

    def test_special_values_emit_their_proven_numeric_events(self):
        state = KeyDriverRepeatState(previous_value=0x12, repeat_count=3)

        release = state.process(0x30)
        event_0c = state.process(0x32)
        event_0d = state.process(0x34)

        self.assertEqual((release.key_code, release.event_type), (0x12, KEY_RELEASE))
        self.assertEqual((event_0c.key_code, event_0c.event_type), (0x0C, KEY_DOWN))
        self.assertEqual((event_0d.key_code, event_0d.event_type), (0x0D, KEY_DOWN))
        self.assertEqual((state.previous_value, state.repeat_count), (0, 0))

    def test_export6_emits_message_b0_for_observed_mask_and_zero_status(self):
        result = key_driver_export6_transition(0x82, 0, 0)

        self.assertTrue(result.queried_status)
        self.assertEqual(result.message_id, 0x00B0)

    def test_export6_suppresses_message_when_status_result_is_nonzero(self):
        result = key_driver_export6_transition(0x82, 0, 1)

        self.assertTrue(result.queried_status)
        self.assertIsNone(result.message_id)

    def test_export6_queries_status_without_emitting_message(self):
        result = key_driver_export6_transition(0x80, 0, 0)

        self.assertTrue(result.queried_status)
        self.assertIsNone(result.message_id)

    def test_export6_state_gate_requires_nonzero_state_byte(self):
        idle_result = key_driver_export6_transition(0x01, 0, 0)
        active_result = key_driver_export6_transition(0x01, 1, 0)

        self.assertFalse(idle_result.queried_status)
        self.assertTrue(active_result.queried_status)

    def test_export6_rejects_values_outside_observed_argument_widths(self):
        with self.assertRaises(ValueError):
            key_driver_export6_transition(0x100, 0, 0)

        with self.assertRaises(ValueError):
            key_driver_export6_transition(0, 0x100, 0)

        with self.assertRaises(ValueError):
            key_driver_export6_transition(0, 0, 0x100000000)

    def test_export5_matches_all_measured_ids_and_values(self):
        operation_values = (0, 1, 2, 4, 6, 8, 10, 0x14, 0x1E, 0x28, 0x3C)

        for key_id, ram_offset in EXPORT5_RAM_OFFSETS.items():
            for value in range(0x100):
                with self.subTest(key_id=key_id, value=value):
                    result = key_driver_export5_transition(key_id, value)
                    expected_argument = (
                        operation_values[value]
                        if value < len(operation_values)
                        else 0x55
                    )
                    expected_writes = ((ram_offset, min(value, 0x0B)),)
                    if key_id == 0x03:
                        expected_writes += ((ram_offset + 1, 0x10),)

                    self.assertEqual(result.operation_0x3a_argument, expected_argument)
                    self.assertEqual(result.ram_writes, expected_writes)

    def test_export5_rejects_unmeasured_ids_and_values_outside_byte_range(self):
        for key_id, value in ((0x05, 8), (0x03, -1), (0x0C, 0x100)):
            with self.subTest(key_id=key_id, value=value):
                with self.assertRaises(ValueError):
                    key_driver_export5_transition(key_id, value)


if __name__ == "__main__":
    unittest.main()
