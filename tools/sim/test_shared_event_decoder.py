import unittest

from tools.sim.shared_event_decoder import (
    EventDecodeResult,
    MAINMENU_EQ_EVENT_MAP,
    MAINMENU_INDIRECT_EVENT_TABLES_BY_CALLBACK,
    MAINMENU_LOCAL_EVENT_MAPS_BY_ADDRESS,
    SHARED_EVENT_MAPS_BY_ADDRESS,
    SHARED_FALLBACK_EVENT_MAP,
    decode_shared_event,
)
from tools.sim.menu_selection_events import (
    NUMERIC_DECREMENT_EVENT,
    NUMERIC_INCREMENT_EVENT,
    NUMERIC_ACCEPT_RETURN,
    NUMERIC_CANCEL_RETURN,
    NEXT_SELECTION_EVENT,
    PREVIOUS_SELECTION_EVENT,
    NumericMenuEventResult,
    SelectionEventResult,
    apply_numeric_menu_event,
    apply_wrapped_selection_event,
)


def descriptor(event_type, event_mask, *, active=0):
    return bytes((active, 0, event_type, 0)) + event_mask.to_bytes(2, "little")


def record(event_type, event_mask, output_code):
    return (
        bytes((event_type, 0))
        + event_mask.to_bytes(2, "little")
        + output_code.to_bytes(2, "little")
    )


class SharedEventDecoderTests(unittest.TestCase):
    def test_numeric_menu_event_map_updates_value_and_reports_callback(self):
        table = SHARED_EVENT_MAPS_BY_ADDRESS[0x48554750]
        cases = (
            (0x05, 0x0800, NUMERIC_INCREMENT_EVENT),
            (0x0B, 0x2000, NUMERIC_INCREMENT_EVENT),
            (0x06, 0x0800, NUMERIC_DECREMENT_EVENT),
            (0x0A, 0x2000, NUMERIC_DECREMENT_EVENT),
        )

        for event_type, event_mask, expected_code in cases:
            with self.subTest(event_type=event_type, event_mask=event_mask):
                decoded = decode_shared_event(
                    descriptor(event_type, event_mask),
                    0,
                    table,
                )
                self.assertEqual(decoded.output_code, expected_code)

                transition = apply_numeric_menu_event(
                    decoded.output_code,
                    mode=0,
                    value=8,
                    minimum=2,
                    maximum=12,
                    step=3,
                    shared_limit=10,
                )

                expected_value = 11 if expected_code == NUMERIC_INCREMENT_EVENT else 5
                self.assertEqual(
                    transition,
                    NumericMenuEventResult(8, expected_value, 1, expected_value, 0),
                )

    def test_numeric_menu_modes_select_bounds_and_update_callbacks(self):
        mode_zero = apply_numeric_menu_event(0x2501, 0, 8, 2, 12, 3, 10)
        mode_one = apply_numeric_menu_event(0x2501, 1, 11, 2, 12, 3, 10)
        mode_two_decrement = apply_numeric_menu_event(0x2502, 2, 8, 2, 12, 3, 10)

        self.assertEqual(mode_zero.value_after, 11)
        self.assertEqual(mode_zero.update_callback_value, 11)
        self.assertEqual(mode_one.value_after, 14)
        self.assertEqual(mode_one.update_callback_value, 14)
        self.assertEqual(mode_two_decrement.value_after, 5)
        self.assertIsNone(mode_two_decrement.update_callback_value)

    def test_numeric_menu_accept_and_cancel_events_return_distinct_status_codes(self):
        accepted = apply_numeric_menu_event(0x2504, 0, 8, 2, 12, 3, 10)
        cancelled = apply_numeric_menu_event(0x2503, 0, 8, 2, 12, 3, 10)

        self.assertEqual(accepted.value_after, 8)
        self.assertEqual(accepted.return_code, NUMERIC_ACCEPT_RETURN)
        self.assertEqual(cancelled.value_after, 8)
        self.assertEqual(cancelled.return_code, NUMERIC_CANCEL_RETURN)

    def test_numeric_menu_events_stop_at_the_observed_current_value_limits(self):
        increment_at_shared_limit = apply_numeric_menu_event(0x2501, 0, 10, 2, 12, 3, 10)
        increment_at_row_limit = apply_numeric_menu_event(0x2501, 1, 12, 2, 12, 3, 10)
        decrement_at_minimum = apply_numeric_menu_event(0x2502, 0, 2, 2, 12, 3, 10)

        self.assertEqual(increment_at_shared_limit.value_after, 10)
        self.assertEqual(increment_at_shared_limit.refresh_flag, 0)
        self.assertEqual(increment_at_row_limit.value_after, 12)
        self.assertEqual(increment_at_row_limit.refresh_flag, 0)
        self.assertEqual(decrement_at_minimum.value_after, 2)
        self.assertEqual(decrement_at_minimum.refresh_flag, 0)

    def test_numeric_menu_model_rejects_unmeasured_modes_and_ignores_other_codes(self):
        self.assertIsNone(apply_numeric_menu_event(0x2505, 0, 1, 0, 5, 1, 5))

        with self.assertRaises(ValueError):
            apply_numeric_menu_event(0x2501, 3, 1, 0, 5, 1, 5)

        with self.assertRaises(ValueError):
            apply_numeric_menu_event(0x2501, 0, 1, 0, 5, 1, 256)

    def test_recovered_list_navigation_codes_update_index_and_wrap(self):
        table_addresses = (0x48554618, 0x48554714)
        cases = (
            (0x02, 0x0800, 0, PREVIOUS_SELECTION_EVENT, 4, 3),
            (0x03, 0x0800, 3, NEXT_SELECTION_EVENT, 4, 0),
            (0x02, 0x0800, 2, PREVIOUS_SELECTION_EVENT, 4, 1),
            (0x03, 0x0800, 2, NEXT_SELECTION_EVENT, 4, 3),
        )

        for table_address in table_addresses:
            table = SHARED_EVENT_MAPS_BY_ADDRESS[table_address]
            for event_type, event_mask, index, expected_code, count, expected_index in cases:
                with self.subTest(table=hex(table_address), index=index, code=expected_code):
                    decoded = decode_shared_event(
                        descriptor(event_type, event_mask),
                        0x5555,
                        table,
                    )
                    self.assertEqual(decoded.output_code, expected_code)

                    transition = apply_wrapped_selection_event(
                        decoded.output_code,
                        count,
                        index,
                    )

                    self.assertEqual(
                        transition,
                        SelectionEventResult(index, expected_index, 1, 0),
                    )

    def test_list_navigation_model_rejects_invalid_state_and_ignores_other_codes(self):
        self.assertIsNone(apply_wrapped_selection_event(0x2003, 4, 1))

        with self.assertRaises(ValueError):
            apply_wrapped_selection_event(NEXT_SELECTION_EVENT, 0, 0)

        with self.assertRaises(ValueError):
            apply_wrapped_selection_event(PREVIOUS_SELECTION_EVENT, 4, 4)

    def test_recovered_mainmenu_event_maps_decode_each_record(self):
        expected_records = {
            0x48554618: (
                (0x02, 0x3800, 0x2001),
                (0x0B, 0x2000, 0x2001),
                (0x03, 0x3800, 0x2002),
                (0x0A, 0x2000, 0x2002),
                (0x07, 0x0400, 0x2003),
                (0x80, 0x0400, 0x2004),
            ),
            0x48554680: ((0x04, 0x0400, 0x0000),),
            0x4855468C: (
                (0x02, 0x3800, 0x2602),
                (0x0B, 0x2000, 0x2601),
                (0x03, 0x3800, 0x2601),
                (0x0A, 0x2000, 0x2602),
                (0x07, 0x0400, 0x2603),
                (0x80, 0x0400, 0x2604),
                (0x80, 0x1000, 0x0108),
            ),
            0x485546BC: (
                (0x01, 0x0400, 0x2901),
                (0x03, 0x3800, 0x2903),
                (0x0A, 0x2000, 0x2904),
                (0x02, 0x3800, 0x2904),
                (0x0B, 0x2000, 0x2903),
                (0x07, 0x0400, 0x2905),
                (0x80, 0x0400, 0x2906),
            ),
            0x485546EC: (),
            0x485546F4: (
                (0x02, 0x3800, 0x2A02),
                (0x03, 0x3800, 0x2A01),
                (0x80, 0x0400, 0x2A07),
                (0x07, 0x0400, 0x2A07),
            ),
            0x48554714: (
                (0x02, 0x3800, 0x2001),
                (0x0B, 0x2000, 0x2001),
                (0x03, 0x3800, 0x2002),
                (0x0A, 0x2000, 0x2002),
                (0x07, 0x0400, 0x2003),
                (0x80, 0x0400, 0x2004),
                (0x81, 0x1000, 0x0000),
                (0x7F, 0x3F00, 0x0000),
                (0x04, 0x0400, 0x0000),
            ),
            0x48554750: (
                (0x05, 0x3800, 0x2501),
                (0x0B, 0x2000, 0x2501),
                (0x06, 0x3800, 0x2502),
                (0x0A, 0x2000, 0x2502),
                (0x01, 0x0400, 0x2504),
                (0x07, 0x0400, 0x2504),
                (0x80, 0x0400, 0x2504),
                (0x04, 0x1800, 0x0000),
            ),
            0x40055004: (
                (0x02, 0x2800, 0x2C02),
                (0x0A, 0x2000, 0x2C02),
                (0x03, 0x2800, 0x2C01),
                (0x0B, 0x2000, 0x2C01),
                (0x07, 0x0400, 0x2C03),
                (0x80, 0x0400, 0x2C05),
            ),
        }

        all_tables = {
            **SHARED_EVENT_MAPS_BY_ADDRESS,
            **MAINMENU_LOCAL_EVENT_MAPS_BY_ADDRESS,
        }

        self.assertEqual(set(all_tables), set(expected_records))
        self.assertEqual(
            MAINMENU_INDIRECT_EVENT_TABLES_BY_CALLBACK,
            {0x48A14600: 0x48554680},
        )
        indirect_table_address = MAINMENU_INDIRECT_EVENT_TABLES_BY_CALLBACK[0x48A14600]
        indirect_result = decode_shared_event(
            descriptor(0x04, 0x0400),
            0x5555,
            SHARED_EVENT_MAPS_BY_ADDRESS[indirect_table_address],
        )
        self.assertEqual(indirect_result, EventDecodeResult(0, 0))

        for address, records in expected_records.items():
            table = all_tables[address]
            with self.subTest(table_address=hex(address)):
                for event_type, event_mask, expected_code in records:
                    result = decode_shared_event(
                        descriptor(event_type, event_mask),
                        0x5555,
                        table,
                    )
                    expected_result = (
                        EventDecodeResult(1, expected_code)
                        if expected_code != 0
                        else EventDecodeResult(0, 0)
                    )

                    self.assertEqual(result, expected_result)

                self.assertTrue(table.endswith(b"\x00\x00\x00\x00\x00\x00"))

        self.assertEqual(
            SHARED_EVENT_MAPS_BY_ADDRESS[0x485546EC],
            b"\x00\x00\x00\x00\x00\x00",
        )
        empty_table_result = decode_shared_event(
            descriptor(0x7F, 0x0100),
            0x5555,
            SHARED_EVENT_MAPS_BY_ADDRESS[0x485546EC],
        )
        self.assertEqual(empty_table_result, EventDecodeResult(1, 0x0024))

    def test_mainmenu_eq_event_table_maps_all_seven_recovered_records(self):
        cases = (
            (0x01, 0x0400, 0x2901),
            (0x03, 0x0800, 0x2903),
            (0x0A, 0x2000, 0x2904),
            (0x02, 0x1000, 0x2904),
            (0x0B, 0x2000, 0x2903),
            (0x07, 0x0400, 0x2905),
            (0x80, 0x0400, 0x2906),
        )

        for event_type, event_mask, expected_code in cases:
            with self.subTest(event_type=event_type, event_mask=event_mask):
                result = decode_shared_event(
                    descriptor(event_type, event_mask),
                    0,
                    MAINMENU_EQ_EVENT_MAP,
                )

                self.assertEqual(result, EventDecodeResult(1, expected_code))

    def test_shared_fallback_table_maps_recovered_event_records(self):
        cases = (
            (0x7F, 0x0100, 0x0024),
            (0x05, 0x0400, 0x0021),
            (0x06, 0x0400, 0x0021),
            (0x09, 0x0800, 0x2202),
            (0x08, 0x1000, 0x2201),
            (0x80, 0x1000, 0x0108),
        )

        for event_type, event_mask, expected_code in cases:
            with self.subTest(event_type=event_type, event_mask=event_mask):
                result = decode_shared_event(
                    descriptor(event_type, event_mask), 0, None
                )

                self.assertEqual(result, EventDecodeResult(1, expected_code))

    def test_matches_type_and_any_overlapping_mask_bit(self):
        table = record(3, 0x0014, 0x2903) + b"\x00"

        result = decode_shared_event(
            descriptor(3, 0x0004), 0x1234, table
        )

        self.assertEqual(result, EventDecodeResult(1, 0x2903))

    def test_skips_type_and_mask_mismatches_before_matching_record(self):
        table = (
            record(2, 0x0004, 0x1111)
            + record(3, 0x0002, 0x2222)
            + record(3, 0x0004, 0x3333)
            + b"\x00"
        )

        result = decode_shared_event(
            descriptor(3, 0x0004), 0x1234, table
        )

        self.assertEqual(result, EventDecodeResult(1, 0x3333))

    def test_inactive_descriptor_returns_without_touching_output(self):
        table = record(3, 0x0004, 0x2903) + b"\x00"

        result = decode_shared_event(
            descriptor(3, 0x0004, active=1), 0x1234, table
        )

        self.assertEqual(result, EventDecodeResult(0, 0x1234))

    def test_zero_result_in_caller_table_stops_before_fallback(self):
        caller_table = record(3, 0x0004, 0) + b"\x00"
        fallback_table = record(3, 0x0004, 0x4444) + b"\x00"

        result = decode_shared_event(
            descriptor(3, 0x0004), 0x1234, caller_table, fallback_table
        )

        self.assertEqual(result, EventDecodeResult(0, 0))

    def test_fallback_table_is_used_after_caller_table_misses(self):
        caller_table = record(2, 0x0004, 0x2222) + b"\x00"
        fallback_table = record(3, 0x0004, 0x4444) + b"\x00"

        result = decode_shared_event(
            descriptor(3, 0x0004), 0x1234, caller_table, fallback_table
        )

        self.assertEqual(result, EventDecodeResult(1, 0x4444))

    def test_zero_result_in_fallback_table_returns_success(self):
        fallback_table = record(3, 0x0004, 0) + b"\x00"

        result = decode_shared_event(
            descriptor(3, 0x0004), 0x1234, None, fallback_table
        )

        self.assertEqual(result, EventDecodeResult(1, 0))

    def test_no_match_preserves_output_code(self):
        table = record(2, 0x0004, 0x2222) + b"\x00"

        result = decode_shared_event(
            descriptor(3, 0x0004), 0x1234, table
        )

        self.assertEqual(result, EventDecodeResult(0, 0x1234))

    def test_rejects_truncated_descriptor_or_table(self):
        with self.assertRaises(ValueError):
            decode_shared_event(b"\x00", 0, b"\x00")

        with self.assertRaises(ValueError):
            decode_shared_event(descriptor(3, 1), 0, record(2, 1, 7))


if __name__ == "__main__":
    unittest.main()
