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
    NEXT_SELECTION_EVENT,
    PREVIOUS_SELECTION_EVENT,
    SelectionEventResult,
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
