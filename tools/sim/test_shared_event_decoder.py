import unittest

from tools.sim.shared_event_decoder import (
    EventDecodeResult,
    MAINMENU_EQ_EVENT_MAP,
    SHARED_FALLBACK_EVENT_MAP,
    decode_shared_event,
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
