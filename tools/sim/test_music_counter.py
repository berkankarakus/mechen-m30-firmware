import unittest

from music_counter import (
    UINT32_MAX,
    firmware_milliseconds_to_seconds,
    firmware_progress_seconds,
    firmware_time_components,
)


class FirmwareMusicCounterTests(unittest.TestCase):
    def test_millisecond_conversion_uses_unsigned_firmware_word(self):
        self.assertEqual(firmware_milliseconds_to_seconds(0), 0)
        self.assertEqual(firmware_milliseconds_to_seconds(999), 0)
        self.assertEqual(firmware_milliseconds_to_seconds(1_000), 1)
        self.assertEqual(firmware_milliseconds_to_seconds(83_999), 83)
        self.assertEqual(firmware_milliseconds_to_seconds(UINT32_MAX), 4_294_967)

        with self.assertRaises(ValueError):
            firmware_milliseconds_to_seconds(-1)

        with self.assertRaises(ValueError):
            firmware_milliseconds_to_seconds(UINT32_MAX + 1)

    def test_time_fields_match_the_verified_firmware_payload_layout(self):
        self.assertEqual(firmware_time_components(83_000), (0, 1, 23))
        self.assertEqual(firmware_time_components(372_300_000), (103, 25, 0))
        self.assertEqual(firmware_time_components(UINT32_MAX), (1193, 2, 47))

    def test_progress_seconds_clamp_elapsed_to_duration(self):
        self.assertEqual(firmware_progress_seconds(400_000, 372_300), 372)
        self.assertEqual(firmware_progress_seconds(83_000, 372_300_000), 83)
        self.assertEqual(firmware_progress_seconds(0, 0), 0)


if __name__ == "__main__":
    unittest.main()
