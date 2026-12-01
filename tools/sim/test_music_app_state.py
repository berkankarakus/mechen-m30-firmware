import unittest

from tools.sim.music_app_state import (
    FMENGINE_APP_ID,
    MANAGER_APP_ID,
    MANAGER_STATE_MESSAGE,
    MUSIC_PLAY_MODE_MESSAGE,
    MusicAppStateBytes,
    apply_music_app_state_update,
    manager_message_request,
    play_mode_message_request,
)


class MusicAppStateTests(unittest.TestCase):
    def test_update_maps_recovered_app_ids_to_raw_primary_byte(self):
        initial = MusicAppStateBytes(primary=0x55, secondary=0x66)

        mengine = apply_music_app_state_update(initial, 0x0D, 2)
        fmengine = apply_music_app_state_update(initial, 0x0E, 2)
        other = apply_music_app_state_update(initial, 0x05, 2)

        self.assertEqual(mengine, MusicAppStateBytes(primary=1, secondary=0x66))
        self.assertEqual(fmengine, MusicAppStateBytes(primary=2, secondary=0x66))
        self.assertEqual(other, MusicAppStateBytes(primary=0, secondary=0x66))

    def test_mode_zero_leaves_state_bytes_unchanged(self):
        initial = MusicAppStateBytes(primary=0x55, secondary=0x66)

        result = apply_music_app_state_update(initial, 0x0E, 0)

        self.assertEqual(result, initial)

    def test_mode_one_clears_only_secondary_state_byte(self):
        initial = MusicAppStateBytes(primary=0x55, secondary=0x66)

        result = apply_music_app_state_update(initial, 0x0E, 1)

        self.assertEqual(result, MusicAppStateBytes(primary=0x55, secondary=0))

    def test_out_of_range_app_id_returns_without_state_writes(self):
        initial = MusicAppStateBytes(primary=0x55, secondary=0x66)

        result = apply_music_app_state_update(initial, 0x13, 2)

        self.assertEqual(result, initial)

    def test_primary_value_two_requests_manager_message(self):
        request = manager_message_request(MusicAppStateBytes(primary=2, secondary=0))

        self.assertEqual(request.app_id, MANAGER_APP_ID)
        self.assertEqual(request.message_id, MANAGER_STATE_MESSAGE)
        self.assertEqual(request.parameter, FMENGINE_APP_ID)

    def test_other_primary_values_do_not_request_manager_message(self):
        for value in (None, 0, 1, 3, 0xFF):
            with self.subTest(value=value):
                request = manager_message_request(
                    MusicAppStateBytes(primary=value, secondary=0)
                )

                self.assertIsNone(request)

    def test_play_mode_message_only_adds_force_bit_for_flag_0x4000(self):
        base = play_mode_message_request(0x10, 0)
        unrelated_flag = play_mode_message_request(0x10, 0x20)
        forced = play_mode_message_request(0x10, 0x4000)
        existing_bit = play_mode_message_request(0x40, 0x4000)
        mode4_callback = play_mode_message_request(0x04, 0x4000)

        self.assertEqual(base.message_id, MUSIC_PLAY_MODE_MESSAGE)
        self.assertEqual(base.payload_byte, 0x10)
        self.assertEqual(unrelated_flag.payload_byte, 0x10)
        self.assertEqual(forced.payload_byte, 0x50)
        self.assertEqual(existing_bit.payload_byte, 0x40)
        self.assertEqual(mode4_callback.payload_byte, 0x44)

    def test_play_mode_message_rejects_values_outside_encoded_widths(self):
        with self.assertRaises(ValueError):
            play_mode_message_request(0x100, 0)

        with self.assertRaises(ValueError):
            play_mode_message_request(0, -1)

    def test_state_bytes_and_arguments_are_validated(self):
        with self.assertRaises(ValueError):
            MusicAppStateBytes(primary=0x100, secondary=0)

        for value in (-1, 0x100):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    apply_music_app_state_update(
                        MusicAppStateBytes(primary=0, secondary=0), value, 0
                    )


if __name__ == "__main__":
    unittest.main()
