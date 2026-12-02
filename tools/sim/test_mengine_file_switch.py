import unittest

from mengine_file_switch import (
    FileSwitchCallees,
    STATUS_ADVANCE_FAILED,
    STATUS_OK,
    STATUS_PLAY_FAILED,
    STATUS_STOP_OR_READY_FAILED,
    mengine_file_switch,
)


def callees(**overrides: bool) -> FileSwitchCallees:
    values = dict(
        stop_succeeded=True,
        engine_ready=True,
        advance_succeeded=True,
        idle_check_true=True,
        play_succeeded=True,
    )
    values.update(overrides)

    return FileSwitchCallees(**values)


class MengineFileSwitchTests(unittest.TestCase):
    def test_stop_or_ready_failure_returns_one(self) -> None:
        for field in ("stop_succeeded", "engine_ready"):
            result = mengine_file_switch(4, 0, False, callees(**{field: False}))

            self.assertEqual(result.status, STATUS_STOP_OR_READY_FAILED)
            self.assertEqual(result.advance_calls, 0)
            self.assertIsNone(result.shared_control_byte_value)

    def test_advance_failure_outside_end_of_track_returns_two(self) -> None:
        result = mengine_file_switch(1, 0, False, callees(advance_succeeded=False))

        self.assertEqual(result.status, STATUS_ADVANCE_FAILED)
        self.assertIsNone(result.play_called_with)
        self.assertIsNone(result.shared_control_byte_value)

    def test_end_of_track_advance_failure_forces_mode_four(self) -> None:
        result = mengine_file_switch(4, 0, True, callees(advance_succeeded=False))

        self.assertEqual(result.mode_cell_written, 4)
        self.assertEqual(result.advance_calls, 2)

    def test_end_of_track_with_requested_two_skips_second_advance(self) -> None:
        result = mengine_file_switch(4, 2, True, callees(advance_succeeded=False))

        self.assertEqual(result.advance_calls, 1)
        self.assertEqual(result.mode_cell_written, 4)

    def test_music_active_writes_cell_and_does_not_play(self) -> None:
        result = mengine_file_switch(4, 3, True, callees())

        self.assertEqual(result.status, STATUS_OK)
        self.assertTrue(result.music_active_path)
        self.assertEqual(result.mode_cell_written, 3)
        self.assertEqual(result.shared_control_byte_value, 0)
        self.assertFalse(result.idle_fields_cleared)
        self.assertTrue(result.resume_position_copied)
        self.assertIsNone(result.play_called_with)

    def test_idle_check_false_clears_idle_fields_and_shared_control_byte(self) -> None:
        result = mengine_file_switch(
            4,
            0,
            True,
            callees(idle_check_true=False),
        )

        self.assertEqual(result.shared_control_byte_value, 0)
        self.assertTrue(result.idle_fields_cleared)

    def test_inactive_path_sets_shared_control_byte_even_if_play_fails(self) -> None:
        result = mengine_file_switch(1, 0, False, callees(play_succeeded=False))

        self.assertEqual(result.status, STATUS_PLAY_FAILED)
        self.assertEqual(result.shared_control_byte_value, 1)
        self.assertFalse(result.idle_fields_cleared)

    def test_music_inactive_plays_unless_mode_four(self) -> None:
        played = mengine_file_switch(1, 0, False, callees())
        ended = mengine_file_switch(4, 4, False, callees())

        self.assertEqual(played.play_called_with, 0)
        self.assertIsNone(ended.play_called_with)

    def test_play_failure_returns_three(self) -> None:
        result = mengine_file_switch(1, 0, False, callees(play_succeeded=False))

        self.assertEqual(result.status, STATUS_PLAY_FAILED)

    def test_rejects_out_of_range_bytes(self) -> None:
        with self.assertRaises(ValueError):
            mengine_file_switch(256, 0, False, callees())


if __name__ == "__main__":
    unittest.main()
