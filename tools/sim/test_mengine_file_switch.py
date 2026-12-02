import unittest

from mengine_file_switch import (
    END_POSITION_STEP_MS,
    END_POSITION_WINDOW_MS,
    END_OF_TRACK_SWITCH_CALL,
    EndPositionPollSequence,
    EndPositionPollResult,
    FileSwitchCallees,
    STATUS_ADVANCE_FAILED,
    STATUS_OK,
    STATUS_PLAY_FAILED,
    STATUS_STOP_OR_READY_FAILED,
    mengine_end_position_poll,
    mengine_end_position_poll_sequence,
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


class MengineEndPositionPollTests(unittest.TestCase):
    def test_community_pads_near_end_when_mmio_bit_is_clear(self):
        result = mengine_end_position_poll("community", 99_000, 100_000, 0)

        self.assertEqual(
            result,
            EndPositionPollResult(99_000 + END_POSITION_STEP_MS, None),
        )

    def test_community_requests_transition_when_mmio_bit_is_set(self):
        result = mengine_end_position_poll("community", 99_000, 100_000, 0x08)

        self.assertEqual(result, EndPositionPollResult(99_000, END_OF_TRACK_SWITCH_CALL))

    def test_nonzero_selector_one_requests_mode_two_without_padding(self):
        for variant in ("community", "stock"):
            with self.subTest(variant=variant):
                result = mengine_end_position_poll(
                    variant,
                    99_000,
                    100_000,
                    0,
                    selector=1,
                )

                self.assertEqual(result, EndPositionPollResult(99_000, (0, 4, 2)))

    def test_other_nonzero_selector_requests_mode_three_without_padding(self):
        for variant in ("community", "stock"):
            for selector in (2, 3, 0xFF):
                with self.subTest(variant=variant, selector=selector):
                    result = mengine_end_position_poll(
                        variant,
                        99_000,
                        100_000,
                        0,
                        selector=selector,
                    )

                    self.assertEqual(result, EndPositionPollResult(99_000, (0, 3, 3)))

    def test_stock_pads_near_end_without_mmio_condition(self):
        result = mengine_end_position_poll("stock", 99_000, 100_000, 0x08)

        self.assertEqual(
            result,
            EndPositionPollResult(99_000 + END_POSITION_STEP_MS, None),
        )

    def test_stock_requests_transition_at_exact_end(self):
        result = mengine_end_position_poll("stock", 100_000, 100_000, 0)

        self.assertEqual(result, EndPositionPollResult(100_000, END_OF_TRACK_SWITCH_CALL))

    def test_community_bit_clear_stays_at_end_without_transition(self):
        result = mengine_end_position_poll_sequence(
            "community",
            99_000,
            100_000,
            0,
            8,
        )

        self.assertEqual(
            result,
            EndPositionPollSequence(
                (99_000, 99_250, 99_500, 99_750, 100_000, 100_000, 100_000, 100_000, 100_000),
                None,
            ),
        )

    def test_stock_transitions_on_poll_after_reaching_end(self):
        result = mengine_end_position_poll_sequence(
            "stock",
            99_000,
            100_000,
            0,
            8,
        )

        self.assertEqual(
            result,
            EndPositionPollSequence(
                (99_000, 99_250, 99_500, 99_750, 100_000, 100_000),
                5,
            ),
        )

    def test_community_bit_set_transitions_immediately_in_near_end_window(self):
        result = mengine_end_position_poll_sequence(
            "community",
            99_000,
            100_000,
            0x08,
            8,
        )

        self.assertEqual(
            result,
            EndPositionPollSequence((99_000, 99_000), 1),
        )

    def test_poll_sequence_requires_positive_limit(self):
        with self.assertRaises(ValueError):
            mengine_end_position_poll_sequence("stock", 99_000, 100_000, 0, 0)

    def test_both_variants_request_transition_outside_near_end_window(self):
        position = 100_000 - END_POSITION_WINDOW_MS - 1

        for variant in ("community", "stock"):
            with self.subTest(variant=variant):
                result = mengine_end_position_poll(variant, position, 100_000, 0)

                self.assertEqual(
                    result,
                    EndPositionPollResult(position, END_OF_TRACK_SWITCH_CALL),
                )

    def test_rejects_unknown_variant_and_values_outside_uint32(self):
        with self.assertRaises(ValueError):
            mengine_end_position_poll("other", 0, 1, 0)

        with self.assertRaises(ValueError):
            mengine_end_position_poll("stock", -1, 1, 0)

        with self.assertRaises(ValueError):
            mengine_end_position_poll("stock", 0, 1, 0x1_0000_0000)


if __name__ == "__main__":
    unittest.main()
