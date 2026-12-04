from __future__ import annotations

import unittest

from music_timer_callback import (
    EVENT_FLAG_CALLBACK,
    STATUS_FLAG_PHASE_COMPLETE,
    STATUS_FLAG_STATUS_QUALIFIED,
    MusicPeriodicCallbackState,
    advance_music_periodic_callback,
    consume_music_event_200,
    playback_start_counter,
    should_set_music_event_200,
)


class MusicPeriodicCallbackTests(unittest.TestCase):
    def test_successful_playback_start_resets_only_eof_counter(self) -> None:
        self.assertEqual(
            playback_start_counter(0x7B, file_setup_succeeded=True),
            0,
        )

    def test_failed_playback_start_preserves_eof_counter(self) -> None:
        self.assertEqual(
            playback_start_counter(0x7B, file_setup_succeeded=False),
            0x7B,
        )

    def test_event_200_gate_checks_status_count_and_progress(self):
        cases = (
            (4, 0, 700, 700, True),
            (4, 10, 700, 700, True),
            (4, 11, 700, 700, False),
            (4, 12, 700, 700, False),
            (4, 255, 700, 700, False),
            (4, 10, 699, 700, False),
            (3, 10, 700, 700, False),
        )

        for play_status, counter, last_progress, current_progress, expected in cases:
            with self.subTest(
                play_status=play_status,
                counter=counter,
                last_progress=last_progress,
                current_progress=current_progress,
            ):
                self.assertEqual(
                    should_set_music_event_200(
                        play_status,
                        counter,
                        last_progress,
                        current_progress,
                    ),
                    expected,
                )

    def test_pending_event_200_is_cleared_and_requests_playback_dispatch(self):
        self.assertEqual(consume_music_event_200(0x220), (0x20, True))

    def test_absent_event_200_leaves_flags_and_skips_playback_dispatch(self):
        self.assertEqual(consume_music_event_200(0x20), (0x20, False))

    def test_sets_event_flag_on_every_invocation(self) -> None:
        state = MusicPeriodicCallbackState(0, 0, 0, 0, 0, 7)

        next_state = advance_music_periodic_callback(state)

        self.assertEqual(next_state.phase, 1)
        self.assertEqual(next_state.event_flags, EVENT_FLAG_CALLBACK)
        self.assertEqual(next_state.status_flags, 0)
        self.assertEqual(next_state.counter, 7)

    def test_fourth_invocation_sets_phase_complete_flags(self) -> None:
        state = MusicPeriodicCallbackState(3, 0x20, 0x20, 3, 0, 7)

        next_state = advance_music_periodic_callback(state)

        self.assertEqual(next_state.phase, 0)
        self.assertEqual(next_state.event_flags, 0x20 | EVENT_FLAG_CALLBACK)
        self.assertEqual(
            next_state.status_flags,
            0x20 | STATUS_FLAG_PHASE_COMPLETE,
        )
        self.assertEqual(next_state.counter, 7)

    def test_counter_increments_only_for_play_status_four(self) -> None:
        for play_status in range(4):
            with self.subTest(play_status=play_status):
                state = MusicPeriodicCallbackState(3, 0, 0, play_status, 0, 7)

                next_state = advance_music_periodic_callback(state)

                self.assertEqual(next_state.counter, 7)

        state = MusicPeriodicCallbackState(3, 0, 0, 4, 0, 7)

        self.assertEqual(advance_music_periodic_callback(state).counter, 8)

    def test_status_qualified_flag_requires_nonzero_qualifier(self) -> None:
        for play_status in (0, 1):
            with self.subTest(play_status=play_status):
                state = MusicPeriodicCallbackState(3, 0, 0, play_status, 1, 7)

                next_state = advance_music_periodic_callback(state)

                self.assertEqual(
                    next_state.status_flags,
                    STATUS_FLAG_PHASE_COMPLETE,
                )

        state = MusicPeriodicCallbackState(3, 0, 0, 3, 1, 7)

        self.assertEqual(
            advance_music_periodic_callback(state).status_flags,
            STATUS_FLAG_PHASE_COMPLETE | STATUS_FLAG_STATUS_QUALIFIED,
        )

    def test_counter_wraps_as_an_unsigned_byte(self) -> None:
        overflow_state = MusicPeriodicCallbackState(3, 0, 0, 4, 0, 0xFF)

        self.assertEqual(advance_music_periodic_callback(overflow_state).counter, 0)

    def test_unobserved_phase_is_rejected(self) -> None:
        invalid_phase_state = MusicPeriodicCallbackState(4, 0, 0, 0, 0, 0)

        with self.assertRaises(ValueError):
            advance_music_periodic_callback(invalid_phase_state)


if __name__ == "__main__":
    unittest.main()
