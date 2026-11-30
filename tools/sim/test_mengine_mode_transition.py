import unittest

from mengine_mode_transition import apply_mengine_mode_transition


class MengineModeTransitionTests(unittest.TestCase):
    def test_probed_mode_three_transition_preserves_upper_nibble(self):
        transition = apply_mengine_mode_transition(0xA0, 3, 0x27, 0x38)

        self.assertEqual(transition.final_state_byte, 0xA3)
        self.assertIsNone(transition.system_helper_arguments)

    def test_mode_three_from_mode_one_calls_helper_with_state_bytes(self):
        transition = apply_mengine_mode_transition(0x01, 3, 0x27, 0x38)

        self.assertEqual(transition.final_state_byte, 0x03)
        self.assertEqual(transition.system_helper_arguments, (0x27, 0, 0x38, 0))

    def test_mode_one_entry_calls_helper_with_alternate_argument_shape(self):
        transition = apply_mengine_mode_transition(0x00, 1, 0x27, 0x38)

        self.assertEqual(transition.final_state_byte, 0x01)
        self.assertEqual(transition.system_helper_arguments, (0x38, 0, 0, 1))

    def test_mode_two_does_not_call_system_helper(self):
        transition = apply_mengine_mode_transition(0x00, 2, 0x27, 0x38)

        self.assertEqual(transition.final_state_byte, 0x02)
        self.assertIsNone(transition.system_helper_arguments)

    def test_mode_zero_exit_from_mode_one_calls_helper(self):
        transition = apply_mengine_mode_transition(0x01, 0, 0x27, 0x38)

        self.assertEqual(transition.final_state_byte, 0x00)
        self.assertEqual(transition.system_helper_arguments, (0x27, 0, 0x38, 0))

    def test_rejects_unprobed_modes_and_non_byte_state(self):
        with self.assertRaises(ValueError):
            apply_mengine_mode_transition(0, 4, 0, 0)

        with self.assertRaises(ValueError):
            apply_mengine_mode_transition(0x100, 0, 0, 0)


if __name__ == "__main__":
    unittest.main()
