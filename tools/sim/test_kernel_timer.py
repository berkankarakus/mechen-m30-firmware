import unittest

from kernel_timer import KernelTimerInterval


class KernelTimerIntervalTests(unittest.TestCase):
    def test_zero_parameter_captures_scaled_baseline(self):
        timer = KernelTimerInterval(divisor=10)

        result = timer.invoke(parameter=0, raw_ticks=100)

        self.assertEqual(result, 20)
        self.assertEqual(timer.baseline, 20)

    def test_nonzero_parameter_returns_scaled_elapsed_interval(self):
        timer = KernelTimerInterval(divisor=10)
        timer.invoke(parameter=0, raw_ticks=100)

        result = timer.invoke(parameter=1, raw_ticks=160)

        self.assertEqual(result, 12)
        self.assertEqual(timer.baseline, 20)

    def test_elapsed_interval_accounts_for_scaled_counter_wrap(self):
        divisor = 10
        maximum_scaled_ticks = ((0xFFFFFFFF // divisor) * 2) & 0xFFFFFFFF
        timer = KernelTimerInterval(
            divisor=divisor,
            baseline=maximum_scaled_ticks - 10,
        )

        result = timer.invoke(parameter=1, raw_ticks=20)

        self.assertEqual(result, 14)

    def test_rejects_zero_or_out_of_range_divisor(self):
        for divisor in (0, -1, 0x100):
            with self.subTest(divisor=divisor):
                with self.assertRaises(ValueError):
                    KernelTimerInterval(divisor=divisor)

    def test_rejects_values_outside_encoded_word_width(self):
        timer = KernelTimerInterval(divisor=10)

        with self.assertRaises(ValueError):
            timer.invoke(parameter=-1, raw_ticks=0)

        with self.assertRaises(ValueError):
            timer.invoke(parameter=0, raw_ticks=0x100000000)


if __name__ == "__main__":
    unittest.main()
