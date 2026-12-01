import hashlib
import unittest
from pathlib import Path

from dac_volume import (
    DacCall,
    I2cWrite,
    dac_op1_writes,
    dac_op2_writes,
    dac_op3_writes,
    mengine_volume_calls,
)


DRIVER = Path(__file__).resolve().parents[2] / "analysis" / "community" / "fw" / "drv_dac.drv"
DRIVER_SHA256 = "a3d21100a8fd324a77c08aaecf444ddc4f66ace56bd9dfbdc228e508ef956a33"
CONSTANT_WRITE = I2cWrite(0x34, 0x58, 0xEA, 0xBD, 2)


class Operation2Tests(unittest.TestCase):
    def amplifier_value(self, argument):
        return dac_op2_writes(argument)[1].byte1

    def test_zero_mutes_and_small_values_pass_through(self):
        self.assertEqual(self.amplifier_value(0), 0xC0)
        for argument in (1, 5, 26):
            self.assertEqual(self.amplifier_value(argument), argument)

    def test_above_26_the_step_is_halved(self):
        self.assertEqual(self.amplifier_value(27), 0x1A)
        self.assertEqual(self.amplifier_value(28), 0x1B)
        self.assertEqual(self.amplifier_value(31), 0x1C)
        self.assertEqual(self.amplifier_value(40), 0x21)

    def test_every_call_starts_with_the_codec_constant(self):
        for argument in (0, 7, 255):
            self.assertEqual(dac_op2_writes(argument)[0], CONSTANT_WRITE)

    def test_rejects_non_byte_arguments(self):
        with self.assertRaises(ValueError):
            dac_op2_writes(256)


class Operation3Tests(unittest.TestCase):
    def test_probe_values(self):
        expected = {
            0: (0xC0, 0x00),
            1: (0xF8, 0x00),
            50: (0xF9, 0xF0),
            81: (0xFB, 0x30),
            100: (0xFB, 0xF0),
            101: (0xFB, 0xF0),
            255: (0x02, 0x00),
        }
        for argument, (high, low) in expected.items():
            with self.subTest(argument=argument):
                self.assertEqual(
                    dac_op3_writes(argument),
                    (I2cWrite(0x34, 0x56, high, low, 2),),
                )


class Operation1Tests(unittest.TestCase):
    def test_runs_operation_two_then_three(self):
        self.assertEqual(
            dac_op1_writes(40),
            dac_op2_writes(40) + dac_op3_writes(40),
        )


class MengineVolumeTests(unittest.TestCase):
    def test_mode_two_uses_full_percent(self):
        self.assertEqual(
            mengine_volume_calls(2, 10),
            (DacCall(3, 100), DacCall(2, 10)),
        )

    def test_mode_one_uses_81_percent(self):
        self.assertEqual(
            mengine_volume_calls(1, 10),
            (DacCall(3, 0x51), DacCall(2, 10)),
        )

    def test_other_modes_use_the_volume_as_percent(self):
        for mode in (0, 3):
            self.assertEqual(
                mengine_volume_calls(mode, 25),
                (DacCall(3, 25), DacCall(2, 25)),
            )


class DriverIdentityTests(unittest.TestCase):
    def test_driver_table_has_nine_bank_a0_entries(self):
        if not DRIVER.is_file():
            self.skipTest("drv_dac.drv is not available")

        data = DRIVER.read_bytes()
        if hashlib.sha256(data).hexdigest() != DRIVER_SHA256:
            self.skipTest("drv_dac.drv has an unexpected SHA-256")

        from driver_bank_table import UnitBankImage

        image = UnitBankImage(data)
        words = [
            int.from_bytes(data[0xA28 + index * 4 : 0xA2C + index * 4], "little")
            for index in range(9)
        ]
        self.assertEqual(data[0xA00 + 0x28 : 0xA00 + 0x2C], (0x1B009255).to_bytes(4, "little"))
        self.assertEqual(words[2], 0x1B00915D)
        self.assertEqual(words[3], 0x1B0091E5)
        offsets = [image.resolve(word).file_offset for word in words]
        self.assertEqual(offsets[2], 0xC5C)
        self.assertEqual(offsets[3], 0xCE4)


if __name__ == "__main__":
    unittest.main()
