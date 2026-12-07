import hashlib
import unittest
from pathlib import Path

from dac_volume import (
    DEFAULT_USOUND_VOLUME_SELECTOR,
    DEFAULT_USOUND_AUXILIARY_VOLUME_VALUE,
    DacCall,
    I2cWrite,
    ModuleDispatchCall,
    MmioRegisterValue,
    ModuleOperation,
    OP_BOTH,
    USOUND_VOLUME_SELECTOR_CONFIG_ITEM,
    auddev_op2_register_values,
    auddev_op20_register_values,
    dac_op1_writes,
    dac_op2_writes,
    dac_op3_writes,
    mengine_volume_calls,
    usound_volume_dispatch_call,
    usound_volume_dispatch_target,
    usound_volume_calls,
    usound_volume_level,
)


DRIVER = Path(__file__).resolve().parents[2] / "analysis" / "community" / "fw" / "drv_dac.drv"
DRIVER_SHA256 = "a3d21100a8fd324a77c08aaecf444ddc4f66ace56bd9dfbdc228e508ef956a33"
CONFIG = Path(__file__).resolve().parents[2] / "analysis" / "community" / "fw" / "config.bin"
CONFIG_SHA256 = "900f814711f50446802ee36bcc2d1560df55b9d2fb4e2d964bb35004517b6d19"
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


class VolumeRangeTests(unittest.TestCase):
    """The volume byte at 0x9fc1a1c8+6 is a 0..100 value (music.ap FUN_40114c00 prints one to three digits)."""

    def test_amplifier_step_covers_zero_to_the_register_maximum(self):
        steps = [dac_op2_writes(volume)[1].byte1 for volume in range(0, 101)]
        self.assertEqual(steps[0], 0xC0)
        self.assertEqual(steps[1], 1)
        self.assertEqual(steps[100], 0x3F)
        unmuted = steps[1:]
        self.assertEqual(unmuted, sorted(unmuted))
        self.assertEqual(max(unmuted), 0x3F)

    def test_slope_halves_above_26(self):
        steps = [dac_op2_writes(volume)[1].byte1 for volume in range(1, 101)]
        self.assertEqual(steps[25], 26)
        self.assertEqual(steps[99] - steps[25], (100 - 26) // 2)

    def test_percent_gain_is_monotonic_up_to_100(self):
        words = [
            (write.byte1 << 8) | write.byte2
            for write in (dac_op3_writes(volume)[0] for volume in range(1, 101))
        ]
        signed = [word - 0x10000 if word & 0x8000 else word for word in words]
        self.assertEqual(signed, sorted(signed))
        self.assertEqual(words[-1], 0xFBF0)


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

    def test_zero_argument_requests_the_recorded_mute_and_zero_gain_writes(self):
        self.assertEqual(
            dac_op1_writes(0),
            (
                I2cWrite(0x34, 0x58, 0xEA, 0xBD, 2),
                I2cWrite(0xC0, 2, 0xC0, 0, 1),
                I2cWrite(0x34, 0x56, 0xC0, 0, 2),
            ),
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


class UsoundVolumeTests(unittest.TestCase):
    def test_raw_volume_words_map_to_the_observed_level_values(self):
        self.assertEqual(usound_volume_level(0xE3A0), 0)
        self.assertEqual(usound_volume_level(0xF1C8), 0x10)
        self.assertEqual(usound_volume_level(0xFFF0), 0x20)

    def test_raw_volume_values_outside_the_firmware_range_use_clamps(self):
        self.assertEqual(usound_volume_level(0xE39F), 0)
        self.assertEqual(usound_volume_level(0xFFF1), 100)
        self.assertEqual(
            usound_volume_calls(0xFFF1, changed=True, mode=1),
            (DacCall(OP_BOTH, 0),),
        )

    def test_changed_mode_one_volume_becomes_driver_op_one_call(self):
        self.assertEqual(
            usound_volume_calls(0xE3A0, changed=True, mode=1),
            (DacCall(OP_BOTH, 0xAA),),
        )
        self.assertEqual(
            usound_volume_calls(0xF1C8, changed=True, mode=1),
            (DacCall(OP_BOTH, 0x74),),
        )
        self.assertEqual(
            usound_volume_calls(0xFFF0, changed=True, mode=1),
            (DacCall(OP_BOTH, 0x3F),),
        )

    def test_unchanged_volume_does_not_call_the_dac(self):
        self.assertEqual(usound_volume_calls(0xE3A0, changed=False, mode=0), ())

    def test_non_mode_one_changed_volume_remains_unmodeled(self):
        with self.assertRaises(NotImplementedError):
            usound_volume_calls(0xF1C8, changed=True, mode=0)

    def test_config_selector_routes_to_observed_module_operations(self):
        expected = (
            ModuleOperation(0x0C, 0x02),
            ModuleOperation(0x0B, 0x01),
            ModuleOperation(0x0C, 0x14),
            ModuleOperation(0x0C, 0x02),
            ModuleOperation(0x0C, 0x02),
        )

        self.assertEqual(
            tuple(usound_volume_dispatch_target(selector) for selector in range(5)),
            expected,
        )
        self.assertEqual(
            usound_volume_dispatch_target(DEFAULT_USOUND_VOLUME_SELECTOR),
            ModuleOperation(0x0B, 0x01),
        )
        self.assertIsNone(usound_volume_dispatch_target(5))

    def test_config_selector_must_fit_one_byte(self):
        for selector in (-1, 256):
            with self.subTest(selector=selector):
                with self.assertRaises(ValueError):
                    usound_volume_dispatch_target(selector)

    def test_config_selector_calls_match_captured_register_arguments(self):
        expected = (
            ModuleDispatchCall(ModuleOperation(0x0C, 0x02), (7, 0xBE, 0)),
            ModuleDispatchCall(ModuleOperation(0x0B, 0x01), (0, 0, 0)),
            ModuleDispatchCall(ModuleOperation(0x0C, 0x14), (0x11, 0, 0)),
            ModuleDispatchCall(ModuleOperation(0x0C, 0x02), (7, 0xBE, 0)),
            ModuleDispatchCall(ModuleOperation(0x0C, 0x02), (7, 0xBE, 0)),
        )

        self.assertEqual(
            tuple(usound_volume_dispatch_call(selector) for selector in range(5)),
            expected,
        )
        self.assertEqual(
            usound_volume_dispatch_call(0).arguments[1],
            DEFAULT_USOUND_AUXILIARY_VOLUME_VALUE,
        )
        self.assertIsNone(usound_volume_dispatch_call(5))

    def test_auddev_volume_call_uses_the_current_auxiliary_value(self):
        self.assertEqual(
            usound_volume_dispatch_call(3, auxiliary_value=0x43),
            ModuleDispatchCall(ModuleOperation(0x0C, 0x02), (7, 0x43, 0)),
        )

    def test_auxiliary_value_must_fit_one_byte_when_used(self):
        with self.assertRaises(ValueError):
            usound_volume_dispatch_call(4, auxiliary_value=0x100)

    def test_unused_auxiliary_value_does_not_reject_other_selector_calls(self):
        self.assertEqual(
            usound_volume_dispatch_call(1, auxiliary_value=0x100),
            ModuleDispatchCall(ModuleOperation(0x0B, 0x01), (0, 0, 0)),
        )
        self.assertEqual(
            usound_volume_dispatch_call(2, auxiliary_value=0x100),
            ModuleDispatchCall(ModuleOperation(0x0C, 0x14), (0x11, 0, 0)),
        )


class AuddevSelectorOperationTests(unittest.TestCase):
    def test_operation_two_preserves_documented_register_bits(self):
        self.assertEqual(
            auddev_op2_register_values(7, 0xBE, 0xA5A50040, 0xDEADBE00, 0x12345600),
            (
                MmioRegisterValue(0xC0050024, 0x1C7),
                MmioRegisterValue(0xC0050014, 0xDEADBEBE),
                MmioRegisterValue(0xC0050018, 0x123456BE),
            ),
        )

    def test_operation_twenty_selects_and_publishes_bit_seventeen(self):
        self.assertEqual(
            auddev_op20_register_values(0x11, 0xAB100001, 0x55667788),
            (
                MmioRegisterValue(0xC016004C, 0xAB020000),
                MmioRegisterValue(0xC0160048, 0xAB020000),
            ),
        )

    def test_operation_twenty_clamps_selector_to_bit_twenty_three(self):
        self.assertEqual(
            auddev_op20_register_values(0x18, 0xAB100001, 0x55667788),
            (
                MmioRegisterValue(0xC016004C, 0xAB800000),
                MmioRegisterValue(0xC0160048, 0xAB800000),
            ),
        )

    def test_operation_twenty_does_not_publish_an_already_selected_bit(self):
        self.assertEqual(
            auddev_op20_register_values(0x17, 0xAB800000, 0x12345678),
            (
                MmioRegisterValue(0xC016004C, 0xAB800000),
                MmioRegisterValue(0xC0160048, 0x12345678),
            ),
        )

    def test_audio_device_arguments_and_registers_must_fit_words(self):
        with self.assertRaises(ValueError):
            auddev_op2_register_values(0x100000000, 0, 0, 0, 0)

        with self.assertRaises(ValueError):
            auddev_op20_register_values(0, 0, -1)

    def test_default_selector_matches_hash_pinned_config_item_one(self):
        config = CONFIG.read_bytes()
        self.assertEqual(hashlib.sha256(config).hexdigest(), CONFIG_SHA256)

        entry_offset = 0x10 + USOUND_VOLUME_SELECTOR_CONFIG_ITEM * 8
        payload_offset = int.from_bytes(config[entry_offset : entry_offset + 4], "little")
        payload_length = int.from_bytes(config[entry_offset + 4 : entry_offset + 8], "little")
        payload = config[payload_offset : payload_offset + payload_length]
        values = tuple(
            int.from_bytes(payload[offset : offset + 2], "little")
            for offset in range(0, len(payload), 2)
        )

        self.assertEqual(values, (1, 5, 0, 1, 2, 3, 4))
        self.assertEqual(values[0], DEFAULT_USOUND_VOLUME_SELECTOR)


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
