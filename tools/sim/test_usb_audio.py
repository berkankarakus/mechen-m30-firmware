import unittest

from usb_audio import UsbAudioContract, UsbAudioControlState, patch_usound_descriptors
from dac_volume import DacCall, I2cWrite


def make_device_descriptor() -> bytes:
    descriptor = bytearray(18)
    descriptor[0:2] = bytes((18, 1))
    descriptor[8:12] = bytes((0xD6, 0x10, 0x00, 0xDD))
    descriptor[14:17] = bytes((1, 2, 3))
    return bytes(descriptor)


def make_configuration_descriptor() -> bytes:
    descriptor = bytearray(0x8A)
    descriptor[0:2] = bytes((9, 2))
    descriptor[0x36] = 1
    descriptor[0x58:0x5A] = bytes((2, 16))
    descriptor[0x5B:0x5E] = bytes((0x80, 0xBB, 0x00))
    descriptor[0x65:0x67] = bytes((0xC8, 0x00))
    return bytes(descriptor)


def make_config_items() -> dict[int, bytes]:
    return {
        0x107: b"0x10D6\0",
        0x108: b"0xdd01\0",
        0x10C: b"M30\0",
        0x10F: b"USB AUDIO\0",
        0x114: bytes((3, 0, 0, 0)),
        0x115: bytes((0,)),
    }


class UsbAudioContractTests(unittest.TestCase):
    def setUp(self) -> None:
        self.contract = UsbAudioContract()

    def test_descriptor_values_are_evidence_backed(self) -> None:
        self.assertEqual((self.contract.vendor_id, self.contract.product_id), (0x10D6, 0xDD00))
        self.assertEqual((self.contract.channels, self.contract.sample_width_bits), (2, 16))
        self.assertEqual(self.contract.sample_rate_hz, 48_000)
        self.assertEqual((self.contract.iso_out_endpoint, self.contract.packet_bytes), (1, 200))
        self.assertEqual(self.contract.hid_in_endpoint, 0x82)

    def test_packet_is_fifty_stereo_frames(self) -> None:
        self.assertEqual(self.contract.frame_bytes, 4)
        self.assertEqual(self.contract.frames_per_packet, 50)
        self.assertEqual(self.contract.validate_packet(bytes(200)), 50)

    def test_descriptor_patch_builds_a_24_bit_96_khz_contract(self) -> None:
        config_items = make_config_items()
        config_items[0x115] = bytes((1,))
        descriptor_patch = patch_usound_descriptors(
            make_device_descriptor(),
            make_configuration_descriptor(),
            config_items,
        )

        contract = UsbAudioContract.from_descriptor_patch(descriptor_patch)

        self.assertEqual(contract.sample_width_bits, 24)
        self.assertEqual(contract.sample_rate_hz, 96_000)
        self.assertEqual(contract.packet_bytes, 800)
        self.assertEqual(contract.frames_per_packet, 133)
        self.assertEqual(contract.validate_packet(bytes(798)), 133)
        with self.assertRaises(ValueError):
            contract.validate_packet(bytes(800))

    def test_packet_capacity_accepts_short_complete_frames(self) -> None:
        self.assertEqual(self.contract.validate_packet(bytes()), 0)
        self.assertEqual(self.contract.validate_packet(bytes(196)), 49)
        self.assertEqual(self.contract.validate_packet(bytes(200)), 50)

    def test_packet_capacity_rejects_oversized_and_partial_frames(self) -> None:
        with self.assertRaises(ValueError):
            self.contract.validate_packet(bytes(201))

        with self.assertRaises(ValueError):
            self.contract.validate_packet(bytes(198))

    def test_descriptor_advertises_one_sample_rate(self) -> None:
        self.assertTrue(self.contract.accepts_sample_rate(48_000))
        self.assertFalse(self.contract.accepts_sample_rate(44_100))
        self.assertFalse(self.contract.accepts_sample_rate(96_000))

    def test_frequency_set_cur_does_not_change_get_cur_descriptor_rate(self) -> None:
        for requested_rate in (0, 32_000, 44_100, 48_000, 96_000, 0xFFFFFF):
            with self.subTest(requested_rate=requested_rate):
                state = UsbAudioControlState(contract=self.contract)
                state.set_current_sample_rate(
                    requested_rate.to_bytes(3, byteorder="little")
                )

                self.assertEqual(state.requested_sample_rate_hz, requested_rate)
                self.assertTrue(state.frequency_set)
                self.assertTrue(state.frequency_changed)
                self.assertEqual(
                    state.get_current_sample_rate(),
                    bytes((0x80, 0xBB, 0x00)),
                )

    def test_driver_frequency_status_reports_khz_until_acknowledged(self) -> None:
        cases = (
            (0, 0),
            (999, 0),
            (1_000, 1),
            (1_001, 1),
            (32_000, 32),
            (44_100, 44),
            (48_000, 48),
            (96_000, 96),
            (0xFFFFFF, 16_777),
        )

        for requested_rate, expected_khz in cases:
            with self.subTest(requested_rate=requested_rate):
                state = UsbAudioControlState(contract=self.contract)
                state.set_current_sample_rate(
                    requested_rate.to_bytes(3, byteorder="little")
                )

                self.assertEqual(
                    state.get_driver_frequency_status(),
                    (expected_khz, True),
                )

                state.acknowledge_driver_frequency_change()

                self.assertEqual(
                    state.get_driver_frequency_status(),
                    (expected_khz, False),
                )
                self.assertEqual(
                    state.get_current_sample_rate(),
                    bytes((0x80, 0xBB, 0x00)),
                )

    def test_frequency_get_cur_uses_selected_descriptor_rate(self) -> None:
        contract = UsbAudioContract(sample_rate_hz=96_000)
        state = UsbAudioControlState(contract=contract)

        self.assertEqual(state.get_current_sample_rate(), bytes((0x00, 0x77, 0x01)))

    def test_feature_unit_range_requests_return_observed_s16_values(self) -> None:
        state = UsbAudioControlState(contract=self.contract)

        self.assertEqual(state.get_feature_unit_range(0x82), bytes.fromhex("a0 e3"))
        self.assertEqual(state.get_feature_unit_range(0x83), bytes.fromhex("f0 ff"))
        self.assertEqual(state.get_feature_unit_range(0x84), bytes.fromhex("30 00"))

    def test_feature_unit_range_rejects_unobserved_requests(self) -> None:
        state = UsbAudioControlState(contract=self.contract)

        with self.assertRaises(ValueError):
            state.get_feature_unit_range(0x81)

    def test_current_mute_and_volume_values_round_trip(self) -> None:
        state = UsbAudioControlState(contract=self.contract)
        controls = (
            (0x09, 0x0100, bytes((0x01,))),
            (0x0B, 0x0100, bytes((0x00,))),
            (0x09, 0x0200, bytes.fromhex("34 12")),
            (0x09, 0x0201, bytes.fromhex("78 56")),
            (0x09, 0x0202, bytes.fromhex("bc 9a")),
        )

        for entity, selector_and_channel, value in controls:
            state.set_current_control(entity, selector_and_channel, value)
            self.assertEqual(
                state.get_current_control(entity, selector_and_channel),
                value,
            )

    def test_set_cur_volume_maps_to_the_observed_usound_dac_call(self) -> None:
        state = UsbAudioControlState(contract=self.contract)
        cases = (
            (0xE3A0, 0xAA),
            (0xF1C8, 0x74),
            (0xFFF0, 0x3F),
            (0xFFF1, 0x00),
        )

        for raw_volume, expected_dac_value in cases:
            with self.subTest(raw_volume=raw_volume):
                state.set_current_control(
                    0x09,
                    0x0200,
                    raw_volume.to_bytes(2, "little"),
                )

                self.assertEqual(
                    state.get_usound_volume_dac_calls(changed=True, mode=1),
                    (DacCall(1, expected_dac_value),),
                )

        self.assertEqual(
            state.get_usound_volume_dac_calls(changed=False, mode=1),
            (),
        )

    def test_set_cur_volume_composes_to_observed_dac_i2c_arguments(self) -> None:
        state = UsbAudioControlState(contract=self.contract)
        state.set_current_control(
            0x09,
            0x0200,
            bytes.fromhex("c8 f1"),
        )

        self.assertEqual(
            state.get_usound_volume_i2c_writes(changed=True, mode=1),
            (
                I2cWrite(0x34, 0x58, 0xEA, 0xBD, 2),
                I2cWrite(0xC0, 2, 0x47, 0, 1),
                I2cWrite(0x34, 0x56, 0xFC, 0x90, 2),
            ),
        )

        self.assertEqual(
            state.get_usound_volume_i2c_writes(changed=False, mode=1),
            (),
        )

    def test_current_control_rejects_unobserved_slots_and_wrong_widths(self) -> None:
        state = UsbAudioControlState(contract=self.contract)

        with self.assertRaises(ValueError):
            state.set_current_control(0x0A, 0x0100, bytes((0x01,)))

        with self.assertRaises(ValueError):
            state.set_current_control(0x09, 0x0200, bytes((0x01,)))

    def test_frequency_set_cur_requires_three_payload_bytes(self) -> None:
        state = UsbAudioControlState(contract=self.contract)

        with self.assertRaises(ValueError):
            state.set_current_sample_rate(bytes((0x00, 0x7D)))

    def test_only_observed_control_request_codes_are_marked(self) -> None:
        self.assertTrue(self.contract.control_request_is_observed(0x21))
        self.assertTrue(self.contract.control_request_is_observed(0x22))
        self.assertFalse(self.contract.control_request_is_observed(0x01))

    def test_descriptor_patch_matches_configured_vid_pid_and_strings(self) -> None:
        result = patch_usound_descriptors(
            make_device_descriptor(),
            make_configuration_descriptor(),
            make_config_items(),
        )

        self.assertEqual(result.device_descriptor[8:12], bytes((0xD6, 0x10, 0x01, 0xDD)))
        self.assertEqual(result.string_descriptor(1), bytes.fromhex("08 03 4d 00 33 00 30 00"))
        self.assertEqual(
            result.string_descriptor(2),
            bytes.fromhex("14 03 55 00 53 00 42 00 20 00 41 00 55 00 44 00 49 00 4f 00"),
        )
        self.assertEqual(result.sample_rate_hz, 48_000)
        self.assertEqual(result.configuration_descriptor[0x36], 3)
        self.assertEqual(result.configuration_descriptor[0x58:0x5A], bytes((2, 16)))
        self.assertEqual(result.configuration_descriptor[0x5B:0x5E], bytes((0x80, 0xBB, 0)))
        self.assertEqual(result.configuration_descriptor[0x65:0x67], bytes((0xC8, 0)))

    def test_descriptor_patch_selects_24_bit_96_khz_format(self) -> None:
        config_items = make_config_items()
        config_items[0x115] = bytes((1,))

        result = patch_usound_descriptors(
            make_device_descriptor(),
            make_configuration_descriptor(),
            config_items,
        )

        self.assertEqual(result.sample_rate_hz, 96_000)
        self.assertEqual(result.configuration_descriptor[0x58:0x5A], bytes((3, 24)))
        self.assertEqual(result.configuration_descriptor[0x5B:0x5E], bytes((0, 0x77, 1)))
        self.assertEqual(result.configuration_descriptor[0x65:0x67], bytes((0x20, 3)))

    def test_descriptor_patch_preserves_defaults_when_vid_pid_are_empty(self) -> None:
        config_items = make_config_items()
        config_items[0x107] = b"0x\0"
        config_items[0x108] = b"0x\0"

        result = patch_usound_descriptors(
            make_device_descriptor(),
            make_configuration_descriptor(),
            config_items,
        )

        self.assertEqual(result.device_descriptor[8:12], bytes((0xD6, 0x10, 0x00, 0xDD)))

    def test_descriptor_patch_applies_interface_flag_bit_one(self) -> None:
        config_items = make_config_items()
        config_items[0x114] = bytes((0, 0, 0, 0))

        result = patch_usound_descriptors(
            make_device_descriptor(),
            make_configuration_descriptor(),
            config_items,
        )

        self.assertEqual(result.configuration_descriptor[0x36], 1)

    def test_descriptor_patch_uses_only_interface_flag_bit_one(self) -> None:
        for interface_flags, expected_interface_count in ((0x01, 1), (0x02, 3)):
            with self.subTest(interface_flags=interface_flags):
                config_items = make_config_items()
                config_items[0x114] = bytes((interface_flags, 0, 0, 0))

                result = patch_usound_descriptors(
                    make_device_descriptor(),
                    make_configuration_descriptor(),
                    config_items,
                )

                self.assertEqual(
                    result.configuration_descriptor[0x36],
                    expected_interface_count,
                )

    def test_descriptor_patch_encodes_firmware_serial_as_utf16le(self) -> None:
        serial = b"M30-SERIAL-12345"

        result = patch_usound_descriptors(
            make_device_descriptor(),
            make_configuration_descriptor(),
            make_config_items(),
            firmware_serial=serial,
            firmware_serial_status=2,
        )

        expected_payload = b"".join(bytes((value, 0)) for value in serial)
        self.assertEqual(
            result.string_descriptor(3),
            bytes((len(expected_payload) + 2, 3)) + expected_payload,
        )
        self.assertEqual(result.device_descriptor[16], 3)

    def test_descriptor_patch_preserves_serial_index_when_status_skips_serial_lookup(self) -> None:
        result = patch_usound_descriptors(
            make_device_descriptor(),
            make_configuration_descriptor(),
            make_config_items(),
        )

        self.assertEqual(result.device_descriptor[16], 3)

        with self.assertRaises(KeyError):
            result.string_descriptor(3)

    def test_available_status_with_empty_serial_clears_serial_index(self) -> None:
        result = patch_usound_descriptors(
            make_device_descriptor(),
            make_configuration_descriptor(),
            make_config_items(),
            firmware_serial=b"",
            firmware_serial_status=1,
        )

        self.assertEqual(result.device_descriptor[16], 0)

        with self.assertRaises(KeyError):
            result.string_descriptor(3)

    def test_empty_string_value_produces_empty_usb_string_descriptor(self) -> None:
        config_items = make_config_items()
        config_items[0x10C] = b"\0"

        result = patch_usound_descriptors(
            make_device_descriptor(),
            make_configuration_descriptor(),
            config_items,
        )

        self.assertEqual(result.string_descriptor(1), bytes((2, 3)))

    def test_malformed_vid_pid_value_is_rejected(self) -> None:
        config_items = make_config_items()
        config_items[0x107] = b"0x1GZZ\0"

        with self.assertRaises(ValueError):
            patch_usound_descriptors(
                make_device_descriptor(),
                make_configuration_descriptor(),
                config_items,
            )


if __name__ == "__main__":
    unittest.main()
