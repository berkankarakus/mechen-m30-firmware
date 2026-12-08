import unittest

from auddev_dae_update import (
    BAND_BYTES,
    AudDevDaeBusyError,
    AudDevDaeState,
    apply_dae_update,
)
from dsp_model import DAE_CONFIG_BYTES
from m30_model import build_firmware_eq_structure


def rock_structure(dynamic_range: int) -> bytes:
    built = build_firmware_eq_structure(1, 7, bytes(DAE_CONFIG_BYTES)).structure
    data = bytearray(built)
    data[0x0C] = dynamic_range
    return bytes(data)


class RateGateTests(unittest.TestCase):
    def measure(self, dynamic_range, rate, eq_flag=0, drc_flag=1):
        state = AudDevDaeState(eq_flag, 0, drc_flag, bytes(BAND_BYTES))
        result = apply_dae_update(state, rock_structure(dynamic_range), rate)
        return (result.eq_flag_3a, result.busy_28, result.drc_flag_40)

    def test_probe_matrix_with_dynamic_range_enabled(self):
        self.assertEqual(self.measure(1, 48000), (1, 1, 1))
        self.assertEqual(self.measure(1, 48001), (0, 0, 0))
        self.assertEqual(self.measure(1, 96000), (0, 0, 0))

    def test_probe_matrix_with_dynamic_range_disabled(self):
        self.assertEqual(self.measure(0, 48000), (1, 1, 0))
        self.assertEqual(self.measure(0, 48001), (0, 0, 0))
        self.assertEqual(self.measure(0, 96000), (0, 0, 0))

    def test_previously_enabled_flag_is_cleared_above_48_khz_only(self):
        self.assertEqual(self.measure(0, 48000, eq_flag=1), (1, 1, 0))
        self.assertEqual(self.measure(0, 48001, eq_flag=1), (0, 0, 0))
        self.assertEqual(self.measure(0, 96000, eq_flag=1), (0, 0, 0))

    def test_bands_are_copied_at_every_rate(self):
        structure = rock_structure(0)
        for rate in (48000, 96000):
            with self.subTest(rate=rate):
                result = apply_dae_update(
                    AudDevDaeState(),
                    structure,
                    rate,
                )
                self.assertEqual(result.bands, structure[0x10:0x90])
                self.assertNotEqual(result.bands, bytes(BAND_BYTES))

    def test_band_flag_off_clears_the_eq_flag(self):
        structure = bytearray(rock_structure(0))
        structure[0x07] = 0
        result = apply_dae_update(
            AudDevDaeState(eq_flag_3a=1),
            bytes(structure),
            44100,
        )
        self.assertEqual(result.eq_flag_3a, 0)
        self.assertEqual(result.bands, bytes(BAND_BYTES))


class OutputGainGroupTests(unittest.TestCase):
    def test_enabled_group_maps_config_words_and_off_preserves_applied_state(self):
        structure = bytearray(rock_structure(0))
        structure[0xBA:0xBC] = (-5).to_bytes(2, "little", signed=True)
        structure[0xBC:0xBE] = (2).to_bytes(2, "little")
        structure[0xBE:0xC0] = (30).to_bytes(2, "little")

        enabled_state = apply_dae_update(
            AudDevDaeState(),
            bytes(structure),
            44100,
        )

        self.assertEqual(
            enabled_state.output_gain_state,
            bytes.fromhex("fbffffff020000001e000000"),
        )

        structure[0x0D] = 0
        off_state = apply_dae_update(
            enabled_state,
            bytes(structure),
            44100,
            delay_and_read_busy_gate=lambda: 0,
        )

        self.assertEqual(off_state.output_gain_state, enabled_state.output_gain_state)

    def test_output_gain_widths_match_the_probe_for_high_bit_values(self):
        structure = bytearray(rock_structure(0))
        structure[0xBA:0xBC] = (0x8001).to_bytes(2, "little")
        structure[0xBC:0xBE] = (0x8002).to_bytes(2, "little")
        structure[0xBE:0xC0] = (0x8003).to_bytes(2, "little")

        result = apply_dae_update(
            AudDevDaeState(),
            bytes(structure),
            44100,
        )

        self.assertEqual(
            result.output_gain_state,
            bytes.fromhex("0180ffff0280000003800000"),
        )


class UnmodeledPathTests(unittest.TestCase):
    def test_busy_entry_state_is_refused(self):
        with self.assertRaises(NotImplementedError):
            apply_dae_update(AudDevDaeState(busy_28=1), rock_structure(0), 44100)

    def test_busy_gate_cleared_by_one_synthetic_delay_resumes_update(self):
        delay_calls = 0

        def clear_gate_after_delay():
            nonlocal delay_calls
            delay_calls += 1
            return 0

        structure = rock_structure(0)
        result = apply_dae_update(
            AudDevDaeState(busy_28=1),
            structure,
            44100,
            delay_and_read_busy_gate=clear_gate_after_delay,
        )

        self.assertEqual(delay_calls, 1)
        self.assertEqual(result.bands, structure[0x10:0x90])
        self.assertEqual((result.eq_flag_3a, result.busy_28), (1, 1))

    def test_busy_gate_still_set_after_one_delay_returns_measured_failure(self):
        delay_calls = 0

        def keep_gate_set_after_delay():
            nonlocal delay_calls
            delay_calls += 1
            return 1

        with self.assertRaises(AudDevDaeBusyError) as context:
            apply_dae_update(
                AudDevDaeState(busy_28=1),
                rock_structure(0),
                44100,
                delay_and_read_busy_gate=keep_gate_set_after_delay,
            )

        self.assertEqual(delay_calls, 1)
        self.assertEqual(context.exception.return_code, -1)
        self.assertEqual(context.exception.delay_calls, 1)

    def test_busy_delay_callback_must_return_one_byte_gate_value(self):
        for invalid_gate in (-1, 0x100, "0"):
            with self.subTest(invalid_gate=invalid_gate):
                with self.assertRaises(ValueError):
                    apply_dae_update(
                        AudDevDaeState(busy_28=1),
                        rock_structure(0),
                        44100,
                        delay_and_read_busy_gate=lambda: invalid_gate,
                    )

    def test_speaker_compensation_is_refused(self):
        structure = bytearray(rock_structure(0))
        structure[0x08] = 1
        with self.assertRaises(NotImplementedError):
            apply_dae_update(AudDevDaeState(), bytes(structure), 44100)

    def test_two_record_speaker_compensation_keeps_tables_opaque(self):
        for source_flag, expected_source in ((0, "spk_comp.dat"), (1, "ram")):
            with self.subTest(source=expected_source):
                structure = bytearray(rock_structure(0))
                structure[0x08] = 1
                structure[0x93] = source_flag
                structure[0x94:0x96] = (2).to_bytes(2, "little")
                loader_calls = []
                first_table = b"first123"
                second_table = b"second!!"

                def load_tables(source, record_count):
                    loader_calls.append((source, record_count))

                    return first_table, second_table

                result = apply_dae_update(
                    AudDevDaeState(speaker_compensation_capacity=16),
                    bytes(structure),
                    48000,
                    load_speaker_compensation=load_tables,
                )

                self.assertEqual(loader_calls, [(expected_source, 2)])
                self.assertEqual(result.bands, structure[0x10:0x90])
                self.assertEqual(
                    result.speaker_compensation.source,
                    expected_source,
                )
                self.assertEqual(result.speaker_compensation.record_count, 2)
                self.assertEqual(result.speaker_compensation.first_table, first_table)
                self.assertEqual(result.speaker_compensation.second_table, second_table)

    def test_speaker_compensation_only_models_the_probed_count_and_file_capacity(self):
        structure = bytearray(rock_structure(0))
        structure[0x08] = 1
        structure[0x94:0x96] = (3).to_bytes(2, "little")
        loader = lambda source, count: (bytes(count * 4), bytes(count * 4))

        with self.assertRaises(NotImplementedError):
            apply_dae_update(
                AudDevDaeState(speaker_compensation_capacity=16),
                bytes(structure),
                48000,
                load_speaker_compensation=loader,
            )

    def test_speaker_compensation_rejects_unprobed_sample_rates(self):
        structure = bytearray(rock_structure(0))
        structure[0x08] = 1
        structure[0x94:0x96] = (2).to_bytes(2, "little")
        loader = lambda source, count: (bytes(count * 4), bytes(count * 4))

        with self.assertRaises(NotImplementedError):
            apply_dae_update(
                AudDevDaeState(speaker_compensation_capacity=16),
                bytes(structure),
                44100,
                load_speaker_compensation=loader,
            )

        structure[0x94:0x96] = (2).to_bytes(2, "little")
        with self.assertRaises(NotImplementedError):
            apply_dae_update(
                AudDevDaeState(speaker_compensation_capacity=1),
                bytes(structure),
                48000,
                load_speaker_compensation=loader,
            )

    def test_mode_one_exact_frequency_and_range_adjustments_match_probe(self):
        structure = bytearray(rock_structure(0))
        structure[0xC0:0xD8] = bytes(0x18)
        structure[0xCC:0xCE] = (80).to_bytes(2, "little")
        structure[0xCE:0xD0] = (2).to_bytes(2, "little", signed=True)
        structure[0xD0:0xD2] = (200).to_bytes(2, "little")
        structure[0xD2:0xD4] = (-3).to_bytes(2, "little", signed=True)
        structure[0xD4:0xD6] = (480).to_bytes(2, "little")
        structure[0xD6:0xD8] = (4).to_bytes(2, "little", signed=True)
        structure[0xC4:0xC6] = (200).to_bytes(2, "little")
        structure[0xC6:0xC8] = (25).to_bytes(2, "little", signed=True)
        structure[0xC8:0xCA] = (480).to_bytes(2, "little")
        structure[0xCA:0xCC] = (-15).to_bytes(2, "little", signed=True)

        result = apply_dae_update(AudDevDaeState(), bytes(structure), 44100)

        gains = [
            int.from_bytes(result.bands[offset + 4 : offset + 6], "little", signed=True)
            for offset in range(0, 7 * 8, 8)
        ]
        self.assertEqual(gains, [77, 52, -11, -25, -15, 25, 35])

    def test_mode_two_frequency_adjustment_wraps_as_an_unsigned_halfword(self):
        cases = (
            (0xFFFF, -1, 0),
            (0, 1, 0xFFFF),
        )

        for frequency, direction, expected in cases:
            with self.subTest(frequency=frequency, direction=direction):
                structure = bytearray(rock_structure(0))
                structure[0x10:0x90] = bytes(BAND_BYTES)
                structure[0x10:0x12] = frequency.to_bytes(2, "little")
                structure[0x16:0x18] = (2).to_bytes(2, "little")
                structure[0xC0:0xC2] = (1).to_bytes(2, "little", signed=True)
                structure[0xC2:0xC4] = direction.to_bytes(2, "little", signed=True)

                result = apply_dae_update(
                    AudDevDaeState(),
                    bytes(structure),
                    44100,
                )

                adjusted_frequency = int.from_bytes(result.bands[0:2], "little")
                self.assertEqual(adjusted_frequency, expected)

    def test_mode_one_gain_adjustment_wraps_as_a_signed_halfword(self):
        cases = (
            (0x7FFF, 1, -0x8000),
            (0x7FF0, 0x20, -0x7FF0),
            (-0x8000, -1, 0x7FFF),
        )

        for gain, adjustment, expected in cases:
            with self.subTest(gain=gain, adjustment=adjustment):
                structure = bytearray(rock_structure(0))
                structure[0x10:0x90] = bytes(BAND_BYTES)
                structure[0x10:0x12] = (100).to_bytes(2, "little")
                structure[0x14:0x16] = gain.to_bytes(2, "little", signed=True)
                structure[0x16:0x18] = (1).to_bytes(2, "little")
                structure[0xC4:0xC6] = (100).to_bytes(2, "little")
                structure[0xC6:0xC8] = adjustment.to_bytes(
                    2,
                    "little",
                    signed=True,
                )

                result = apply_dae_update(
                    AudDevDaeState(),
                    bytes(structure),
                    44100,
                )

                adjusted_gain = int.from_bytes(
                    result.bands[4:6],
                    "little",
                    signed=True,
                )
                self.assertEqual(adjusted_gain, expected)

    def test_mode_two_correction_adds_or_subtracts_frequency(self):
        for direction, expected_frequency in ((-1, 85), (1, 75)):
            with self.subTest(direction=direction):
                structure = bytearray(rock_structure(0))
                structure[0x16:0x18] = (2).to_bytes(2, "little")
                structure[0xC0:0xC2] = (5).to_bytes(2, "little", signed=True)
                structure[0xC2:0xC4] = direction.to_bytes(2, "little", signed=True)

                result = apply_dae_update(
                    AudDevDaeState(),
                    bytes(structure),
                    44100,
                )

                frequency = int.from_bytes(result.bands[0:2], "little")
                gain = int.from_bytes(result.bands[4:6], "little", signed=True)
                self.assertEqual(frequency, expected_frequency)
                self.assertEqual(gain, 50)

    def test_mode_one_frequency_range_adjustments_match_probe(self):
        structure = bytearray(rock_structure(0))
        structure[0xC4:0xC6] = (1000).to_bytes(2, "little")
        structure[0xC6:0xC8] = (25).to_bytes(2, "little", signed=True)
        structure[0xC8:0xCA] = (8000).to_bytes(2, "little")
        structure[0xCA:0xCC] = (-15).to_bytes(2, "little", signed=True)

        result = apply_dae_update(
            AudDevDaeState(),
            bytes(structure),
            44100,
        )

        gains = [
            int.from_bytes(result.bands[offset + 4 : offset + 6], "little", signed=True)
            for offset in range(0, 7 * 8, 8)
        ]
        self.assertEqual(gains, [75, 55, 25, 15, 0, 25, 35])

    def test_rejects_bad_input_sizes(self):
        with self.assertRaises(ValueError):
            apply_dae_update(AudDevDaeState(), bytes(0x10), 44100)

        with self.assertRaises(ValueError):
            AudDevDaeState(bands=bytes(0x10))


if __name__ == "__main__":
    unittest.main()
