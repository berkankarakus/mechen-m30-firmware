"""Host model of the ``aud_dev`` table-index-18 DAE update (``a0 == 1`` path).

Source: ``analysis/community/fw/aud_dev.drv`` SHA-256
``3349287198faaa90a503353673674d5628e85711db9ee16217db5a803484f09c``, bank 5
function at window ``0x9400``.  The values below were measured by
``tools/ghidra/run_auddev_idx18_rate_probe.sh`` and
``run_auddev_idx18_drc_probe.sh`` (MIPS16 p-code, synthetic ROM copy service):

* the rate gate is ``48000 < rate`` in two signed ``slt`` compares (``0x9556``
  and ``0x9620``);
* the EQ flag ``cfg+0x3a`` is set to 1 only when the DAE band flag ``+7`` is 1,
  the flag is still 0 and the rate is at most 48000; ``+7 != 1`` clears it;
* ``cfg+0x40`` is written from ``dae+0x0c`` (``0x96ec``) and cleared again by
  the rate branch (``0x962e``) when the rate is above 48000;
* ``cfg+0x28`` becomes 1 at or below 48000 Hz and is cleared above it.

The modeled adjustment cases are the p-code-probed mode-1 frequency ranges,
the mode-1 exact-frequency corrections at ``+0xcc..+0xd7``, and the mode-2
``+0xc2`` correction. Speaker compensation is limited to the probed 48 kHz,
two-record case with an explicit synthetic source loader; other cases fail
closed. A busy input likewise requires a synthetic post-delay gate observation.
This describes aud_dev's internal bytes only, not DSP output.
"""

from __future__ import annotations

import struct
from collections.abc import Callable
from dataclasses import dataclass, replace

from dsp_model import DAE_CONFIG_BYTES, DAE_EQ_MAX_SAMPLE_RATE_HZ


BAND_BYTES = 0x80
BAND_SOURCE_OFFSET = 0x10
OUTPUT_GAIN_BYTES = 12
SPEAKER_COMPENSATION_FILE_SOURCE = "spk_comp.dat"
SPEAKER_COMPENSATION_RAM_SOURCE = "ram"

SpeakerCompensationLoader = Callable[[str, int], tuple[bytes, bytes]]


@dataclass(frozen=True)
class SpeakerCompensationState:
    """The two opaque speaker tables loaded by the measured ``+8`` path."""

    source: str
    record_count: int
    first_table: bytes
    second_table: bytes

    def __post_init__(self) -> None:
        if self.source not in (
            SPEAKER_COMPENSATION_FILE_SOURCE,
            SPEAKER_COMPENSATION_RAM_SOURCE,
        ):
            raise ValueError(
                "speaker compensation source must be file-backed or RAM-backed"
            )

        if self.record_count < 0:
            raise ValueError("speaker compensation record count cannot be negative")

        expected_table_bytes = self.record_count * 4
        if len(self.first_table) != expected_table_bytes:
            raise ValueError("first speaker table size does not match its record count")

        if len(self.second_table) != expected_table_bytes:
            raise ValueError("second speaker table size does not match its record count")


@dataclass(frozen=True)
class AudDevDaeState:
    """The aud_dev configuration fields the update touches."""

    eq_flag_3a: int = 0
    busy_28: int = 0
    drc_flag_40: int = 0
    bands: bytes = bytes(BAND_BYTES)
    speaker_compensation_capacity: int = 0
    speaker_compensation: SpeakerCompensationState | None = None
    output_gain_state: bytes = bytes(OUTPUT_GAIN_BYTES)

    def __post_init__(self) -> None:
        if len(self.bands) != BAND_BYTES:
            raise ValueError("aud_dev band copy must be exactly 0x80 bytes")

        if len(self.output_gain_state) != OUTPUT_GAIN_BYTES:
            raise ValueError("aud_dev output-gain state must be exactly 12 bytes")

        if not 0 <= self.speaker_compensation_capacity <= 0xFFFF:
            raise ValueError(
                "speaker compensation capacity must fit an unsigned halfword"
            )


class AudDevDaeBusyError(RuntimeError):
    """The measured one-delay retry returned ``-1`` because the gate stayed set."""

    return_code = -1
    delay_calls = 1


def apply_dae_update(
    state: AudDevDaeState,
    dae_configuration: bytes,
    sample_rate_hz: int,
    *,
    delay_and_read_busy_gate: Callable[[], int] | None = None,
    load_speaker_compensation: SpeakerCompensationLoader | None = None,
) -> AudDevDaeState:
    """Return the state after one ``a0 == 1`` update at the given sample rate.

    A nonzero busy gate reaches one kernel delay call. The callback is a
    synthetic external boundary that returns the gate byte observed after that
    delay; it does not model the kernel delay service's return value or timing.

    When ``dae_configuration[8]`` is 1, an explicit loader must provide the two
    opaque table byte strings measured for count 2 at 48 kHz. The loader stands
    in for VFS or VM reads; it does not model those services or DSP use.
    """
    if len(dae_configuration) != DAE_CONFIG_BYTES:
        raise ValueError("DAE configuration must be exactly 0xf0 bytes")

    if sample_rate_hz <= 0:
        raise ValueError("sample rate must be a positive integer")

    if state.busy_28 != 0:
        if delay_and_read_busy_gate is None:
            raise NotImplementedError(
                "the busy path requires a synthetic delay/gate callback"
            )

        busy_gate_after_delay = delay_and_read_busy_gate()
        if not isinstance(busy_gate_after_delay, int) or not (
            0 <= busy_gate_after_delay <= 0xFF
        ):
            raise ValueError("post-delay busy gate must fit an unsigned byte")

        if busy_gate_after_delay != 0:
            raise AudDevDaeBusyError(
                "aud_dev returned -1 after one delay with the busy gate set"
            )

        state = replace(state, busy_28=0)

    speaker_compensation = None
    if dae_configuration[0x08] == 1:
        if sample_rate_hz != DAE_EQ_MAX_SAMPLE_RATE_HZ:
            raise NotImplementedError(
                "speaker compensation was only probed at 48000 Hz"
            )

        if load_speaker_compensation is None:
            raise NotImplementedError(
                "speaker compensation requires an explicit synthetic table loader"
            )

        record_count = struct.unpack_from("<H", dae_configuration, 0x94)[0]
        if record_count != 2:
            raise NotImplementedError(
                "speaker compensation is modeled only for the probed two-record case"
            )

        file_backed = dae_configuration[0x93] == 0
        if file_backed and state.speaker_compensation_capacity < record_count:
            raise NotImplementedError(
                "the file-backed capacity failure enters an unmodeled debug loop"
            )

        source = (
            SPEAKER_COMPENSATION_FILE_SOURCE
            if file_backed
            else SPEAKER_COMPENSATION_RAM_SOURCE
        )
        tables = load_speaker_compensation(source, record_count)
        if not isinstance(tables, tuple) or len(tables) != 2:
            raise ValueError("speaker table loader must return exactly two byte strings")

        first_table, second_table = tables
        if not isinstance(first_table, bytes) or not isinstance(second_table, bytes):
            raise ValueError("speaker table loader must return byte strings")

        speaker_compensation = SpeakerCompensationState(
            source,
            record_count,
            first_table,
            second_table,
        )

    eq_flag = state.eq_flag_3a
    bands = state.bands
    if dae_configuration[0x07] == 1:
        bands = bytes(
            dae_configuration[BAND_SOURCE_OFFSET : BAND_SOURCE_OFFSET + BAND_BYTES]
        )
        bands = _apply_measured_band_adjustments(bands, dae_configuration)
        if eq_flag == 0 and sample_rate_hz <= DAE_EQ_MAX_SAMPLE_RATE_HZ:
            eq_flag = 1
    else:
        eq_flag = 0

    drc_flag = dae_configuration[0x0C]
    busy = 0
    if sample_rate_hz > DAE_EQ_MAX_SAMPLE_RATE_HZ:
        eq_flag = 0
        drc_flag = 0
    else:
        busy = 1

    output_gain_state = state.output_gain_state
    if dae_configuration[0x0D] == 1:
        output_gain_state = _apply_measured_output_gain(dae_configuration)

    return AudDevDaeState(
        eq_flag_3a=eq_flag,
        busy_28=busy,
        drc_flag_40=drc_flag,
        bands=bands,
        speaker_compensation_capacity=state.speaker_compensation_capacity,
        speaker_compensation=speaker_compensation,
        output_gain_state=output_gain_state,
    )


def _apply_measured_output_gain(dae_configuration: bytes) -> bytes:
    """Pack the measured +0xd group into aud_dev state bytes +0x50..+0x5b."""
    first_gain = struct.unpack_from("<h", dae_configuration, 0xBA)[0]
    second_gain = struct.unpack_from("<H", dae_configuration, 0xBC)[0]
    third_gain = struct.unpack_from("<H", dae_configuration, 0xBE)[0]

    return struct.pack("<iII", first_gain, second_gain, third_gain)


def _apply_measured_band_adjustments(
    bands: bytes,
    dae_configuration: bytes,
) -> bytes:
    adjusted_bands = bytearray(bands)
    for band_index in range(BAND_BYTES // 8):
        band_offset = band_index * 8
        frequency = struct.unpack_from("<H", adjusted_bands, band_offset)[0]
        mode = struct.unpack_from("<H", adjusted_bands, band_offset + 6)[0]
        gain = struct.unpack_from("<h", adjusted_bands, band_offset + 4)[0]
        frequency_adjustment = 0
        gain_adjustment = 0

        if mode == 2:
            direction = struct.unpack_from("<h", dae_configuration, 0xC2)[0]
            if direction != 0:
                magnitude = struct.unpack_from("<h", dae_configuration, 0xC0)[0]
                if direction < 1:
                    frequency_adjustment += magnitude
                else:
                    frequency_adjustment -= magnitude

        if mode == 1:
            low_threshold = struct.unpack_from("<H", dae_configuration, 0xC4)[0] & 0x7FFF
            low_adjustment = struct.unpack_from("<h", dae_configuration, 0xC6)[0]
            if frequency <= low_threshold:
                gain_adjustment += low_adjustment

            high_threshold = struct.unpack_from("<H", dae_configuration, 0xC8)[0] & 0x7FFF
            high_adjustment = struct.unpack_from("<h", dae_configuration, 0xCA)[0]
            if high_threshold <= frequency:
                gain_adjustment += high_adjustment

            for index in range(3):
                adjustment_offset = 0xCE + index * 4
                exact_frequency_offset = 0xCC + index * 4
                exact_adjustment = struct.unpack_from(
                    "<h",
                    dae_configuration,
                    adjustment_offset,
                )[0]
                exact_frequency = struct.unpack_from(
                    "<H",
                    dae_configuration,
                    exact_frequency_offset,
                )[0]
                if exact_adjustment != 0 and frequency == exact_frequency:
                    gain_adjustment += exact_adjustment

        adjusted_frequency = (frequency + frequency_adjustment) & 0xFFFF
        adjusted_gain = (gain + gain_adjustment) & 0xFFFF
        struct.pack_into("<H", adjusted_bands, band_offset, adjusted_frequency)
        struct.pack_into("<H", adjusted_bands, band_offset + 4, adjusted_gain)

    return bytes(adjusted_bands)
