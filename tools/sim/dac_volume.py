"""Host model of the ``drv_dac.drv`` volume and gain operations.

Provenance (static decompile plus MIPS16 p-code, 2026-12-01):

* ``analysis/community/fw/drv_dac.drv`` SHA-256
  ``a3d21100a8fd324a77c08aaecf444ddc4f66ace56bd9dfbdc228e508ef956a33``.
  The driver header's slot byte is ``0x0b``; its data segment (``0x9fc16000``)
  holds a nine-entry far-pointer table, operations 0..8, all in bank A0.
* Operation 2 (``0x915c``) writes a constant to register ``0x58`` of I2C device
  ``0x34`` and the volume step to register 2 of device ``0xc0``; operation 3
  (``0x91e4``) writes a percent-scaled 16-bit value to register ``0x56`` of
  device ``0x34``; operation 1 calls operation 2 and then 3 with the same
  argument.  ``tools/ghidra/run_dac_volume_ops_probe.sh`` executes them with
  the I2C write helper recorded.
* The devices' product identity, the register meanings and the electrical bus
  are not known.  The names below describe the observed byte writes only.
* ``mengine_volume_calls`` follows ``mengine.ap`` ``FUN_60210d00`` (decompile).
  The mode and volume bytes live at offsets ``+0x17`` and ``+6`` of the shared
  RAM structure at ``0x9fc1a1c8``; what writes them, and the product meaning of
  mode 1 and 2, are not established.
"""

from __future__ import annotations

from dataclasses import dataclass


CODEC_DEVICE = 0x34
AMPLIFIER_DEVICE = 0xC0
CODEC_CONSTANT_REGISTER = 0x58
CODEC_CONSTANT_VALUE = (0xEA, 0xBD)
CODEC_GAIN_REGISTER = 0x56
AMPLIFIER_VOLUME_REGISTER = 2
AMPLIFIER_MUTE_VALUE = 0xC0
PERCENT_MULTIPLIER = 0x51EB851F
PERCENT_SHIFT = 0x25

OP_STAGE_ONE = 2
OP_PERCENT = 3
OP_BOTH = 1
PERCENT_FULL = 100
PERCENT_MODE_ONE = 0x51


@dataclass(frozen=True)
class I2cWrite:
    """One call of the driver's I2C write helper: device, three bytes and count."""

    device: int
    byte0: int
    byte1: int
    byte2: int
    count: int


@dataclass(frozen=True)
class DacCall:
    """One call of a drv_dac operation (module slot 0x0b, ``a3`` = operation)."""

    operation: int
    argument: int


def _byte(value: int, name: str) -> int:
    if type(value) is not int or not 0 <= value <= 0xFF:
        raise ValueError(f"{name} must fit one byte")

    return value


def dac_op2_writes(argument: int) -> tuple[I2cWrite, I2cWrite]:
    """Writes of operation 2: a codec constant, then the amplifier register."""
    _byte(argument, "argument")
    step = argument if argument < 0x1B else ((argument - 0x1A) >> 1) + 0x1A
    value = AMPLIFIER_MUTE_VALUE if argument == 0 else step & 0xFF
    return (
        I2cWrite(
            CODEC_DEVICE,
            CODEC_CONSTANT_REGISTER,
            CODEC_CONSTANT_VALUE[0],
            CODEC_CONSTANT_VALUE[1],
            2,
        ),
        I2cWrite(AMPLIFIER_DEVICE, AMPLIFIER_VOLUME_REGISTER, value, 0, 1),
    )


def dac_op3_writes(argument: int) -> tuple[I2cWrite]:
    """Write of operation 3: the percent-scaled codec register value.

    Arguments above 100 are not clamped; 255 wraps the scaled byte.
    """
    _byte(argument, "argument")
    if argument == 0:
        return (I2cWrite(CODEC_DEVICE, CODEC_GAIN_REGISTER, 0xC0, 0, 2),)

    scaled = ((argument * 0x3F) * PERCENT_MULTIPLIER) >> PERCENT_SHIFT
    word = ((scaled & 0xFF) * 0x10 - 0x800) & 0xFFFF
    return (
        I2cWrite(CODEC_DEVICE, CODEC_GAIN_REGISTER, word >> 8, word & 0xFF, 2),
    )


def dac_op1_writes(argument: int) -> tuple[I2cWrite, ...]:
    """Operation 1 calls operation 2 and then operation 3; it returns 1."""
    return dac_op2_writes(argument) + dac_op3_writes(argument)


def mengine_volume_calls(mode: int, volume: int) -> tuple[DacCall, ...]:
    """The drv_dac calls of MEngine ``FUN_60210d00`` for a mode and volume byte.

    Mode 2 uses full percent, mode 1 uses 0x51 percent (and the code issues a
    debug print), any other mode uses the volume byte as the percent; the
    volume byte is then sent to operation 2.
    """
    _byte(mode, "mode")
    _byte(volume, "volume")
    if mode == 2:
        percent = PERCENT_FULL
    elif mode == 1:
        percent = PERCENT_MODE_ONE
    else:
        percent = volume

    return (DacCall(OP_PERCENT, percent), DacCall(OP_STAGE_ONE, volume))
