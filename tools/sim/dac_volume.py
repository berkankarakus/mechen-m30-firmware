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
* ``usound_volume_calls`` follows ``usound.ap`` ``FUN_400950c0`` (MIPS16
  p-code, 2026-12-03; SHA-256
  ``e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf``).
  The synthetic module-5 state supplies the changed flag and raw value; the
  mode-1 conversion helper is mapped firmware code. The probe stops at the
  ``drv_dac`` operation-1 boundary. DAC electrical effects remain unknown.
* ``usound_volume_dispatch_target`` follows ``FUN_486d4600`` (MIPS16 p-code,
  same USOUND image) and its selector table. ``FUN_48414600`` copies config
  item 1 to the shared state byte at ``0x9fc1a1c8+8``; the hash-matched
  ``config.bin`` item defaults to selector 1 and enumerates selectors 0..4.
  This selector is separate from the ``mode`` argument to
  ``usound_volume_calls``.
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
USOUND_VOLUME_MIN = 0xE3A0
USOUND_VOLUME_MAX = 0xFFF0
USOUND_VOLUME_MULTIPLIER = 0x487EDE05
USOUND_VOLUME_SHIFT = 0x25

OP_STAGE_ONE = 2
OP_PERCENT = 3
OP_BOTH = 1
PERCENT_FULL = 100
PERCENT_MODE_ONE = 0x51
USOUND_VOLUME_SELECTOR_CONFIG_ITEM = 1
DEFAULT_USOUND_VOLUME_SELECTOR = 1
DEFAULT_USOUND_AUXILIARY_VOLUME_VALUE = 0xBE
AUDDEV_OP2_CONTROL_REGISTER = 0xC0050024
AUDDEV_OP2_VALUE_REGISTER_A = 0xC0050014
AUDDEV_OP2_VALUE_REGISTER_B = 0xC0050018
AUDDEV_OP20_SELECTION_REGISTER = 0xC016004C
AUDDEV_OP20_PUBLISHED_REGISTER = 0xC0160048


@dataclass(frozen=True)
class ModuleOperation:
    """One observed module-slot operation selected by USOUND's config byte."""

    slot: int
    operation: int


@dataclass(frozen=True)
class ModuleDispatchCall:
    """One recovered module operation and its three MIPS argument registers."""

    target: ModuleOperation
    arguments: tuple[int, int, int]


USOUND_VOLUME_DISPATCH_TARGETS = (
    ModuleOperation(0x0C, 0x02),
    ModuleOperation(0x0B, 0x01),
    ModuleOperation(0x0C, 0x14),
    ModuleOperation(0x0C, 0x02),
    ModuleOperation(0x0C, 0x02),
)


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


@dataclass(frozen=True)
class MmioRegisterValue:
    """A modeled final value for one audio-device MMIO register."""

    address: int
    value: int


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


def usound_volume_level(raw_volume: int) -> int:
    """Convert USOUND's raw volume word to the observed in-range level."""
    if type(raw_volume) is not int or not 0 <= raw_volume <= 0xFFFFFFFF:
        raise ValueError("raw_volume must fit an unsigned word")

    if raw_volume < USOUND_VOLUME_MIN:
        return 0

    if raw_volume > USOUND_VOLUME_MAX:
        return 100

    level = ((raw_volume - USOUND_VOLUME_MIN) >> 1) * USOUND_VOLUME_MULTIPLIER
    level >>= USOUND_VOLUME_SHIFT

    return min(level, 100)


def _usound_mode_one_dac_value(level: int) -> int:
    """Apply the mapped USOUND helper ``FUN_48694a34(100, level)``."""
    _byte(level, "level")
    if level > 100:
        raise ValueError("level must be at most 100")

    if level > 33:
        return ((100 - level) * 3) & 0xFF

    numerator = (0xFF - (0xFF // (100 >> 1)) * level) * 2

    return numerator // 3


def usound_volume_calls(
    raw_volume: int,
    *,
    changed: bool,
    mode: int,
) -> tuple[DacCall, ...]:
    """Model USOUND's observed direct ``drv_dac`` call for mode 1.

    Unchanged state produces no direct DAC call. For changed states with any
    other mode, firmware calls a separate helper whose effects are not modeled.
    """
    if type(changed) is not bool:
        raise ValueError("changed must be a bool")

    _byte(mode, "mode")
    level = usound_volume_level(raw_volume)

    if not changed:
        return ()

    if mode != 1:
        raise NotImplementedError("USOUND non-mode-one volume helper is not modeled")

    return (DacCall(OP_BOTH, _usound_mode_one_dac_value(level)),)


def usound_volume_dispatch_target(selector: int) -> ModuleOperation | None:
    """Return the module operation selected by USOUND's shared config byte.

    Selectors 0..4 are the values in config item 1. The helper checks for a
    value below five before dispatching, so other byte values produce no call.
    This reports only the destination and operation; branch arguments and
    external service effects are not modeled here.
    """
    _byte(selector, "selector")

    if selector >= len(USOUND_VOLUME_DISPATCH_TARGETS):
        return None

    return USOUND_VOLUME_DISPATCH_TARGETS[selector]


def usound_volume_dispatch_call(
    selector: int,
    auxiliary_value: int = DEFAULT_USOUND_AUXILIARY_VOLUME_VALUE,
) -> ModuleDispatchCall | None:
    """Return the module call captured for a USOUND volume selector.

    The auxiliary byte is config item 2's value stored at state+7. Selectors
    0, 3, and 4 pass it to aud_dev operation 2. The other recovered selectors
    do not use it. Selector values outside the config enum produce no call.
    """
    target = usound_volume_dispatch_target(selector)

    if target is None:
        return None

    if selector in (0, 3, 4):
        _byte(auxiliary_value, "auxiliary_value")
        arguments = (7, auxiliary_value, 0)
    elif selector == 1:
        arguments = (0, 0, 0)
    else:
        arguments = (0x11, 0, 0)

    return ModuleDispatchCall(target, arguments)


def _word(value: int, name: str) -> int:
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFF:
        raise ValueError(f"{name} must fit one unsigned word")

    return value


def auddev_op2_register_values(
    argument0: int,
    argument1: int,
    control_before: int,
    value_a_before: int,
    value_b_before: int,
) -> tuple[MmioRegisterValue, MmioRegisterValue, MmioRegisterValue]:
    """Return the three register values written by aud_dev operation 2."""
    _word(argument0, "argument0")
    _word(argument1, "argument1")
    _word(control_before, "control_before")
    _word(value_a_before, "value_a_before")
    _word(value_b_before, "value_b_before")

    control = ((argument0 | 0xFFFFFF80) & 0xFF) | (control_before & 0x40) | 0x100
    value_a = (value_a_before & 0xFFFFFF00) | (argument1 & 0xFF)
    value_b = (value_b_before & 0xFFFFFF00) | (argument1 & 0xFF)

    return (
        MmioRegisterValue(AUDDEV_OP2_CONTROL_REGISTER, control),
        MmioRegisterValue(AUDDEV_OP2_VALUE_REGISTER_A, value_a),
        MmioRegisterValue(AUDDEV_OP2_VALUE_REGISTER_B, value_b),
    )


def auddev_op20_register_values(
    argument: int,
    selection_before: int,
    published_before: int,
) -> tuple[MmioRegisterValue, MmioRegisterValue]:
    """Return final MMIO values after aud_dev operation 0x14."""
    _word(argument, "argument")
    _word(selection_before, "selection_before")
    _word(published_before, "published_before")

    selected_bit = 1 << min(argument, 0x17)
    if selection_before & 0x00FFFFFF == selected_bit:
        return (
            MmioRegisterValue(AUDDEV_OP20_SELECTION_REGISTER, selection_before),
            MmioRegisterValue(AUDDEV_OP20_PUBLISHED_REGISTER, published_before),
        )

    selection_after = (selection_before & 0xFF000000) | selected_bit

    return (
        MmioRegisterValue(AUDDEV_OP20_SELECTION_REGISTER, selection_after),
        MmioRegisterValue(AUDDEV_OP20_PUBLISHED_REGISTER, selection_after),
    )
