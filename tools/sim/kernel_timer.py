"""Host model for the verified kernel operation 0x42 timer arithmetic.

The kernel function calls a fixed-ROM tick provider and uses a runtime divisor.
This model accepts both as explicit inputs; it does not assign a tick unit or
claim to reproduce the unavailable ROM provider.
"""

from __future__ import annotations

from dataclasses import dataclass


U32_MAX = 0xFFFFFFFF


@dataclass
class KernelTimerInterval:
    """Model one op-0x42 baseline and elapsed-interval sequence."""

    divisor: int
    baseline: int = 0

    def __post_init__(self) -> None:
        if not 1 <= self.divisor <= 0xFF:
            raise ValueError("divisor must fit a nonzero unsigned byte")

        if not 0 <= self.baseline <= U32_MAX:
            raise ValueError("baseline must fit an unsigned 32-bit word")

    def invoke(self, parameter: int, raw_ticks: int) -> int:
        """Capture a scaled baseline for parameter 0; otherwise return elapsed."""
        if not 0 <= parameter <= U32_MAX:
            raise ValueError("parameter must fit an unsigned 32-bit word")

        if not 0 <= raw_ticks <= U32_MAX:
            raise ValueError("raw_ticks must fit an unsigned 32-bit word")

        scaled_ticks = ((raw_ticks // self.divisor) * 2) & U32_MAX

        if parameter == 0:
            self.baseline = scaled_ticks
            return scaled_ticks

        if scaled_ticks >= self.baseline:
            return scaled_ticks - self.baseline

        maximum_scaled_ticks = ((U32_MAX // self.divisor) * 2) & U32_MAX
        return maximum_scaled_ticks - self.baseline + scaled_ticks
