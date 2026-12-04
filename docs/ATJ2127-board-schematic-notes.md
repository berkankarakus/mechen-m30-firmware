# ATJ2127 board schematic notes

Source: `/Users/berkan/Downloads/ATJ2127.pdf`

SHA-256: `ce29cdb4b2a51d86121fc964bc7f1c0f510733947774622eaa1e2c43d0de01fe`

This is a three-sheet board schematic centered on an `ATJ2127-ID`, not a silicon programming guide or register map. It contains no DMA register definitions. The schematic is useful for board-level signal tracing only; it does not establish that the MECHEN M30 uses this exact board.

## Sheet contents

- **Sheet 1:** ATJ2127-ID, NAND flash, USB/charger, TF card, and key circuitry. The USB connector's D+/D− nets are routed into the MCU section.
- **Sheet 2:** backlight, LCD/touch connector, analog module, and microphone. The audio-jack circuit carries `AOUTL`, `AOUTR`, and `VRO_SENSE` through passive components to the jack. This is consistent with analog output from the SoC, but does not prove the M30 uses this circuit.
- **Sheet 3:** a separate Bluetooth controller and its support circuitry, including UART nets connected toward the host design.

## Relevance to M30 work

- **Verified from this schematic:** the depicted ATJ2127 board has an analog audio-jack path and an external Bluetooth controller.
- **Not established:** M30 board identity, the M30's DAC topology, DMA channel/register meanings, or any silicon-level behavior.
- Keep the emulator's `0xC00C....` entries labeled as observed addresses and values until an applicable register reference or stronger M30 evidence identifies them.

Rendered pages were visually inspected once to make this index. Reuse these notes instead of reopening the PDF for its general contents.
