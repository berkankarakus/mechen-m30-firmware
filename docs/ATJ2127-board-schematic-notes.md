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

## Card-detect and GPIO routing (re-read 2026-12-09)

Method: rendered page 1 of `/Users/berkan/Downloads/ATJ2127.pdf` with `sips` at 4800 px width and read crops of the TF-card block and the MCU pin labels. The same sheet and hash as above; this is a reading of a generic ATJ2127 board, not proven to be the M30 board.

* VERIFIED (schematic): the TF connector pin 9 `DET` goes to the net `SD_DET`. The net `SD_DET` ends at the resistor `RC5` (47 K); the other side of `RC5` joins `RC4` (47 K to `AVCC`) and the MCU net `LRADC1` (pin 20). No `SD_DET` net runs to a GPIO pin of the MCU symbol. So the card-detect level reaches the chip only as an analog divider on `LRADC1` (an ADC channel). `SD_CLK`, `SD_CMD` and `SD_DATA0` run to pins marked `SDCLK/GPIOB2`, `SDCMD/GPIOB1` and `SD0/GPIOB8` (names as drawn, partly low resolution). Only DAT0 is wired, so the board runs the card in 1-bit mode.
* VERIFIED (schematic labels, low resolution): the top MCU pins carry `NF_ALE`, `UART_RX`, `UART_TX`, `LED_EN`, LCM signals, one `GPIO_B…` net, `SD_DATA0`, `LCM_RST`, and `SD_CMD`/`SD_CLK`; the other side has `GPIOA10..A14`, `A24..A31` as NAND data and control lines. No pin is labelled for a debounced two-state input that matches bits 9 and 6 of the register `0xc009001c` used by `key.drv` (`FUN_bfc10084`, see [`findings-key-driver.md`](findings-key-driver.md)).
* INFERENCE: since `SD_DET` is analog on `LRADC1`, the `0xf0`/`0xf1` events from the GPIO pair in `key.drv` are not shown to be card insertion; the ADC route is the candidate path for card detect. This fits the open `0xb0` question only if the ADC sampling code (`FUN_bfc10178` in `key.drv`, a 7-bit value classified against thresholds) also reports card state; that link is NOT shown. UNKNOWN: which pins carry GPIO bits 9 and 6, and the register's group (A or B), because the register map is not in the schematic.
