# Manager 0x201 launch-parameter relay

## Inputs and reproduction

- Community `manager.ap` SHA-256:
  `d94d2406d5e88efee1ffacff2d399ce7d865410ac7458efdb9f185eae359af7a`.
- `kernel.drv` SHA-256:
  `58f9d0c62bdbdab7cfeee1c5e65bbe8b88ee962f8eecd3dd0515d1a1056d8bd6`.
- Run `bash tools/ghidra/run_manager_201_launch_parameter_probe.sh [manager.ap] 0x00`
  and repeat with `0x7e`.

The probe executes the real `manager.ap` MIPS16 `FUN_7f196200` handler with a
synthetic 0x201 message for app ID 11 and a deliberately different current-app
byte. Its message and manager state are fixtures; all resident/kernel service
returns and the libc copy are synthetic. It verifies the manager image hash.

## Observed relay

Both runs resolve app ID 11 through the real manager name table to `config.ap`.
The recorded requests include:

| Boundary | Selector | Arguments `(a0,a1,a2,a3)` | Status |
| --- | ---: | --- | --- |
| Manager setup | 9 | `(0x0c, 7, 0, 5)` | Synthetic return 0 |
| Name copy | 0x10 | `(0x9fc1bed0, 0x7f1562b8, 0x0c, 0)` | Synthetic memcpy; copies the real `config.ap` name bytes |
| Kernel eligibility query | 0x0f | `(0, 0, 0, 4)` | Synthetic return 0 |
| Kernel operation 0 | 0x0f | `(0x9fc1bed0, 0, parameter, 0)` | Synthetic return 0 |
| Manager finish | 9 | `(0x0c, 2, 0, 5)` | Synthetic return 0 |

The `parameter` in the operation-0 call matched message byte `+5` for both
`0x00` and `0x7e`. This directly verifies the manager-side forwarding to the
kernel call boundary.

The separately decompiled `kernel.drv` operation-0 loader has signature
`(name, mode, param)` and calls the loaded image entry as
`entry(param, copied_header_context)`. Together, these code observations show
that the operation-0 implementation passes its third argument to the AP entry
as `a0`. `config.ap`'s entry handler only calls the DAE initializer when the
entry argument's low byte is zero. Therefore, a launch carrying `0x00` reaches
that branch, while `0x7e` does not.

## Limits

- **VERIFIED:** manager message byte `+5` → kernel operation-0 `a2`; operation-0
  code forwards its third argument to the loaded AP entry as `a0`.
- **VERIFIED:** app ID 11 resolves to `config.ap` in the tested manager image.
- **UNKNOWN:** which real producer requests `config.ap` with parameter zero and
  whether this exact handler path is used for every config launch.
- **Synthetic:** manager/kernel/libc services, loader file reads, and final
  process handoff. No actual AP is loaded or entered by the probe.
