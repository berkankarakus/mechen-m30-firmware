# Config entry gate for DAE shared-memory initialization

## Evidence

- Input: `analysis/community/fw/config.ap`
- SHA-256: `5b5687c00880e691500c7abbfba43dab51ae0f95d2203f74aced2e8d56357580`
- Function: `FUN_40054f84` at `0x40054f84`
- Method: Ghidra MIPS16 disassembly, resolved PC-relative references, and
  decompile. The complete decompile is retained in `config_entry.c`.

The relevant code is byte-identical in stock `config.ap`
(`118c7f7af839901b803e331da19359ddf842fd956b4186290c727eb31bbc5470`): the
full `0x800`-byte bank at file `0x1400` / VA `0x40054c00` containing
`FUN_40054f84` and the full `0x800`-byte bank at file `0xd800` / VA
`0x40dd4c00` containing its DAE helper match community `config.ap` exactly.

## VERIFIED

`FUN_40054f84` runs `FUN_40054ccc`, checks app state, and calls
`FUN_40054ef4` before testing `(param_1 & 0xff) == 0`.

Only the zero-low-byte branch performs the UI/module setup. Before entering its
message loop, it calls the pointer at `0x40055348` with arguments:

| Argument | Value |
| --- | --- |
| `a0` | state at `0x9fc15654` |
| `a1` | DAE image at `0x9fc15700` |
| call target | `FUN_40dd4fe8` (`0x40dd4fe8`; pool word `0x40dd4fe9`) |

The nonzero-low-byte branch updates state fields and reaches the common save
tail without calling `FUN_40dd4fe8`. The common tail calls `FUN_40054f38`,
which saves the state and DAE records. Therefore that save call does not prove
that the current entry patched DAE `+2/+3`.

## Limits

This is static control-flow evidence for both stock and community code. The full
`FUN_40054f84` was not run in p-code. The existing component p-code probes
execute `FUN_40dd4fe8` and the record helpers separately, with config, flash,
copy, and kernel services synthetic. This finding identifies when the DAE
initializer is called; it does not establish which entry parameter is used on
every real device launch.

## Reproduction

Use `LoadAP.java` and `DumpAt.java` to export `FUN_40054f84`, then
`DumpInstructionsAndRefs.java` around `0x40055100` and `DumpWords.java` for
`0x40055338..0x40055360`. The relevant call-site references resolve to
`0x9fc15654`, `0x9fc15700`, and `0x40dd4fe8`.
