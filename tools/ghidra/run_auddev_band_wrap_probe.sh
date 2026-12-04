#!/usr/bin/env bash
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
WORK=$(mktemp -d "${TMPDIR:-/private/tmp}/m30-auddev-band-wrap.XXXXXX")
trap 'rm -rf "$WORK"' EXIT

python3 - "$WORK" <<'PY'
from pathlib import Path
import struct
import sys

root = Path(sys.argv[1])

frequency_wrap = bytearray(0xF0)
frequency_wrap[0x07] = 1
struct.pack_into("<HHhH", frequency_wrap, 0x10, 0xFFFF, 7, 0, 2)
struct.pack_into("<hh", frequency_wrap, 0xC0, 1, -1)
(root / "frequency-wrap.bin").write_bytes(frequency_wrap)

gain_wrap = bytearray(0xF0)
gain_wrap[0x07] = 1
struct.pack_into("<HHhH", gain_wrap, 0x10, 100, 7, 0x7FFF, 1)
struct.pack_into("<Hh", gain_wrap, 0xC4, 100, 1)
(root / "gain-wrap.bin").write_bytes(gain_wrap)
PY

bash "$ROOT/tools/ghidra/run_auddev_eq_copy_probe.sh" \
  "$ROOT/analysis/community/fw/aud_dev.drv" \
  "$WORK/frequency-wrap.bin" decoded-adjustments \
  >"$WORK/frequency-wrap.log"
grep 'AUDDEV EQ COPY P-CODE PASS .*expectation=decoded-adjustments input=provided-0xf0-structure' \
  "$WORK/frequency-wrap.log"

bash "$ROOT/tools/ghidra/run_auddev_eq_copy_probe.sh" \
  "$ROOT/analysis/community/fw/aud_dev.drv" \
  "$WORK/gain-wrap.bin" decoded-adjustments \
  >"$WORK/gain-wrap.log"
grep 'AUDDEV EQ COPY P-CODE PASS .*expectation=decoded-adjustments input=provided-0xf0-structure' \
  "$WORK/gain-wrap.log"

echo "AUDDEV BAND WRAP P-CODE PASS frequency=0xffff+1->0 gain=0x7fff+1->0x8000 signed=-32768 synthetic=module0x10-copy-service"
