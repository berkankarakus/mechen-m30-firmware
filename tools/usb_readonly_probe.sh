#!/usr/bin/env bash
# Read-only USB inspection of the M30 from a macOS host.
#
# Reads host-side system information only. It does not mount, unmount, write to
# or send vendor commands to the device, and it never touches the SD card.
# Every command below is a plain query of the macOS USB / audio registry.
#
# Usage: bash tools/usb_readonly_probe.sh [output-dir]
#   Run once with the device UNPLUGGED (baseline), then once with it plugged in:
#     bash tools/usb_readonly_probe.sh ~/m30-usb/before
#     bash tools/usb_readonly_probe.sh ~/m30-usb/after
#   Then compare: diff -r ~/m30-usb/before ~/m30-usb/after
set -euo pipefail

OUT=${1:-"$HOME/m30-usb/run-$(date +%Y%m%d-%H%M%S)"}
mkdir -p "$OUT"

run() {
  local name=$1
  shift
  # A failing query must not stop the other queries.
  if "$@" > "$OUT/$name.txt" 2>&1; then
    printf 'ok    %s\n' "$name"
  else
    printf 'FAIL  %s (see %s/%s.txt)\n' "$name" "$OUT" "$name"
  fi
}

run usb_profile     system_profiler SPUSBDataType
run usb_profile_json system_profiler -json SPUSBDataType
run usb_registry    ioreg -p IOUSB -w0 -l
run audio_profile   system_profiler SPAudioDataType
# Supported stream formats (sample rates, bit depths) of USB audio devices.
run audio_streams   ioreg -r -c IOAudioStream -w0 -l
run audio_devices   ioreg -r -c IOAudioEngine -w0 -l
# Disk list only reports; it does not mount anything.
run disk_list       diskutil list

echo
echo "Output directory: $OUT"
echo "Look first at usb_profile.txt (vendor/product id, strings) and audio_streams.txt (sample rates)."
