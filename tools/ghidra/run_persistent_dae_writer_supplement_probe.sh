#!/usr/bin/env bash
# Extend the bounded id-0/+0x18/+0x19 scan to the remaining community APs.
set -euo pipefail

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
SOURCE="$ROOT/analysis/community/fw"
GHIDRA=${GHIDRA:-/opt/homebrew/Cellar/ghidra/12.2/libexec/support/analyzeHeadless}
OUTDIR=${1:-$(mktemp -d "${TMPDIR:-/private/tmp}/m30-persistent-dae-writer-supplement.XXXXXX")}

if [ ! -x "$GHIDRA" ]; then
  echo "missing Ghidra analyzeHeadless: $GHIDRA" >&2
  exit 1
fi

mkdir -p "$OUTDIR"
echo "Probe output: $OUTDIR"

while read -r name expected expected_functions; do
  ap="$SOURCE/$name.ap"
  actual=$(shasum -a 256 "$ap" | awk '{print $1}')

  if [ "$actual" != "$expected" ]; then
    echo "SHA-256 mismatch for $ap: $actual" >&2
    exit 1
  fi

  echo "VERIFIED input $name.ap sha256=$actual"
  mkdir -p "$OUTDIR/$name/project" "$OUTDIR/$name/home"

  if ! GHIDRA_JAVA_OPTIONS="-Duser.home=$OUTDIR/$name/home" \
    "$GHIDRA" "$OUTDIR/$name/project" "persistent_supplement_$name" \
      -import "$ap" \
      -loader BinaryLoader \
      -processor 'MIPS:LE:32:default' \
      -noanalysis \
      -scriptPath "$ROOT/tools/ghidra" \
      -postScript LoadAP.java "$ap" \
      -postScript ScanPersistentDaeWriters.java \
      >"$OUTDIR/$name/ghidra.log" 2>&1; then
    tail -80 "$OUTDIR/$name/ghidra.log" >&2
    exit 1
  fi

  if rg -q 'ERROR REPORT SCRIPT ERROR|// failed:' "$OUTDIR/$name/ghidra.log"; then
    echo "Ghidra failed to scan $name.ap" >&2
    exit 1
  fi

  if ! rg -q "WRITER_SCAN_TOTAL functions=$expected_functions failures=0 candidates=[0-9]+ cap=1200" \
    "$OUTDIR/$name/ghidra.log"; then
    echo "bounded writer scan did not complete cleanly for $name.ap" >&2
    exit 1
  fi

  if ! rg -q "RECORD_TAIL_REFERENCE_SCAN_TOTAL functions=$expected_functions failures=0 candidates=[0-9]+ literal_offsets=0x33\.\.0x37" \
    "$OUTDIR/$name/ghidra.log"; then
    echo "bounded record-tail reference scan did not complete cleanly for $name.ap" >&2
    exit 1
  fi

  rg 'WRITER_SCAN_TOTAL|RECORD_TAIL_REFERENCE_SCAN_TOTAL' "$OUTDIR/$name/ghidra.log"
  rg 'RECORD_TAIL_REFERENCE_CANDIDATE.*pool=.*(0x9fc15|0x000f0000)' \
    "$OUTDIR/$name/ghidra.log" || true
  rg 'WRITER_CANDIDATE.*pool=.*(0x9fc15|0x000f0000)' \
    "$OUTDIR/$name/ghidra.log" || true
done <<'INPUTS'
browser 10b0e5d8ed725a76ebce0bfa6e843427115d55b59216fd461a22703e3fed34b3 449
manager d94d2406d5e88efee1ffacff2d399ce7d865410ac7458efdb9f185eae359af7a 22
playlist 184f2c201537e6657024a2a5a054d12fe4a7f134e06205f0786a8d71d2a29403 386
udisk a7c5a1fe9b73601bfad849fc71cff7f5c919b39f740e92d5e1864435f0c1cae4 95
usound e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf 87
upgrade fdcf3a4facf1321b2727614dc6be4340adf0b555428af1fc274dde084d1876d7 161
INPUTS

echo "PERSISTENT DAE WRITER SUPPLEMENT PASS output=$OUTDIR"
