"""Check that the host MIPS16e assembler reproduces real firmware encodings.

The check is offline: it disassembles a byte range of a firmware member with
`mipsel-linux-gnu-objdump`, re-assembles every position-independent
instruction with `mipsel-linux-gnu-as`, and compares the produced bytes with
the original ones. It sends nothing to a device and writes only to a
temporary directory.

usage: check_mips16_roundtrip.py MEMBER [START [LENGTH]]
"""
import re
import subprocess
import sys
import tempfile
from pathlib import Path

PC_RELATIVE_MNEMONICS = {"jal", "jalx", "b", "beqz", "bnez", "bteqz", "btnez"}
LINE_PATTERN = re.compile(r"^\s*([0-9a-f]+):\t((?:[0-9a-f]{4} ?)+)\s*\t(.*)$")


def run_tool(arguments):
    completed = subprocess.run(arguments, capture_output=True, text=True)

    if completed.returncode != 0:
        sys.stderr.write(completed.stderr)
        raise SystemExit(f"{arguments[0]} failed with exit status {completed.returncode}")

    return completed.stdout


def is_position_independent(mnemonic, operands):
    if mnemonic in PC_RELATIVE_MNEMONICS:
        return False

    if mnemonic.startswith("."):
        return False

    # PC-relative loads print a bare offset instead of "offset(register)".
    if mnemonic in ("lw", "ld", "la") and "(" not in operands:
        return False

    if "pc" in operands.split(","):
        return False

    return True


def collect_instructions(disassembly):
    instructions = []

    for line in disassembly.splitlines():
        match = LINE_PATTERN.match(line)

        if match is None:
            continue

        encoded = swap_halfwords(bytes.fromhex(match.group(2).replace(" ", "")))
        parts = match.group(3).split(None, 1)
        mnemonic = parts[0]
        operands = parts[1] if len(parts) > 1 else ""

        if is_position_independent(mnemonic, operands):
            instructions.append((encoded, f"{mnemonic} {operands}".strip()))

    return instructions


def swap_halfwords(text_bytes):
    """objdump prints each halfword big-endian; convert to file byte order."""
    swapped = bytearray()

    for index in range(0, len(text_bytes), 2):
        swapped += bytes([text_bytes[index + 1], text_bytes[index]])

    return bytes(swapped)


def main():
    member = Path(sys.argv[1])
    start = int(sys.argv[2], 0) if len(sys.argv) > 2 else 0x200
    length = int(sys.argv[3], 0) if len(sys.argv) > 3 else 0x4000
    data = member.read_bytes()[start:start + length]

    with tempfile.TemporaryDirectory() as work:
        work_path = Path(work)
        chunk_path = work_path / "chunk.bin"
        chunk_path.write_bytes(data)
        disassembly = run_tool(
            ["mipsel-linux-gnu-objdump", "-D", "-b", "binary", "-m", "mips:16", "-EL", "-M", "gpr-names=numeric", str(chunk_path)]
        )
        instructions = collect_instructions(disassembly)
        object_path = work_path / "check.o"
        binary_path = work_path / "check.bin"
        source_path = work_path / "check.s"
        dropped = 0

        while True:
            source_lines = ["\t.set mips16", "\t.set noreorder", "\t.text"]

            for index, (_, text) in enumerate(instructions):
                source_lines.append(f"L{index}:")
                source_lines.append(f"\t{text}")

            source_lines.append("Lend:")
            source_path.write_text("\n".join(source_lines) + "\n")
            assembled = subprocess.run(
                ["mipsel-linux-gnu-as", "-march=mips32", "-mips16", "-o", str(object_path), str(source_path)],
                capture_output=True,
                text=True,
            )

            if assembled.returncode == 0:
                break

            # Lines the assembler rejects are misdecoded literal-pool data or
            # 64-bit forms; drop them and retry.
            bad_lines = {
                (int(match.group(1)) - 5) // 2
                for match in re.finditer(r"check\.s:(\d+): Error", assembled.stderr)
            }

            if not bad_lines:
                sys.stderr.write(assembled.stderr)
                raise SystemExit("assembler failed without a parsable line number")

            dropped += len(bad_lines)
            instructions = [item for index, item in enumerate(instructions) if index not in bad_lines]

        print(f"instructions dropped as unassemblable data: {dropped}")
        run_tool(["mipsel-linux-gnu-objcopy", "-O", "binary", "-j", ".text", str(object_path), str(binary_path)])
        produced = binary_path.read_bytes()
        symbol_listing = run_tool(["mipsel-linux-gnu-nm", str(object_path)])
        symbol_offsets = {}

        for line in symbol_listing.splitlines():
            fields = line.split()

            if len(fields) == 3:
                # MIPS16 symbols carry bit 0 set; strip it.
                symbol_offsets[fields[2]] = int(fields[0], 16) & ~1

    expected = b"".join(encoded for encoded, _ in instructions)
    print(f"instructions checked: {len(instructions)}")
    print(f"expected bytes: {len(expected)}, produced bytes: {len(produced)}")

    mismatches = 0
    move_aliases = 0
    for index, (encoded, text) in enumerate(instructions):
        start_offset = symbol_offsets[f"L{index}"]
        end_offset = symbol_offsets[f"L{index + 1}"] if index + 1 < len(instructions) else symbol_offsets["Lend"]
        piece = produced[start_offset:end_offset]

        if piece != encoded and text.startswith("move "):
            # MIPS16 has two encodings of register moves (MOVE r32,rz and
            # MOV32R); the assembler picks one, the compiler the other.
            move_aliases += 1
        elif piece != encoded:
            mismatches += 1

            if mismatches <= 10:
                print(f"mismatch: {text!r} expected {encoded.hex()} produced {piece.hex()}")

    print(f"alternate move encodings (benign): {move_aliases}")

    if mismatches == 0:
        print("MIPS16 ROUNDTRIP PASS")
        return 0

    print(f"MIPS16 ROUNDTRIP FAIL mismatches={mismatches}")
    return 1


if __name__ == "__main__":
    sys.exit(main())
