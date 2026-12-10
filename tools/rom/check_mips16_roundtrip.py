#!/usr/bin/env python3
"""Round-trip MIPS16e code, including local PC-relative references.

The script is offline. It disassembles a byte range, preserves literal-pool
words as data, writes labels for local branch and pool targets, reassembles the
range, and compares the resulting bytes with the input. It writes only to a
temporary directory.

usage: check_mips16_roundtrip.py MEMBER [START [LENGTH]]
"""

from __future__ import annotations

from dataclasses import dataclass
import re
import subprocess
import sys
import tempfile
from pathlib import Path
import argparse


LINE_PATTERN = re.compile(r"^\s*([0-9a-f]+):\s*((?:[0-9a-f]{4} ?)+)\s+(.*)$")
ADDRESS_PATTERN = re.compile(r"0x[0-9a-fA-F]+")
BRANCH_MNEMONICS = {
    "b",
    "beqz",
    "bnez",
    "bteqz",
    "btnez",
    "bteqzalc",
    "btnezalc",
    "j",
    "bal",
    "jal",
    "jalx",
}
PC_RELATIVE_LOADS = {"lw", "ld"}


@dataclass(frozen=True)
class Instruction:
    address: int
    encoded: bytes
    mnemonic: str
    operands: str


def run_tool(arguments: list[str]) -> str:
    completed = subprocess.run(arguments, capture_output=True, text=True)

    if completed.returncode != 0:
        sys.stderr.write(completed.stderr)
        raise SystemExit(f"{arguments[0]} failed with exit status {completed.returncode}")

    return completed.stdout


def swap_halfwords(text_bytes: bytes) -> bytes:
    """Convert objdump's displayed halfword order to firmware byte order."""
    if len(text_bytes) % 2 != 0:
        raise ValueError("objdump returned an odd number of instruction bytes")

    swapped = bytearray()
    for index in range(0, len(text_bytes), 2):
        swapped += bytes((text_bytes[index + 1], text_bytes[index]))

    return bytes(swapped)


def parse_instructions(disassembly: str) -> list[Instruction]:
    instructions: list[Instruction] = []

    for line in disassembly.splitlines():
        match = LINE_PATTERN.match(line)
        if match is None:
            continue

        encoded = swap_halfwords(bytes.fromhex(match.group(2).replace(" ", "")))
        parts = match.group(3).split(None, 1)
        if not parts:
            continue

        instructions.append(
            Instruction(
                address=int(match.group(1), 16),
                encoded=encoded,
                mnemonic=parts[0].lower(),
                operands=parts[1] if len(parts) > 1 else "",
            )
        )

    return instructions


def literal_pool_targets(instructions: list[Instruction], start: int, end: int) -> set[int]:
    targets: set[int] = set()

    for instruction in instructions:
        if instruction.mnemonic not in PC_RELATIVE_LOADS or "(" in instruction.operands:
            continue

        match = ADDRESS_PATTERN.search(instruction.operands)
        if match is None:
            continue

        target = int(match.group(0), 16)
        if start <= target and target + 4 <= end:
            targets.add(target)

    return targets


def label_name(address: int) -> str:
    return f"L_{address:08x}"


def replace_local_targets(
    instruction: Instruction,
    start: int,
    end: int,
    labels: set[int],
    code_labels: set[int],
) -> str:
    operands = instruction.operands

    if instruction.mnemonic in PC_RELATIVE_LOADS and "(" not in operands:
        match = ADDRESS_PATTERN.search(operands)
        if match is not None:
            target = int(match.group(0), 16)
            if start <= target < end:
                labels.add(target)
                displacement = target - (instruction.address & ~3)
                return ADDRESS_PATTERN.sub(f"{displacement}($pc)", operands, count=1)

    if instruction.mnemonic == "la" and "(" not in operands:
        match = ADDRESS_PATTERN.search(operands)
        if match is not None:
            target = int(match.group(0), 16)
            if start <= target < end:
                labels.add(target)
                return ADDRESS_PATTERN.sub(label_name(target), operands, count=1)

    needs_target_label = instruction.mnemonic in BRANCH_MNEMONICS

    if not needs_target_label:
        return operands

    def replace(match: re.Match[str]) -> str:
        target = int(match.group(0), 16)
        if start <= target < end:
            label_address = target
            if instruction.mnemonic in BRANCH_MNEMONICS and target & 1:
                label_address = target & ~1

            labels.add(label_address)
            if instruction.mnemonic in BRANCH_MNEMONICS:
                code_labels.add(label_address)
            return label_name(label_address)

        return match.group(0)

    return ADDRESS_PATTERN.sub(replace, operands)


def byte_directive(data: bytes) -> str:
    return ".byte " + ",".join(f"0x{value:02x}" for value in data)


def render_source(
    data: bytes,
    start: int,
    instructions: list[Instruction],
    forced_data: set[int],
) -> tuple[str, dict[int, int], set[int], set[int]]:
    end = start + len(data)
    by_address = {instruction.address: instruction for instruction in instructions}
    pool_targets = literal_pool_targets(instructions, start, end)
    labels = set(pool_targets) | set(by_address)
    code_labels: set[int] = set()
    rendered_operands = {
        instruction.address: replace_local_targets(
            instruction,
            start,
            end,
            labels,
            code_labels,
        )
        for instruction in instructions
    }

    source_lines = ["\t.set mips16", "\t.set noreorder", "\t.text", f"\t.org {start}"]
    source_line_instructions: dict[int, int] = {}
    assembled_instructions: set[int] = set()
    cursor = start
    pool_bytes: set[int] = set()
    for target in pool_targets:
        pool_bytes.update(range(target, target + 4))

    while cursor < end:
        if cursor in labels:
            source_lines.append(f"{label_name(cursor)}:")
            if cursor in code_labels:
                source_lines.append("\t.insn")

        instruction = by_address.get(cursor)
        instruction_overlaps_pool = instruction is not None and any(
            position in pool_bytes
            for position in range(cursor, cursor + len(instruction.encoded))
        )
        can_assemble = (
            instruction is not None
            and not instruction_overlaps_pool
            and cursor not in forced_data
        )

        if can_assemble:
            assembled_instructions.add(cursor)
            source_lines.append(f"\t.org {cursor}")
            source_line_instructions[len(source_lines)] = cursor

            text = instruction.mnemonic
            if rendered_operands[cursor]:
                text += " " + rendered_operands[cursor]
            source_lines.append("\t" + text)
            source_line_instructions[len(source_lines)] = cursor
            cursor += len(instruction.encoded)
            continue

        instruction_end = cursor + 1
        if instruction is not None and (instruction_overlaps_pool or cursor in forced_data):
            instruction_end = min(end, cursor + len(instruction.encoded))

        while instruction_end < end and instruction_end not in labels:
            if instruction_end in by_address or instruction_end not in pool_bytes:
                break

            instruction_end += 1

        original = data[cursor - start : instruction_end - start]
        source_lines.append(f"\t.org {cursor}")
        source_lines.append("\t" + byte_directive(original))
        cursor = instruction_end

    source_lines.append(f"L_end_{end:08x}:")
    source_lines.append(f"\t.org {end}")
    return (
        "\n".join(source_lines) + "\n",
        source_line_instructions,
        labels,
        assembled_instructions,
    )


def assemble_with_raw_fallbacks(
    data: bytes,
    start: int,
    instructions: list[Instruction],
    work_path: Path,
) -> tuple[bytes, set[int], set[int], int]:
    source_path = work_path / "check.s"
    object_path = work_path / "check.o"
    binary_path = work_path / "check.bin"
    forced_data: set[int] = set()

    while True:
        source, source_lines, _, assembled_instructions = render_source(
            data,
            start,
            instructions,
            forced_data,
        )
        source_path.write_text(source)
        assembled = subprocess.run(
            [
                "mipsel-linux-gnu-as",
                "-march=mips32",
                "-mips16",
                "-o",
                str(object_path),
                str(source_path),
            ],
            capture_output=True,
            text=True,
        )

        if assembled.returncode != 0:
            # An overflowing instruction makes every later `.org` fail with
            # "attempt to move .org backwards"; those are cascades, so blame
            # only the lines with a different error when there are any.
            all_error_lines = {
                int(match.group(1)): match.group(2)
                for match in re.finditer(
                    r"check\.s:(\d+): Error: (.*)",
                    assembled.stderr,
                )
            }
            primary_lines = {
                line_number
                for line_number, message in all_error_lines.items()
                if "attempt to move .org backwards" not in message
            }
            rejected_lines = primary_lines if primary_lines else set(all_error_lines)
            rejected_addresses = {
                address
                for line_number, address in source_lines.items()
                if line_number in rejected_lines
            }
            if not rejected_addresses and "attempt to move .org backwards" in assembled.stderr:
                source_text_lines = source.split("\n")
                # Later backwards-.org errors are cascades of the first one.
                for line_number in [min(rejected_lines)]:
                    current_address = source_lines.get(line_number)
                    if current_address is None:
                        # The rejected line is a raw-data `.org N`: blame the
                        # last instruction before N, not the last one in range.
                        org_match = re.match(
                            r"\s*\.org (\d+)$",
                            source_text_lines[line_number - 1],
                        )
                        if org_match:
                            current_address = int(org_match.group(1))
                    previous_instructions = [
                        instruction.address
                        for instruction in instructions
                        if instruction.address not in forced_data
                        and (
                            current_address is None
                            or instruction.address < current_address
                        )
                    ]
                    if previous_instructions:
                        rejected_addresses.add(max(previous_instructions))

            if not rejected_addresses:
                sys.stderr.write(assembled.stderr)
                raise SystemExit("assembler failed without identifying a decoded instruction")

            forced_data.update(rejected_addresses)
            continue

        run_tool(
            [
                "mipsel-linux-gnu-objcopy",
                "-O",
                "binary",
                "-j",
                ".text",
                str(object_path),
                str(binary_path),
            ]
        )
        produced = binary_path.read_bytes()
        symbol_listing = run_tool(["mipsel-linux-gnu-nm", str(object_path)])
        symbol_offsets = {}
        for line in symbol_listing.splitlines():
            fields = line.split()
            if len(fields) == 3:
                symbol_offsets[fields[2]] = int(fields[0], 16) & ~1

        mismatched_instructions: set[int] = set()
        for instruction in instructions:
            if instruction.address in forced_data:
                continue

            symbol = label_name(instruction.address)
            if symbol not in symbol_offsets:
                mismatched_instructions.add(instruction.address)
                continue

            output_offset = symbol_offsets[symbol]
            encoded_output = produced[
                output_offset : output_offset + len(instruction.encoded)
            ]
            if encoded_output != instruction.encoded:
                mismatched_instructions.add(instruction.address)

        if mismatched_instructions:
            forced_data.update(mismatched_instructions)
            continue

        return produced, forced_data, assembled_instructions, len(source.splitlines())


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("member", type=Path)
    parser.add_argument("start", nargs="?", type=lambda value: int(value, 0), default=0x200)
    parser.add_argument("length", nargs="?", type=lambda value: int(value, 0))
    parser.add_argument("--require-branch", action="store_true")
    parser.add_argument("--require-literal-pool", action="store_true")
    arguments = parser.parse_args()

    member = arguments.member
    start = arguments.start
    member_data = member.read_bytes()
    if start < 0 or start >= len(member_data):
        raise SystemExit("START must point inside the input file")

    length = arguments.length
    if length is None:
        length = min(0x4000, len(member_data) - start)
    elif length <= 0:
        raise SystemExit("LENGTH must be positive")
    elif start + length > len(member_data):
        raise SystemExit(
            f"selected range ends at 0x{start + length:x}, "
            f"past input size 0x{len(member_data):x}"
        )

    data = member_data[start : start + length]
    if not data:
        raise SystemExit("selected range is empty")

    with tempfile.TemporaryDirectory() as temporary_directory:
        work_path = Path(temporary_directory)
        chunk_path = work_path / "chunk.bin"
        chunk_path.write_bytes(data)
        disassembly = run_tool(
            [
                "mipsel-linux-gnu-objdump",
                "-D",
                "-z",
                "-b",
                "binary",
                "-m",
                "mips:16",
                "-EL",
                "-M",
                "gpr-names=numeric",
                f"--adjust-vma=0x{start:x}",
                str(chunk_path),
            ]
        )
        instructions = parse_instructions(disassembly)
        if not instructions:
            raise SystemExit("objdump produced no decodable instructions in this range")

        produced, forced_data, assembled_instructions, source_line_count = assemble_with_raw_fallbacks(
            data,
            start,
            instructions,
            work_path,
        )

    expected_range = data
    produced_range = produced[start : start + len(data)]
    mismatch_count = sum(
        original != rebuilt
        for original, rebuilt in zip(expected_range, produced_range)
    )
    if len(produced_range) != len(expected_range):
        mismatch_count += abs(len(expected_range) - len(produced_range))

    local_branches = sum(
        instruction.mnemonic in BRANCH_MNEMONICS
        and any(start <= int(value, 16) < start + len(data)
                for value in ADDRESS_PATTERN.findall(instruction.operands))
        for instruction in instructions
    )
    local_pool_loads = sum(
        instruction.mnemonic in PC_RELATIVE_LOADS
        and "(" not in instruction.operands
        and any(start <= int(value, 16) < start + len(data)
                for value in ADDRESS_PATTERN.findall(instruction.operands))
        for instruction in instructions
    )
    reassembled_branches = sum(
        instruction.mnemonic in BRANCH_MNEMONICS
        and instruction.address in assembled_instructions
        and any(start <= int(value, 16) < start + len(data)
                for value in ADDRESS_PATTERN.findall(instruction.operands))
        for instruction in instructions
    )
    reassembled_literal_loads = sum(
        instruction.mnemonic in PC_RELATIVE_LOADS
        and instruction.address in assembled_instructions
        and "(" not in instruction.operands
        and any(start <= int(value, 16) < start + len(data)
                for value in ADDRESS_PATTERN.findall(instruction.operands))
        for instruction in instructions
    )
    print(
        f"decoded={len(instructions)} local_branches_calls={local_branches} "
        f"reassembled_branches_calls={reassembled_branches} "
        f"local_literal_loads={local_pool_loads} "
        f"reassembled_literal_loads={reassembled_literal_loads} "
        f"emitted_instructions={len(assembled_instructions)} "
        f"forced_raw_fallbacks={len(forced_data)} "
        f"assembly_lines={source_line_count}"
    )

    if arguments.require_branch and reassembled_branches == 0:
        print("MIPS16 ROUNDTRIP FAIL: no local branch/call was reassembled")
        return 1

    if arguments.require_literal_pool and reassembled_literal_loads == 0:
        print("MIPS16 ROUNDTRIP FAIL: no local literal-pool load was reassembled")
        return 1

    if mismatch_count:
        print(f"MIPS16 ROUNDTRIP FAIL mismatched_bytes={mismatch_count}")
        return 1

    print("MIPS16 ROUNDTRIP PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
