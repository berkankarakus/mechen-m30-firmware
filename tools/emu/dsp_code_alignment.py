#!/usr/bin/env python3
"""Report exact shared byte runs between selected YQHX sections.

The report compares raw bytes and aligned four-byte units. It reports binary
similarity only; it does not classify matching bytes as instructions or
identify an instruction set or boundary. SequenceMatcher returns blocks from
one selected alignment, so this is not an exhaustive list of all shared runs.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from difflib import SequenceMatcher
from pathlib import Path

from dsp_loader import DspImage


@dataclass(frozen=True)
class CodeSection:
    path: Path
    file_offset: int
    destination: int
    code: bytes


@dataclass(frozen=True)
class Match:
    first_offset: int
    second_offset: int
    length: int


def load_code_section(path: Path, destination: int) -> CodeSection:
    image = DspImage.load(path)
    sections = [
        section
        for section in image.sections
        if section.length > 0 and section.destination == destination
    ]

    if len(sections) != 1:
        raise ValueError(
            f"expected one nonempty section at 0x{destination:x} in {path}, "
            f"found {len(sections)}"
        )

    section = sections[0]
    code = image.data[section.file_offset : section.file_offset + section.length]
    if len(code) != section.length:
        raise ValueError(f"section payload is truncated in {path}")

    return CodeSection(path, section.file_offset, section.destination, code)


def find_matches(
    first: bytes,
    second: bytes,
    unit_width: int,
    minimum_length: int,
) -> tuple[Match, ...]:
    first_units = tuple(
        first[offset : offset + unit_width]
        for offset in range(0, len(first) - unit_width + 1, unit_width)
    )
    second_units = tuple(
        second[offset : offset + unit_width]
        for offset in range(0, len(second) - unit_width + 1, unit_width)
    )

    matcher = SequenceMatcher(None, first_units, second_units, autojunk=False)
    matches = [
        Match(
            first_offset=block.a * unit_width,
            second_offset=block.b * unit_width,
            length=block.size * unit_width,
        )
        for block in matcher.get_matching_blocks()
        if block.size * unit_width >= minimum_length
    ]

    return tuple(sorted(matches, key=lambda match: (-match.length, match.first_offset)))


def print_matches(
    first: CodeSection,
    second: CodeSection,
    unit_width: int,
    minimum_length: int,
) -> None:
    matches = find_matches(first.code, second.code, unit_width, minimum_length)
    print(f"unit={unit_width} bytes reported_matches={len(matches)}")

    for match in matches:
        first_file_offset = first.file_offset + match.first_offset
        second_file_offset = second.file_offset + match.second_offset
        first_address = first.destination + match.first_offset
        second_address = second.destination + match.second_offset
        print(
            "  length=0x{length:x} "
            "first(file=0x{first_file:x},addr=0x{first_addr:x},mod4={first_mod}) "
            "second(file=0x{second_file:x},addr=0x{second_addr:x},mod4={second_mod})".format(
                length=match.length,
                first_file=first_file_offset,
                first_addr=first_address,
                first_mod=first_address % 4,
                second_file=second_file_offset,
                second_addr=second_address,
                second_mod=second_address % 4,
            )
        )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", required=True, type=lambda value: int(value, 0))
    parser.add_argument("--minimum-length", type=lambda value: int(value, 0), default=32)
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    args = parser.parse_args()

    if args.minimum_length < 1:
        parser.error("--minimum-length must be positive")

    first = load_code_section(args.first, args.destination)
    second = load_code_section(args.second, args.destination)
    print(
        f"first={first.path} file=0x{first.file_offset:x} "
        f"destination=0x{first.destination:x} size=0x{len(first.code):x}"
    )
    print(
        f"second={second.path} file=0x{second.file_offset:x} "
        f"destination=0x{second.destination:x} size=0x{len(second.code):x}"
    )
    print_matches(first, second, 4, args.minimum_length)
    print_matches(first, second, 1, args.minimum_length)


if __name__ == "__main__":
    main()
