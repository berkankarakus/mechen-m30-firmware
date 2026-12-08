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


def longest_same_offset_run(first: bytes, second: bytes) -> tuple[int, int]:
    longest_start = 0
    longest_length = 0
    current_start = 0
    current_length = 0

    for offset, (first_byte, second_byte) in enumerate(zip(first, second)):
        if first_byte == second_byte:
            if current_length == 0:
                current_start = offset

            current_length += 1
            if current_length > longest_length:
                longest_start = current_start
                longest_length = current_length
        else:
            current_length = 0

    return longest_start, longest_length


def report_same_offset_similarity(first: bytes, second: bytes) -> None:
    compared_length = min(len(first), len(second))
    first_prefix = first[:compared_length]
    second_prefix = second[:compared_length]
    equal_count = sum(
        first_byte == second_byte
        for first_byte, second_byte in zip(first_prefix, second_prefix)
    )
    longest_start, longest_length = longest_same_offset_run(first_prefix, second_prefix)
    print(
        f"same_offset compared=0x{compared_length:x} equal_bytes={equal_count} "
        f"longest_run=0x{longest_length:x} at=0x{longest_start:x}"
    )


def report_word_phase_counts(match: Match, first: bytes) -> None:
    region = first[match.first_offset : match.first_offset + match.length]
    print("repeated_words_by_phase (phase is relative to matched block):")

    for phase in range(4):
        word_counts: dict[bytes, int] = {}
        for offset in range(phase, len(region) - 3, 4):
            word = region[offset : offset + 4]
            word_counts[word] = word_counts.get(word, 0) + 1

        repeated_slots = sum(count for count in word_counts.values() if count > 1)
        maximum_repeats = max(word_counts.values(), default=0)
        print(
            f"  phase={phase} words={sum(word_counts.values())} "
            f"distinct={len(word_counts)} repeated_slots={repeated_slots} "
            f"max_repeats={maximum_repeats}"
        )


def report_trailing_words(
    first: CodeSection,
    second: CodeSection,
    match: Match,
    reference: CodeSection | None,
) -> None:
    first_end = match.first_offset + match.length
    second_end = match.second_offset + match.length
    first_address = first.destination + first_end
    second_address = second.destination + second_end
    print(
        f"match_end first=0x{first_address:x} second=0x{second_address:x} "
        f"aligned4={first_address % 4 == 0 and second_address % 4 == 0}"
    )

    following_upper_halves: set[int] = set()
    if first_address % 4 == 0 and second_address % 4 == 0:
        for index in range(4):
            first_word_offset = first_end + index * 4
            second_word_offset = second_end + index * 4
            first_word_bytes = first.code[first_word_offset : first_word_offset + 4]
            second_word_bytes = second.code[second_word_offset : second_word_offset + 4]
            if len(first_word_bytes) != 4 or len(second_word_bytes) != 4:
                break

            first_word = int.from_bytes(first_word_bytes, "little")
            second_word = int.from_bytes(second_word_bytes, "little")
            first_upper = first_word >> 16
            second_upper = second_word >> 16
            following_upper_halves.update((first_upper, second_upper))
            print(
                f"  next_word[{index}] first=0x{first_word:08x} "
                f"second=0x{second_word:08x} "
                f"upper16_equal={first_upper == second_upper}"
            )

    if reference is not None:
        counts: dict[int, int] = {}
        first_aligned_offset = (-reference.destination) % 4
        for offset in range(first_aligned_offset, len(reference.code) - 3, 4):
            upper_half = int.from_bytes(reference.code[offset + 2 : offset + 4], "little")
            counts[upper_half] = counts.get(upper_half, 0) + 1

        print(f"reference={reference.path} aligned_upper16_counts:")
        for upper_half in sorted(following_upper_halves):
            print(f"  0x{upper_half:04x}: {counts.get(upper_half, 0)}")


def report_word_field_counts(section: CodeSection) -> None:
    first_aligned_offset = (-section.destination) % 4
    high_bytes: dict[int, int] = {}
    upper_halfwords: dict[int, int] = {}

    for offset in range(first_aligned_offset, len(section.code) - 3, 4):
        word = int.from_bytes(section.code[offset : offset + 4], "little")
        high_byte = word >> 24
        upper_halfword = word >> 16
        high_bytes[high_byte] = high_bytes.get(high_byte, 0) + 1
        upper_halfwords[upper_halfword] = upper_halfwords.get(upper_halfword, 0) + 1

    common_high_bytes = sorted(high_bytes.items(), key=lambda item: (-item[1], item[0]))[:8]
    common_upper_halfwords = sorted(
        upper_halfwords.items(),
        key=lambda item: (-item[1], item[0]),
    )[:8]
    print(
        f"word_fields={section.path} words={sum(high_bytes.values())} "
        f"top_high_byte={[(hex(value), count) for value, count in common_high_bytes]} "
        f"top_upper16={[(hex(value), count) for value, count in common_upper_halfwords]}"
    )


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
    parser.add_argument("--reference", type=Path)
    parser.add_argument("--reference-destination", type=lambda value: int(value, 0))
    parser.add_argument("first", type=Path)
    parser.add_argument("second", type=Path)
    args = parser.parse_args()

    if args.minimum_length < 1:
        parser.error("--minimum-length must be positive")

    if (args.reference is None) != (args.reference_destination is None):
        parser.error("--reference and --reference-destination must be used together")

    first = load_code_section(args.first, args.destination)
    second = load_code_section(args.second, args.destination)
    reference = None
    if args.reference is not None:
        reference = load_code_section(args.reference, args.reference_destination)

    print(
        f"first={first.path} file=0x{first.file_offset:x} "
        f"destination=0x{first.destination:x} size=0x{len(first.code):x}"
    )
    print(
        f"second={second.path} file=0x{second.file_offset:x} "
        f"destination=0x{second.destination:x} size=0x{len(second.code):x}"
    )
    report_word_field_counts(first)
    report_word_field_counts(second)
    if reference is not None:
        report_word_field_counts(reference)

    print_matches(first, second, 4, args.minimum_length)
    print_matches(first, second, 1, args.minimum_length)

    raw_matches = find_matches(first.code, second.code, 1, args.minimum_length)
    if raw_matches:
        longest_match = raw_matches[0]
        report_same_offset_similarity(first.code, second.code)
        report_word_phase_counts(longest_match, first.code)
        report_trailing_words(first, second, longest_match, reference)


if __name__ == "__main__":
    main()
