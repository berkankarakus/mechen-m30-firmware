"""Compare same-address bank copies across extracted Actions AP images.

The report measures raw byte sharing only. A high ratio is a lead for shared
code/data, not proof that every differing byte is a literal pool or that a
function can be transplanted unchanged.
"""

from __future__ import annotations

import argparse
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
import struct


AP_BANK_TABLE_START = 0x100
AP_BANK_TABLE_END = 0x1000
AP_BANK_ENTRY_SIZE = 0x0C
MAX_BANK_SIZE = 0x10000


@dataclass(frozen=True)
class ApBank:
    path: Path
    file_offset: int
    virtual_address: int
    size: int
    data: bytes


@dataclass(frozen=True)
class BankCopyComparison:
    virtual_address: int
    size: int
    copies: tuple[ApBank, ...]
    common_byte_count: int

    @property
    def common_ratio(self) -> float:
        return self.common_byte_count / self.size

    @property
    def identical(self) -> bool:
        return self.common_byte_count == self.size


def read_ap_banks(path: Path) -> tuple[ApBank, ...]:
    """Read the valid bank-table entries from one extracted AP image."""
    image = path.read_bytes()
    if len(image) < AP_BANK_TABLE_END or image[4:8] != b"yqhx":
        raise ValueError(f"not a supported AP image: {path}")

    banks: list[ApBank] = []
    for entry_offset in range(
        AP_BANK_TABLE_START,
        AP_BANK_TABLE_END,
        AP_BANK_ENTRY_SIZE,
    ):
        file_offset, virtual_address, size = struct.unpack_from(
            "<III", image, entry_offset
        )

        if (
            file_offset == 0
            or virtual_address == 0
            or size == 0
            or size > MAX_BANK_SIZE
            or file_offset + size > len(image)
        ):
            continue

        banks.append(
            ApBank(
                path=path,
                file_offset=file_offset,
                virtual_address=virtual_address,
                size=size,
                data=image[file_offset : file_offset + size],
            )
        )

    return tuple(banks)


def compare_ap_banks(paths: list[Path]) -> tuple[BankCopyComparison, ...]:
    """Compare banks that share both virtual base and size across AP files."""
    groups: dict[tuple[int, int], list[ApBank]] = defaultdict(list)
    for path in paths:
        for bank in read_ap_banks(path):
            groups[(bank.virtual_address, bank.size)].append(bank)

    comparisons: list[BankCopyComparison] = []
    for (virtual_address, size), copies in groups.items():
        if len(copies) < 2:
            continue

        common_byte_count = sum(
            all(copy.data[offset] == copies[0].data[offset] for copy in copies[1:])
            for offset in range(size)
        )
        comparisons.append(
            BankCopyComparison(
                virtual_address=virtual_address,
                size=size,
                copies=tuple(copies),
                common_byte_count=common_byte_count,
            )
        )

    return tuple(
        sorted(comparisons, key=lambda result: (result.virtual_address, result.size))
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ap_images", type=Path, nargs="+")
    parser.add_argument("--min-copies", type=int, default=3)
    parser.add_argument("--min-common-ratio", type=float, default=0.95)
    args = parser.parse_args()

    if args.min_copies < 2:
        parser.error("--min-copies must be at least 2")
    if not 0.0 <= args.min_common_ratio <= 1.0:
        parser.error("--min-common-ratio must be between 0 and 1")

    comparisons = compare_ap_banks(args.ap_images)
    selected = [
        comparison
        for comparison in comparisons
        if len(comparison.copies) >= args.min_copies
        and comparison.common_ratio >= args.min_common_ratio
    ]

    for comparison in selected:
        members = ",".join(copy.path.stem for copy in comparison.copies)
        print(
            f"AP BANK VA=0x{comparison.virtual_address:08x} "
            f"size=0x{comparison.size:x} copies={len(comparison.copies)} "
            f"common={comparison.common_byte_count}/{comparison.size} "
            f"ratio={comparison.common_ratio:.4f} identical={comparison.identical} "
            f"members={members}"
        )

    print(
        f"AP BANK COMPARISON PASS inputs={len(args.ap_images)} "
        f"candidate-groups={len(comparisons)} reported={len(selected)}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
