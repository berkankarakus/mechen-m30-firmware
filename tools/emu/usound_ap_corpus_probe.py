#!/usr/bin/env python3
"""Compare hash-pinned M30 usound.ap releases by mapped AP bank."""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import struct

from usound_ap_binary_probe import _banks


EXPECTED_HASHES = {
    "2022-09-14": "b97517d307f0d32344724292734bbd8fde708ed3566926d0a7d47749971ec1c4",
    "2022-11-17": "b97517d307f0d32344724292734bbd8fde708ed3566926d0a7d47749971ec1c4",
    "2023-02-20": "b97517d307f0d32344724292734bbd8fde708ed3566926d0a7d47749971ec1c4",
    "2023-07-26": "e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf",
    "2024-02-28": "bb9af763110e29be90d1e7527a1fbedd75eaccafbe55757557dfbbb22a701986",
    "2024-03-19": "e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf",
    "2024-04-24": "d58e75bc13fd3ccb89545f225e8bb236dcc4cbf7427048f28c21f5a93d93f3c1",
    "2025-02-17": "b97517d307f0d32344724292734bbd8fde708ed3566926d0a7d47749971ec1c4",
    "2025-06-26": "e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf",
}
VARIANT_BANK = (0x3200, 0x48594600, 0x600)
OTHER_CHANGED_OFFSETS = {0x78C, 0x78D}
RESIDENT_WORD_OFFSET = 0x78C
EXPECTED_RESIDENT_WORDS = {
    "b97517d307f0d32344724292734bbd8fde708ed3566926d0a7d47749971ec1c4": 0x48594869,
    "e67af2588eea49bf1f81a588ac252636e3678a756d39013e46605cc16afa96cf": 0x48594899,
    "bb9af763110e29be90d1e7527a1fbedd75eaccafbe55757557dfbbb22a701986": 0x48594911,
    "d58e75bc13fd3ccb89545f225e8bb236dcc4cbf7427048f28c21f5a93d93f3c1": 0x48594899,
}


def verify(root: Path) -> None:
    releases: dict[str, bytes] = {}
    for date, expected_hash in EXPECTED_HASHES.items():
        path = root / date / "fw" / "usound.ap"
        data = path.read_bytes()
        digest = hashlib.sha256(data).hexdigest()
        if digest != expected_hash:
            raise AssertionError(f"{date} usound.ap SHA-256 {digest} != {expected_hash}")
        if len(data) != 0x5800:
            raise AssertionError(f"{date} unexpected usound.ap size 0x{len(data):x}")
        releases[date] = data

    reference = releases["2025-06-26"]
    banks = _banks(reference)
    if len(banks) != 14 or VARIANT_BANK not in banks:
        raise AssertionError("unexpected reference AP bank layout")
    other_changed_union: set[int] = set()
    variant_bank_payloads: set[bytes] = set()
    for date, data in releases.items():
        if _banks(data) != banks:
            raise AssertionError(f"{date} AP bank layout differs")
        variant_bank_payloads.add(
            data[VARIANT_BANK[0] : VARIANT_BANK[0] + VARIANT_BANK[2]]
        )
        resident_word = struct.unpack_from("<I", data, RESIDENT_WORD_OFFSET)[0]
        expected_word = EXPECTED_RESIDENT_WORDS[EXPECTED_HASHES[date]]
        if resident_word != expected_word:
            raise AssertionError(
                f"{date} resident word 0x{resident_word:08x} != 0x{expected_word:08x}"
            )
        if not VARIANT_BANK[1] <= (resident_word & ~1) < VARIANT_BANK[1] + VARIANT_BANK[2]:
            raise AssertionError(f"{date} resident word does not point into variant bank")
        for offset, address, size in banks:
            if address == VARIANT_BANK[1]:
                continue
            if data[offset : offset + size] != reference[offset : offset + size]:
                raise AssertionError(f"{date} mapped bank 0x{address:08x} differs")
        changed_outside_variant = {
            offset
            for offset, (actual, expected) in enumerate(zip(data, reference))
            if actual != expected
            and not VARIANT_BANK[0] <= offset < VARIANT_BANK[0] + VARIANT_BANK[2]
        }
        if not changed_outside_variant <= OTHER_CHANGED_OFFSETS:
            raise AssertionError(
                f"{date} unexpected differences outside variant bank: "
                f"{sorted(changed_outside_variant)}"
            )
        other_changed_union.update(changed_outside_variant)
    if other_changed_union != OTHER_CHANGED_OFFSETS:
        raise AssertionError(f"unexpected outside-bank delta set: {other_changed_union}")
    if len(variant_bank_payloads) != 4:
        raise AssertionError("the named variant bank does not contain four payload variants")
    if len({hashlib.sha256(data).digest() for data in releases.values()}) != 4:
        raise AssertionError("unexpected AP variant count")
    print(
        "USOUND AP CORPUS PASS "
        "snapshots=9 variants=4 stable-mapped-banks=13/14 "
        "variant-bank=0x48594600 resident-pointer-word=0x78c"
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("extracted_root", type=Path)
    args = parser.parse_args()
    verify(args.extracted_root)


if __name__ == "__main__":
    main()
