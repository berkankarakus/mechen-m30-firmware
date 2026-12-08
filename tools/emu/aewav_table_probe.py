#!/usr/bin/env python3
"""Extract and compare the identified IMA ADPCM tables in aewav.dsp.

This reports static data only. It does not emulate or identify the DSP code
that may consume these tables.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import struct
from pathlib import Path

from dsp_loader import DspImage


DATA_DESTINATION = 0x2A000
DATA_FILE_OFFSET = 0x400
DATA_LENGTH = 0x1A8
STEP_TABLE_FILE_OFFSET = 0x402
STEP_TABLE_COUNT = 89
STEP_TABLE_STRIDE = 4
INDEX_TABLE_FILE_OFFSETS = (0x568, 0x588)
STANDARD_INDEX_DELTAS = (-1, -1, -1, -1, 2, 4, 6, 8)
STANDARD_STEP_SIZES = (
    7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31,
    34, 37, 41, 45, 50, 55, 60, 66, 73, 80, 88, 97, 107, 118, 130, 143,
    157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449, 494, 544,
    598, 658, 724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878,
    2066, 2272, 2499, 2749, 3024, 3327, 3660, 4026, 4428, 4871, 5358, 5894,
    6484, 7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899, 15289, 16818,
    18500, 20350, 22385, 24623, 27086, 29794, 32767,
)


def find_data_section(image: DspImage):
    sections = [
        section
        for section in image.sections
        if section.destination == DATA_DESTINATION and section.length > 0
    ]

    if len(sections) != 1:
        raise ValueError(
            f"expected one nonempty data section at 0x{DATA_DESTINATION:x}, "
            f"found {len(sections)}"
        )

    section = sections[0]
    if section.file_offset != DATA_FILE_OFFSET or section.length != DATA_LENGTH:
        raise ValueError(
            "aewav data section layout changed: "
            f"file=0x{section.file_offset:x}, length=0x{section.length:x}"
        )

    return section


def extract_tables(path: Path) -> dict[str, object]:
    image = DspImage.load(path)
    data_section = find_data_section(image)
    data_end = data_section.file_offset + data_section.length

    step_table_end = STEP_TABLE_FILE_OFFSET + (STEP_TABLE_COUNT - 1) * STEP_TABLE_STRIDE + 2
    if step_table_end > data_end:
        raise ValueError("IMA step-size table exceeds the declared aewav data section")

    step_sizes = tuple(
        struct.unpack_from("<H", image.data, STEP_TABLE_FILE_OFFSET + index * STEP_TABLE_STRIDE)[0]
        for index in range(STEP_TABLE_COUNT)
    )
    index_tables = []
    for file_offset in INDEX_TABLE_FILE_OFFSETS:
        if file_offset + 8 * 4 > data_end:
            raise ValueError(f"index-adjust table at 0x{file_offset:x} exceeds data section")

        values = struct.unpack_from("<8i", image.data, file_offset)
        index_tables.append({"file_offset": file_offset, "values": values})

    return {
        "image": str(path),
        "sha256": hashlib.sha256(image.data).hexdigest(),
        "data_section": {
            "file_offset": data_section.file_offset,
            "length": data_section.length,
            "destination": data_section.destination,
        },
        "step_sizes": {
            "file_offset": STEP_TABLE_FILE_OFFSET,
            "stride": STEP_TABLE_STRIDE,
            "count": len(step_sizes),
            "values": step_sizes,
            "matches_standard_ima": step_sizes == STANDARD_STEP_SIZES,
        },
        "index_adjust_tables": [
            {
                **table,
                "matches_standard_ima": table["values"] == STANDARD_INDEX_DELTAS,
            }
            for table in index_tables
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    args = parser.parse_args()

    result = extract_tables(args.image)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
