#!/usr/bin/env python3
"""Parse and materialize the DSP image layout used by the kernel loader.

The M30 kernel function at 0x9808 reads five 12-byte section records from a
0x4c-byte ``yqhx`` header. The operation-table link to syscall op 3 remains an
inference. The p-code probe covers section reads and copies with synthetic
filesystem, ROM validation, and slot-state services.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field
from pathlib import Path

from driver_loader import ResidentMemory
from yqhx import YqhxSegment


DSP_HEADER_SIZE = 0x4C
DSP_SECTION_COUNT = 5


@dataclass(frozen=True)
class DspImage:
    path: Path
    header_word: int
    sections: tuple[YqhxSegment, ...]
    data: bytes = field(repr=False)

    @classmethod
    def parse(cls, path: Path, data: bytes) -> DspImage:
        image_data = bytes(data)
        if len(image_data) < DSP_HEADER_SIZE:
            raise ValueError("truncated DSP image header")

        if image_data[:4] != b"yqhx":
            raise ValueError(f"not a yqhx DSP image: {path}")

        header_word = struct.unpack_from("<I", image_data, 0x04)[0]
        sections: list[YqhxSegment] = []
        for index in range(DSP_SECTION_COUNT):
            offset = 0x08 + index * 0x0C
            file_offset, length, destination = struct.unpack_from("<III", image_data, offset)
            if file_offset > len(image_data) or length > len(image_data) - file_offset:
                raise ValueError(
                    f"DSP section {index} exceeds image: "
                    f"0x{file_offset:x}+0x{length:x}"
                )

            sections.append(YqhxSegment(file_offset, length, destination))

        return cls(path, header_word, tuple(sections), image_data)

    @classmethod
    def load(cls, path: Path) -> DspImage:
        data = path.read_bytes()
        return cls.parse(path, data)

    def load_plan(self) -> tuple[tuple[str, int, int, int], ...]:
        """Return file-read/copy operations as kind, offset, address, length."""
        return tuple(
            ("section", section.file_offset, section.destination, section.length)
            for section in self.sections
            if section.length
        )

    def apply(self, memory: ResidentMemory) -> None:
        """Copy nonempty DSP sections without executing their payloads."""
        source = self.data
        for section in self.sections:
            if section.length == 0:
                continue

            payload = source[section.file_offset : section.file_offset + section.length]
            if len(payload) != section.length:
                raise ValueError("DSP section source is shorter than its declared length")

            memory.write(section.destination, payload)
