import hashlib
import struct
import tempfile
import unittest
from pathlib import Path

from dsp_loader import DspImage
from driver_loader import ResidentMemory


REPO = Path(__file__).resolve().parents[2]
FIRMWARE = REPO / "analysis" / "community" / "fw"
REAL_DSP_IMAGES = {
    "adwma.dsp": (
        "a18b17641a21014408f679d2c44dd06c367df56c08887fe1fd7aafa17ec109f8",
        0x20040100,
        ((0x500, 0x20000, 0x120), (0x400, 0x2DB60, 0x12), (0x700, 0x29000, 0x4B00)),
    ),
    "adppext.dsp": (
        "eb0ec8818627d6df401c1cd299c268bbba21ed19e69cf61557d2f37f2a5b4603",
        0x20040201,
        ((0x500, 0x34200, 0x08), (0x400, 0x36400, 0x44)),
    ),
    "adppdrc.dsp": (
        "41ded2070af79c2741d601ec1c68f5b4b2b7a2d2312b1a1df147f51c0e2c62e2",
        0x20040201,
        ((0xF00, 0x34200, 0x3240), (0x400, 0x37500, 0xA78)),
    ),
    "audiopp.dsp": (
        "18aea575682ea8e1ea7fb354ced3a24a02a5893480035b642ada24a9cf7e3036",
        0x20040201,
        ((0x600, 0x34200, 0x2FD8), (0x400, 0x37E00, 0x148)),
    ),
}


class DspImageTests(unittest.TestCase):
    def test_parses_five_section_records_and_applies_nonempty_sections(self) -> None:
        data = bytearray(0x80)
        data[0:4] = b"yqhx"
        struct.pack_into("<I", data, 4, 0x20040201)
        struct.pack_into("<III", data, 0x08, 0x50, 4, 0x20000)
        struct.pack_into("<III", data, 0x14, 0, 0, 0)
        struct.pack_into("<III", data, 0x20, 0x54, 3, 0x30000)
        struct.pack_into("<III", data, 0x2C, 0, 0, 0)
        struct.pack_into("<III", data, 0x38, 0, 0, 0)
        data[0x50:0x54] = b"TEXT"
        data[0x54:0x57] = b"DSP"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "synthetic.dsp"
            path.write_bytes(data)

            image = DspImage.parse(path, bytes(data))
            path.write_bytes(b"replaced")
            memory = ResidentMemory()
            image.apply(memory)

            self.assertEqual(image.header_word, 0x20040201)
            self.assertEqual(
                image.load_plan(),
                (("section", 0x50, 0x20000, 4), ("section", 0x54, 0x30000, 3)),
            )
            self.assertEqual(memory.read(0x20000, 4), b"TEXT")
            self.assertEqual(memory.read(0x30000, 3), b"DSP")

    def test_rejects_truncated_header_and_section(self) -> None:
        with self.assertRaisesRegex(ValueError, "truncated"):
            DspImage.parse(Path("short.dsp"), b"yqhx")

        data = bytearray(0x4C)
        data[0:4] = b"yqhx"
        struct.pack_into("<III", data, 0x08, 0x4C, 1, 0x20000)
        with self.assertRaisesRegex(ValueError, "section 0"):
            DspImage.parse(Path("invalid.dsp"), bytes(data))

    def test_real_community_dsp_images_match_pcode_load_plans(self) -> None:
        for filename, (expected_hash, expected_header, expected_sections) in REAL_DSP_IMAGES.items():
            with self.subTest(filename=filename):
                path = FIRMWARE / filename
                data = path.read_bytes()
                image = DspImage.parse(path, data)
                actual_hash = hashlib.sha256(data).hexdigest()
                actual_sections = tuple(
                    (file_offset, address, length)
                    for _, file_offset, address, length in image.load_plan()
                )

                self.assertEqual(actual_hash, expected_hash)
                self.assertEqual(image.header_word, expected_header)
                self.assertEqual(actual_sections, expected_sections)


if __name__ == "__main__":
    unittest.main()
