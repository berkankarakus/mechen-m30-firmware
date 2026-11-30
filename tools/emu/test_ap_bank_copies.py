import struct
import tempfile
import unittest
from pathlib import Path

from tools.emu.compare_ap_bank_copies import (
    compare_ap_banks,
    read_ap_banks,
)


def make_ap(payload: bytes) -> bytes:
    image = bytearray(0x1000 + len(payload))
    image[4:8] = b"yqhx"
    struct.pack_into("<III", image, 0x100, 0x1000, 0x40000000, len(payload))
    image[0x1000:] = payload

    return bytes(image)


class ApBankCopiesTests(unittest.TestCase):
    def test_reads_bank_table_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            image_path = Path(directory) / "music.ap"
            image_path.write_bytes(make_ap(b"abcd"))

            banks = read_ap_banks(image_path)

        self.assertEqual(len(banks), 1)
        self.assertEqual(banks[0].file_offset, 0x1000)
        self.assertEqual(banks[0].virtual_address, 0x40000000)
        self.assertEqual(banks[0].size, 4)
        self.assertEqual(banks[0].data, b"abcd")

    def test_comparison_counts_bytes_shared_by_every_copy(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = [root / "a.ap", root / "b.ap", root / "c.ap"]
            payloads = (b"abcd", b"abXd", b"abcd")
            for path, payload in zip(paths, payloads):
                path.write_bytes(make_ap(payload))

            result, = compare_ap_banks(paths)

        self.assertEqual(result.common_byte_count, 3)
        self.assertEqual(result.size, 4)
        self.assertAlmostEqual(result.common_ratio, 0.75)
        self.assertFalse(result.identical)

    def test_rejects_non_ap_input(self):
        with tempfile.TemporaryDirectory() as directory:
            image_path = Path(directory) / "not-ap.bin"
            image_path.write_bytes(bytes(0x1000))

            with self.assertRaises(ValueError):
                read_ap_banks(image_path)


if __name__ == "__main__":
    unittest.main()
