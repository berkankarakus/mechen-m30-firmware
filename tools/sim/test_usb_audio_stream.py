import unittest

from usb_audio_stream import UsbAudioStream
from usb_ring import RING_CAPACITY


class UsbAudioStreamTests(unittest.TestCase):
    def test_submit_and_read_preserve_exact_packet_bytes(self) -> None:
        stream = UsbAudioStream()
        packet = bytes(range(200))

        self.assertEqual(stream.submit_packet(packet), 50)
        self.assertEqual(stream.available, 200)
        self.assertEqual(stream.read(200), packet)
        self.assertEqual(stream.available, 0)

    def test_packet_submission_wraps_at_ring_end(self) -> None:
        stream = UsbAudioStream(write_offset=RING_CAPACITY - 40)
        packet = bytes(range(200))

        stream.submit_packet(packet)

        self.assertEqual(stream.read(200), packet)
        self.assertEqual(stream.ring.read_offset, 0)

    def test_short_read_does_not_consume_queued_audio(self) -> None:
        stream = UsbAudioStream()
        packet = bytes(200)
        stream.submit_packet(packet)

        self.assertEqual(stream.read(201), b"")
        self.assertEqual(stream.available, 200)
        self.assertEqual(stream.read(200), packet)

    def test_full_ring_rejects_the_next_packet(self) -> None:
        stream = UsbAudioStream()
        packet = bytes(200)
        for _ in range(RING_CAPACITY // len(packet)):
            stream.submit_packet(packet)

        with self.assertRaises(BufferError):
            stream.submit_packet(packet)

    def test_short_complete_frame_packet_is_queued(self) -> None:
        stream = UsbAudioStream()
        packet = bytes(range(196))

        self.assertEqual(stream.submit_packet(packet), 49)
        self.assertEqual(stream.available, 196)
        self.assertEqual(stream.read(196), packet)

    def test_packet_larger_than_descriptor_capacity_is_rejected(self) -> None:
        stream = UsbAudioStream()

        with self.assertRaises(ValueError):
            stream.submit_packet(bytes(204))

    def test_set_interface_resets_ring_only_for_interface_one_alt_one(self) -> None:
        stream = UsbAudioStream(write_offset=456)
        stream.ring.read_offset = 321
        stream.ring.available = 200
        stream.ring.reset_signal = 1
        stream.storage[:4] = b"test"

        self.assertTrue(stream.set_interface(1, interface_index=1))
        self.assertEqual(stream.write_offset, 0)
        self.assertEqual(stream.ring.read_offset, 0)
        self.assertEqual(stream.ring.available, 0)
        self.assertEqual(stream.ring.reset_signal, 0)
        self.assertEqual(stream.storage[:4], b"test")

    def test_set_interface_preserves_ring_for_other_descriptor_interfaces(self) -> None:
        for interface_index in (0, 2):
            with self.subTest(interface_index=interface_index):
                stream = UsbAudioStream(write_offset=456)
                stream.ring.read_offset = 321
                stream.ring.available = 200
                stream.ring.reset_signal = 1
                before = (
                    stream.write_offset,
                    stream.ring.read_offset,
                    stream.ring.available,
                    stream.ring.reset_signal,
                )

                self.assertFalse(stream.set_interface(1, interface_index=interface_index))
                self.assertEqual(
                    (
                        stream.write_offset,
                        stream.ring.read_offset,
                        stream.ring.available,
                        stream.ring.reset_signal,
                    ),
                    before,
                )

    def test_set_interface_rejects_unmodeled_values(self) -> None:
        stream = UsbAudioStream()

        with self.assertRaises(ValueError):
            stream.set_interface(1, interface_index=0x10000)

        with self.assertRaises(ValueError):
            stream.set_interface(0x10000)

        with self.assertRaises(NotImplementedError):
            stream.set_interface(1, interface_index=0x0100)

        with self.assertRaises(NotImplementedError):
            stream.set_interface(1, interface_index=0xFFFF)

        with self.assertRaises(NotImplementedError):
            stream.set_interface(2, interface_index=1)

    def test_set_interface_alt_zero_preserves_ring_for_interface_one(self) -> None:
        stream = UsbAudioStream(write_offset=456)
        stream.ring.read_offset = 321
        stream.ring.available = 200
        stream.ring.reset_signal = 1

        self.assertFalse(stream.set_interface(0, interface_index=1))
        self.assertEqual(stream.write_offset, 456)
        self.assertEqual(stream.ring.read_offset, 321)
        self.assertEqual(stream.ring.available, 200)
        self.assertEqual(stream.ring.reset_signal, 1)


if __name__ == "__main__":
    unittest.main()
