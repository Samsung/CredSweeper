import struct
import unittest
from pathlib import Path

import brotli

from credsweeper.deep_scanner.grit_scanner import GritScanner
from tests import SAMPLES_PATH


class TestGritScanner(unittest.TestCase):

    def test_match_n(self):
        # Wrong data type
        with self.assertRaises(AttributeError):
            GritScanner.match(None)
        with self.assertRaises(AttributeError):
            GritScanner.match(1)
        # Too short
        self.assertFalse(GritScanner.match(b""))
        self.assertFalse(GritScanner.match(b"X3"))
        # Wrong signature
        self.assertFalse(GritScanner.match(b"\x01\x00\x00\x00"))

    def test_match_p(self):
        self.assertTrue(GritScanner.match(b"\x04\x00\x00\x00"))
        self.assertTrue(GritScanner.match(b"\x05\x00\x00\x00"))

    def test_walk_n(self):
        data = bytearray(b'\0' * 1000)
        data[0] = 4
        self.assertEqual(0, len(list(GritScanner.walk_pak(data, 1 << 32))))

    def test_walk_p(self):
        data = Path(SAMPLES_PATH / "sample.pak").read_bytes()
        self.assertEqual(1, len(list(GritScanner.walk_pak(data, 1 << 32))))

    def test_walk_brotli_size_lie_n(self):
        # Declared size (8) lies about the actual Brotli expansion (1 MB of zeroes):
        # the payload must be skipped, not yielded at its real size.
        payload = b"\x1e\x9b" + struct.pack("<IH", 8, 0) + brotli.compress(b"\x00" * (1 << 20))
        header_size = 9
        pak = (struct.pack("<I", 4) + struct.pack("<IB", 1, 0) + struct.pack("<HI", 1, header_size + 12) +
               struct.pack("<HI", 2, header_size + 12 + len(payload)) + payload)
        self.assertEqual([], list(GritScanner.walk_pak(pak, 1 << 30)))

    def test_walk_brotli_valid_p(self):
        # Honest declared size: the payload is yielded at exactly the declared length.
        raw = b"0123456789" * 100
        payload = b"\x1e\x9b" + struct.pack("<IH", len(raw), 0) + brotli.compress(raw)
        header_size = 9
        pak = (struct.pack("<I", 4) + struct.pack("<IB", 1, 0) + struct.pack("<HI", 1, header_size + 12) +
               struct.pack("<HI", 2, header_size + 12 + len(payload)) + payload)
        result = list(GritScanner.walk_pak(pak, 1 << 30))
        self.assertEqual(1, len(result))
        self.assertEqual(raw, result[0][2])
