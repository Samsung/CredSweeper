import unittest

from credsweeper.deep_scanner.deb_scanner import DebScanner


class TestDebScanner(unittest.TestCase):

    def test_match_p(self):
        # Valid deb archive signature
        self.assertTrue(DebScanner.match(b"!<arch>\n"))
        self.assertTrue(DebScanner.match(b"!<arch>\nmore data here"))

    def test_walk_deb_negative_size_n(self):
        # Crafted header with size -60 makes zero net offset progress if unchecked (infinite loop).
        # The walker must terminate instead.
        header = b"test.txt/".ljust(16, b" ") + b"0".ljust(32, b" ") + b"-60".ljust(10, b" ") + b"`\n"
        data = b"!<arch>\n" + header + b"A" * 200
        self.assertEqual([], list(DebScanner.walk_deb(data)))

    def test_match_n(self):
        # Wrong data type
        with self.assertRaises(AttributeError):
            DebScanner.match(None)
        with self.assertRaises(AttributeError):
            DebScanner.match(1)
        # Too short
        self.assertFalse(DebScanner.match(b""))
        self.assertFalse(DebScanner.match(b"!<arch>"))
        # Wrong signature
        self.assertFalse(DebScanner.match(b"<arch>\n"))
        self.assertFalse(DebScanner.match(b"!<arch>"))
        self.assertFalse(DebScanner.match(b"!<arch>\r"))
