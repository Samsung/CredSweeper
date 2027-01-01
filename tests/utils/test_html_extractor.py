import unittest
from unittest.mock import MagicMock

from credsweeper.utils.html_extractor import HtmlExtractor
from tests import SAMPLE_HTML


class TestHtmlExtractor(unittest.TestCase):

    def setUp(self):
        self.maxDiff = None

    def test_extract_n(self):
        text = ''
        result = HtmlExtractor().extract(text, 3, 1000, MagicMock())
        self.assertListEqual([], result[0])
        self.assertListEqual([], result[1])
        self.assertEqual(0, result[2])

    def test_extract_p(self):
        text = SAMPLE_HTML.read_text()
        result = HtmlExtractor().extract(text, 3, 1000, MagicMock())
        # lines and lines numbers
        self.assertEqual(len(result[0]), len(result[1]))
        self.assertEqual(608, result[2])

    def test_extract_huge_span_p(self):
        # colspan=2147483647 must be clamped instead of expanding millions of
        # columns until the recursive size budget break fires
        text = ('<html><body><table><tr>'
                '<td colspan="2147483647">MAX INT32</td><td></td>'
                '</tr></table></body></html>')
        result = HtmlExtractor().extract(text, 3, 1 << 30, lambda s: False)
        self.assertIn("MAX INT32", result[0])
        self.assertLess(result[2], 1_000_000)

    def test_extract_invalid_span_p(self):
        # zero, negative and non-numeric spans default to 1 instead of
        # raising ValueError (which aborts the whole HTML extraction) or
        # misaligning the header association
        for span in ("0", "-3", "abc", "1.5", ""):
            with self.subTest(span=span):
                text = (f'<html><body><table><tr>'
                        f'<th colspan="{span}">password</th><th rowspan="{span}">user</th>'
                        f'</tr><tr><td>alpha1</td><td>beta2</td></tr>'
                        f'</table></body></html>')
                result = HtmlExtractor().extract(text, 3, 1 << 30, lambda s: "password" == s)
                self.assertIn("password : alpha1", result[0])
