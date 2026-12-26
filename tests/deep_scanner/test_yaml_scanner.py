import unittest
from unittest.mock import MagicMock

from credsweeper.deep_scanner.yaml_scanner import YamlScanner
from credsweeper.file_handler.data_content_provider import DataContentProvider


class TestYamlScanner(unittest.TestCase):

    def test_data_scan_multi_document_n(self):
        data_provider = DataContentProvider(data=b"first: 1\n---\nsecond: - 2\n", file_path="test.yaml")
        scanner = MagicMock()
        scanner.structure_scan.return_value = []
        self.assertIsNone(YamlScanner.data_scan(scanner, data_provider, 1, 1000))

    def test_data_scan_multi_document_p(self):
        data_provider = DataContentProvider(data=b"first: 1\n---\nsecond: 2\n", file_path="test.yaml")
        scanner = MagicMock()
        scanner.structure_scan.return_value = []
        self.assertListEqual([], YamlScanner.data_scan(scanner, data_provider, 1, 1000))
        structures = [call.args[0].struct for call in scanner.structure_scan.call_args_list]
        self.assertListEqual([{"first": 1}, {"second": 2}], structures)
