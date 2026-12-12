import unittest

from credsweeper.common.file_helpers import should_find_by_extension
from credsweeper.config.config import Config


class TestFileHelpers(unittest.TestCase):

    def setUp(self):
        config_dict = {
            "size_limit": None,
            "find_by_ext": False,
            "find_by_ext_list": [],
            "doc": False,
            "pedantic": False,
            "depth": 0,
            "exclude": {
                "path": [],
                "path_pattern": [
                    ".*\\.min\\.js", ".*message.*\\.properties", ".*locale.*\\.properties", ".*makefile.*",
                    ".*package-lock\\.json", ".*package\\.json", ".*\\.css", ".*\\.scss"
                ],
                "containers": [],
                "documents": [],
                "extension": []
            },
            "source_ext": [],
            "source_quote_ext": [],
            "bruteforce_list": [],
            "check_for_literals": [],
            "use_filters": False,
            "line_data_output": [],
            "candidate_output": [],
            "max_password_value_length": 0,
            "max_url_cred_value_length": 0,
        }
        self.config = Config(config_dict)

        # excluded with "path_pattern" (was NOT_ALLOWED_PATH_PATTERN)
        self.paths_exc = ["dummy.css", "tmp/dummy.scss", "c:\\temp\\dummy.css", "./sample.min.js"]
        # "/.git/"
        self.paths_git = ["C:\\.git\\dummy", "./.git/dummy.sample", "~/.git\\dummy.txt"]
        # not excluded
        self.paths_src = ["dummy.py", "/tmp/dummy.py", "tmp/dummy.py", "C:\\dummy.py", "temp\\dummy.py"]
        # not excluded when --depth are set
        self.paths_pak = ["dummy.gz", "/tmp/dummy.gz", "tmp/dummy.gz", "C:\\dummy.gz", "temp\\dummy.gz"]
        # not excluded when --doc or --depth are set
        self.paths_doc = ["dummy.pdf", "/tmp/dummy.pdf", "tmp/dummy.pdf", "C:\\dummy.pdf", "temp\\dummy.pdf"]
        # extension to be excluded always
        self.paths_ext = ["dummy.so", "dummy.so", "/tmp/dummy.so", "tmp/dummy.so", "C:\\dummy.so", "temp\\dummy.so"]

    def tearDown(self):
        del self.config

    def test_should_find_by_extension_off_n(self) -> None:
        self.config.find_by_ext = False
        self.config.find_by_ext_list = [".p12", ".bmp"]
        self.assertFalse(should_find_by_extension(self.config, ".p12"))

    def test_should_find_by_extension_unmatch_ext_n(self) -> None:
        self.config.find_by_ext = False
        self.config.find_by_ext_list = [".p12", ".bmp"]
        self.assertFalse(should_find_by_extension(self.config, ".jpg"))

    def test_should_find_by_extension_p(self) -> None:
        self.config.find_by_ext = True
        self.config.find_by_ext_list = [".p12", ".jpg"]
        self.assertTrue(should_find_by_extension(self.config, ".p12"))
        self.assertTrue(should_find_by_extension(self.config, ".jpg"))
