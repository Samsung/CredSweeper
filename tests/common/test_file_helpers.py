import unittest

from credsweeper.common.file_helpers import should_find_by_extension, should_exclude_file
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
        # not excluded when --depth is set
        self.paths_pak = ["dummy.gz", "/tmp/dummy.gz", "tmp/dummy.gz", "C:\\dummy.gz", "temp\\dummy.gz"]
        # not excluded when --doc or --depth is set
        self.paths_doc = ["dummy.pdf", "/tmp/dummy.pdf", "tmp/dummy.pdf", "C:\\dummy.pdf", "temp\\dummy.pdf"]
        # extension to be excluded always
        self.paths_ext = ["dummy.so", "./dummy.so", "/tmp/dummy.so", "tmp/dummy.so", "C:\\dummy.so", "temp\\dummy.so"]

    def test_should_find_by_extension_disabled_n(self) -> None:
        # the option is off, even though the extension is in the list
        self.config.find_by_ext = False
        self.config.find_by_ext_list = [".p12", ".bmp"]
        self.assertFalse(should_find_by_extension(self.config, ".p12"))

    def test_should_find_by_extension_enabled_p(self) -> None:
        # the option is on and the extension is in the list
        self.config.find_by_ext = True
        self.config.find_by_ext_list = [".p12", ".bmp"]
        self.assertTrue(should_find_by_extension(self.config, ".p12"))

    def test_should_find_by_extension_unmatch_n(self) -> None:
        # the option is on, but the extension is not in the list
        self.config.find_by_ext = True
        self.config.find_by_ext_list = [".p12", ".bmp"]
        self.assertFalse(should_find_by_extension(self.config, ".jpg"))

    def test_should_find_by_extension_match_p(self) -> None:
        # every item of the list must match
        self.config.find_by_ext = True
        self.config.find_by_ext_list = [".p12", ".jpg"]
        for ext in self.config.find_by_ext_list:
            self.assertTrue(should_find_by_extension(self.config, ext), ext)

    # --- edge cases (negative only) ---
    def test_should_find_by_extension_empty_list_n(self) -> None:
        self.config.find_by_ext = True
        self.config.find_by_ext_list = []
        self.assertFalse(should_find_by_extension(self.config, ".p12"))

    def test_should_find_by_extension_no_dot_n(self) -> None:
        # the leading dot is part of the extension
        self.config.find_by_ext = True
        self.config.find_by_ext_list = [".p12"]
        self.assertFalse(should_find_by_extension(self.config, "p12"))
        self.assertFalse(should_find_by_extension(self.config, ""))

    def assert_true_should_exclude_file(self, paths: list[str]) -> None:
        for i in paths:
            self.assertTrue(should_exclude_file(self.config, i), i)

    def assert_false_should_exclude_file(self, paths: list[str]) -> None:
        for i in paths:
            self.assertFalse(should_exclude_file(self.config, i), i)

    def test_should_exclude_file_path_pattern_n(self) -> None:
        # paths that do not match any pattern
        self.assert_false_should_exclude_file(self.paths_src)

    def test_should_exclude_file_path_pattern_p(self) -> None:
        # patterns are matched against the lower-cased path, so path case does not matter
        self.assert_true_should_exclude_file(self.paths_exc)
        self.assert_true_should_exclude_file(["DUMMY.CSS", "Tmp\\Sample.MIN.JS"])

    # --- case 2: exclude.path (case-sensitive substring) ---
    def test_should_exclude_file_paths_not_configured_n(self) -> None:
        # exclude_paths is empty
        self.assert_false_should_exclude_file(self.paths_git)

    def test_should_exclude_file_paths_case_sensitive_n(self) -> None:
        # unlike path_pattern, exclude_paths is compared case-sensitively
        self.config.exclude_paths = ["/.git/"]
        self.assert_false_should_exclude_file(["./.GIT/dummy.sample", "C:\\.Git\\dummy"])

    def test_should_exclude_file_paths_p(self) -> None:
        # backslashes are normalized to "/" before the comparison
        self.config.exclude_paths = ["/.git/"]
        self.assert_true_should_exclude_file(self.paths_git)

    def test_should_exclude_file_extension_n(self) -> None:
        # exclude_extensions is empty
        self.assert_false_should_exclude_file(self.paths_ext)

    def test_should_exclude_file_extension_p(self) -> None:
        self.config.exclude_extensions = [".so"]
        self.assert_true_should_exclude_file(self.paths_ext)

    def test_should_exclude_file_container_depth_n(self) -> None:
        # containers are scanned when --depth is set
        self.config.exclude_containers = [".gz"]
        self.config.depth = 1
        self.assert_false_should_exclude_file(self.paths_pak)

    def test_should_exclude_file_container_p(self) -> None:
        # --doc does not affect containers, so both values are checked
        self.config.exclude_containers = [".gz"]
        self.config.depth = 0
        for doc in (False, True):
            self.config.doc = doc
            self.assert_true_should_exclude_file(self.paths_pak)

    def test_should_exclude_file_document_doc_n(self) -> None:
        # documents are scanned when --doc is set
        self.config.exclude_documents = [".pdf"]
        self.config.depth = 0
        self.config.doc = True
        self.assert_false_should_exclude_file(self.paths_doc)

    def test_should_exclude_file_document_depth_n(self) -> None:
        # documents are scanned when --depth is set
        self.config.exclude_documents = [".pdf"]
        self.config.depth = 1
        self.config.doc = False
        self.assert_false_should_exclude_file(self.paths_doc)

    def test_should_exclude_file_document_p(self) -> None:
        # neither --depth nor --doc is set
        self.config.exclude_documents = [".pdf"]
        self.config.depth = 0
        self.config.doc = False
        self.assert_true_should_exclude_file(self.paths_doc)

    def test_should_exclude_file_pedantic_n(self) -> None:
        # pedantic ignores all exclusion rules
        self.config.pedantic = True
        self.config.exclude_paths = ["/.git/"]
        self.config.exclude_containers = [".gz"]
        self.config.exclude_documents = [".pdf"]
        self.config.exclude_extensions = [".so"]
        for paths in (self.paths_exc, self.paths_git, self.paths_pak, self.paths_doc, self.paths_ext):
            self.assert_false_should_exclude_file(paths)

    def test_should_exclude_file_pedantic_p(self) -> None:
        # the same config without pedantic - everything is excluded
        self.config.pedantic = False
        self.config.exclude_paths = ["/.git/"]
        self.config.exclude_containers = [".gz"]
        self.config.exclude_documents = [".pdf"]
        self.config.exclude_extensions = [".so"]
        for paths in (self.paths_exc, self.paths_git, self.paths_pak, self.paths_doc, self.paths_ext):
            self.assert_true_should_exclude_file(paths)

    def test_should_exclude_file_default_n(self) -> None:
        # only path_pattern is configured, so nothing else is excluded
        self.assert_false_should_exclude_file(self.paths_git)
        self.assert_false_should_exclude_file(self.paths_src)
        self.assert_false_should_exclude_file(self.paths_pak)
        self.assert_false_should_exclude_file(self.paths_doc)
        self.assert_false_should_exclude_file(self.paths_ext)
