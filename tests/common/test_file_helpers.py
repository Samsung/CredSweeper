import io
import os.path
import pathlib
import tempfile
import unittest
from unittest import mock

from humanfriendly import parse_size

from credsweeper.common.constants import MIN_DATA_LEN
from credsweeper.common.file_helpers import should_find_by_extension, should_exclude_file, should_skip_by_size, \
    get_files_to_scan
from credsweeper.config.config import Config
from tests import AZ_STRING

LOGGER_NAME = "credsweeper.common.file_helpers"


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
            "severity": "info",
            "confidence": "weak",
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
        self.paths_ext = ["dummy.so", "./dummy.so", "/tmp/dummy.so", "tmp/dummy.So", "C:\\DUMMY.SO", "temp\\dummy.sO"]

    @staticmethod
    def write_file(path: str, data: str = AZ_STRING) -> str:
        with open(path, "w") as f:
            f.write(data)
        return path

    # should_find_by_extension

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

    def test_should_find_by_extension_case_sensitive_n(self) -> None:
        # the comparison is case-sensitive - the caller must pass the extension in the same case
        self.config.find_by_ext = True
        self.config.find_by_ext_list = [".p12"]
        self.assertFalse(should_find_by_extension(self.config, ".P12"))

    # should_exclude_file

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

    def test_should_exclude_file_no_extension_n(self) -> None:
        # a file without an extension must not match the empty extension
        self.config.exclude_extensions = [".so"]
        self.config.exclude_containers = [".gz"]
        self.config.exclude_documents = [".pdf"]
        self.assert_false_should_exclude_file(["Dockerfile", "/tmp/dummy", "C:\\temp\\dummy"])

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

    # should_skip_by_size

    @mock.patch("os.path.getsize")
    def test_should_skip_by_size_none_n(self, mock_getsize) -> None:
        mock_getsize.return_value = parse_size("11MiB")
        self.config.size_limit = None
        self.assertFalse(should_skip_by_size(self.config, ""))

    @mock.patch("os.path.getsize")
    def test_should_skip_by_size_n(self, mock_getsize) -> None:
        # the size is equal to the limit - the limit is inclusive
        mock_getsize.return_value = parse_size("11MiB")
        self.config.size_limit = parse_size("11MiB")
        self.assertFalse(should_skip_by_size(self.config, ""))

    @mock.patch("os.path.getsize")
    def test_should_skip_by_size_p(self, mock_getsize) -> None:
        mock_getsize.return_value = parse_size("11MiB")
        self.config.size_limit = parse_size("10MiB")
        self.assertTrue(should_skip_by_size(self.config, ""))

    @mock.patch("os.path.getsize")
    def test_should_skip_by_size_over_limit_warning_p(self, mock_getsize) -> None:
        mock_getsize.return_value = 100
        self.config.size_limit = 10
        with self.assertLogs(LOGGER_NAME, level="WARNING"):
            self.assertTrue(should_skip_by_size(self.config, "dummy"))

    @mock.patch("os.path.getsize")
    def test_should_skip_by_size_too_small_p(self, mock_getsize) -> None:
        # less than MIN_DATA_LEN is skipped even without the limit
        mock_getsize.return_value = MIN_DATA_LEN - 1
        self.config.size_limit = None
        self.assertTrue(should_skip_by_size(self.config, "dummy"))

    @mock.patch("os.path.getsize")
    def test_should_skip_by_size_min_boundary_n(self, mock_getsize) -> None:
        # exactly MIN_DATA_LEN is still acceptable
        mock_getsize.return_value = MIN_DATA_LEN
        self.config.size_limit = None
        self.assertFalse(should_skip_by_size(self.config, "dummy"))

    @mock.patch("os.path.getsize")
    def test_should_skip_by_size_pathlib_n(self, mock_getsize) -> None:
        mock_getsize.return_value = 100
        self.config.size_limit = 1000
        self.assertFalse(should_skip_by_size(self.config, pathlib.Path("dummy")))

    def test_should_skip_by_size_bytesio_n(self) -> None:
        self.config.size_limit = 1000
        self.assertFalse(should_skip_by_size(self.config, io.BytesIO(b"a" * 100)))

    def test_should_skip_by_size_bytesio_over_limit_p(self) -> None:
        self.config.size_limit = 10
        self.assertTrue(should_skip_by_size(self.config, io.BytesIO(b"a" * 100)))

    def test_should_skip_by_size_bytesio_too_small_p(self) -> None:
        self.config.size_limit = None
        self.assertTrue(should_skip_by_size(self.config, io.BytesIO(b"a" * (MIN_DATA_LEN - 1))))

    def test_should_skip_by_size_bytesio_position_p(self) -> None:
        # the size is counted from the current position: MIN_DATA_LEN - 1 bytes remain
        buf = io.BytesIO(b"a" * 100)
        buf.seek(100 - (MIN_DATA_LEN - 1))
        self.config.size_limit = None
        self.assertTrue(should_skip_by_size(self.config, buf))

    def test_should_skip_by_size_bytesio_position_n(self) -> None:
        # MIN_DATA_LEN bytes remain - enough
        buf = io.BytesIO(b"a" * 100)
        buf.seek(100 - MIN_DATA_LEN)
        self.config.size_limit = None
        self.assertFalse(should_skip_by_size(self.config, buf))

    def test_should_skip_by_size_bytesio_position_restored_n(self) -> None:
        # the stream position must not be changed by the check
        for size_limit in (None, 10, 1000):
            self.config.size_limit = size_limit
            buf = io.BytesIO(b"a" * 100)
            buf.seek(7)
            should_skip_by_size(self.config, buf)
            self.assertEqual(7, buf.tell(), size_limit)

    def test_should_skip_by_size_tuple_n(self) -> None:
        self.config.size_limit = 1000
        self.assertFalse(should_skip_by_size(self.config, ("name", io.BytesIO(b"a" * 100))))

    def test_should_skip_by_size_tuple_over_limit_p(self) -> None:
        self.config.size_limit = 10
        self.assertTrue(should_skip_by_size(self.config, ("name", io.BytesIO(b"a" * 100))))

    def test_should_skip_by_size_unknown_type_p(self) -> None:
        # an unsupported reference is skipped and reported
        with self.assertLogs(LOGGER_NAME, level="ERROR"):
            self.assertTrue(should_skip_by_size(self.config, 12345))  # type: ignore

    # get_files_to_scan

    def test_get_files_to_scan_size_limit_n(self) -> None:
        # the file is over the size limit - it is skipped
        with tempfile.TemporaryDirectory() as tmp_dir:
            target_path = self.write_file(os.path.join(tmp_dir, "target"))
            self.config.size_limit = 10
            self.assertListEqual([], get_files_to_scan(self.config, target_path))

    def test_get_files_to_scan_size_limit_p(self) -> None:
        # the file is under the size limit - it is scanned
        with tempfile.TemporaryDirectory() as tmp_dir:
            target_path = self.write_file(os.path.join(tmp_dir, "target"))
            self.config.size_limit = 1000
            self.assertListEqual([target_path], get_files_to_scan(self.config, target_path))

    def test_get_files_to_scan_too_small_n(self) -> None:
        # the file is smaller than MIN_DATA_LEN - it is skipped
        with tempfile.TemporaryDirectory() as tmp_dir:
            target_path = self.write_file(os.path.join(tmp_dir, "target"), "a" * (MIN_DATA_LEN - 1))
            self.assertListEqual([], get_files_to_scan(self.config, target_path))

    def test_get_files_to_scan_excluded_file_n(self) -> None:
        # a file passed directly is checked against the exclusion rules too
        with tempfile.TemporaryDirectory() as tmp_dir:
            target_path = self.write_file(os.path.join(tmp_dir, "dummy.css"))
            self.assertListEqual([], get_files_to_scan(self.config, target_path))

    def test_get_files_to_scan_excluded_file_pedantic_p(self) -> None:
        # pedantic disables the exclusion rules
        with tempfile.TemporaryDirectory() as tmp_dir:
            target_path = self.write_file(os.path.join(tmp_dir, "dummy.css"))
            self.config.pedantic = True
            self.assertListEqual([target_path], get_files_to_scan(self.config, target_path))

    def test_get_files_to_scan_dir_excluded_n(self) -> None:
        # only the non-excluded file is returned from the directory
        with tempfile.TemporaryDirectory() as tmp_dir:
            keep_path = self.write_file(os.path.join(tmp_dir, "keep.py"))
            self.write_file(os.path.join(tmp_dir, "skip.css"))
            self.assertListEqual([keep_path], get_files_to_scan(self.config, tmp_dir))

    def test_get_files_to_scan_dir_size_n(self) -> None:
        # too small and too large files are skipped during the walk
        with tempfile.TemporaryDirectory() as tmp_dir:
            self.write_file(os.path.join(tmp_dir, "small"), "a" * (MIN_DATA_LEN - 1))
            self.write_file(os.path.join(tmp_dir, "large"), "a" * 1000)
            keep_path = self.write_file(os.path.join(tmp_dir, "keep"), "a" * 100)
            self.config.size_limit = 500
            self.assertListEqual([keep_path], get_files_to_scan(self.config, tmp_dir))

    def test_get_files_to_scan_dir_recursive_p(self) -> None:
        # nested directories are walked; the order is not guaranteed
        with tempfile.TemporaryDirectory() as tmp_dir:
            nested = os.path.join(tmp_dir, "a", "b")
            os.makedirs(nested)
            expected = [
                self.write_file(os.path.join(tmp_dir, "top.py")),
                self.write_file(os.path.join(tmp_dir, "a", "mid.py")),
                self.write_file(os.path.join(nested, "deep.py")),
            ]
            self.assertCountEqual(expected, get_files_to_scan(self.config, tmp_dir))

    def test_get_files_to_scan_empty_dir_n(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            self.assertListEqual([], get_files_to_scan(self.config, tmp_dir))

    def test_get_files_to_scan_expanduser_p(self) -> None:
        # "~" is replaced with the home directory
        with tempfile.TemporaryDirectory() as tmp_dir:
            self.write_file(os.path.join(tmp_dir, "target"))
            with mock.patch.dict(os.environ, {"HOME": tmp_dir, "USERPROFILE": tmp_dir}):
                paths = get_files_to_scan(self.config, "~/target")
            self.assertTrue(paths[0].endswith("target"))

    def test_get_files_to_scan_skip_symlink_n(self) -> None:
        with tempfile.TemporaryDirectory() as tmp_dir:
            sub_dir = os.path.join(tmp_dir, "sub_dir")
            os.mkdir(sub_dir)
            target_path = self.write_file(os.path.join(sub_dir, "target"))
            os.symlink(target_path, os.path.join(tmp_dir, "s_link"))
            os.symlink(sub_dir, os.path.join(tmp_dir, "s_dir_link"))

            # sanity check: os.walk reports the links, so the skipping is done by get_files_to_scan
            dirs_walked = set()
            files_walked = set()
            for _, dirs, files in os.walk(tmp_dir):
                files_walked.update(files)
                dirs_walked.update(dirs)
            self.assertEqual({"sub_dir", "s_dir_link"}, dirs_walked)
            self.assertEqual({"target", "s_link"}, files_walked)

            paths = get_files_to_scan(self.config, tmp_dir)
            self.assertEqual(1, len(paths))
            self.assertEqual(target_path, paths[0])

    def test_get_files_to_scan_direct_symlink_p(self) -> None:
        # a symlink passed explicitly is scanned (the file is "located outside"),
        # unlike symlinks found while walking a directory
        with tempfile.TemporaryDirectory() as tmp_dir:
            target_path = self.write_file(os.path.join(tmp_dir, "target"))
            s_link_path = os.path.join(tmp_dir, "s_link")
            os.symlink(target_path, s_link_path)
            self.assertListEqual([s_link_path], get_files_to_scan(self.config, s_link_path))

    def test_get_files_to_scan_not_existed_n(self) -> None:
        # an empty list and a warning for a missing path
        with self.assertLogs(LOGGER_NAME, level="WARNING"):
            self.assertListEqual([], get_files_to_scan(self.config, pathlib.Path("~/not_existed_path")))

    def test_get_files_to_scan_not_existed_str_n(self) -> None:
        with self.assertLogs(LOGGER_NAME, level="WARNING"):
            self.assertListEqual([], get_files_to_scan(self.config, "/not/existing/path"))
