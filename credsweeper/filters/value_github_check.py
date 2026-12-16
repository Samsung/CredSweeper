import binascii
import contextlib
from typing import Optional

import base62

from credsweeper.common.constants import ASCII
from credsweeper.config.config import Config
from credsweeper.credentials.line_data import LineData
from credsweeper.file_handler.analysis_target import AnalysisTarget
from credsweeper.filters.filter import Filter


class ValueGitHubCheck(Filter):
    """NPM or GitHub Classic Token validation"""

    def __init__(self, config: Optional[Config] = None) -> None:
        pass

    @staticmethod
    def check(value: str, checksum: str):
        """Check if given value crc32 matches base62 encoded checksum."""
        data = value.encode(ASCII, errors="strict")
        crc32sum = binascii.crc32(data)
        # the checksum is left padded with '0' to 6 chars, so decode it as a plain number
        crc32sign = base62.decode(checksum)
        if crc32sign == crc32sum:
            return True
        return False

    def run(self, line_data: LineData, target: AnalysisTarget) -> bool:
        """Run filter checks on received token which might be structured.

        Args:
            line_data: credential candidate data
            target: multiline target from which line data was obtained

        Return:
            True, when need to filter candidate and False if left

        """
        # https://github.blog/2021-04-05-behind-githubs-new-authentication-token-formats/
        # https://github.blog/security/announcing-npms-new-access-token-format/
        with contextlib.suppress(Exception):
            if line_data.value.startswith(("gh", "npm")) and '_' == line_data.value[3]:
                if ValueGitHubCheck.check(line_data.value[4:-6], line_data.value[-6:]):
                    return False
            elif line_data.value.startswith("cad_"):
                if ValueGitHubCheck.check(line_data.value[:-7], line_data.value[-6:]):
                    return False
            elif line_data.value.startswith("akp_"):
                if ValueGitHubCheck.check(line_data.value[:-6], line_data.value[-6:]):
                    return False
        return True
