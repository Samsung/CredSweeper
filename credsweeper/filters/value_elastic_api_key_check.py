import contextlib
from typing import Optional

from credsweeper.common.constants import Chars
from credsweeper.config.config import Config
from credsweeper.credentials.line_data import LineData
from credsweeper.file_handler.analysis_target import AnalysisTarget
from credsweeper.filters.filter import Filter
from credsweeper.utils.util import Util


class ValueElasticApiKeyCheck(Filter):
    """Check that candidate have a known structure"""

    BASE64_URL = {ord(x) for x in Chars.BASE64URL_CHARS.value}

    def __init__(self, config: Optional[Config] = None) -> None:
        pass

    def run(self, line_data: LineData, target: AnalysisTarget) -> bool:
        """Run filter checks on received token which might be structured.

        Args:
            line_data: credential candidate data
            target: multiline target from which line data was obtained

        Return:
            True, if need to filter candidate and False if left

        """
        value=line_data.value[5:] if line_data.value.startswith("essu_") else line_data.value
        with contextlib.suppress(Exception):
            # Basic encoding -> id:api_key in URL safe encoding
            decoded = Util.decode_base64(value, padding_safe=True, urlsafe_detect=True)
            _id, _key = decoded.split(b':', maxsplit=1)
            if 20 == len(_id) < len(_key):
                # the check for exactly matched id part
                for x in _id + _key:
                    if x not in ValueElasticApiKeyCheck.BASE64_URL:
                        # only base64url values allowed
                        break
                else:
                    return False
        return True
