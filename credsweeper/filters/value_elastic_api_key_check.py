import contextlib
from typing import Optional

from credsweeper.common.constants import Chars
from credsweeper.config.config import Config
from credsweeper.credentials.line_data import LineData
from credsweeper.file_handler.analysis_target import AnalysisTarget
from credsweeper.filters.value_entropy_base64_check import ValueEntropyBase64Check
from credsweeper.filters.filter import Filter
from credsweeper.utils.util import Util


class ValueElasticApiKeyCheck(Filter):
    """Check whether candidate matches the expected structure."""

    BASE64_URL = {ord(x) for x in Chars.BASE64URL_CHARS.value}

    def __init__(self, config: Optional[Config] = None) -> None:
        pass

    def run(self, line_data: LineData, target: AnalysisTarget) -> bool:
        """Run filter checks on a potentially structured token.

        Args:
            line_data: credential candidate data.
            target: multiline target from which line data was obtained.

        Returns:
            True if the candidate should be filtered out, False otherwise.
        """

        value = line_data.value[5:] if line_data.value.startswith("essu_") else line_data.value
        with contextlib.suppress(Exception):
            # expected format: URL-safe Base64-encoded id:api_key
            decoded = Util.decode_base64(value, padding_safe=True, urlsafe_detect=True)
            _id, _key = decoded.split(b':', maxsplit=1)
            if 20 == len(_id) < len(_key):
                # check for an exact ID length
                for x in _id + _key:
                    if x not in ValueElasticApiKeyCheck.BASE64_URL:
                        # only Base64URL characters are allowed
                        break
                else:
                    # all characters belong to the Base64URL charset, check key entropy as well
                    return Util.get_shannon_entropy(_key) < ValueEntropyBase64Check.get_min_data_entropy(len(_key))
        return True
