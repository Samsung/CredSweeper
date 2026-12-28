import re

from credsweeper.config.config import Config
from credsweeper.credentials.line_data import LineData
from credsweeper.file_handler.analysis_target import AnalysisTarget
from credsweeper.filters.filter import Filter
from credsweeper.utils.util import Util


class ValueEncodedEntropyCheck(Filter):
    """Check that candidate value is an encoded value with POSSIBLE entropy limit"""

    BASE16_PATTERN = re.compile(r"([0-9A-F]{32}"
                                r"|[0-9a-f]{32}"
                                r"|([0-9A-F]{2}[:-]){15}[0-9A-F]{2}"
                                r"|([0-9a-f]{2}[:-]){15}[0-9a-f]{2}"
                                r"|[0-9A-F]{8}(-[0-9A-F]{4}){3}-[0-9A-F]{12}"
                                r"|[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12})")
    BASE64_PATTERN = re.compile(r"([0-9A-Za-z_-]{19}|[0-9A-Za-z/+]{19})")

    def __init__(self, config: Config | None = None) -> None:
        pass

    def run(self, line_data: LineData, target: AnalysisTarget) -> bool:
        """Run filter checks on received credential candidate data 'line_data'.

        Args:
            line_data: credential candidate data
            target: multiline target from which line data was obtained

        Return:
            True, when need to filter candidate and False if left

        """
        value_len = len(line_data.value)
        # avoid to use ValueLengthCheck
        if 16 > value_len:
            # 16 bytes (ASCII) may be used as 128-bit key
            return True
        if 63 < value_len:
            # length is enough
            return False
        if 31 < value_len and ValueEncodedEntropyCheck.BASE16_PATTERN.match(line_data.value):
            # a key in hex representation
            return False
        if 18 < value_len and ValueEncodedEntropyCheck.BASE64_PATTERN.match(line_data.value):
            # 19 ASCII symbols have 133 bit of full entropy
            return False
        # check full entropy in the case
        entropy = Util.get_shannon_entropy(line_data.value)
        full_entropy = value_len * entropy
        if full_entropy < 128:
            # weak entropy
            return True
        return False
