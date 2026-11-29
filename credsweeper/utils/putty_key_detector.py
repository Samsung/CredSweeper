import logging
import re
from typing import List

from credsweeper.common.constants import PPK_BEGIN_PATTERN
from credsweeper.credentials.line_data import LineData
from credsweeper.file_handler.analysis_target import AnalysisTarget
from credsweeper.utils.pem_key_detector import PemKeyDetector
from credsweeper.utils.util import Util

logger = logging.getLogger(__name__)


class PuttyKeyDetector(PemKeyDetector):
    """Class to detect unencrypted PuTTY private key"""
    PPK_END_PATTERN = "Private-MAC:"
    PPK_END_RE_PATTERN = re.compile(fr"{PPK_END_PATTERN}\s[0-9a-f]{{32,128}}")
    # unencrypted keys detection only
    ENCRYPTION_NONE = "Encryption: none"
    COMMENT = "Comment:"
    PUBLIC_LINES = "Public-Lines:"
    PRIVATE_LINES = "Private-Lines:"
    FULL_PPK_PATTERN = re.compile(fr"{PPK_BEGIN_PATTERN}[23]:\s(ssh|ecdsa)-[a-z0-9_-]{{3,64}}\n{ENCRYPTION_NONE}\n"
                                  fr"{COMMENT}[^\n]*\n"
                                  fr"{PUBLIC_LINES}\s[0-9]{{1,2}}(\n[0-9A-Za-z+/=]{{4,64}}){{1,99}}\n"
                                  fr"{PRIVATE_LINES}\s[0-9]{{1,2}}(\n[0-9A-Za-z+/=]{{4,64}}){{1,99}}\n"
                                  fr"{PPK_END_PATTERN}\s[0-9a-f]{{32,128}}")

    def detect(self, first_line: LineData, target: AnalysisTarget) -> List[LineData]:
        """Detects a PPK either in a single (escaped) line or spread over the following lines.
        https://tartarus.org/~simon/putty-snapshots/htmldoc/AppendixC.html

        Args:
            first_line: detected PuTTY-User-Key-File- from rule pattern
            target: Analysis target

        Return:
            List of LineData with found PPK

        """
        line_data_list: List[LineData] = [first_line]
        key_data_list: List[str] = []
        # escaped key in one line with prefixes
        ppk_end_limit = min(target.line_len, first_line.value_start + PemKeyDetector.MAX_PEM_LENGTH)
        if end_match := PuttyKeyDetector.PPK_END_RE_PATTERN.search(target.line, first_line.value_start, ppk_end_limit):
            # the whole PPK in single line
            ppk_text = target.line[first_line.value_start:end_match.end(0)]
            first_line.value = ppk_text
            first_line.value_end = first_line.value_start + len(ppk_text)
        else:
            # no end marker in the same line - collect the following lines until the end marker
            ppk_text = first_line.value
            start_pos = 1 + max(0, target.line_pos)
            end_pos = min(start_pos + 200, target.lines_len)
            for line_pos in range(start_pos, end_pos):
                target_line = target.lines[line_pos]
                if end_match := PuttyKeyDetector.PPK_END_RE_PATTERN.search(target_line, 0,
                                                                           PemKeyDetector.MAX_PEM_LENGTH):
                    ppk_line = target_line[:end_match.end(0)]
                else:
                    ppk_line = target_line[:PemKeyDetector.MAX_PEM_LENGTH]
                next_line = LineData(self._config, target_line, line_pos, target.line_nums[line_pos], target.file_path,
                                     target.file_type, target.info, PemKeyDetector.RE_PEM_VALUE)
                line_data_list.append(next_line)
                ppk_text += f"\n{ppk_line}"
                if PuttyKeyDetector.PPK_END_PATTERN in ppk_line:
                    break
                if PemKeyDetector.MAX_PEM_LENGTH < len(ppk_text):
                    logger.debug("PPK text oversize %s", target.descriptor)
                    return []
            else:
                # else: loop finished without break - no end marker
                logger.debug("PPK end not found %s", target.descriptor)
                return []

        while "\\\\" in ppk_text:
            # nested JSON escaping may double backslashes several times
            ppk_text = ppk_text.replace("\\\\", '\\')

        # replace escaped line ends with real and process them - PPK does not contain '\' sign
        ppk_text = ppk_text.replace("\\r\\n", '\n').replace("\\r", '\n').replace("\\n", '\n').replace("\\t", '\t')
        ppk_lines = ppk_text.splitlines()
        self.set_barrier(ppk_lines[-1], PuttyKeyDetector.PPK_END_PATTERN)
        for n, subline in enumerate(ppk_lines):
            # first barrierless already
            sanitized_line = self.cut_barrier(subline).strip() if n else subline.strip()
            key_data_list.append(sanitized_line)
            if PuttyKeyDetector.PPK_END_PATTERN in sanitized_line:
                return PuttyKeyDetector.finalize(line_data_list, key_data_list, '\n'.join(key_data_list))
        # not properly collected data - return empty
        return []

    @staticmethod
    def finalize(line_data_list: List[LineData], key_data_list: List[str], last_line: str) -> List[LineData]:
        """Checks collected key_data according the key type. last_line is the sanitized text."""
        if not PuttyKeyDetector.FULL_PPK_PATTERN.fullmatch(last_line) \
                or Util.get_shannon_entropy(last_line) < PuttyKeyDetector.ENTROPY_LIMIT_BASE64:
            # Check sanitized data for whole pattern and entropy
            return []
        if len(key_data_list) != len(line_data_list):
            # only the same line numbers may be sanitized
            return line_data_list
        for line_data, sanitized_line in zip(line_data_list, key_data_list):
            line_data.value = sanitized_line
            line_data.value_start = line_data.line.find(sanitized_line)
            line_data.value_end = line_data.value_start + len(sanitized_line)
        return line_data_list
