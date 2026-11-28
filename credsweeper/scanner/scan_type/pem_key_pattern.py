import logging
from typing import List

from credsweeper.common.constants import RuleType, PEM_BEGIN_PATTERN, PPK_BEGIN_PATTERN
from credsweeper.config.config import Config
from credsweeper.credentials.candidate import Candidate
from credsweeper.file_handler.analysis_target import AnalysisTarget
from credsweeper.rules.rule import Rule
from credsweeper.scanner.scan_type.scan_type import ScanType
from credsweeper.utils.pem_key_detector import PemKeyDetector
from credsweeper.utils.putty_key_detector import PuttyKeyDetector

logger = logging.getLogger(__name__)


class PemKeyPattern(ScanType):
    """Scanner detects single PEM private key in target from current line"""

    @classmethod
    def run(cls, config: Config, rule: Rule, target: AnalysisTarget) -> List[Candidate]:
        """Check if target is a PEM key

        Args:
            config: user configs
            rule: Rule object to check current line. Should be a pem-pattern rule
            target: Analysis target

        Return:
            List of Candidate objects if pattern defined in a rule is present in a line
            and filters defined in rule do not remove current line. Empty list - otherwise

        """
        if RuleType.PEM_KEY != rule.rule_type:
            raise ValueError(f"Rule `{rule}` provided to `{cls.__name__}`.run "
                             f"should have pattern_type equal to `{RuleType.PEM_KEY.value}`")
        for candidate in cls._get_candidates(config, rule, target):
            if candidate.line_data_list[0].value.startswith(PEM_BEGIN_PATTERN):
                if pem_lines := PemKeyDetector(config).detect_pem_key(candidate.line_data_list[0], target):
                    candidate.line_data_list = pem_lines
                    return [candidate]
            elif candidate.line_data_list[0].value.startswith(PPK_BEGIN_PATTERN):
                if ppk_lines := PuttyKeyDetector(config).detect(candidate.line_data_list[0], target):
                    candidate.line_data_list = ppk_lines
                    return [candidate]
        return []
