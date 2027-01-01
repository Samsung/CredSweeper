import logging
import re
from pathlib import Path
from typing import Type, Generator

from credsweeper.common.constants import RuleType, MIN_VARIABLE_LENGTH, MIN_SEPARATOR_LENGTH, MIN_VALUE_LENGTH, \
    MAX_LINE_LENGTH, PEM_BEGIN_PATTERN, PPK_BEGIN_PATTERN
from credsweeper.config.config import Config
from credsweeper.credentials.candidate import Candidate
from credsweeper.file_handler.analysis_target import AnalysisTarget
from credsweeper.file_handler.content_provider import ContentProvider
from credsweeper.logger import TRACE
from credsweeper.rules.rule import Rule
from credsweeper.scanner.scan_type.multi_pattern import MultiPattern
from credsweeper.scanner.scan_type.pem_key_pattern import PemKeyPattern
from credsweeper.scanner.scan_type.scan_type import ScanType
from credsweeper.scanner.scan_type.single_pattern import SinglePattern
from credsweeper.utils.util import Util

logger = logging.getLogger(__name__)

# index of each rule type in the per-line matched-flag tuple built in Scanner.scan();
# index 4 is a sentinel for unknown types and is always False (such rules never fire,
# exactly as in yield_rule_scanner)
_RULE_TYPE_INDEX = {
    RuleType.PATTERN: 0,
    RuleType.KEYWORD: 1,
    RuleType.PEM_KEY: 2,
    RuleType.MULTI: 3,
}
_UNKNOWN_RULE_TYPE_INDEX = 4


class Scanner:
    """Advanced Credential Scanner base class.

    Parameters:
        rules: list of rule objects to check
        min_pattern_len: minimal length specified in all pattern rules
        min_keyword_len: minimal possible length for a string to be matched by any keyword rule
        min_len: Smallest between min_pattern_len and min_keyword_len
        TargetGroup: Type for list[tuple[AnalysisTarget, str, int]]

    """

    TargetGroup = list[tuple[AnalysisTarget, str, int]]

    def __init__(self, config: Config, rules_path: Path) -> None:
        self.config = config
        # init with MAX_LINE_LENGTH before _set_rules
        self.min_keyword_len = MAX_LINE_LENGTH
        self.min_pattern_len = MAX_LINE_LENGTH
        self.min_pem_key_len = MAX_LINE_LENGTH
        self.min_multi_len = MAX_LINE_LENGTH
        self.rules_scanners: list[tuple[Rule, Type[ScanType]]] = []
        # flat dispatch tuples precomputed from rules_scanners (see _build_scanners_dispatch)
        self._scanners_dispatch: list[tuple[int, int, tuple[str, ...], tuple[str, re.Pattern] | None, Rule,
                                           Type[ScanType]]] = []
        self._scanners_dispatch_source: list[tuple[Rule, Type[ScanType]]] = []
        self._set_rules_scanners(rules_path)
        self._build_scanners_dispatch()
        self.min_len = min(self.min_pattern_len, self.min_keyword_len, self.min_pem_key_len, self.min_multi_len,
                           MIN_VARIABLE_LENGTH + MIN_SEPARATOR_LENGTH + MIN_VALUE_LENGTH)
        self.__keyword_rules_required_substrings = set(substring for rule, _ in self.rules_scanners
                                                       if rule.rule_type == RuleType.KEYWORD
                                                       for substring in rule.required_substrings)

    def keywords_required_substrings_check(self, text: str) -> bool:
        """check whether `text` has any required substring for all keyword type rules"""
        for substring in self.__keyword_rules_required_substrings:
            if substring in text:
                return True
        return False

    def _build_scanners_dispatch(self) -> None:
        """Precompute flat dispatch tuples from rules_scanners for the per-line loop in scan().

        Each tuple is (min_line_len, rule_type_index, required_substrings, required_regex, rule, scanner)
        where required_regex is None or a (pattern_string, compiled_pattern) pair - the pattern string is
        the per-line cache key exactly as before. rule_type_index selects the matched flag for the rule
        type; unknown types map to the always-False sentinel index.
        """
        dispatch = []
        for rule, scanner in self.rules_scanners:
            required_regex = rule.required_regex
            dispatch.append((
                rule.min_line_len,
                _RULE_TYPE_INDEX.get(rule.rule_type, _UNKNOWN_RULE_TYPE_INDEX),
                tuple(rule.required_substrings),
                (required_regex.pattern, required_regex) if required_regex is not None else None,
                rule,
                scanner,
            ))
        self._scanners_dispatch = dispatch
        self._scanners_dispatch_source = list(self.rules_scanners)

    def _set_rules_scanners(self, rules_path: Path) -> None:
        """Auxiliary method to fill rules, determine min_pattern_len and set scanners"""
        rule_templates = Util.yaml_load(rules_path)
        if rule_templates and isinstance(rule_templates, list):
            rule_names = set()
            for rule_template in rule_templates:
                try:
                    rule = Rule(self.config, rule_template)
                except Exception as exc:
                    logger.error("Rule creation error%s", str(rule_template))
                    raise exc
                if not self._is_available(rule):
                    continue
                if rule.rule_name in rule_names:
                    raise RuntimeError(f"Duplicated rule name {rule.rule_name}")
                rule_names.add(rule.rule_name)
                if 0 < rule.min_line_len:
                    if rule.rule_type == RuleType.KEYWORD:
                        self.min_keyword_len = min(self.min_keyword_len, rule.min_line_len)
                    elif rule.rule_type == RuleType.PATTERN:
                        self.min_pattern_len = min(self.min_pattern_len, rule.min_line_len)
                    elif rule.rule_type == RuleType.PEM_KEY:
                        self.min_pem_key_len = min(self.min_pem_key_len, rule.min_line_len)
                    elif rule.rule_type == RuleType.MULTI:
                        self.min_multi_len = min(self.min_multi_len, rule.min_line_len)
                    else:
                        logger.warning("Unknown rule type:%s", rule.rule_type)
                self.rules_scanners.append((rule, self.get_scanner(rule)))
        else:
            raise RuntimeError(f"Wrong rules '{rule_templates}' were read from '{rules_path}'")

    def _is_available(self, rule: Rule) -> bool:
        """separate the method to reduce complexity"""
        if rule.severity < self.config.severity:
            return False
        if rule.confidence < self.config.confidence:
            return False
        if self.config.doc:
            if "doc" in rule.target:
                return True
        else:
            if "code" in rule.target:
                return True
        return False

    def yield_rule_scanner(
            self,  #
            line_len: int,  #
            matched_pattern: bool,  #
            matched_keyword: bool,  #
            matched_pem_key: bool,  #
            matched_multi: bool) -> Generator[tuple[Rule, Type[ScanType]], None, None]:
        """returns generator for rules and according scanner

        Kept for compatibility; scan() dispatches via the precomputed flat tuples instead.
        """
        for rule, scanner in self.rules_scanners:
            if line_len >= rule.min_line_len \
                    and (RuleType.PATTERN == rule.rule_type and matched_pattern
                         or RuleType.KEYWORD == rule.rule_type and matched_keyword
                         or RuleType.PEM_KEY == rule.rule_type and matched_pem_key
                         or RuleType.MULTI == rule.rule_type and matched_multi):
                yield rule, scanner

    def scan(self, provider: ContentProvider) -> list[Candidate]:
        """Run scanning of list of target lines from 'targets' with set of rule from 'self.rules'.

        Args:
            provider: objects with data to analyze: line, line number,
              filepath and all lines in file

        Return:
            list of all detected credential candidates in analyzed targets

        """
        credentials: list[Candidate] = []

        # rules_scanners may have been replaced after construction (e.g. single-rule scanners in tests);
        # rebuild the flat dispatch only when it no longer matches rules_scanners
        if getattr(self, "_scanners_dispatch_source", None) != self.rules_scanners:
            self._build_scanners_dispatch()
        dispatch = self._scanners_dispatch

        for target in provider.yield_analysis_target(self.min_len):
            # Trim string from outer spaces to make future `x in str` checks faster
            target_line_stripped = target.line_strip
            target_line_stripped_len = target.line_strip_len
            # use lower case for required substring
            target_line_stripped_lower = target.line_lower_strip

            # "cache" - YAPF and pycharm formatters ...
            matched_keyword = \
                target_line_stripped_len >= self.min_keyword_len and (  #
                        '=' in target_line_stripped
                        or ':' in target_line_stripped
                        or ("define" in target_line_stripped
                            and ('(' in target_line_stripped and ',' in target_line_stripped
                                 or "#define" in target_line_stripped
                                 or "%define" in target_line_stripped)
                            )
                        or "%global" in target_line_stripped
                        or "set" in target_line_stripped_lower
                        or "%3d" in target_line_stripped_lower
                        or "\\u003d" in target_line_stripped_lower
                        or "<<<" in target_line_stripped_lower
                )  #
            matched_pem_key = (target_line_stripped_len >= self.min_pem_key_len
                               and (PEM_BEGIN_PATTERN in target_line_stripped and "PRIVATE" in target_line_stripped
                                    or PPK_BEGIN_PATTERN in target_line_stripped))
            matched_pattern = target_line_stripped_len >= self.min_pattern_len
            matched_multi = target_line_stripped_len >= self.min_multi_len

            if not (matched_keyword or matched_pem_key or matched_pattern or matched_multi):
                # target may be skipped only with length because not all rules have required_substrings
                logger.log(TRACE, "Skip too short (%d) line %s:%d", target_line_stripped_len, target.file_path,
                           target.line_num)
                continue

            # per-type matched flags indexed by the rule_type_index from the dispatch tuple;
            # the trailing False is the sentinel for unknown rule types (never dispatched)
            matched_flags = (matched_pattern, matched_keyword, matched_pem_key, matched_multi, False)

            # cached value to skip the same regex verifying
            matched_regex: dict[str, bool] = {}

            for min_line_len, rule_type_index, required_substrings, required_regex, rule, scanner in dispatch:
                if target_line_stripped_len < min_line_len or not matched_flags[rule_type_index]:
                    continue
                if required_substrings:
                    for substring in required_substrings:
                        if substring in target_line_stripped_lower:
                            break
                    else:
                        continue  # skip the line because no required substrings have been found

                # common regex might be triggered for the same target
                # NOTE: setdefault() would evaluate the search eagerly on every call - assign lazily instead
                if required_regex is not None:
                    required_pattern, required_regex_pattern = required_regex
                    if required_pattern not in matched_regex:
                        matched_regex[required_pattern] = bool(
                            required_regex_pattern.search(target_line_stripped))
                    if not matched_regex[required_pattern]:
                        continue

                if new_credentials := scanner.run(self.config, rule, target):
                    credentials.extend(new_credentials)
                    logger.log(TRACE, "Candidate for rule: %s in file: %s:%d in line: %s", rule.rule_name,
                               target.file_path, target.line_num, target.line)
        return credentials

    @staticmethod
    def get_scanner(rule: Rule) -> Type[ScanType]:
        """Choose type of scanner base on rule affiliation.

        Args:
            rule: rule object used to scanning

        Return:
            depending on the rule type, returns the corresponding scanner class

        """
        if rule.rule_type in (RuleType.PATTERN, RuleType.KEYWORD):
            return SinglePattern
        if RuleType.MULTI == rule.rule_type:
            return MultiPattern
        if RuleType.PEM_KEY == rule.rule_type:
            return PemKeyPattern
        raise ValueError(f"Unknown pattern_type in rule: {rule.rule_type}")
