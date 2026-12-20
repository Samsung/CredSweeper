import datetime
from argparse import Namespace
from typing import Optional

import pytest

from credsweeper.common.constants import Severity
from credsweeper.config.config import Config
from credsweeper.paths import DEFAULT_CONFIG_PATH, DEFAULT_RULES_PATH
from credsweeper.rules.rule import Rule
from credsweeper.scanner.scanner import Scanner
from credsweeper.utils.util import Util
from tests import SAMPLES_PATH


@pytest.fixture
def python_file_path() -> str:
    return f"test_file_{str(datetime.datetime.now())}.py"


@pytest.fixture
def file_path() -> str:
    return f"test_file_{str(datetime.datetime.now())}"


@pytest.fixture
def args() -> Namespace:
    file_name = SAMPLES_PATH / "password.gradle"
    return Namespace(path=[file_name], json_filename=None)


@pytest.fixture
def config() -> Config:
    config_dict = Util.json_load(DEFAULT_CONFIG_PATH)

    config_dict["use_filters"] = True
    config_dict["find_by_ext"] = False
    config_dict["exclude"]["containers"] = [".gz", ".zip"]
    config_dict["exclude"]["documents"] = [".docx", ".pdf"]
    config_dict["exclude"]["extension"] = [".jpg", ".bmp"]
    config_dict["pedantic"] = False
    config_dict["depth"] = 0
    config_dict["doc"] = False
    config_dict["find_by_ext_list"] = [".txt", ".inf"]
    config_dict["size_limit"] = None
    config_dict["severity"] = "info"
    config_dict["confidence"] = "weak"
    return Config(config_dict)


@pytest.fixture
def rule(rule_name: str, config: Config) -> Optional[Rule]:
    scanner = Scanner(config, DEFAULT_RULES_PATH)
    for rule, scanner in scanner.rules_scanners:
        if rule.rule_name == rule_name:
            return rule
    return None


@pytest.fixture
def scanner(rule: Rule, config: Config) -> Scanner:
    scanner = Scanner(config, DEFAULT_RULES_PATH)
    scanner.rules_scanners = [(rule, Scanner.get_scanner(rule))]
    return scanner


@pytest.fixture
def scanner_without_filters(rule: Rule, config: Config):
    config.use_filters = False
    scanner = Scanner(config, DEFAULT_RULES_PATH)
    scanner.rules_scanners = [(rule, Scanner.get_scanner(rule))]
    return scanner
