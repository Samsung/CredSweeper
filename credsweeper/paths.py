"""Locations of the built-in resources of the package.

Do NOT import anything from `credsweeper` here: logger, scanner, app and main depend on this module,
so any import from the package would bring back the circular imports.
"""

from pathlib import Path

# Directory of the installed `credsweeper` package (absolute, symlinks resolved)
PACKAGE_ROOT = Path(__file__).resolve().parent

# Built-in application config, used when `config_path` is not given
DEFAULT_CONFIG_PATH = PACKAGE_ROOT / "secret" / "config.json"

# Built-in file with the list of detection rules, used when `rules_path` is not given
DEFAULT_RULES_PATH = PACKAGE_ROOT / "rules" / "config.yaml"

# Built-in logging config, used when `log_config_path` is not given
DEFAULT_LOG_CONFIG_PATH = PACKAGE_ROOT / "secret" / "log.yaml"
