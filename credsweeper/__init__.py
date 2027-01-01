import importlib
from importlib.util import find_spec
from typing import Any

__version__ = "1.21.3"

__all__ = [
    "CredSweeper",  #
    "FilesProvider",  #
    "PatchesProvider",  #
    "Confidence",  #
    "MlValidator",  #
    "Severity",  #
    "ThresholdPreset",  #
    "__version__"
]

_LAZY_IMPORTS: dict[str, tuple[str, str]] = {
    "CredSweeper": ("credsweeper.app", "CredSweeper"),
    "FilesProvider": ("credsweeper.file_handler.files_provider", "FilesProvider"),
    "PatchesProvider": ("credsweeper.file_handler.patches_provider", "PatchesProvider"),
    "Confidence": ("credsweeper.common.constants", "Confidence"),
    "Severity": ("credsweeper.common.constants", "Severity"),
    "ThresholdPreset": ("credsweeper.common.constants", "ThresholdPreset"),
    "MlValidator": ("credsweeper.ml_model.ml_validator", "MlValidator"),
}


def __getattr__(name: str) -> Any:
    """PEP 562 lazy attribute loading for the public exports.

    Keeps ``import credsweeper`` cheap: heavy submodules (app/ml/git
    providers) are only imported when an export is actually accessed.
    Submodule access such as ``from credsweeper import filters`` is
    also resolved here for backwards compatibility.
    """
    if name in _LAZY_IMPORTS:
        module_name, attr_name = _LAZY_IMPORTS[name]
        value = getattr(importlib.import_module(module_name), attr_name)
        globals()[name] = value
        return value
    if not name.startswith("_"):
        try:
            spec = find_spec(f"{__name__}.{name}")
        except (ImportError, AttributeError, ValueError):
            spec = None
        if spec is not None:
            module = importlib.import_module(f"{__name__}.{name}")
            globals()[name] = module
            return module
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(_LAZY_IMPORTS) | set(__all__))
