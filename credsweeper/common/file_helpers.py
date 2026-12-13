from credsweeper.config.config import Config
from credsweeper.utils.util import Util


def should_find_by_extension(config: Config, extension: str) -> bool:
    """
    Checks whether the file extension matches the configured search list.

    Args:
        config: Configuration.
        extension: File extension.

    Returns:
        True if extension-based search is enabled and the extension matches.
    """
    if config.find_by_ext and extension in config.find_by_ext_list:
        return True
    return False


def should_exclude_file(config: Config, path: str) -> bool:
    """
    Checks whether file should be excluded

    Args:
        config: Config
        path: str - full path preferred

    Returns:
        True when the file full path should be excluded according config
    """
    if config.pedantic:
        # completely ignore the path to scan the file
        return False
    path = path.replace('\\', '/')
    lower_path = path.lower()
    if config.exclude_path_pattern.match(lower_path):
        return True
    for exclude_path in config.exclude_paths:
        # must be case-sensitive
        if exclude_path in path:
            return True
    file_extension = Util.get_extension(lower_path, lower=False)
    if file_extension in config.exclude_extensions:
        return True
    if not config.depth and file_extension in config.exclude_containers:
        return True
    # --depth or --doc enables scan for all documents extensions
    if not (config.depth or config.doc) and file_extension in config.exclude_documents:
        return True
    return False
