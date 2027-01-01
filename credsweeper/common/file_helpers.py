import io
import logging
import os
from pathlib import Path

from credsweeper.common.constants import MIN_DATA_LEN
from credsweeper.config.config import Config
from credsweeper.utils.util import Util

logger = logging.getLogger(__name__)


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


def get_files_to_scan(config: Config, path: str | Path) -> list[str]:
    """
    Collects paths of files that should be scanned.

    Accepts a file or a directory (walked recursively, symlinks are not followed).
    A file is skipped when it is excluded by the config (see should_exclude_file),
    is a symlink found during the walk, or does not pass the size check.

    Args:
        config: credsweeper configuration
        path: file or directory to be scanned; "~" is expanded

    Returns:
        List of files to scan; empty if the path does not exist
    """
    _path = os.path.expanduser(path)  # Replace ~ character with a full path to the home directory
    if not os.path.exists(_path):
        logger.warning("Path '%s' does not exist", _path)
    file_paths = []
    if os.path.isfile(_path):
        # suppose, the file is located outside and should be scanned
        if not should_exclude_file(config, _path) \
                and not should_skip_by_size(config, _path):
            file_paths.append(_path)
    elif os.path.isdir(_path):
        for dirpath, _, filenames in os.walk(_path):
            for filename in filenames:
                file_path = os.path.join(f"{dirpath}", f"{filename}")
                if should_exclude_file(config, file_path) or os.path.islink(file_path):
                    continue
                if os.path.isfile(file_path) and not should_skip_by_size(config, file_path):
                    file_paths.append(file_path)
    else:
        pass  # symbolic links and so on
    return file_paths


def should_skip_by_size(
        config: Config,  #
        reference: str | Path | io.BytesIO | tuple[str | Path, io.BytesIO],  #
) -> bool:
    """
    Checks whether the file must be skipped because of its size.

    The file is skipped when it is smaller than MIN_DATA_LEN, larger than config.size_limit (if set),
    or the reference type is not supported.
    For io.BytesIO the size is counted from the current position.

    Args:
        config: Config with optional size_limit
        reference: path, io.BytesIO or a tuple (path, io.BytesIO)

    Returns:
        True when the file should be skipped
    """
    path = reference[1] if isinstance(reference, tuple) else reference
    if isinstance(path, (str, Path)):
        try:
            file_size = os.path.getsize(path)
        except OSError as exc:
            # file vanished (or never existed) between discovery and sizing: skip it instead of aborting the scan
            logger.warning("Cannot stat '%s': %s:%s", path, type(exc).__name__, exc)
            return True
    elif isinstance(path, io.BytesIO):
        current_pos = path.tell()
        path.seek(0, io.SEEK_END)
        file_size = path.tell() - current_pos
        path.seek(current_pos, io.SEEK_SET)
    else:
        logger.error("Unknown path type: %s", path)
        return True
    return should_skip_file_size(config, file_size, path)


def should_skip_file_size(config: Config, file_size: int, name: str | Path | io.BytesIO) -> bool:
    """Checks whether the file of the known size is smaller than MIN_DATA_LEN or larger than config.size_limit"""
    if MIN_DATA_LEN > file_size:
        logger.debug("Size (%s) of the file '%s' is too small", file_size, name)
        return True
    if isinstance(config.size_limit, int) and config.size_limit < file_size:
        logger.warning("Size (%s) of the file '%s' is over limit (%s)", file_size, name, config.size_limit)
        return True
    return False
