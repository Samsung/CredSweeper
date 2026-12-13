from credsweeper.config.config import Config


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
