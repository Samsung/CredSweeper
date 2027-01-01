import logging
from logging import DEBUG

TRACE = DEBUG >> 1  # half of DEBUG
SILENCE = max(logging._levelToName.keys()) << 1  # pylint: disable=W0212

# Canonical log-level mapping. Kept in this lightweight module so that
# CLI argument parsing (--help/--version) does not need to import
# credsweeper.logger.logger, which pulls in credsweeper.utils.util.
LOG_LEVELS = {
    "NOTSET": logging.NOTSET,
    "TRACE": TRACE,
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARN": logging.WARNING,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
    "FATAL": logging.CRITICAL,
    "CRITICAL": logging.CRITICAL,
    # add the fake name
    "SILENCE": SILENCE,
}
