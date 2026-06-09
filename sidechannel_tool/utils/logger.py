"""
Logging configuration for H_S_SIDE.
Provides file and console logging with verbose mode support.
"""

import logging
import os
from datetime import datetime


_logger = None


def setup_logger(verbose=False, log_file=None):
    """
    Configure and return the application logger.

    Args:
        verbose: Enable DEBUG level output to console.
        log_file: Optional log file path. Creates parent dirs if needed.

    Returns:
        Configured logging.Logger instance.
    """
    global _logger

    if _logger is not None:
        return _logger

    _logger = logging.getLogger('sidechannel_tool')
    _logger.setLevel(logging.DEBUG if verbose else logging.INFO)
    _logger.handlers.clear()

    # Console handler
    console_fmt = logging.Formatter(
        '  %(levelname)-8s %(message)s' if not verbose
        else '  %(asctime)s %(levelname)-8s [%(module)s] %(message)s',
        datefmt='%H:%M:%S'
    )
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.DEBUG if verbose else logging.INFO)
    console_handler.setFormatter(console_fmt)
    _logger.addHandler(console_handler)

    # File handler (optional)
    if log_file:
        log_dir = os.path.dirname(log_file)
        if log_dir:
            os.makedirs(log_dir, exist_ok=True)

        file_fmt = logging.Formatter(
            '%(asctime)s [%(levelname)s] %(module)s.%(funcName)s:%(lineno)d — %(message)s'
        )
        file_handler = logging.FileHandler(log_file, encoding='utf-8')
        file_handler.setLevel(logging.DEBUG)
        file_handler.setFormatter(file_fmt)
        _logger.addHandler(file_handler)

    return _logger


def get_logger():
    """Get the configured logger, creating a default one if needed."""
    global _logger
    if _logger is None:
        _logger = setup_logger()
    return _logger
