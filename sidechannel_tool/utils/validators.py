"""
Input validation and sanitization utilities for H_S_SIDE.
"""

import os
import re


def sanitize_filename(filename):
    """
    Sanitize a filename to remove unsafe characters.

    Args:
        filename: Raw filename string.

    Returns:
        Sanitized filename safe for filesystem use.
    """
    # Remove or replace unsafe characters
    sanitized = re.sub(r'[<>:"/\\|?*]', '_', filename)
    sanitized = re.sub(r'\s+', '_', sanitized)
    sanitized = sanitized.strip('._')
    return sanitized or 'unnamed'


def validate_positive_int(value, name="value", minimum=1, maximum=None):
    """
    Validate that a value is a positive integer within range.

    Args:
        value: The value to validate.
        name: Parameter name for error messages.
        minimum: Minimum allowed value.
        maximum: Maximum allowed value (optional).

    Returns:
        Validated integer value.

    Raises:
        ValueError: If validation fails.
    """
    try:
        val = int(value)
    except (TypeError, ValueError):
        raise ValueError(f"{name} must be an integer, got: {value}")

    if val < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got: {val}")
    if maximum is not None and val > maximum:
        raise ValueError(f"{name} must be <= {maximum}, got: {val}")

    return val


def validate_file_path(path, must_exist=False, create_parents=False):
    """
    Validate a file path.

    Args:
        path: File path to validate.
        must_exist: Whether the file must already exist.
        create_parents: Whether to create parent directories.

    Returns:
        Resolved absolute path.

    Raises:
        ValueError: If validation fails.
    """
    if not path:
        raise ValueError("File path cannot be empty")

    resolved = os.path.abspath(path)

    if must_exist and not os.path.exists(resolved):
        raise ValueError(f"File not found: {resolved}")

    if create_parents:
        parent = os.path.dirname(resolved)
        if parent:
            os.makedirs(parent, exist_ok=True)

    return resolved
