"""
Hashing functions for the Cryptography Toolkit CLI.

Algorithms:
- MD5
- SHA-256

Outputs:
- Hexadecimal digest strings
"""

from __future__ import annotations

import hashlib


def md5_hex(text: str, *, encoding: str = "utf-8") -> str:
    """Return the MD5 digest as a hex string."""
    if text is None:
        raise ValueError("Input text cannot be empty.")
    return hashlib.md5(text.encode(encoding)).hexdigest()


def sha256_hex(text: str, *, encoding: str = "utf-8") -> str:
    """Return the SHA-256 digest as a hex string."""
    if text is None:
        raise ValueError("Input text cannot be empty.")
    return hashlib.sha256(text.encode(encoding)).hexdigest()

