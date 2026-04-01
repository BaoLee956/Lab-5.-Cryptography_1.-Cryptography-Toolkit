"""
Shared helper utilities for the Cryptography Toolkit CLI.

This module focuses on:
- PKCS7 padding/unpadding (for block ciphers)
- Key normalization to required byte lengths
- Base64/Hex encoding and decoding for user-friendly output
- Graceful decoding of ciphertext back to bytes during decryption
"""

from __future__ import annotations

import base64
import binascii
import hashlib
from typing import Literal, Optional


Encoding = Literal["base64", "hex"]


def try_parse_hex_key_string(s: str, valid_byte_lengths: tuple[int, ...]) -> Optional[bytes]:
    """
    If s is an even-length hex string whose decoded length is in valid_byte_lengths,
    return bytes.fromhex(s). Otherwise return None.

    Whitespace is stripped so pasted keys with spaces/newlines still work.
    """
    if s is None or not isinstance(s, str):
        return None
    normalized = "".join(s.split())
    if not normalized or len(normalized) % 2 != 0:
        return None
    try:
        out = bytes.fromhex(normalized)
    except ValueError:
        return None
    if len(out) in valid_byte_lengths:
        return out
    return None


class CryptoToolkitError(ValueError):
    """Raised for user-facing cryptography toolkit errors."""


def to_bytes(text: str, *, encoding: str = "utf-8") -> bytes:
    """Convert a user-provided string to bytes."""
    if text is None:
        raise CryptoToolkitError("Input text cannot be empty.")
    return text.encode(encoding)


def pkcs7_pad(data: bytes, block_size: int) -> bytes:
    """Apply PKCS7 padding for a given block size (in bytes)."""
    if block_size <= 0 or block_size > 1024:
        raise CryptoToolkitError("Invalid block size for padding.")
    pad_len = block_size - (len(data) % block_size)
    if pad_len == 0:
        pad_len = block_size
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(padded: bytes, block_size: int) -> bytes:
    """Remove PKCS7 padding with basic validation."""
    if not padded:
        raise CryptoToolkitError("Ciphertext/plaintext is empty.")
    if block_size <= 0 or block_size > 1024:
        raise CryptoToolkitError("Invalid block size for unpadding.")
    if len(padded) % block_size != 0:
        raise CryptoToolkitError("Invalid PKCS7 padding (incorrect length).")

    pad_len = padded[-1]
    if pad_len < 1 or pad_len > block_size:
        raise CryptoToolkitError("Invalid PKCS7 padding (bad pad length).")

    expected = bytes([pad_len] * pad_len)
    if padded[-pad_len:] != expected:
        raise CryptoToolkitError("Invalid PKCS7 padding (bad pad bytes).")
    return padded[:-pad_len]


def _derive_key_material(key: bytes, desired_length: int) -> bytes:
    """
    Deterministically derive key material of exact desired length.

    We hash-and-expand using SHA-256(counter || key) until enough bytes exist.
    """
    if desired_length <= 0:
        raise CryptoToolkitError("Invalid desired key length.")

    out = bytearray()
    counter = 0
    while len(out) < desired_length:
        h = hashlib.sha256()
        h.update(counter.to_bytes(4, "big"))
        h.update(key)
        out.extend(h.digest())
        counter += 1
    return bytes(out[:desired_length])


def normalize_key(
    user_key: str,
    desired_length: int,
    *,
    method: Literal["hash"] = "hash",
) -> bytes:
    """
    Normalize a user-provided key to the required byte length.

    Requirements note: when key sizes are incorrect, we derive a safe
    fixed-length key (hash+expand), instead of crashing.
    """
    if user_key is None or user_key == "":
        raise CryptoToolkitError("Key cannot be empty.")
    key_bytes = to_bytes(user_key)
    if len(key_bytes) == desired_length:
        return key_bytes

    if method == "hash":
        return _derive_key_material(key_bytes, desired_length)

    # Future-proofing if we add alternative strategies later.
    raise CryptoToolkitError(f"Unsupported key normalization method: {method!r}")


def encode_bytes(data: bytes, encoding: Encoding = "base64") -> str:
    """Encode bytes into a user-friendly string."""
    if encoding == "base64":
        return base64.b64encode(data).decode("ascii")
    if encoding == "hex":
        return data.hex()
    raise CryptoToolkitError(f"Unsupported encoding: {encoding!r}")


def decode_bytes(s: str, encoding: Encoding) -> bytes:
    """
    Decode a user-provided ciphertext string back into bytes.

    Raises CryptoToolkitError on invalid formats.
    """
    if s is None:
        raise CryptoToolkitError("Ciphertext cannot be empty.")

    normalized = s.strip()
    if normalized == "":
        raise CryptoToolkitError("Ciphertext cannot be empty.")

    try:
        if encoding == "base64":
            # base64.b64decode accepts some malformed strings unless validate=True.
            # validate=True ensures correct alphabet.
            return base64.b64decode(normalized, validate=True)
        if encoding == "hex":
            # Allow common whitespace for hex users.
            return binascii.unhexlify(normalized.replace(" ", "").replace("\n", ""))
    except (binascii.Error, ValueError) as e:
        raise CryptoToolkitError(f"Invalid ciphertext format for {encoding}.") from e

    raise CryptoToolkitError(f"Unsupported encoding: {encoding!r}")


def try_decode_bytes(
    s: str,
    encoding: Encoding,
    *,
    default: Optional[bytes] = None,
) -> Optional[bytes]:
    """Decode bytes and return default on invalid ciphertext format."""
    try:
        return decode_bytes(s, encoding=encoding)
    except CryptoToolkitError:
        return default


def format_block_cipher_params(
    *,
    mode: Literal["ECB", "CBC"],
    iv: Optional[bytes],
    iv_required: bool,
    block_size: int,
) -> tuple[Literal["ECB", "CBC"], Optional[bytes]]:
    """
    Validate/prepare IV needs for block ciphers.

    This is a small shared helper for symmetric module.
    """
    if mode not in ("ECB", "CBC"):
        raise CryptoToolkitError("Invalid cipher mode. Use ECB or CBC.")

    if mode == "ECB":
        # IV should be ignored for ECB.
        return "ECB", None

    # CBC mode
    if not iv_required:
        return "CBC", None

    if iv is None:
        raise CryptoToolkitError("IV is required for CBC mode.")
    if len(iv) != block_size:
        raise CryptoToolkitError(
            f"Invalid IV length. Expected {block_size} bytes for this algorithm/mode."
        )
    return "CBC", iv

