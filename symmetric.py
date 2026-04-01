"""
Symmetric encryption/decryption logic for DES, 3DES, and AES.

Supported:
- Block modes: ECB and CBC (default CBC)
- Padding: PKCS7 (handled automatically)
- Ciphertext I/O: Base64 or Hex (auto-detected during decryption)
"""

from __future__ import annotations

import hashlib
from typing import Literal, Optional, Union

from Crypto.Cipher import AES, DES, DES3
from Crypto.Random import get_random_bytes

from utils import (
    CryptoToolkitError,
    decode_bytes,
    encode_bytes,
    normalize_key,
    pkcs7_pad,
    pkcs7_unpad,
    to_bytes,
    try_parse_hex_key_string,
)

Mode = Literal["ECB", "CBC"]
Algorithm = Literal["DES", "3DES", "AES"]


_BLOCK_SIZE: dict[Algorithm, int] = {
    "DES": 8,
    "3DES": 8,
    "AES": 16,
}

_AES_ALLOWED_KEY_SIZES = (16, 24, 32)


def generate_random_key(algorithm: Algorithm) -> bytes:
    """Generate a secure random key for the selected algorithm."""
    if algorithm == "DES":
        key = get_random_bytes(8)
        try:
            return DES.adjust_key_parity(key)  # type: ignore[attr-defined]
        except Exception:
            return key

    if algorithm == "3DES":
        # Ensure key is not weak/degenerate by validating with DES3.new
        while True:
            key = get_random_bytes(24)
            try:
                key = DES3.adjust_key_parity(key)
            except Exception:
                pass
            try:
                _ = DES3.new(key, DES3.MODE_ECB)  # Key validity check
                return key
            except ValueError:
                continue

    if algorithm == "AES":
        return get_random_bytes(32)

    raise CryptoToolkitError(f"Unsupported algorithm: {algorithm}")


def _derive_fixed_length_from_bytes(seed: bytes, desired_length: int) -> bytes:
    """
    Deterministically expand bytes into an exact desired_length.

    Used only for re-deriving keys when DES3 weak-key checks fail.
    """
    out = bytearray()
    counter = 0
    while len(out) < desired_length:
        h = hashlib.sha256()
        h.update(counter.to_bytes(4, "big"))
        h.update(seed)
        out.extend(h.digest())
        counter += 1
    return bytes(out[:desired_length])


def _prepare_des_key(key: Union[str, bytes]) -> bytes:
    """Normalize/prepare a DES key to 8 bytes."""
    if isinstance(key, bytes):
        seed = key
        if len(seed) == 8:
            key_bytes = seed
        else:
            key_bytes = _derive_fixed_length_from_bytes(seed, 8)
    else:
        hex_key = try_parse_hex_key_string(key, (8,))
        if hex_key is not None:
            key_bytes = hex_key
        else:
            key_bytes = normalize_key(key, 8)

    try:
        # DES parity adjustment (best-effort).
        key_bytes = DES.adjust_key_parity(key_bytes)  # type: ignore[attr-defined]
    except Exception:
        pass
    return key_bytes


def _prepare_3des_key(key: Union[str, bytes]) -> bytes:
    """
    Normalize/prepare a 3DES key to 24 bytes.

    If the key degenerates (weak/invalid), we deterministically re-derive
    an alternative key until it is accepted by PyCryptodome.
    """
    if isinstance(key, bytes):
        seed = key
    else:
        hex_key = try_parse_hex_key_string(key, (24,))
        seed = hex_key if hex_key is not None else to_bytes(key)

    # If already correct length, still validate/adjust parity.
    key_material = seed
    if len(key_material) != 24:
        key_material = _derive_fixed_length_from_bytes(seed, 24)

    # Deterministically try variants if PyCryptodome rejects the key.
    for attempt in range(10):
        candidate = _derive_fixed_length_from_bytes(
            hashlib.sha256(seed + attempt.to_bytes(4, "big")).digest(), 24
        )
        try:
            candidate = DES3.adjust_key_parity(candidate)
        except Exception:
            pass
        try:
            _ = DES3.new(candidate, DES3.MODE_ECB)
            return candidate
        except ValueError:
            continue

    raise CryptoToolkitError("3DES key is invalid/weak; please provide another key.")


def _prepare_aes_key(key: Union[str, bytes]) -> bytes:
    """
    Normalize/prepare an AES key to 16/24/32 bytes.

    Requirement handling: if key length is incorrect, we hash/expand to 32 bytes.
    If user provides an exact valid length, we keep it as-is.
    """
    if isinstance(key, bytes):
        if len(key) in _AES_ALLOWED_KEY_SIZES:
            return key
        return _derive_fixed_length_from_bytes(key, 32)

    hex_key = try_parse_hex_key_string(key, _AES_ALLOWED_KEY_SIZES)
    if hex_key is not None:
        return hex_key

    key_bytes = to_bytes(key)
    if len(key_bytes) in _AES_ALLOWED_KEY_SIZES:
        return key_bytes
    return normalize_key(key, 32)


def _encrypt_block_cipher(
    *,
    algorithm: Algorithm,
    plaintext: str,
    key: Union[str, bytes],
    mode: Mode,
    output_encoding: Literal["base64", "hex"] = "base64",
) -> str:
    block_size = _BLOCK_SIZE[algorithm]
    plaintext_bytes = to_bytes(plaintext)
    padded = pkcs7_pad(plaintext_bytes, block_size)

    if algorithm == "DES":
        cipher_key = _prepare_des_key(key)
        cipher_mode = DES.MODE_ECB if mode == "ECB" else DES.MODE_CBC
        if mode == "ECB":
            cipher = DES.new(cipher_key, cipher_mode)
            ct = cipher.encrypt(padded)
            return encode_bytes(ct, output_encoding)
        iv = get_random_bytes(block_size)
        cipher = DES.new(cipher_key, cipher_mode, iv=iv)
        ct = cipher.encrypt(padded)
        return encode_bytes(iv + ct, output_encoding)

    if algorithm == "3DES":
        cipher_key = _prepare_3des_key(key)
        cipher_mode = DES3.MODE_ECB if mode == "ECB" else DES3.MODE_CBC
        if mode == "ECB":
            cipher = DES3.new(cipher_key, cipher_mode)
            ct = cipher.encrypt(padded)
            return encode_bytes(ct, output_encoding)
        iv = get_random_bytes(block_size)
        cipher = DES3.new(cipher_key, cipher_mode, iv=iv)
        ct = cipher.encrypt(padded)
        return encode_bytes(iv + ct, output_encoding)

    if algorithm == "AES":
        cipher_key = _prepare_aes_key(key)
        cipher_mode = AES.MODE_ECB if mode == "ECB" else AES.MODE_CBC
        if mode == "ECB":
            cipher = AES.new(cipher_key, cipher_mode)
            ct = cipher.encrypt(padded)
            return encode_bytes(ct, output_encoding)
        iv = get_random_bytes(block_size)
        cipher = AES.new(cipher_key, cipher_mode, iv=iv)
        ct = cipher.encrypt(padded)
        return encode_bytes(iv + ct, output_encoding)

    raise CryptoToolkitError(f"Unsupported algorithm: {algorithm}")


def _decode_ciphertext_auto(
    *,
    ciphertext: str,
    mode: Mode,
    block_size: int,
) -> bytes:
    """
    Decode ciphertext bytes using Base64 or Hex heuristics.

    We try both decodings and validate basic length constraints.
    """
    errors = []
    for encoding in ("base64", "hex"):
        try:
            raw = decode_bytes(ciphertext, encoding=encoding)  # type: ignore[arg-type]
            if mode == "ECB":
                if len(raw) == 0 or len(raw) % block_size != 0:
                    raise CryptoToolkitError("Ciphertext length is invalid for ECB.")
                return raw

            # CBC: we expect iv + ct, and ct length must be multiple of block_size.
            if len(raw) < block_size:
                raise CryptoToolkitError("Ciphertext is too short to include IV.")
            iv = raw[:block_size]
            ct = raw[block_size:]
            if len(ct) == 0 or len(ct) % block_size != 0:
                raise CryptoToolkitError("Ciphertext length is invalid for CBC.")
            # Return iv+ct bytes; caller splits.
            _ = iv
            return raw
        except CryptoToolkitError as e:
            errors.append(str(e))

    raise CryptoToolkitError(
        "Invalid ciphertext format. Please provide Base64 or Hex ciphertext."
    )


def _decrypt_block_cipher(
    *,
    algorithm: Algorithm,
    ciphertext: str,
    key: Union[str, bytes],
    mode: Mode,
) -> str:
    block_size = _BLOCK_SIZE[algorithm]

    # Try Base64 first, then Hex. Even if one decoding "looks" valid,
    # we only accept it after PKCS7 unpadding succeeds.
    last_error: Optional[Exception] = None
    for encoding in ("base64", "hex"):
        try:
            raw = decode_bytes(ciphertext, encoding=encoding)  # type: ignore[arg-type]

            if mode == "ECB":
                if len(raw) == 0 or len(raw) % block_size != 0:
                    raise CryptoToolkitError("Ciphertext length is invalid for ECB.")
                iv = None
                ct = raw
            else:
                if len(raw) < block_size:
                    raise CryptoToolkitError("Ciphertext is too short to include IV.")
                iv = raw[:block_size]
                ct = raw[block_size:]
                if len(ct) == 0 or len(ct) % block_size != 0:
                    raise CryptoToolkitError("Ciphertext length is invalid for CBC.")

            if algorithm == "DES":
                cipher_key = _prepare_des_key(key)
                if mode == "ECB":
                    cipher = DES.new(cipher_key, DES.MODE_ECB)
                else:
                    cipher = DES.new(cipher_key, DES.MODE_CBC, iv=iv)  # type: ignore[arg-type]
                padded_plain = cipher.decrypt(ct)
            elif algorithm == "3DES":
                cipher_key = _prepare_3des_key(key)
                if mode == "ECB":
                    cipher = DES3.new(cipher_key, DES3.MODE_ECB)
                else:
                    cipher = DES3.new(cipher_key, DES3.MODE_CBC, iv=iv)  # type: ignore[arg-type]
                padded_plain = cipher.decrypt(ct)
            elif algorithm == "AES":
                cipher_key = _prepare_aes_key(key)
                if mode == "ECB":
                    cipher = AES.new(cipher_key, AES.MODE_ECB)
                else:
                    cipher = AES.new(cipher_key, AES.MODE_CBC, iv=iv)  # type: ignore[arg-type]
                padded_plain = cipher.decrypt(ct)
            else:
                raise CryptoToolkitError(f"Unsupported algorithm: {algorithm}")

            plain = pkcs7_unpad(padded_plain, block_size)
            return plain.decode("utf-8")
        except (CryptoToolkitError, ValueError, UnicodeDecodeError) as e:
            last_error = e
            continue

    raise CryptoToolkitError(
        "Decryption failed. Please check ciphertext format, chosen mode, and the secret key."
    ) from last_error


def encrypt_text(
    algorithm: Algorithm,
    plaintext: str,
    key: Union[str, bytes],
    mode: Mode = "CBC",
    *,
    output_encoding: Literal["base64", "hex"] = "base64",
) -> str:
    """Encrypt text using a selected symmetric algorithm."""
    if mode not in ("ECB", "CBC"):
        raise CryptoToolkitError("Invalid mode. Use ECB or CBC.")
    return _encrypt_block_cipher(
        algorithm=algorithm,
        plaintext=plaintext,
        key=key,
        mode=mode,
        output_encoding=output_encoding,
    )


def decrypt_text(
    algorithm: Algorithm,
    ciphertext: str,
    key: Union[str, bytes],
    mode: Mode = "CBC",
) -> str:
    """Decrypt ciphertext using a selected symmetric algorithm."""
    if mode not in ("ECB", "CBC"):
        raise CryptoToolkitError("Invalid mode. Use ECB or CBC.")
    return _decrypt_block_cipher(
        algorithm=algorithm,
        ciphertext=ciphertext,
        key=key,
        mode=mode,
    )

