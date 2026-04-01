"""
Asymmetric encryption/decryption logic for RSA.

Features:
- Key generation (PEM public + private keys)
- RSA encryption using OAEP (SHA-256)
- RSA decryption using OAEP (SHA-256)

Ciphertext I/O:
- Base64 or Hex (auto-detected during decryption)
"""

from __future__ import annotations

from typing import Literal, Optional

from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA

from utils import CryptoToolkitError, encode_bytes, decode_bytes, to_bytes

Encoding = Literal["base64", "hex"]


def generate_rsa_keypair(key_size: int = 2048) -> tuple[str, str]:
    """Generate an RSA key pair and return (public_pem, private_pem)."""
    if key_size < 1024:
        raise CryptoToolkitError("RSA key size is too small. Use at least 1024 bits.")

    key = RSA.generate(key_size)
    public_pem = key.publickey().export_key(format="PEM").decode("ascii")
    private_pem = key.export_key(format="PEM").decode("ascii")
    return public_pem, private_pem


def _build_oaep_cipher(*, public_key_pem: Optional[str] = None, private_key_pem: Optional[str] = None):
    if (public_key_pem is None) == (private_key_pem is None):
        raise CryptoToolkitError("Provide exactly one of public_key_pem or private_key_pem.")

    if public_key_pem is not None:
        pub = RSA.import_key(public_key_pem)
        return PKCS1_OAEP.new(pub, hashAlgo=SHA256)

    priv = RSA.import_key(private_key_pem)  # type: ignore[arg-type]
    return PKCS1_OAEP.new(priv, hashAlgo=SHA256)


def encrypt_text(
    plaintext: str,
    public_key_pem: str,
    *,
    output_encoding: Encoding = "base64",
) -> str:
    """Encrypt plaintext using the provided RSA public key (PEM)."""
    try:
        cipher = _build_oaep_cipher(public_key_pem=public_key_pem)
        ct = cipher.encrypt(to_bytes(plaintext))
        return encode_bytes(ct, output_encoding)
    except (ValueError, TypeError) as e:
        raise CryptoToolkitError("RSA encryption failed. Check the public key format.") from e


def _try_decrypt_with_encoding(ciphertext: str, private_key_pem: str, encoding: Encoding) -> bytes:
    cipher = _build_oaep_cipher(private_key_pem=private_key_pem)
    raw = decode_bytes(ciphertext, encoding=encoding)
    return cipher.decrypt(raw)


def decrypt_text(
    ciphertext: str,
    private_key_pem: str,
) -> str:
    """Decrypt ciphertext using the provided RSA private key (PEM)."""
    # Attempt base64 then hex (wrong choice fails OAEP validation).
    last_err: Optional[Exception] = None
    for encoding in ("base64", "hex"):
        try:
            pt_bytes = _try_decrypt_with_encoding(
                ciphertext=ciphertext,
                private_key_pem=private_key_pem,
                encoding=encoding,  # type: ignore[arg-type]
            )
            return pt_bytes.decode("utf-8")
        except (CryptoToolkitError, UnicodeDecodeError) as e:
            last_err = e
        except ValueError as e:
            # OAEP failure typically raises ValueError.
            last_err = e

    raise CryptoToolkitError("RSA decryption failed. Check ciphertext and private key.") from last_err

