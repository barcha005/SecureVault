"""Single-operation AES-256-GCM primitives for opaque binary payloads."""

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

AES_KEY_SIZE = 32
GCM_NONCE_SIZE = 12
GCM_TAG_SIZE = 16


class AuthenticationError(ValueError):
    """Raised when AES-GCM cannot authenticate a ciphertext and its metadata."""


def generate_aes_key() -> bytes:
    """Generate an independent, cryptographically random AES-256 key."""
    return AESGCM.generate_key(bit_length=256)


def encrypt_bytes(plaintext: bytes, key: bytes, associated_data: bytes | None = None) -> tuple[bytes, bytes, bytes]:
    """Encrypt bytes and return (ciphertext, 12-byte nonce, 16-byte tag).

    A fresh CSPRNG nonce is generated internally on every invocation so callers
    cannot accidentally supply/reuse a nonce through this API. The tag is
    returned separately for storage alongside the ciphertext.
    """
    nonce = os.urandom(GCM_NONCE_SIZE)
    return _encrypt_bytes_with_nonce(plaintext, key, nonce, associated_data)


def _encrypt_bytes_with_nonce(plaintext: bytes, key: bytes, nonce: bytes,
                              associated_data: bytes | None = None) -> tuple[bytes, bytes, bytes]:
    """Internal primitive for a caller that centrally guarantees nonce uniqueness."""
    if not isinstance(plaintext, bytes):
        raise TypeError("AES-GCM plaintext must be bytes.")
    if not isinstance(key, bytes) or len(key) != AES_KEY_SIZE:
        raise ValueError("AES-256-GCM requires a 32-byte key.")
    if not isinstance(nonce, bytes) or len(nonce) != GCM_NONCE_SIZE:
        raise ValueError("AES-GCM nonce must be exactly 12 bytes.")
    if associated_data is not None and not isinstance(associated_data, bytes):
        raise TypeError("AES-GCM associated data must be bytes or None.")
    combined = AESGCM(key).encrypt(nonce, plaintext, associated_data)
    return combined[:-GCM_TAG_SIZE], nonce, combined[-GCM_TAG_SIZE:]


def decrypt_bytes(ciphertext: bytes, key: bytes, nonce: bytes, authentication_tag: bytes,
                  associated_data: bytes | None = None) -> bytes:
    """Authenticate and decrypt bytes; no plaintext is returned on failure."""
    if not isinstance(key, bytes) or len(key) != AES_KEY_SIZE:
        raise ValueError("AES-256-GCM requires a 32-byte key.")
    if not isinstance(nonce, bytes) or len(nonce) != GCM_NONCE_SIZE:
        raise ValueError("AES-GCM nonce must be exactly 12 bytes.")
    if not isinstance(authentication_tag, bytes) or len(authentication_tag) != GCM_TAG_SIZE:
        raise ValueError("AES-GCM authentication tag must be exactly 16 bytes.")
    if not isinstance(ciphertext, bytes):
        raise TypeError("AES-GCM ciphertext must be bytes.")
    if associated_data is not None and not isinstance(associated_data, bytes):
        raise TypeError("AES-GCM associated data must be bytes or None.")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext + authentication_tag, associated_data)
    except InvalidTag:
        raise AuthenticationError("AES-GCM authentication failed.") from None
