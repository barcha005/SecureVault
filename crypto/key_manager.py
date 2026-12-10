"""AES-256-GCM protection of per-user RSA private keys with APP_MASTER_KEY."""

import base64
import binascii
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _master_key() -> bytes:
    value = os.environ.get("APP_MASTER_KEY", "").strip()
    if not value:
        raise RuntimeError("APP_MASTER_KEY must be configured before creating or recovering user keys.")
    try:
        if len(value) == 64 and all(char in "0123456789abcdefABCDEF" for char in value):
            key = bytes.fromhex(value)
        else:
            key = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        raise RuntimeError("APP_MASTER_KEY must be a 32-byte key encoded as base64 or 64-character hex.") from None
    if len(key) != 32:
        raise RuntimeError("APP_MASTER_KEY must decode to exactly 32 bytes for AES-256.")
    return key


def validate_master_key_configuration() -> None:
    """Fail application startup if private-key wrapping cannot be performed."""
    _master_key()


def _aad(user_id: int, key_version: int) -> bytes:
    return f"securevault:rsa-private-key:v{key_version}:user:{user_id}".encode("ascii")


def encrypt_private_key(private_key_der: bytes, user_id: int, key_version: int = 1) -> tuple[bytes, bytes]:
    """Wrap private-key DER; the returned ciphertext includes its GCM tag."""
    nonce = os.urandom(12)
    ciphertext = AESGCM(_master_key()).encrypt(nonce, private_key_der, _aad(user_id, key_version))
    return ciphertext, nonce


def decrypt_private_key(ciphertext: bytes, nonce: bytes, user_id: int, key_version: int = 1) -> bytes:
    """Recover private-key DER in the backend; authenticated decryption is mandatory."""
    if len(nonce) != 12:
        raise ValueError("Invalid RSA private-key nonce length.")
    try:
        return AESGCM(_master_key()).decrypt(nonce, ciphertext, _aad(user_id, key_version))
    except InvalidTag:
        raise ValueError("RSA private-key authentication failed.") from None
