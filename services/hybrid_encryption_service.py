"""Hybrid file-payload encryption bound to an authenticated SecureVault user."""

from dataclasses import dataclass

from crypto.aes_encryption import decrypt_bytes, encrypt_bytes, generate_aes_key
from crypto.key_manager import decrypt_private_key
from crypto.rsa_encryption import load_private_key, unwrap_aes_key, wrap_aes_key
from models import User
from services.user_key_service import KeyManagementError, get_user_crypto_key

ENCRYPTION_VERSION = 1


@dataclass(frozen=True)
class HybridCiphertext:
    ciphertext: bytes
    nonce: bytes
    authentication_tag: bytes
    encrypted_aes_key: bytes
    key_version: int
    encryption_version: int = ENCRYPTION_VERSION


def _payload_aad(user_id: int, encryption_version: int) -> bytes:
    return f"securevault:hybrid-payload:v{encryption_version}:user:{user_id}".encode("ascii")


def encrypt_for_user(user: User, plaintext: bytes) -> HybridCiphertext:
    """Encrypt payload bytes with a new AES-256 key protected by this user's RSA key."""
    key_record = get_user_crypto_key(user)
    aes_key = generate_aes_key()
    aad = _payload_aad(user.id, ENCRYPTION_VERSION)
    ciphertext, nonce, tag = encrypt_bytes(plaintext, aes_key, aad)
    wrapped_key = wrap_aes_key(aes_key, key_record.rsa_public_key.encode("ascii"))
    return HybridCiphertext(
        ciphertext=ciphertext,
        nonce=nonce,
        authentication_tag=tag,
        encrypted_aes_key=wrapped_key,
        key_version=key_record.key_version,
    )


def decrypt_for_user(user: User, payload: HybridCiphertext) -> bytes:
    """Recover the AES key and authenticate/decrypt the payload for its owner."""
    if not isinstance(payload, HybridCiphertext) or payload.encryption_version != ENCRYPTION_VERSION:
        raise ValueError("Unsupported hybrid-encryption payload version.")
    key_record = get_user_crypto_key(user, payload.key_version)
    private_der = decrypt_private_key(
        key_record.encrypted_rsa_private_key,
        key_record.private_key_nonce,
        user.id,
        key_record.key_version,
    )
    private_key = load_private_key(private_der)
    aes_key = unwrap_aes_key(payload.encrypted_aes_key, private_key)
    return decrypt_bytes(
        payload.ciphertext,
        aes_key,
        payload.nonce,
        payload.authentication_tag,
        _payload_aad(user.id, payload.encryption_version),
    )
