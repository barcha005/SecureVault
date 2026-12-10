import uuid
from dataclasses import replace

import pytest

from crypto.aes_encryption import AuthenticationError
from database import db
from models import User
from services.auth_service import register_user
from services.hybrid_encryption_service import decrypt_for_user, encrypt_for_user


def test_hybrid_encryption_round_trip_and_authentication(app, client):
    unique = uuid.uuid4().hex[:12]
    username = f"svtest_{unique}"
    app.extensions["test_usernames"].add(username)
    original = b"\x00\xffSecureVault binary payload\x80\x01"
    with app.app_context():
        user = register_user(
            "Hybrid Test User", username, f"{unique}@example.org",
            "Long+SecurePass123", "Long+SecurePass123",
        )
        encrypted = encrypt_for_user(user, original)
        assert encrypted.ciphertext != original
        assert len(encrypted.nonce) == 12
        assert len(encrypted.authentication_tag) == 16
        assert len(encrypted.encrypted_aes_key) == 384  # RSA-3072 wraps only the 32-byte AES key.
        assert decrypt_for_user(user, encrypted) == original
        with pytest.raises(AuthenticationError):
            decrypt_for_user(user, replace(encrypted, authentication_tag=bytes([encrypted.authentication_tag[0] ^ 1]) + encrypted.authentication_tag[1:]))


def test_hybrid_encryption_supports_empty_payload(app, client):
    unique = uuid.uuid4().hex[:12]
    username = f"svtest_{unique}"
    app.extensions["test_usernames"].add(username)
    with app.app_context():
        user = register_user(
            "Empty File Test", username, f"{unique}@example.org",
            "Long+SecurePass123", "Long+SecurePass123",
        )
        encrypted = encrypt_for_user(user, b"")
        assert decrypt_for_user(user, encrypted) == b""
