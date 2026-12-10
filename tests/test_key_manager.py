import pytest

from crypto.key_manager import decrypt_private_key, encrypt_private_key
from crypto.rsa_encryption import generate_user_keypair, load_private_key, load_public_key


def test_rsa_3072_generation():
    public_pem, private_der = generate_user_keypair()
    assert b"BEGIN PUBLIC KEY" in public_pem
    assert load_private_key(private_der).key_size == 3072
    assert load_public_key(public_pem).key_size == 3072


def test_private_key_encryption_round_trip_and_context_binding():
    public_pem, private_der = generate_user_keypair()
    ciphertext, nonce = encrypt_private_key(private_der, user_id=42)
    assert nonce and len(nonce) == 12
    assert ciphertext != private_der
    assert decrypt_private_key(ciphertext, nonce, user_id=42) == private_der
    with pytest.raises(ValueError):
        decrypt_private_key(ciphertext, nonce, user_id=43)
    tampered = bytearray(ciphertext)
    tampered[0] ^= 1
    with pytest.raises(ValueError):
        decrypt_private_key(bytes(tampered), nonce, user_id=42)
