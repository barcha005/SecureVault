import pytest

from crypto.rsa_encryption import (
    KeyWrapError,
    generate_user_keypair,
    load_private_key,
    load_public_key,
    unwrap_aes_key,
    wrap_aes_key,
)
from crypto.aes_encryption import generate_aes_key


def test_rsa_oaep_sha256_wrap_and_unwrap_aes256_key():
    public_pem, private_der = generate_user_keypair()
    private_key = load_private_key(private_der)
    aes_key = generate_aes_key()
    wrapped = wrap_aes_key(aes_key, public_pem)
    assert len(wrapped) == 3072 // 8
    assert unwrap_aes_key(wrapped, private_key) == aes_key
    assert load_public_key(public_pem).key_size == 3072


def test_rsa_oaep_rejects_wrong_private_key_tampering_and_non_aes_key_lengths():
    public_pem, _ = generate_user_keypair()
    _, wrong_private_der = generate_user_keypair()
    private_key = load_private_key(wrong_private_der)
    wrapped = wrap_aes_key(generate_aes_key(), public_pem)
    with pytest.raises(KeyWrapError):
        unwrap_aes_key(wrapped, private_key)
    with pytest.raises(KeyWrapError):
        unwrap_aes_key(bytes([wrapped[0] ^ 1]) + wrapped[1:], private_key)
    with pytest.raises(ValueError):
        wrap_aes_key(b"not-32-byte-key", public_pem)
    with pytest.raises(KeyWrapError):
        wrap_aes_key(generate_aes_key(), b"invalid public key")
