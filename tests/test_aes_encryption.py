import os

import pytest

from crypto.aes_encryption import (
    AuthenticationError,
    decrypt_bytes,
    encrypt_bytes,
    generate_aes_key,
)


@pytest.mark.parametrize("plaintext", [b"", b"\x00\xff\x10\x80binary\x00data", os.urandom(4097)])
def test_aes_gcm_round_trip_empty_and_binary(plaintext):
    key = generate_aes_key()
    ciphertext, nonce, tag = encrypt_bytes(plaintext, key)
    assert len(key) == 32
    assert len(nonce) == 12
    assert len(tag) == 16
    assert decrypt_bytes(ciphertext, key, nonce, tag) == plaintext


def test_aes_gcm_fresh_nonce_each_operation():
    key = generate_aes_key()
    first = encrypt_bytes(b"same payload", key)
    second = encrypt_bytes(b"same payload", key)
    assert first[1] != second[1]


@pytest.mark.parametrize("part", ["ciphertext", "nonce", "tag", "wrong_key", "aad"])
def test_aes_gcm_rejects_tampering_and_wrong_inputs(part):
    key = generate_aes_key()
    ciphertext, nonce, tag = encrypt_bytes(b"authenticated message", key, b"bound context")
    altered = {"ciphertext": ciphertext, "nonce": nonce, "tag": tag, "key": key, "aad": b"bound context"}
    if part == "ciphertext":
        altered["ciphertext"] = bytes([ciphertext[0] ^ 1]) + ciphertext[1:]
    elif part == "nonce":
        altered["nonce"] = bytes([nonce[0] ^ 1]) + nonce[1:]
    elif part == "tag":
        altered["tag"] = bytes([tag[0] ^ 1]) + tag[1:]
    elif part == "wrong_key":
        altered["key"] = generate_aes_key()
    else:
        altered["aad"] = b"different context"
    with pytest.raises(AuthenticationError):
        decrypt_bytes(altered["ciphertext"], altered["key"], altered["nonce"], altered["tag"], altered["aad"])


def test_aes_gcm_rejects_invalid_key_nonce_and_tag_lengths():
    key = generate_aes_key()
    ciphertext, nonce, tag = encrypt_bytes(b"payload", key)
    with pytest.raises(ValueError):
        encrypt_bytes(b"payload", b"short")
    with pytest.raises(ValueError):
        decrypt_bytes(ciphertext, b"short", nonce, tag)
    with pytest.raises(ValueError):
        decrypt_bytes(ciphertext, key, nonce[:-1], tag)
    with pytest.raises(ValueError):
        decrypt_bytes(ciphertext, key, nonce, tag[:-1])
