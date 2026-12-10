import hashlib
import io
import uuid
from dataclasses import replace

import pytest

import services.chunk_encryption_service as chunk_service
from crypto.aes_encryption import AuthenticationError
from database import db
from models import User
from services.auth_service import register_user
from services.chunk_encryption_service import (
    ChunkIntegrityError,
    decrypt_stream,
    encrypt_stream,
)


@pytest.fixture(scope="module")
def phase5_user(app):
    unique = uuid.uuid4().hex[:12]
    username = f"svtest_p5_{unique}"
    app.extensions["test_usernames"].add(username)
    with app.app_context():
        user = register_user(
            "Chunk Test User", username, f"{unique}@example.org",
            "Long+SecurePass123", "Long+SecurePass123",
        )
        return user.id


def make_encrypted(user, data: bytes, chunk_size=8, document_id=12345):
    chunks = []
    header = encrypt_stream(user, document_id, io.BytesIO(data), chunks.append, chunk_size)
    return header, chunks


def decrypt_to_bytes(user, header, chunks, document_id=12345, **kwargs):
    output = decrypt_stream(user, document_id, header, chunks, **kwargs)
    try:
        return output.read()
    finally:
        output.close()


def test_single_and_multi_chunk_round_trip_with_sha256(app, phase5_user):
    samples = [
        (b"short", 16, 1),
        (bytes(range(256)) * 4, 127, 9),
        (b"", 31, 0),
        (b"\x00\xff\x80binary\x00payload" * 15, 19, None),
    ]
    with app.app_context():
        user = db.session.get(User, phase5_user)
        for original, chunk_size, expected_count in samples:
            header, chunks = make_encrypted(user, original, chunk_size)
            if expected_count is not None:
                assert header.chunk_count == expected_count
            assert len(chunks) == header.chunk_count
            all_nonces = [header.manifest_nonce] + [chunk.nonce for chunk in chunks]
            assert len(all_nonces) == len(set(all_nonces))
            recovered = decrypt_to_bytes(user, header, chunks)
            assert recovered == original
            assert hashlib.sha256(recovered).digest() == hashlib.sha256(original).digest()


def test_large_file_streaming_spools_plaintext_to_temporary_disk(app, phase5_user):
    original = (bytes(range(256)) * (1024 * 24)) + b"tail"
    with app.app_context():
        user = db.session.get(User, phase5_user)
        header, chunks = make_encrypted(user, original, chunk_size=1024 * 1024)
        assert header.chunk_count == 7
        output = decrypt_stream(user, 12345, header, chunks, memory_threshold=8192)
        try:
            assert output._rolled is True
            recovered = output.read()
        finally:
            output.close()
        assert hashlib.sha256(recovered).digest() == hashlib.sha256(original).digest()


def test_default_chunk_size_uses_application_configuration(app, phase5_user):
    with app.app_context():
        user = db.session.get(User, phase5_user)
        original_size = app.config["CHUNK_SIZE"]
        app.config["CHUNK_SIZE"] = 37
        try:
            chunks = []
            header = encrypt_stream(user, 12345, io.BytesIO(b"a" * 80), chunks.append)
            assert header.chunk_size == 37
            assert header.chunk_count == 3
            assert decrypt_to_bytes(user, header, chunks) == b"a" * 80
        finally:
            app.config["CHUNK_SIZE"] = original_size


@pytest.mark.parametrize("mutation", ["ciphertext", "nonce", "tag"])
def test_modified_chunk_fails_and_discards_temporary_plaintext(app, phase5_user, monkeypatch, mutation):
    original = b"chunk one|chunk two|chunk three"
    with app.app_context():
        user = db.session.get(User, phase5_user)
        header, chunks = make_encrypted(user, original, chunk_size=10)
        target = chunks[1]
        if mutation == "ciphertext":
            target = replace(target, ciphertext=bytes([target.ciphertext[0] ^ 1]) + target.ciphertext[1:])
        elif mutation == "nonce":
            target = replace(target, nonce=bytes([target.nonce[0] ^ 1]) + target.nonce[1:])
        else:
            target = replace(target, authentication_tag=bytes([target.authentication_tag[0] ^ 1]) + target.authentication_tag[1:])
        damaged = list(chunks)
        damaged[1] = target

        created = []
        original_factory = chunk_service.tempfile.SpooledTemporaryFile

        def capture_tempfile(*args, **kwargs):
            result = original_factory(*args, **kwargs)
            created.append(result)
            return result

        monkeypatch.setattr(chunk_service.tempfile, "SpooledTemporaryFile", capture_tempfile)
        with pytest.raises(ChunkIntegrityError):
            decrypt_stream(user, 12345, header, damaged, memory_threshold=1)
        assert created and created[0].closed


@pytest.mark.parametrize("mutation", ["missing", "duplicate", "reordered"])
def test_missing_duplicate_or_reordered_chunks_are_rejected(app, phase5_user, mutation):
    with app.app_context():
        user = db.session.get(User, phase5_user)
        header, chunks = make_encrypted(user, b"all chunks matter" * 4, chunk_size=7)
        if mutation == "missing":
            altered = chunks[:-1]
        elif mutation == "duplicate":
            altered = list(chunks)
            altered[1] = altered[0]
        else:
            altered = list(reversed(chunks))
        with pytest.raises(ChunkIntegrityError):
            decrypt_stream(user, 12345, header, altered)


@pytest.mark.parametrize("field", ["encrypted_manifest", "manifest_authentication_tag"])
def test_manifest_tampering_is_rejected(app, phase5_user, field):
    with app.app_context():
        user = db.session.get(User, phase5_user)
        header, chunks = make_encrypted(user, b"private manifest data" * 4, chunk_size=9)
        target = getattr(header, field)
        damaged_header = replace(header, **{field: bytes([target[0] ^ 1]) + target[1:]})
        with pytest.raises(ChunkIntegrityError):
            decrypt_stream(user, 12345, damaged_header, chunks)


def test_wrong_document_and_user_context_are_rejected(app, phase5_user):
    with app.app_context():
        user = db.session.get(User, phase5_user)
        header, chunks = make_encrypted(user, b"document-bound content", chunk_size=7)
        with pytest.raises(ChunkIntegrityError):
            decrypt_stream(user, 12346, header, chunks)
        other_user = User(id=phase5_user + 999999, full_name="Other", username="other_context",
                          email="other-context@example.org", password_hash="unused", is_active=True)
        with pytest.raises(ChunkIntegrityError):
            decrypt_stream(other_user, 12345, header, chunks)
