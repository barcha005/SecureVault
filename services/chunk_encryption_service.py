"""Streaming chunk encryption with authenticated ordering and file manifest."""

import hashlib
import hmac
import json
import secrets
import struct
import tempfile
from dataclasses import dataclass
from typing import BinaryIO, Callable, Iterable

from flask import current_app
from crypto.aes_encryption import (
    AuthenticationError,
    _encrypt_bytes_with_nonce,
    decrypt_bytes,
    generate_aes_key,
)
from crypto.key_manager import decrypt_private_key
from crypto.rsa_encryption import load_private_key, unwrap_aes_key, wrap_aes_key
from models import User
from services.user_key_service import KeyManagementError, get_user_crypto_key

ENCRYPTION_VERSION = 1
DEFAULT_CHUNK_SIZE = 1024 * 1024
MAX_NONCE_COUNTER = (1 << 64) - 1


class ChunkEncryptionError(ValueError):
    """Raised when source bytes cannot be safely encrypted."""


class ChunkIntegrityError(ValueError):
    """Raised when encrypted file structure or authentication is invalid."""


@dataclass(frozen=True)
class EncryptedChunk:
    chunk_index: int
    ciphertext: bytes
    nonce: bytes
    authentication_tag: bytes


@dataclass(frozen=True)
class EncryptedFileHeader:
    encrypted_aes_key: bytes
    key_version: int
    chunk_count: int
    chunk_size: int
    manifest_nonce: bytes
    encrypted_manifest: bytes
    manifest_authentication_tag: bytes
    encryption_version: int = ENCRYPTION_VERSION


class _FileNonceSequence:
    """Per-file unique GCM nonces: random 32-bit prefix plus a 64-bit counter."""

    def __init__(self):
        self._prefix = secrets.token_bytes(4)
        self._counter = 0

    def next(self) -> bytes:
        if self._counter > MAX_NONCE_COUNTER:
            raise ChunkEncryptionError("File contains too many encryption operations.")
        nonce = self._prefix + self._counter.to_bytes(8, "big")
        self._counter += 1
        return nonce


def _aad_chunk(user_id: int, document_id: int, chunk_index: int, chunk_count: int,
               encryption_version: int) -> bytes:
    return b"securevault:file-chunk:v1:" + struct.pack(
        ">QQQQQ", user_id, document_id, chunk_index, chunk_count, encryption_version
    )


def _aad_manifest(user_id: int, document_id: int, chunk_count: int, chunk_size: int,
                  encryption_version: int) -> bytes:
    return b"securevault:file-manifest:v1:" + struct.pack(
        ">QQQQQ", user_id, document_id, chunk_count, chunk_size, encryption_version
    )


def _read_exact_chunk(source: BinaryIO, limit: int) -> bytes:
    result = bytearray()
    while len(result) < limit:
        part = source.read(limit - len(result))
        if not part:
            break
        if not isinstance(part, bytes):
            raise ChunkEncryptionError("Source must be opened in binary mode.")
        result.extend(part)
    return bytes(result)


def _source_size_and_start(source: BinaryIO) -> tuple[int, int]:
    try:
        start = source.tell()
        source.seek(0, 2)
        end = source.tell()
        source.seek(start)
    except (AttributeError, OSError, ValueError):
        raise ChunkEncryptionError("Chunk encryption requires a seekable binary source.") from None
    if end < start:
        raise ChunkEncryptionError("Invalid source stream position.")
    return end - start, start


def encrypt_stream(user: User, document_id: int, source: BinaryIO,
                   write_chunk: Callable[[EncryptedChunk], None],
                   chunk_size: int | None = None) -> EncryptedFileHeader:
    """Encrypt a seekable file stream, emitting one encrypted chunk at a time.

    The callback receives ciphertext only. Plaintext chunks are released as the
    loop advances, so the entire source is never loaded into memory.
    """
    if chunk_size is None:
        try:
            chunk_size = int(current_app.config.get("CHUNK_SIZE", DEFAULT_CHUNK_SIZE))
        except RuntimeError:
            chunk_size = DEFAULT_CHUNK_SIZE
    if not isinstance(document_id, int) or isinstance(document_id, bool) or document_id <= 0:
        raise ChunkEncryptionError("A positive document ID is required.")
    if not isinstance(chunk_size, int) or chunk_size <= 0:
        raise ChunkEncryptionError("Chunk size must be a positive integer.")
    if not callable(write_chunk):
        raise ChunkEncryptionError("An encrypted chunk writer callback is required.")
    key_record = get_user_crypto_key(user)
    file_size, start = _source_size_and_start(source)
    chunk_count = (file_size + chunk_size - 1) // chunk_size
    if max(user.id, document_id, chunk_count, chunk_size, ENCRYPTION_VERSION) > MAX_NONCE_COUNTER:
        raise ChunkEncryptionError("File metadata is outside the supported range.")

    aes_key = generate_aes_key()
    encrypted_aes_key = wrap_aes_key(aes_key, key_record.rsa_public_key.encode("ascii"))
    nonces = _FileNonceSequence()
    manifest_nonce = nonces.next()
    file_digest = hashlib.sha256()

    try:
        source.seek(start)
        for index in range(chunk_count):
            plaintext = _read_exact_chunk(source, chunk_size)
            expected_size = min(chunk_size, file_size - index * chunk_size)
            if len(plaintext) != expected_size:
                raise ChunkEncryptionError("Source changed while it was being encrypted.")
            file_digest.update(plaintext)
            aad = _aad_chunk(user.id, document_id, index, chunk_count, ENCRYPTION_VERSION)
            ciphertext, nonce, tag = _encrypt_bytes_with_nonce(plaintext, aes_key, nonces.next(), aad)
            write_chunk(EncryptedChunk(index, ciphertext, nonce, tag))
        if source.read(1):
            raise ChunkEncryptionError("Source changed while it was being encrypted.")
    except ChunkEncryptionError:
        raise
    except Exception:
        raise ChunkEncryptionError("File chunk encryption failed.") from None

    manifest = json.dumps(
        {"original_size": file_size, "chunk_count": chunk_count, "sha256": file_digest.hexdigest()},
        separators=(",", ":"), sort_keys=True,
    ).encode("ascii")
    manifest_aad = _aad_manifest(user.id, document_id, chunk_count, chunk_size, ENCRYPTION_VERSION)
    encrypted_manifest, manifest_nonce, manifest_tag = _encrypt_bytes_with_nonce(
        manifest, aes_key, manifest_nonce, manifest_aad
    )
    return EncryptedFileHeader(
        encrypted_aes_key=encrypted_aes_key,
        key_version=key_record.key_version,
        chunk_count=chunk_count,
        chunk_size=chunk_size,
        manifest_nonce=manifest_nonce,
        encrypted_manifest=encrypted_manifest,
        manifest_authentication_tag=manifest_tag,
    )


def _parse_manifest(manifest_bytes: bytes, header: EncryptedFileHeader) -> tuple[int, str]:
    try:
        manifest = json.loads(manifest_bytes.decode("ascii"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ChunkIntegrityError("Encrypted file failed integrity verification.") from None
    if not isinstance(manifest, dict) or set(manifest) != {"original_size", "chunk_count", "sha256"}:
        raise ChunkIntegrityError("Encrypted file failed integrity verification.")
    size, count, digest = manifest["original_size"], manifest["chunk_count"], manifest["sha256"]
    if (not isinstance(size, int) or isinstance(size, bool) or size < 0
            or not isinstance(count, int) or isinstance(count, bool) or count != header.chunk_count
            or not isinstance(digest, str) or len(digest) != 64
            or any(c not in "0123456789abcdef" for c in digest)):
        raise ChunkIntegrityError("Encrypted file failed integrity verification.")
    expected_count = (size + header.chunk_size - 1) // header.chunk_size
    if count != expected_count:
        raise ChunkIntegrityError("Encrypted file failed integrity verification.")
    return size, digest


def decrypt_stream(user: User, document_id: int, header: EncryptedFileHeader,
                   encrypted_chunks: Iterable[EncryptedChunk],
                   memory_threshold: int = DEFAULT_CHUNK_SIZE):
    """Verify and decrypt into a spooled temporary file, returned only on success.

    A failed chunk, manifest, context, order, or final file hash closes and
    discards the temporary plaintext. The caller must close the returned file.
    """
    output = None
    try:
        if not isinstance(document_id, int) or document_id <= 0:
            raise ChunkIntegrityError("Encrypted file failed integrity verification.")
        if (not isinstance(header, EncryptedFileHeader)
                or header.encryption_version != ENCRYPTION_VERSION
                or not isinstance(header.chunk_count, int) or isinstance(header.chunk_count, bool)
                or header.chunk_count < 0 or header.chunk_size <= 0
                or not isinstance(header.chunk_size, int) or isinstance(header.chunk_size, bool)
                or len(header.manifest_nonce) != 12 or len(header.manifest_authentication_tag) != 16):
            raise ChunkIntegrityError("Encrypted file failed integrity verification.")
        key_record = get_user_crypto_key(user, header.key_version)
        private_der = decrypt_private_key(
            key_record.encrypted_rsa_private_key, key_record.private_key_nonce,
            user.id, key_record.key_version,
        )
        private_key = load_private_key(private_der)
        aes_key = unwrap_aes_key(header.encrypted_aes_key, private_key)
        aad = _aad_manifest(user.id, document_id, header.chunk_count, header.chunk_size, header.encryption_version)
        manifest_bytes = decrypt_bytes(
            header.encrypted_manifest, aes_key, header.manifest_nonce,
            header.manifest_authentication_tag, aad,
        )
        original_size, expected_digest = _parse_manifest(manifest_bytes, header)
        if not isinstance(memory_threshold, int) or memory_threshold < 0:
            raise ChunkIntegrityError("Encrypted file failed integrity verification.")
        output = tempfile.SpooledTemporaryFile(max_size=memory_threshold, mode="w+b")
        digest = hashlib.sha256()
        iterator = iter(encrypted_chunks)
        written = 0
        for expected_index in range(header.chunk_count):
            try:
                chunk = next(iterator)
            except StopIteration:
                raise ChunkIntegrityError("Encrypted file failed integrity verification.") from None
            if (not isinstance(chunk, EncryptedChunk) or chunk.chunk_index != expected_index
                    or len(chunk.nonce) != 12 or len(chunk.authentication_tag) != 16):
                raise ChunkIntegrityError("Encrypted file failed integrity verification.")
            expected_size = min(header.chunk_size, original_size - expected_index * header.chunk_size)
            chunk_aad = _aad_chunk(user.id, document_id, expected_index, header.chunk_count, header.encryption_version)
            plaintext = decrypt_bytes(chunk.ciphertext, aes_key, chunk.nonce, chunk.authentication_tag, chunk_aad)
            if len(plaintext) != expected_size:
                raise ChunkIntegrityError("Encrypted file failed integrity verification.")
            output.write(plaintext)
            digest.update(plaintext)
            written += len(plaintext)
        try:
            next(iterator)
        except StopIteration:
            pass
        else:
            raise ChunkIntegrityError("Encrypted file failed integrity verification.")
        if written != original_size or not hmac.compare_digest(digest.hexdigest(), expected_digest):
            raise ChunkIntegrityError("Encrypted file failed integrity verification.")
        output.seek(0)
        return output
    except BaseException as exc:
        if output is not None:
            output.close()
        if isinstance(exc, ChunkIntegrityError):
            raise
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        raise ChunkIntegrityError("Encrypted file failed integrity verification.") from None
