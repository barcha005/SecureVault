"""Transactional encrypted file creation in the existing PostgreSQL tables."""

from flask import current_app

from database import db
from models import Document, EncryptedFileChunk, User
from services.chunk_encryption_service import encrypt_stream
from services.upload_validation import UploadValidationError, validate_upload
from sqlalchemy import insert


class UploadStorageError(RuntimeError):
    """Raised when an encrypted upload cannot be committed safely."""


def store_encrypted_upload(user: User, file_storage):
    """Validate, encrypt, and atomically persist one upload without plaintext storage."""
    if not isinstance(user, User) or user.id is None or not user.is_active:
        raise UploadValidationError("Authentication is required.", 401)
    user_id = user.id
    validated = validate_upload(file_storage, current_app.config.get("MAX_FILE_SIZE", 50 * 1024 * 1024))
    chunk_size = int(current_app.config.get("CHUNK_SIZE", 1024 * 1024))

    # The auth decorator performed a read in this session; end that read-only
    # transaction before opening the atomic document + encrypted-chunk transaction.
    db.session.rollback()
    try:
        owner = db.session.get(User, user_id)
        if owner is None or not owner.is_active:
            raise UploadValidationError("Authentication is required.", 401)

        document = Document(
            user_id=user_id,
            original_filename=validated.filename,
            file_extension=validated.extension,
            mime_type=validated.mime_type,
            file_size=validated.file_size,
            file_category=validated.category,
            # Transaction-local placeholders; these values are replaced before commit.
            encrypted_aes_key=b"\x00" * 384,
            encrypted_manifest=b"\x00",
            manifest_nonce=b"\x00" * 12,
            manifest_authentication_tag=b"\x00" * 16,
            encryption_algorithm="AES-256-GCM",
            encryption_version=1,
            key_version=1,
            chunk_size=chunk_size,
            chunk_count=0,
        )
        db.session.add(document)
        db.session.flush()  # Assign the document ID needed in chunk AAD.

        def write_encrypted_chunk(chunk):
            db.session.execute(insert(EncryptedFileChunk.__table__).values(
                document_id=document.id,
                chunk_index=chunk.chunk_index,
                encrypted_chunk=chunk.ciphertext,
                nonce=chunk.nonce,
                authentication_tag=chunk.authentication_tag,
            ))

        header = encrypt_stream(owner, document.id, file_storage.stream, write_encrypted_chunk, chunk_size)
        if header.chunk_count < 0 or header.chunk_size != chunk_size:
            raise UploadStorageError("Encrypted upload could not be verified.")
        document.encrypted_aes_key = header.encrypted_aes_key
        document.encrypted_manifest = header.encrypted_manifest
        document.manifest_nonce = header.manifest_nonce
        document.manifest_authentication_tag = header.manifest_authentication_tag
        document.encryption_version = header.encryption_version
        document.key_version = header.key_version
        document.chunk_size = header.chunk_size
        document.chunk_count = header.chunk_count
        db.session.commit()
        return {
            "id": document.id,
            "original_filename": document.original_filename,
            "file_extension": document.file_extension,
            "mime_type": document.mime_type,
            "file_size": document.file_size,
            "file_category": document.file_category,
            "chunk_count": document.chunk_count,
            "encryption_algorithm": document.encryption_algorithm,
            "encryption_version": document.encryption_version,
        }
    except UploadValidationError:
        db.session.rollback()
        raise
    except Exception:
        db.session.rollback()
        raise UploadStorageError("Encrypted upload failed and no file was stored.") from None
