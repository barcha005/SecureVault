"""Owner-scoped document listing and integrity-checked retrieval."""

from typing import Iterator

from flask import current_app
from sqlalchemy import func, select

from services.chunk_encryption_service import (
    ChunkIntegrityError,
    EncryptedChunk,
    EncryptedFileHeader,
    decrypt_stream,
)
from database import db
from models import Document, EncryptedFileChunk, User


class DocumentNotFoundError(LookupError):
    """Raised for missing documents and documents owned by another account."""


def list_user_documents(user_id: int, limit: int = 50, offset: int = 0):
    base = select(Document).where(Document.user_id == user_id)
    total = db.session.scalar(select(func.count()).select_from(Document).where(Document.user_id == user_id)) or 0
    documents = db.session.execute(
        base.order_by(Document.created_at.desc(), Document.id.desc()).limit(limit).offset(offset)
    ).scalars().all()
    return total, documents


def get_owned_document(user_id: int, document_id: int) -> Document:
    document = db.session.execute(
        select(Document).where(Document.id == document_id, Document.user_id == user_id)
    ).scalar_one_or_none()
    if document is None:
        # Same result for absent and other users' records prevents ID enumeration.
        raise DocumentNotFoundError("Document not found.")
    return document


def _header_from_document(document: Document) -> EncryptedFileHeader:
    return EncryptedFileHeader(
        encrypted_aes_key=document.encrypted_aes_key,
        key_version=document.key_version,
        chunk_count=document.chunk_count,
        chunk_size=document.chunk_size,
        manifest_nonce=document.manifest_nonce,
        encrypted_manifest=document.encrypted_manifest,
        manifest_authentication_tag=document.manifest_authentication_tag,
        encryption_version=document.encryption_version,
    )


def _encrypted_chunks(document_id: int) -> Iterator[EncryptedChunk]:
    result = db.session.execute(
        select(
            EncryptedFileChunk.chunk_index,
            EncryptedFileChunk.encrypted_chunk,
            EncryptedFileChunk.nonce,
            EncryptedFileChunk.authentication_tag,
        )
        .where(EncryptedFileChunk.document_id == document_id)
        .order_by(EncryptedFileChunk.chunk_index.asc())
        .execution_options(stream_results=True, yield_per=1)
    )
    try:
        for row in result:
            yield EncryptedChunk(row.chunk_index, row.encrypted_chunk, row.nonce, row.authentication_tag)
    finally:
        result.close()


def decrypt_owned_document(user: User, document_id: int):
    """Return the owned document metadata and verified temporary plaintext stream."""
    if not isinstance(user, User) or user.id is None or not user.is_active:
        raise DocumentNotFoundError("Document not found.")
    document = get_owned_document(user.id, document_id)
    chunks = _encrypted_chunks(document.id)
    try:
        plaintext = decrypt_stream(
            user,
            document.id,
            _header_from_document(document),
            chunks,
            memory_threshold=int(current_app.config.get("DOWNLOAD_MEMORY_THRESHOLD", 1024 * 1024)),
        )
        try:
            plaintext.seek(0, 2)
            recovered_size = plaintext.tell()
            plaintext.seek(0)
            if recovered_size != document.file_size:
                raise ChunkIntegrityError("Encrypted file failed integrity verification.")
        except BaseException:
            plaintext.close()
            raise
    except ChunkIntegrityError:
        raise
    finally:
        chunks.close()
    return document, plaintext
