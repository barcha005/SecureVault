"""Relational schema for SecureVault's accounts and encrypted file records."""

from datetime import datetime, timezone

from sqlalchemy import CheckConstraint, ForeignKey, ForeignKeyConstraint, Index, UniqueConstraint, text
from sqlalchemy.dialects.postgresql import BYTEA

from database import db


def utcnow():
    return datetime.now(timezone.utc)


class User(db.Model):
    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint("length(trim(full_name)) > 0", name="ck_users_full_name_nonempty"),
        CheckConstraint("length(username) BETWEEN 3 AND 64", name="ck_users_username_length"),
        CheckConstraint("length(email) BETWEEN 3 AND 254", name="ck_users_email_length"),
        Index("ix_users_is_active", "is_active"),
    )

    id = db.Column(db.BigInteger, primary_key=True)
    full_name = db.Column(db.String(160), nullable=False)
    username = db.Column(db.String(64), nullable=False, unique=True)
    email = db.Column(db.String(254), nullable=False, unique=True)
    password_hash = db.Column(db.String(512), nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, server_default=text("now()"))
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow, server_default=text("now()"))
    is_active = db.Column(db.Boolean, nullable=False, default=True, server_default=text("true"))

    crypto_keys = db.relationship("UserCryptoKey", back_populates="user", cascade="all, delete-orphan", passive_deletes=True)
    documents = db.relationship("Document", back_populates="user", cascade="all, delete-orphan", passive_deletes=True)
    encryption_logs = db.relationship("EncryptionLog", back_populates="user", cascade="all, delete-orphan", passive_deletes=True, overlaps="document,encryption_logs")


class UserCryptoKey(db.Model):
    __tablename__ = "user_crypto_keys"
    __table_args__ = (
        UniqueConstraint("user_id", "key_version", name="uq_user_crypto_keys_user_version"),
        CheckConstraint("key_version > 0", name="ck_user_crypto_keys_version_positive"),
        CheckConstraint("octet_length(private_key_nonce) = 12", name="ck_user_crypto_keys_nonce_length"),
        Index("ix_user_crypto_keys_user_id", "user_id"),
    )

    id = db.Column(db.BigInteger, primary_key=True)
    user_id = db.Column(db.BigInteger, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    rsa_public_key = db.Column(db.Text, nullable=False)
    encrypted_rsa_private_key = db.Column(BYTEA, nullable=False)
    private_key_nonce = db.Column(BYTEA, nullable=False)
    key_version = db.Column(db.Integer, nullable=False, default=1, server_default=text("1"))
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, server_default=text("now()"))

    user = db.relationship("User", back_populates="crypto_keys")


class Document(db.Model):
    __tablename__ = "documents"
    __table_args__ = (
        # Supports a composite FK from logs so a document cannot be attributed to another user.
        UniqueConstraint("id", "user_id", name="uq_documents_id_user_id"),
        CheckConstraint("file_size >= 0", name="ck_documents_file_size_nonnegative"),
        CheckConstraint("chunk_count >= 0", name="ck_documents_chunk_count_nonnegative"),
        CheckConstraint("chunk_size > 0", name="ck_documents_chunk_size_positive"),
        CheckConstraint("key_version > 0", name="ck_documents_key_version_positive"),
        CheckConstraint("octet_length(encrypted_aes_key) = 384", name="ck_documents_wrapped_aes_key_length"),
        CheckConstraint("octet_length(manifest_nonce) = 12", name="ck_documents_manifest_nonce_length"),
        CheckConstraint("octet_length(encrypted_manifest) > 0", name="ck_documents_manifest_nonempty"),
        CheckConstraint("octet_length(manifest_authentication_tag) = 16", name="ck_documents_manifest_tag_length"),
        CheckConstraint("file_category IN ('documents', 'images', 'videos', 'spreadsheets', 'archives')", name="ck_documents_file_category"),
        CheckConstraint("length(trim(original_filename)) > 0", name="ck_documents_filename_nonempty"),
        CheckConstraint("encryption_algorithm = 'AES-256-GCM'", name="ck_documents_encryption_algorithm"),
        CheckConstraint("encryption_version > 0", name="ck_documents_encryption_version_positive"),
        Index("ix_documents_user_created_at", "user_id", "created_at"),
        Index("ix_documents_user_category", "user_id", "file_category"),
    )

    id = db.Column(db.BigInteger, primary_key=True)
    user_id = db.Column(db.BigInteger, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    original_filename = db.Column(db.String(255), nullable=False)
    file_extension = db.Column(db.String(16), nullable=False)
    mime_type = db.Column(db.String(127), nullable=False)
    file_size = db.Column(db.BigInteger, nullable=False)
    file_category = db.Column(db.String(32), nullable=False)
    encrypted_aes_key = db.Column(BYTEA, nullable=False)
    encrypted_manifest = db.Column(BYTEA, nullable=False)
    manifest_nonce = db.Column(BYTEA, nullable=False)
    manifest_authentication_tag = db.Column(BYTEA, nullable=False)
    encryption_algorithm = db.Column(db.String(32), nullable=False, default="AES-256-GCM", server_default=text("'AES-256-GCM'"))
    encryption_version = db.Column(db.Integer, nullable=False, default=1, server_default=text("1"))
    key_version = db.Column(db.Integer, nullable=False)
    chunk_size = db.Column(db.Integer, nullable=False)
    chunk_count = db.Column(db.Integer, nullable=False)
    # No plaintext-file digest is stored; it can enable cross-dataset file matching.
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, server_default=text("now()"))
    updated_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, onupdate=utcnow, server_default=text("now()"))

    user = db.relationship("User", back_populates="documents")
    chunks = db.relationship("EncryptedFileChunk", back_populates="document", cascade="all, delete-orphan", passive_deletes=True, order_by="EncryptedFileChunk.chunk_index")
    encryption_logs = db.relationship("EncryptionLog", back_populates="document", passive_deletes=True, overlaps="user,encryption_logs")


class EncryptedFileChunk(db.Model):
    __tablename__ = "encrypted_file_chunks"
    __table_args__ = (
        UniqueConstraint("document_id", "chunk_index", name="uq_encrypted_file_chunks_document_index"),
        UniqueConstraint("document_id", "nonce", name="uq_encrypted_file_chunks_document_nonce"),
        CheckConstraint("chunk_index >= 0", name="ck_encrypted_file_chunks_index_nonnegative"),
        CheckConstraint("octet_length(nonce) = 12", name="ck_encrypted_file_chunks_nonce_length"),
        CheckConstraint("octet_length(authentication_tag) = 16", name="ck_encrypted_file_chunks_tag_length"),
        Index("ix_encrypted_file_chunks_document_id", "document_id"),
    )

    id = db.Column(db.BigInteger, primary_key=True)
    document_id = db.Column(db.BigInteger, ForeignKey("documents.id", ondelete="CASCADE"), nullable=False)
    chunk_index = db.Column(db.Integer, nullable=False)
    encrypted_chunk = db.Column(BYTEA, nullable=False)
    nonce = db.Column(BYTEA, nullable=False)
    authentication_tag = db.Column(BYTEA, nullable=False)
    created_at = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, server_default=text("now()"))

    document = db.relationship("Document", back_populates="chunks")


class EncryptionLog(db.Model):
    __tablename__ = "encryption_logs"
    __table_args__ = (
        ForeignKeyConstraint(
            ["document_id", "user_id"],
            ["documents.id", "documents.user_id"],
            name="fk_encryption_logs_document_owner",
            ondelete="CASCADE",
        ),
        CheckConstraint("operation IN ('upload', 'encryption', 'decryption', 'download', 'delete', 'authentication_failure')", name="ck_encryption_logs_operation"),
        CheckConstraint("status IN ('success', 'failure')", name="ck_encryption_logs_status"),
        Index("ix_encryption_logs_user_timestamp", "user_id", "timestamp"),
        Index("ix_encryption_logs_document_id", "document_id"),
    )

    id = db.Column(db.BigInteger, primary_key=True)
    user_id = db.Column(db.BigInteger, ForeignKey("users.id", ondelete="CASCADE"), nullable=False)
    document_id = db.Column(db.BigInteger, nullable=True)
    operation = db.Column(db.String(32), nullable=False)
    algorithm = db.Column(db.String(64), nullable=False)
    status = db.Column(db.String(16), nullable=False)
    timestamp = db.Column(db.DateTime(timezone=True), nullable=False, default=utcnow, server_default=text("now()"))

    user = db.relationship("User", back_populates="encryption_logs", overlaps="document,encryption_logs")
    document = db.relationship("Document", back_populates="encryption_logs", overlaps="user,encryption_logs")
