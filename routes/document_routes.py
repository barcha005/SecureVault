"""Authenticated document listing, metadata, and secure download endpoints."""

from flask import Blueprint, g, jsonify, request, send_file
from werkzeug.utils import secure_filename

from auth import login_required
from services.chunk_encryption_service import ChunkIntegrityError
from services.document_retrieval_service import (
    DocumentNotFoundError,
    decrypt_owned_document,
    get_owned_document,
    list_user_documents,
)

document_bp = Blueprint("documents", __name__)


def _metadata(document):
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
        "created_at": document.created_at.isoformat() if document.created_at else None,
        "updated_at": document.updated_at.isoformat() if document.updated_at else None,
        "encryption_status": "encrypted",
    }


def _safe_download_name(filename: str) -> str:
    if (not isinstance(filename, str) or not filename or len(filename) > 255
            or filename in {".", ".."} or "/" in filename or "\\" in filename
            or any(ord(char) < 32 or ord(char) == 127 for char in filename)
            or not secure_filename(filename)):
        raise ChunkIntegrityError("Stored file failed integrity verification.")
    return filename


@document_bp.get("/api/documents")
@login_required
def list_documents():
    try:
        limit = int(request.args.get("limit", "50"))
        offset = int(request.args.get("offset", "0"))
    except ValueError:
        return jsonify(error="Invalid pagination parameters."), 400
    if not 1 <= limit <= 100 or offset < 0:
        return jsonify(error="Invalid pagination parameters."), 400
    total, documents = list_user_documents(g.current_user.id, limit, offset)
    return jsonify(total=total, limit=limit, offset=offset, documents=[_metadata(doc) for doc in documents])


@document_bp.get("/api/documents/<int:document_id>")
@login_required
def document_metadata(document_id):
    try:
        document = get_owned_document(g.current_user.id, document_id)
    except DocumentNotFoundError:
        return jsonify(error="Document not found."), 404
    return jsonify(document=_metadata(document))


@document_bp.get("/api/documents/<int:document_id>/download")
@login_required
def download_document(document_id):
    plaintext = None
    try:
        document, plaintext = decrypt_owned_document(g.current_user, document_id)
        filename = _safe_download_name(document.original_filename)
        response = send_file(
            plaintext,
            mimetype=document.mime_type,
            as_attachment=True,
            download_name=filename,
            conditional=False,
            etag=False,
            max_age=0,
        )
        response.content_length = document.file_size
        response.headers["Cache-Control"] = "private, no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.call_on_close(plaintext.close)
        return response
    except DocumentNotFoundError:
        if plaintext is not None:
            plaintext.close()
        return jsonify(error="Document not found."), 404
    except ChunkIntegrityError:
        if plaintext is not None:
            plaintext.close()
        return jsonify(error="Stored file failed integrity verification."), 422
    except Exception:
        if plaintext is not None:
            plaintext.close()
        return jsonify(error="File download could not be completed."), 500
