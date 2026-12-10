"""Authenticated encrypted file upload API."""

from flask import Blueprint, g, jsonify, request

from auth import login_required
from services.file_upload_service import UploadStorageError, store_encrypted_upload
from services.upload_validation import UploadValidationError

upload_bp = Blueprint("upload", __name__)


@upload_bp.post("/api/documents")
@upload_bp.post("/upload")
@login_required
def upload_document():
    uploaded = request.files.get("file")
    if uploaded is None:
        return jsonify(error="A file field is required."), 400
    try:
        result = store_encrypted_upload(g.current_user, uploaded)
    except UploadValidationError as exc:
        return jsonify(error=str(exc)), exc.status_code
    except UploadStorageError:
        return jsonify(error="Encrypted upload failed. No file was stored."), 500
    return jsonify(message="File encrypted and stored.", document=result), 201
