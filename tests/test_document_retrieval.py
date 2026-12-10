import io
import uuid

import pytest
from sqlalchemy import select

import services.chunk_encryption_service as chunk_service
from database import db
from models import Document, EncryptedFileChunk, User
from services.auth_service import register_user


def create_user(app, client, label="Retrieval User"):
    unique = uuid.uuid4().hex[:12]
    username = f"svtest_r_{unique}"
    app.extensions["test_usernames"].add(username)
    with app.app_context():
        user = register_user(label, username, f"{unique}@example.org",
                             "Long+SecurePass123", "Long+SecurePass123")
        user_id = user.id
    with client.session_transaction() as sess:
        sess.clear()
        sess["user_id"] = user_id
        sess.permanent = True
    return user_id


def csrf(client):
    page = client.get("/register").get_data(as_text=True)
    marker = 'name="csrf_token" value="'
    return page.split(marker, 1)[1].split('"', 1)[0]


def upload(client, filename, payload, mime="text/plain"):
    return client.post(
        "/api/documents",
        data={"file": (io.BytesIO(payload), filename, mime)},
        headers={"X-CSRFToken": csrf(client)},
        content_type="multipart/form-data",
    )


def consume_and_close(response):
    try:
        return b"".join(response.response)
    finally:
        response.close()


def test_list_and_metadata_are_owner_scoped_and_do_not_expose_keys(app, client):
    first_user = create_user(app, client)
    created = upload(client, "owner.txt", b"first user's encrypted file")
    assert created.status_code == 201
    document_id = created.json["document"]["id"]
    listing = client.get("/api/documents")
    assert listing.status_code == 200
    assert listing.json["total"] == 1
    assert [item["id"] for item in listing.json["documents"]] == [document_id]
    assert "encrypted_aes_key" not in str(listing.json)
    metadata = client.get(f"/api/documents/{document_id}")
    assert metadata.status_code == 200
    assert metadata.json["document"]["original_filename"] == "owner.txt"
    assert "encrypted_manifest" not in metadata.json["document"]

    second_user = create_user(app, client, "Other Account")
    assert second_user != first_user
    assert client.get("/api/documents").json["total"] == 0
    assert client.get(f"/api/documents/{document_id}").status_code == 404
    assert client.get(f"/api/documents/{document_id}/download").status_code == 404


def test_download_returns_original_bytes_and_safe_original_filename(app, client):
    create_user(app, client)
    filename = "résumé; report.png"
    original = bytes.fromhex("89504E470D0A1A0A") + bytes(range(256)) * 1400
    old_chunk_size = app.config["CHUNK_SIZE"]
    app.config["CHUNK_SIZE"] = 64 * 1024
    try:
        created = upload(client, filename, original, "image/png")
    finally:
        app.config["CHUNK_SIZE"] = old_chunk_size
    assert created.status_code == 201
    document_id = created.json["document"]["id"]
    response = client.get(f"/api/documents/{document_id}/download", buffered=False)
    assert response.status_code == 200
    assert response.is_streamed
    assert response.headers["Content-Type"].startswith("image/png")
    assert response.headers["Cache-Control"] == "private, no-store"
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    disposition = response.headers["Content-Disposition"]
    assert disposition.startswith("attachment;")
    assert "filename*=UTF-8''" in disposition
    assert "%C3%A9" in disposition and "%3B" in disposition
    recovered = consume_and_close(response)
    assert recovered == original


def test_empty_file_download_is_zero_bytes(app, client):
    create_user(app, client)
    created = upload(client, "empty.txt", b"")
    assert created.status_code == 201
    response = client.get(f"/api/documents/{created.json['document']['id']}/download", buffered=False)
    assert response.status_code == 200
    assert consume_and_close(response) == b""


def test_corrupt_chunk_returns_safe_error_and_discards_staged_plaintext(app, client, monkeypatch):
    create_user(app, client)
    original = b"private content must never be partially returned" * 100
    old_chunk_size = app.config["CHUNK_SIZE"]
    app.config["CHUNK_SIZE"] = 64
    try:
        created = upload(client, "private.txt", original)
    finally:
        app.config["CHUNK_SIZE"] = old_chunk_size
    assert created.status_code == 201
    document_id = created.json["document"]["id"]
    with app.app_context():
        chunk = db.session.execute(select(EncryptedFileChunk).where(
            EncryptedFileChunk.document_id == document_id,
            EncryptedFileChunk.chunk_index == 1,
        )).scalar_one()
        chunk.authentication_tag = bytes([chunk.authentication_tag[0] ^ 1]) + chunk.authentication_tag[1:]
        db.session.commit()

    created_tempfiles = []
    factory = chunk_service.tempfile.SpooledTemporaryFile

    def record_tempfile(*args, **kwargs):
        handle = factory(*args, **kwargs)
        created_tempfiles.append(handle)
        return handle

    monkeypatch.setattr(chunk_service.tempfile, "SpooledTemporaryFile", record_tempfile)
    response = client.get(f"/api/documents/{document_id}/download", buffered=False)
    assert response.status_code == 422
    assert response.get_json() == {"error": "Stored file failed integrity verification."}
    assert original not in response.get_data()
    assert created_tempfiles and created_tempfiles[0].closed


def test_unauthorized_list_metadata_and_download_return_401(client):
    assert client.get("/api/documents").status_code == 401
    assert client.get("/api/documents/1").status_code == 401
    assert client.get("/api/documents/1/download").status_code == 401


def test_unsafe_stored_filename_is_not_returned_as_download(app, client):
    create_user(app, client)
    created = upload(client, "safe.txt", b"protected content")
    assert created.status_code == 201
    document_id = created.json["document"]["id"]
    with app.app_context():
        document = db.session.get(Document, document_id)
        document.original_filename = "../unsafe.txt"
        db.session.commit()
    response = client.get(f"/api/documents/{document_id}/download", buffered=False)
    assert response.status_code == 422
    assert response.get_json() == {"error": "Stored file failed integrity verification."}


def test_manifest_size_must_match_document_metadata(app, client):
    create_user(app, client)
    created = upload(client, "size.txt", b"authenticated size")
    assert created.status_code == 201
    document_id = created.json["document"]["id"]
    with app.app_context():
        document = db.session.get(Document, document_id)
        document.file_size += 1
        db.session.commit()
    response = client.get(f"/api/documents/{document_id}/download", buffered=False)
    assert response.status_code == 422
    assert response.get_json() == {"error": "Stored file failed integrity verification."}
