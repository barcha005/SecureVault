import io
import uuid
import zipfile

import pytest
from sqlalchemy import func, insert, select
from sqlalchemy.exc import IntegrityError

from database import db
from models import Document, EncryptedFileChunk, User
from services.auth_service import register_user


def _zip_payload(extension):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        if extension == "docx":
            archive.writestr("[Content_Types].xml", b"<Types/>")
            archive.writestr("word/document.xml", b"<document/>")
        elif extension == "xlsx":
            archive.writestr("[Content_Types].xml", b"<Types/>")
            archive.writestr("xl/workbook.xml", b"<workbook/>")
        elif extension == "ods":
            info = zipfile.ZipInfo("mimetype")
            info.compress_type = zipfile.ZIP_STORED
            archive.writestr(info, b"application/vnd.oasis.opendocument.spreadsheet")
            archive.writestr("content.xml", b"<document/>")
    return buffer.getvalue()


SUPPORTED = [
    ("sample.pdf", b"%PDF-1.7\nSecureVault test", "application/pdf", "documents"),
    ("sample.doc", bytes.fromhex("D0CF11E0A1B11AE1") + b"\x00" * 8, "application/msword", "documents"),
    ("sample.docx", _zip_payload("docx"), "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "documents"),
    ("sample.txt", b"Plain text file\n", "text/plain", "documents"),
    ("sample.rtf", b"{\\rtf1 secure text}", "application/rtf", "documents"),
    ("sample.jpg", b"\xff\xd8\xff\xe0" + b"image-data", "image/jpeg", "images"),
    ("sample.jpeg", b"\xff\xd8\xff\xe0" + b"image-data", "image/jpeg", "images"),
    ("sample.png", bytes.fromhex("89504E470D0A1A0A") + b"png-data", "image/png", "images"),
    ("sample.webp", b"RIFF\x00\x00\x00\x00WEBP" + b"data", "image/webp", "images"),
    ("sample.gif", b"GIF89a" + b"gif-data", "image/gif", "images"),
    ("sample.bmp", b"BM" + b"bitmap-data", "image/bmp", "images"),
    ("sample.tiff", b"II*\x00" + b"tiff-data", "image/tiff", "images"),
    ("sample.mp4", b"\x00\x00\x00\x18ftypisom" + b"mp4-data", "video/mp4", "videos"),
    ("sample.mov", b"\x00\x00\x00\x18ftypqt  " + b"mov-data", "video/quicktime", "videos"),
    ("sample.avi", b"RIFF\x00\x00\x00\x00AVI " + b"avi-data", "video/x-msvideo", "videos"),
    ("sample.mkv", bytes.fromhex("1A45DFA3") + b"matroska-data", "video/x-matroska", "videos"),
    ("sample.webm", bytes.fromhex("1A45DFA3") + b"webm-data", "video/webm", "videos"),
    ("sample.xls", bytes.fromhex("D0CF11E0A1B11AE1") + b"\x00" * 8, "application/vnd.ms-excel", "spreadsheets"),
    ("sample.xlsx", _zip_payload("xlsx"), "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "spreadsheets"),
    ("sample.csv", b"name,value\nalpha,1\n", "text/csv", "spreadsheets"),
    ("sample.ods", _zip_payload("ods"), "application/vnd.oasis.opendocument.spreadsheet", "spreadsheets"),
    ("sample.zip", _zip_payload("zip"), "application/zip", "archives"),
    ("sample.7z", bytes.fromhex("377ABCAF271C") + b"7z-data", "application/x-7z-compressed", "archives"),
]


@pytest.fixture()
def authenticated_user(app, client):
    unique = uuid.uuid4().hex[:12]
    username = f"svtest_u_{unique}"
    app.extensions["test_usernames"].add(username)
    with app.app_context():
        user = register_user("Upload Test User", username, f"{unique}@example.org",
                             "Long+SecurePass123", "Long+SecurePass123")
        user_id = user.id
    with client.session_transaction() as sess:
        sess["user_id"] = user_id
        sess.permanent = True
    return user_id


def csrf(client):
    html = client.get("/register").get_data(as_text=True)
    marker = 'name="csrf_token" value="'
    return html.split(marker, 1)[1].split('"', 1)[0]


def post_file(client, filename, content, mime, **fields):
    data = dict(fields)
    data["file"] = (io.BytesIO(content), filename, mime)
    return client.post("/api/documents", data=data, headers={"X-CSRFToken": csrf(client)},
                       content_type="multipart/form-data")


def test_upload_all_supported_file_formats_and_verify_encrypted_neon_records(app, client, authenticated_user):
    user_id = authenticated_user
    for filename, content, mime, category in SUPPORTED:
        response = post_file(client, filename, content, mime)
        assert response.status_code == 201, (filename, response.get_json())
        result = response.json["document"]
        assert result["file_category"] == category
        assert result["file_extension"] == filename.rsplit(".", 1)[1]
        assert result["chunk_count"] == 1
        assert "encrypted_aes_key" not in result
        assert "manifest" not in result
        with app.app_context():
            document = db.session.get(Document, result["id"])
            assert document.user_id == user_id
            assert document.original_filename == filename
            assert document.file_size == len(content)
            assert document.chunk_size == app.config["CHUNK_SIZE"]
            assert len(document.encrypted_aes_key) == 384
            assert document.encrypted_manifest and document.manifest_nonce and document.manifest_authentication_tag
            if content:
                assert content not in document.encrypted_manifest
                assert content not in document.encrypted_aes_key
            assert not hasattr(document, "original_file_sha256")
            saved_chunks = db.session.execute(select(EncryptedFileChunk).where(
                EncryptedFileChunk.document_id == document.id
            )).scalars().all()
            assert [chunk.chunk_index for chunk in saved_chunks] == [0]
            assert all(content not in chunk.encrypted_chunk for chunk in saved_chunks if content)


def test_empty_binary_and_large_uploads_are_chunked(app, client, authenticated_user):
    empty = post_file(client, "empty.txt", b"", "text/plain")
    assert empty.status_code == 201
    assert empty.json["document"]["chunk_count"] == 0

    binary = bytes(range(256)) * 50
    image = post_file(client, "binary.png", bytes.fromhex("89504E470D0A1A0A") + binary, "image/png")
    assert image.status_code == 201

    original_chunk_size = app.config["CHUNK_SIZE"]
    app.config["CHUNK_SIZE"] = 64 * 1024
    try:
        large = b"large utf8 text\n" * 90000
        response = post_file(client, "large.txt", large, "text/plain")
    finally:
        app.config["CHUNK_SIZE"] = original_chunk_size
    assert response.status_code == 201
    assert response.json["document"]["chunk_count"] > 1
    with app.app_context():
        doc = db.session.get(Document, response.json["document"]["id"])
        assert doc.file_size == len(large)
        assert db.session.scalar(select(func.count()).select_from(EncryptedFileChunk).where(
            EncryptedFileChunk.document_id == doc.id
        )) == doc.chunk_count


@pytest.mark.parametrize("filename,content,mime", [
    ("unsupported.exe", b"MZ-data", "application/octet-stream"),
    ("looks.pdf", b"not a pdf", "application/pdf"),
    ("looks.pdf", b"%PDF-1.7\ndata", "image/png"),
    ("../unsafe.txt", b"text", "text/plain"),
    ("safe.txt", b"\xff\x00binary", "text/plain"),
])
def test_invalid_extension_mime_signature_filename_are_rejected(client, authenticated_user, filename, content, mime):
    response = post_file(client, filename, content, mime)
    assert response.status_code == 400


def test_file_size_limit_is_enforced(app, client, authenticated_user):
    old_limit = app.config["MAX_FILE_SIZE"]
    app.config["MAX_FILE_SIZE"] = 8
    try:
        response = post_file(client, "too-large.txt", b"123456789", "text/plain")
    finally:
        app.config["MAX_FILE_SIZE"] = old_limit
    assert response.status_code == 413


def test_unauthorized_upload_is_rejected(client):
    response = client.post("/api/documents", data={"file": (io.BytesIO(b"hi"), "a.txt", "text/plain")},
                           headers={"X-CSRFToken": csrf(client), "Accept": "application/json"},
                           content_type="multipart/form-data")
    assert response.status_code == 401


def test_upload_owner_comes_from_session_and_cross_user_assignment_is_ignored(app, client, authenticated_user):
    victim_id = authenticated_user
    unique = uuid.uuid4().hex[:12]
    username = f"svtest_u_{unique}"
    app.extensions["test_usernames"].add(username)
    with app.app_context():
        attacker = register_user("Second User", username, f"{unique}@example.org",
                                 "Long+SecurePass123", "Long+SecurePass123")
        attacker_id = attacker.id
    with client.session_transaction() as sess:
        sess["user_id"] = attacker_id
    response = post_file(client, "owned.txt", b"my bytes", "text/plain", user_id=str(victim_id))
    assert response.status_code == 201
    with app.app_context():
        document = db.session.get(Document, response.json["document"]["id"])
        assert document.user_id == attacker_id
        assert document.user_id != victim_id


def test_failed_chunk_write_rolls_back_document_and_all_chunks(app, client, authenticated_user, monkeypatch):
    user_id = authenticated_user
    with app.app_context():
        before_docs = db.session.scalar(select(func.count()).select_from(Document).where(Document.user_id == user_id))
        before_chunks = db.session.scalar(select(func.count()).select_from(EncryptedFileChunk))

    import services.file_upload_service as upload_service
    original_encrypt = upload_service.encrypt_stream

    def fail_after_first_chunk(user, document_id, source, write_chunk, chunk_size):
        def write_then_fail(chunk):
            write_chunk(chunk)
            raise RuntimeError("simulated write interruption")
        return original_encrypt(user, document_id, source, write_then_fail, chunk_size)

    monkeypatch.setattr(upload_service, "encrypt_stream", fail_after_first_chunk)
    response = post_file(client, "rollback.txt", b"rollback payload" * 50, "text/plain")
    assert response.status_code == 500
    assert "rollback payload" not in response.get_data(as_text=True)
    with app.app_context():
        after_docs = db.session.scalar(select(func.count()).select_from(Document).where(Document.user_id == user_id))
        after_chunks = db.session.scalar(select(func.count()).select_from(EncryptedFileChunk))
        assert after_docs == before_docs
        assert after_chunks == before_chunks


def test_duplicate_chunk_index_is_rejected_by_database(app, client, authenticated_user):
    response = post_file(client, "duplicate.txt", b"one chunk", "text/plain")
    assert response.status_code == 201
    document_id = response.json["document"]["id"]
    with app.app_context():
        chunk = db.session.execute(select(EncryptedFileChunk).where(
            EncryptedFileChunk.document_id == document_id
        )).scalar_one()
        with pytest.raises(IntegrityError):
            db.session.execute(insert(EncryptedFileChunk.__table__).values(
                document_id=document_id,
                chunk_index=chunk.chunk_index,
                encrypted_chunk=chunk.encrypted_chunk,
                nonce=chunk.nonce,
                authentication_tag=chunk.authentication_tag,
            ))
        db.session.rollback()
