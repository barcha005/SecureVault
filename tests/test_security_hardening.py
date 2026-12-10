import io
import zipfile

import pytest

from app import create_app
from config import Config
from services.auth_service import authenticate_user, validate_registration, ValidationError
from services.upload_validation import _zip_has_format


def test_app_fails_closed_without_session_secret():
    class MissingSecretConfig(Config):
        TESTING = False
        SECRET_KEY = None

    with pytest.raises(RuntimeError, match="SECRET_KEY must be configured"):
        create_app(MissingSecretConfig)


def test_app_rejects_short_secret_and_insecure_production_cookie():
    class ShortSecretConfig(Config):
        TESTING = False
        SECRET_KEY = "too-short"

    with pytest.raises(RuntimeError, match="SECRET_KEY must be configured"):
        create_app(ShortSecretConfig)

    class InsecureCookieConfig(Config):
        TESTING = False
        SECRET_KEY = "s" * 48
        SESSION_COOKIE_SECURE = False

    with pytest.raises(RuntimeError, match="SESSION_COOKIE_SECURE must be enabled"):
        create_app(InsecureCookieConfig)


def test_app_fails_closed_without_valid_private_key_master_key(monkeypatch):
    class TestingConfig(Config):
        TESTING = True
        SECRET_KEY = "test-only-secret"

    monkeypatch.delenv("APP_MASTER_KEY", raising=False)
    with pytest.raises(RuntimeError, match="APP_MASTER_KEY must be configured"):
        create_app(TestingConfig)


def test_database_url_requires_full_tls_peer_verification(monkeypatch):
    from urllib.parse import parse_qs, urlsplit
    import certifi
    from config import _database_url

    monkeypatch.setenv("DATABASE_URL", "postgresql://user:password@example.test/db?sslmode=disable")
    normalized = _database_url()
    assert normalized.startswith("postgresql+psycopg://")
    assert "sslmode=verify-full" in normalized
    query = parse_qs(urlsplit(normalized).query)
    assert query["sslrootcert"] == [certifi.where()]


def test_security_headers_are_present_on_public_and_error_responses(client):
    for response in (client.get("/"), client.get("/api/documents")):
        assert response.headers["Content-Security-Policy"].startswith("default-src 'self'")
        assert response.headers["X-Content-Type-Options"] == "nosniff"
        assert response.headers["X-Frame-Options"] == "DENY"
        assert response.headers["Referrer-Policy"] == "strict-origin-when-cross-origin"
        assert response.headers["Strict-Transport-Security"] == "max-age=31536000"


def test_all_state_changing_routes_reject_missing_csrf(client):
    requests = (
        client.post("/register", data={}),
        client.post("/login", data={}),
        client.post("/logout", data={}),
        client.post("/api/documents", data={"file": (io.BytesIO(b"x"), "x.txt", "text/plain")}),
    )
    assert [response.status_code for response in requests] == [400, 400, 400, 400]


def test_registration_rate_limit_applies_before_expensive_provisioning(client, app):
    from app import create_app

    class LimitedConfig(Config):
        TESTING = True
        SECRET_KEY = "registration-limit-test-secret"
        RATELIMIT_ENABLED = True
        SQLALCHEMY_DATABASE_URI = app.config["SQLALCHEMY_DATABASE_URI"]

    limited_app = create_app(LimitedConfig)
    with limited_app.test_client() as limited_client:
        html = limited_client.get("/register").get_data(as_text=True)
        token = html.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]
        responses = [
            limited_client.post("/register", json={}, headers={"X-CSRFToken": token},
                                environ_overrides={"REMOTE_ADDR": "192.0.2.124"})
            for _ in range(6)
        ]
        assert [response.status_code for response in responses] == [400] * 5 + [429]


def test_auth_rejects_malformed_and_unbounded_fields_without_argon2_work(client, monkeypatch):
    from services import auth_service

    def forbidden_hash(*_args, **_kwargs):
        raise AssertionError("oversized attacker input reached Argon2")

    class ForbiddenHasher:
        def verify(self, *_args, **_kwargs):
            forbidden_hash()

    monkeypatch.setattr(auth_service, "password_hasher", ForbiddenHasher())
    assert authenticate_user(["unexpected"], "password") is None
    assert authenticate_user("user", "x" * 129) is None
    with pytest.raises(ValidationError):
        validate_registration("Name", ["username"], "u@example.org", "Strong+Password123", "Strong+Password123")

    token_response = client.get("/login")
    token = token_response.get_data(as_text=True).split('name="csrf_token" value="', 1)[1].split('"', 1)[0]
    response = client.post("/login", json={"identifier": ["admin"], "password": "x" * 129},
                           headers={"X-CSRFToken": token})
    assert response.status_code == 401


def test_sql_injection_login_input_does_not_authenticate(client):
    html = client.get("/login").get_data(as_text=True)
    token = html.split('name="csrf_token" value="', 1)[1].split('"', 1)[0]
    response = client.post("/login", data={
        "identifier": "' OR 1=1 --", "password": "not-a-password", "csrf_token": token,
    })
    assert response.status_code == 401


def test_frontend_does_not_insert_server_values_as_html(client):
    script = client.get("/static/js/app.js").get_data(as_text=True)
    assert "innerHTML" not in script
    assert "insertAdjacentHTML" not in script
    assert "textContent = doc.original_filename" in script


def test_ods_validation_bounds_member_read_and_zip_entry_count(monkeypatch):
    expected = b"application/vnd.oasis.opendocument.spreadsheet"

    class FakeMember:
        filename = "mimetype"
        file_size = 10_000_000

    class FakeArchive:
        def __enter__(self):
            return self

        def __exit__(self, *_args):
            return False

        def infolist(self):
            return [FakeMember()]

        def getinfo(self, _name):
            return FakeMember()

        def open(self, _info):
            raise AssertionError("large ZIP member must not be decompressed")

    monkeypatch.setattr("services.upload_validation.zipfile.ZipFile", lambda _stream: FakeArchive())
    assert not _zip_has_format(io.BytesIO(b"PK\x03\x04"), "ods")

    class ManyEntryArchive(FakeArchive):
        def infolist(self):
            return [FakeMember()] * 10001

    monkeypatch.setattr("services.upload_validation.zipfile.ZipFile", lambda _stream: ManyEntryArchive())
    assert not _zip_has_format(io.BytesIO(b"PK\x03\x04"), "docx")
