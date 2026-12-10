"""Application configuration loaded from environment variables."""

import os
from datetime import timedelta
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import certifi
from dotenv import load_dotenv

load_dotenv()


def _database_url() -> str:
    """Normalize a Neon URL for psycopg with certificate and hostname validation."""
    value = os.environ.get("DATABASE_URL", "").strip()
    if not value:
        return ""

    # SQLAlchemy 2 uses explicit driver names; Neon commonly supplies postgres://.
    if value.startswith("postgres://"):
        value = "postgresql+psycopg://" + value[len("postgres://") :]
    elif value.startswith("postgresql://"):
        value = "postgresql+psycopg://" + value[len("postgresql://") :]

    parts = urlsplit(value)
    query = dict(parse_qsl(parts.query, keep_blank_values=True))
    # Verify the certificate chain and host identity, not only TLS encryption.
    query["sslmode"] = "verify-full"
    query["sslrootcert"] = certifi.where()
    return urlunsplit((parts.scheme, parts.netloc, parts.path, urlencode(query), parts.fragment))


class Config:
    # Fail closed: a predictable built-in key lets anyone forge Flask sessions.
    SECRET_KEY = os.environ.get("SECRET_KEY")
    SQLALCHEMY_DATABASE_URI = _database_url() or "postgresql+psycopg://invalid:invalid@localhost/securevault"
    SQLALCHEMY_TRACK_MODIFICATIONS = False
    MAX_CONTENT_LENGTH = int(os.environ.get("MAX_CONTENT_LENGTH", "52428800"))
    MAX_FILE_SIZE = int(os.environ.get("MAX_FILE_SIZE", str(MAX_CONTENT_LENGTH)))
    CHUNK_SIZE = int(os.environ.get("CHUNK_SIZE", str(1024 * 1024)))
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    _cookie_secure_default = "0" if os.environ.get("FLASK_DEBUG", "0") == "1" else "1"
    SESSION_COOKIE_SECURE = os.environ.get("SESSION_COOKIE_SECURE", _cookie_secure_default) == "1"
    SESSION_COOKIE_NAME = "securevault_session"
    PERMANENT_SESSION_LIFETIME = timedelta(hours=8)
    SESSION_REFRESH_EACH_REQUEST = True
    WTF_CSRF_TIME_LIMIT = 3600
    RATELIMIT_STORAGE_URI = os.environ.get("RATELIMIT_STORAGE_URI", "memory://")
