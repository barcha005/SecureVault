"""PostgreSQL-backed tests track and clean up only their own generated accounts."""

import os
import pytest

from app import create_app
from config import Config
from database import db
import models  # noqa: F401
from models import User


@pytest.fixture(scope="session")
def app():
    if not os.environ.get("DATABASE_URL"):
        pytest.skip("DATABASE_URL is required for PostgreSQL-backed authentication tests.")
    class TestConfig(Config):
        TESTING = True
        SECRET_KEY = "test-only-session-secret"
        WTF_CSRF_ENABLED = True
        RATELIMIT_ENABLED = False
        SQLALCHEMY_DATABASE_URI = Config.SQLALCHEMY_DATABASE_URI

    application = create_app(TestConfig)
    application.extensions["test_usernames"] = set()
    yield application
    with application.app_context():
        usernames = application.extensions["test_usernames"]
        if usernames:
            db.session.execute(db.delete(User).where(User.username.in_(usernames)))
        db.session.commit()
        db.session.remove()
        db.engine.dispose()


@pytest.fixture()
def client(app):
    with app.test_client() as test_client:
        yield test_client
    with app.app_context():
        db.session.remove()
        usernames = app.extensions["test_usernames"]
        if usernames:
            db.session.execute(db.delete(User).where(User.username.in_(usernames)))
            db.session.commit()
            usernames.clear()
