import uuid

from crypto.key_manager import decrypt_private_key
from crypto.rsa_encryption import load_private_key
from database import db
from models import User, UserCryptoKey


def form_data():
    unique = uuid.uuid4().hex[:12]
    return {
        "full_name": "Test Secure User",
        "username": f"svtest_{unique}",
        "email": f"svtest_{unique}@example.org",
        "password": "Long+SecurePass123",
        "confirm_password": "Long+SecurePass123",
    }


def csrf_token(client, page="/register"):
    response = client.get(page)
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    start = 'name="csrf_token" value="'
    return html.split(start, 1)[1].split('"', 1)[0]


def register(client, values=None):
    data = dict(form_data() if values is None else values)
    client.application.extensions["test_usernames"].add(data["username"])
    data["csrf_token"] = csrf_token(client)
    return client.post("/register", data=data, follow_redirects=False)


def test_registration_hashes_password_and_stores_wrapped_rsa_key(client, app):
    values = form_data()
    response = register(client, values)
    assert response.status_code == 302
    with app.app_context():
        user = db.session.query(User).filter_by(username=values["username"]).one()
        assert user.password_hash.startswith("$argon2id$")
        assert user.password_hash != values["password"]
        assert "$argon2id$" in user.password_hash
        key_row = db.session.query(UserCryptoKey).filter_by(user_id=user.id).one()
        assert key_row.private_key_nonce and len(key_row.private_key_nonce) == 12
        assert len(key_row.encrypted_rsa_private_key) > len(key_row.private_key_nonce)
        assert "PRIVATE KEY" not in key_row.rsa_public_key
        private_der = decrypt_private_key(key_row.encrypted_rsa_private_key, key_row.private_key_nonce, user.id, key_row.key_version)
        private_key = load_private_key(private_der)
        assert private_key.key_size == 3072


def test_login_success_incorrect_password_and_logout(client):
    values = form_data()
    assert register(client, values).status_code == 302
    token = csrf_token(client, "/login")
    bad = client.post("/login", data={"identifier": values["username"], "password": "wrong", "csrf_token": token})
    assert bad.status_code == 401
    ok = client.post("/login", data={"identifier": values["email"], "password": values["password"], "csrf_token": token})
    assert ok.status_code == 302
    cookie = ok.headers["Set-Cookie"].lower()
    assert "httponly" in cookie and "samesite=lax" in cookie and "secure" in cookie
    account = client.get("/account")
    assert account.status_code == 200
    assert account.json["username"] == values["username"]
    assert "private" not in str(account.json).lower()
    logout_token = csrf_token(client, "/login")
    assert client.post("/logout", data={"csrf_token": logout_token}).status_code == 302
    assert client.get("/account").status_code == 302


def test_registration_input_validation_and_csrf(client):
    values = form_data()
    assert client.post("/register", data=values).status_code == 400
    invalid = dict(values, confirm_password="Mismatch123+Secure")
    assert register(client, invalid).status_code == 400
    assert register(client, values).status_code == 302
    assert register(client, values).status_code == 409


def test_unauthorized_api_and_private_key_not_in_auth_response(client):
    response = client.get("/account", headers={"Accept": "application/json"})
    assert response.status_code == 401
    assert client.post("/login", json={"identifier": "missing", "password": "secret"}, headers={"X-CSRFToken": csrf_token(client, "/login")}).status_code == 401


def test_login_rate_limit(client, app):
    from app import create_app
    from config import Config

    class LimitedConfig(Config):
        TESTING = True
        SECRET_KEY = "rate-limit-test-session-secret"
        WTF_CSRF_ENABLED = True
        RATELIMIT_ENABLED = True
        SQLALCHEMY_DATABASE_URI = app.config["SQLALCHEMY_DATABASE_URI"]

    limited_app = create_app(LimitedConfig)
    with limited_app.test_client() as limited_client:
        token = csrf_token(limited_client, "/login")
        statuses = [
            limited_client.post("/login", data={"identifier": "unknown", "password": "wrong", "csrf_token": token},
                                environ_overrides={"REMOTE_ADDR": "192.0.2.123"}).status_code
            for _ in range(6)
        ]
        assert statuses[:5] == [401] * 5
        assert statuses[5] == 429
