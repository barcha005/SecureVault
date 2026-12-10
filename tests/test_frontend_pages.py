import uuid

from database import db
from models import User
from services.auth_service import register_user


def create_frontend_user(app, client):
    unique = uuid.uuid4().hex[:12]
    username = f"svtest_ui_{unique}"
    app.extensions["test_usernames"].add(username)
    with app.app_context():
        user = register_user("Frontend Test", username, f"{unique}@example.org",
                             "Long+SecurePass123", "Long+SecurePass123")
        user_id = user.id
    with client.session_transaction() as session:
        session["user_id"] = user_id
        session.permanent = True
    return user_id


def test_landing_and_auth_pages_render_csrf_forms(client):
    landing = client.get("/")
    login = client.get("/login")
    register = client.get("/register")
    assert landing.status_code == login.status_code == register.status_code == 200
    assert b"AES-256-GCM" in landing.data and b"RSA-OAEP" in landing.data
    assert b'name="csrf_token"' in login.data
    assert b'name="csrf_token"' in register.data
    assert b'data-auth-form="login"' in login.data
    assert b'data-auth-form="register"' in register.data


def test_application_pages_require_a_valid_session(app, client):
    paths = ["/dashboard", "/upload", "/documents", "/documents/1", "/security", "/profile"]
    for path in paths:
        response = client.get(path)
        assert response.status_code == 302
        assert "/login" in response.headers["Location"]

    create_frontend_user(app, client)
    for path in paths:
        response = client.get(path)
        assert response.status_code == 200, path
        assert b"csrf-token" in response.data


def test_dashboard_uses_existing_live_apis_and_static_assets(app, client):
    create_frontend_user(app, client)
    page = client.get("/dashboard")
    assert page.status_code == 200
    assert b'id="stat-documents">' in page.data
    assert b"/api/documents" in client.get("/static/js/app.js").data
    script = client.get("/static/js/app.js")
    stylesheet = client.get("/static/css/app.css")
    assert script.status_code == stylesheet.status_code == 200
    assert b"X-CSRFToken" in script.data
    assert b"MAX_FILE_SIZE" not in script.data
    assert b"APP_MASTER_KEY" not in script.data
    assert b"@media (max-width: 700px)" in stylesheet.data
    assert b"@media (max-width: 900px)" in stylesheet.data


def test_expired_session_api_returns_401_and_protected_page_redirects(app, client):
    create_frontend_user(app, client)
    with client.session_transaction() as session:
        session["user_id"] = 9223372036854770000
    api = client.get("/api/documents", headers={"Accept": "application/json"})
    assert api.status_code == 401
    assert api.json == {"error": "authentication_required"}
    page = client.get("/dashboard")
    assert page.status_code == 302
    assert "/login" in page.headers["Location"]


def test_profile_uses_safe_account_fields_and_logout_has_csrf(app, client):
    create_frontend_user(app, client)
    profile = client.get("/profile")
    assert profile.status_code == 200
    assert b"data-logout-form" in profile.data
    assert b'name="csrf_token"' in profile.data
    account = client.get("/account")
    assert account.status_code == 200
    assert "created_at" in account.json
    assert "private_key" not in account.json
    assert "rsa_public_key" not in account.json
