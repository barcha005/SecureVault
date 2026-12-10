"""SecureVault Flask application entry point (Phase 1 scaffold)."""

import click
import os
from flask import Flask, jsonify
from sqlalchemy import text

from config import Config
from crypto.key_manager import validate_master_key_configuration
from database import db, migrate
from extensions import csrf, limiter
import models  # noqa: F401 - registers model metadata for Flask-Migrate autogeneration


def create_app(config_class=Config):
    app = Flask(__name__)
    app.config.from_object(config_class)
    configured_secret = app.config.get("SECRET_KEY")
    if (not isinstance(configured_secret, str) or not configured_secret
            or configured_secret == "development-only-change-me"
            or (not app.config.get("TESTING") and len(configured_secret) < 32)):
        raise RuntimeError("SECRET_KEY must be configured with a unique secret before starting SecureVault.")
    if (not app.config.get("TESTING") and not app.config.get("SESSION_COOKIE_SECURE")
            and os.environ.get("FLASK_DEBUG", "0") != "1"):
        raise RuntimeError("SESSION_COOKIE_SECURE must be enabled outside local debug mode.")
    validate_master_key_configuration()
    db.init_app(app)
    migrate.init_app(app, db)
    csrf.init_app(app)
    limiter.init_app(app)

    @app.after_request
    def add_security_headers(response):
        response.headers.setdefault("Content-Security-Policy", "; ".join((
            "default-src 'self'", "base-uri 'self'", "object-src 'none'",
            "frame-ancestors 'none'", "form-action 'self'",
            "img-src 'self' data:", "style-src 'self' 'unsafe-inline'",
            "script-src 'self'", "connect-src 'self'",
        )))
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault("Cross-Origin-Opener-Policy", "same-origin")
        response.headers.setdefault("X-Permitted-Cross-Domain-Policies", "none")
        # Browsers ignore HSTS over HTTP; this works behind TLS termination too.
        response.headers.setdefault("Strict-Transport-Security", "max-age=31536000")
        return response

    @app.get("/health")
    def health():
        return jsonify(status="ok", service="SecureVault")

    from routes.auth_routes import auth_bp
    app.register_blueprint(auth_bp)
    from routes.protected_routes import protected_bp
    app.register_blueprint(protected_bp)
    from routes.upload_routes import upload_bp
    app.register_blueprint(upload_bp)
    from routes.document_routes import document_bp
    app.register_blueprint(document_bp)
    from routes.page_routes import pages_bp
    app.register_blueprint(pages_bp)

    @app.cli.command("db-check")
    def db_check():
        """Verify that DATABASE_URL reaches the configured PostgreSQL server."""
        if not __import__("os").environ.get("DATABASE_URL", "").strip():
            raise click.ClickException("DATABASE_URL is not set. Configure it in .env before checking Neon connectivity.")
        try:
            with db.engine.connect() as connection:
                connection.execute(text("SELECT 1"))
        except Exception as exc:
            # Avoid echoing the driver exception, which may contain connection details.
            raise click.ClickException(f"PostgreSQL connection failed ({type(exc).__name__}). Check DATABASE_URL and Neon availability.") from None
        click.echo("PostgreSQL connection successful.")

    return app


app = create_app()
