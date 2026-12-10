"""Session-based authentication helpers."""

from functools import wraps

from flask import g, jsonify, redirect, request, session, url_for
from sqlalchemy import select

from database import db
from models import User


def login_required(view):
    @wraps(view)
    def wrapped(*args, **kwargs):
        user_id = session.get("user_id")
        if not user_id:
            if request.path.startswith("/api/") or request.is_json or request.accept_mimetypes.best == "application/json":
                return jsonify(error="authentication_required"), 401
            return redirect(url_for("auth.login"))
        user = db.session.execute(select(User).where(User.id == user_id, User.is_active.is_(True))).scalar_one_or_none()
        if user is None:
            session.clear()
            if request.path.startswith("/api/") or request.is_json or request.accept_mimetypes.best == "application/json":
                return jsonify(error="authentication_required"), 401
            return redirect(url_for("auth.login"))
        g.current_user = user
        return view(*args, **kwargs)
    return wrapped
