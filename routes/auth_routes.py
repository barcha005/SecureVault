"""Registration, login, and logout routes."""

from flask import Blueprint, flash, jsonify, redirect, render_template, request, session, url_for
from flask_limiter.util import get_remote_address
from sqlalchemy.exc import IntegrityError

from extensions import limiter
from services.auth_service import DuplicateAccountError, ValidationError, authenticate_user, register_user

auth_bp = Blueprint("auth", __name__)


def _wants_json() -> bool:
    return request.is_json


@auth_bp.route("/register", methods=["GET", "POST"])
@limiter.limit("5 per hour", methods=["POST"], key_func=get_remote_address)
def register():
    if request.method == "GET":
        return render_template("register.html")
    data = request.get_json(silent=True) if request.is_json else request.form
    data = data or {}
    try:
        user = register_user(
            data.get("full_name", ""), data.get("username", ""), data.get("email", ""),
            data.get("password", ""), data.get("confirm_password", ""),
        )
    except DuplicateAccountError as exc:
        if _wants_json():
            return jsonify(error=str(exc)), 409
        flash(str(exc), "error")
        return render_template("register.html"), 409
    except ValidationError as exc:
        if _wants_json():
            return jsonify(error=str(exc)), 400
        flash(str(exc), "error")
        return render_template("register.html"), 400
    except IntegrityError:
        from database import db
        db.session.rollback()
        message = "An account with that username or email already exists."
        if _wants_json():
            return jsonify(error=message), 409
        flash(message, "error")
        return render_template("register.html"), 409

    if _wants_json():
        return jsonify(message="Account created. Please sign in.", user={"id": user.id, "username": user.username}), 201
    flash("Account created. Please sign in.", "success")
    return redirect(url_for("auth.login"))


@auth_bp.route("/login", methods=["GET", "POST"])
@limiter.limit("5 per minute", key_func=get_remote_address)
def login():
    if request.method == "GET":
        return render_template("login.html")
    data = request.get_json(silent=True) if request.is_json else request.form
    data = data or {}
    user = authenticate_user(data.get("identifier", ""), data.get("password", ""))
    if user is None:
        if _wants_json():
            return jsonify(error="Invalid username/email or password."), 401
        flash("Invalid username/email or password.", "error")
        return render_template("login.html"), 401

    # Clear pre-authentication state to prevent session fixation.
    session.clear()
    session["user_id"] = user.id
    session.permanent = True
    if _wants_json():
        return jsonify(message="Signed in.", user={"id": user.id, "username": user.username}), 200
    return redirect(url_for("pages.dashboard"))


@auth_bp.post("/logout")
def logout():
    session.clear()
    if _wants_json():
        return jsonify(message="Signed out."), 200
    flash("You have signed out.", "success")
    return redirect(url_for("auth.login"))
