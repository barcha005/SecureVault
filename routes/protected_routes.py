"""Minimal authenticated account endpoint for Phase 3."""

from flask import Blueprint, g, jsonify

from auth import login_required

protected_bp = Blueprint("protected", __name__)


@protected_bp.get("/account")
@login_required
def account():
    # Only public profile fields are returned; key material is never serialized.
    return jsonify(id=g.current_user.id, full_name=g.current_user.full_name,
                   username=g.current_user.username, email=g.current_user.email,
                   created_at=g.current_user.created_at.isoformat() if g.current_user.created_at else None)
