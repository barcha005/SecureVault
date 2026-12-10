"""Resolve key material belonging to the authenticated account only."""

from sqlalchemy import desc, select

from database import db
from models import User, UserCryptoKey


class KeyManagementError(ValueError):
    """Raised when an authenticated user's stored RSA key cannot be used."""


def get_user_crypto_key(user: User, key_version: int | None = None) -> UserCryptoKey:
    if not isinstance(user, User) or user.id is None or not user.is_active:
        raise KeyManagementError("An active authenticated user is required.")
    query = select(UserCryptoKey).where(UserCryptoKey.user_id == user.id)
    if key_version is not None:
        query = query.where(UserCryptoKey.key_version == key_version)
    else:
        query = query.order_by(desc(UserCryptoKey.key_version))
    key_record = db.session.execute(query.limit(1)).scalar_one_or_none()
    if key_record is None:
        raise KeyManagementError("No RSA key is available for this account.")
    return key_record
