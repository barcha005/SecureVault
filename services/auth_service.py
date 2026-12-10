"""Account validation, password hashing, and initial user key provisioning."""

import re

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from email_validator import EmailNotValidError, validate_email
from sqlalchemy import func, or_, select

from crypto.key_manager import encrypt_private_key
from crypto.rsa_encryption import generate_user_keypair
from database import db
from models import User, UserCryptoKey

password_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2, hash_len=32, salt_len=16)
USERNAME_RE = re.compile(r"^[A-Za-z0-9_]{3,64}$")


class ValidationError(ValueError):
    pass


class DuplicateAccountError(ValidationError):
    pass


def validate_registration(full_name: str, username: str, email: str, password: str, confirm_password: str) -> tuple[str, str, str]:
    if not all(isinstance(value, str) for value in (full_name, username, email, password, confirm_password)):
        raise ValidationError("Registration fields must be text values.")
    if len(full_name) > 160 or len(username) > 64 or len(email) > 254 or len(password) > 128 or len(confirm_password) > 128:
        raise ValidationError("One or more registration fields exceed the allowed length.")
    full_name = (full_name or "").strip()
    username = (username or "").strip().lower()
    email = (email or "").strip().lower()
    if not full_name or len(full_name) > 160 or any(ord(c) < 32 for c in full_name):
        raise ValidationError("Enter a valid full name (1–160 characters).")
    if not USERNAME_RE.fullmatch(username):
        raise ValidationError("Username must be 3–64 characters using letters, numbers, or underscores.")
    try:
        email = validate_email(email, check_deliverability=False).normalized.lower()
    except EmailNotValidError:
        raise ValidationError("Enter a valid email address.") from None
    if len(password) < 12 or len(password) > 128:
        raise ValidationError("Password must be between 12 and 128 characters.")
    if not (re.search(r"[a-z]", password) and re.search(r"[A-Z]", password) and re.search(r"\d", password) and re.search(r"[^A-Za-z0-9]", password)):
        raise ValidationError("Password must include lowercase, uppercase, numeric, and symbol characters.")
    if password != confirm_password:
        raise ValidationError("Passwords do not match.")
    return full_name, username, email


def register_user(full_name: str, username: str, email: str, password: str, confirm_password: str) -> User:
    full_name, username, email = validate_registration(full_name, username, email, password, confirm_password)
    exists = db.session.execute(select(User.id).where(or_(func.lower(User.username) == username, func.lower(User.email) == email))).first()
    if exists:
        raise DuplicateAccountError("An account with that username or email already exists.")

    user = User(full_name=full_name, username=username, email=email, password_hash=password_hasher.hash(password))
    db.session.add(user)
    db.session.flush()
    public_pem, private_der = generate_user_keypair()
    encrypted_private, nonce = encrypt_private_key(private_der, user.id, key_version=1)
    db.session.add(UserCryptoKey(
        user_id=user.id,
        rsa_public_key=public_pem.decode("ascii"),
        encrypted_rsa_private_key=encrypted_private,
        private_key_nonce=nonce,
        key_version=1,
    ))
    db.session.commit()
    return user


def authenticate_user(identifier: str, password: str) -> User | None:
    # Bound input before Argon2 verification, including the unknown-account path.
    if not isinstance(identifier, str) or not isinstance(password, str):
        return None
    if len(identifier) > 254 or len(password) > 128:
        return None
    identifier = (identifier or "").strip().lower()
    if not identifier or not password:
        return None
    user = db.session.execute(
        select(User).where(or_(func.lower(User.username) == identifier, func.lower(User.email) == identifier))
    ).scalar_one_or_none()
    if user is None or not user.is_active:
        _verify_dummy(password)
        return None
    try:
        if password_hasher.verify(user.password_hash, password):
            if password_hasher.check_needs_rehash(user.password_hash):
                user.password_hash = password_hasher.hash(password)
                db.session.commit()
            return user
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        pass
    return None


_DUMMY_HASH = password_hasher.hash("SecureVault-dummy-password-for-timing-only")


def _verify_dummy(password: str) -> None:
    try:
        password_hasher.verify(_DUMMY_HASH, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        pass
