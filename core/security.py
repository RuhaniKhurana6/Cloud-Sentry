"""AccessForge — password hashing and authentication.

Passwords are stored as ``pbkdf2_sha256$<iterations>$<salt hex>$<hash hex>``
using the standard library (no extra dependency). Verification uses a
constant-time comparison.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass

from core.models import User, ValidationError

ALGORITHM = "pbkdf2_sha256"
ITERATIONS = 200_000
MIN_PASSWORD_LENGTH = 6
_DUMMY_HASH = f"{ALGORITHM}${ITERATIONS}${'00' * 16}${'00' * 32}"


def hash_password(password: str, *, iterations: int = ITERATIONS, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"{ALGORITHM}${iterations}${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        algorithm, iterations, salt_hex, digest_hex = stored.split("$")
        if algorithm != ALGORITHM:
            return False
        candidate = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), bytes.fromhex(salt_hex), int(iterations))
    except (ValueError, AttributeError):
        return False
    return hmac.compare_digest(candidate.hex(), digest_hex)


def validate_new_password(password: str) -> str:
    if len(password or "") < MIN_PASSWORD_LENGTH:
        raise ValidationError(f"Password must be at least {MIN_PASSWORD_LENGTH} characters.")
    return password


@dataclass(frozen=True)
class AuthResult:
    user: User | None
    message: str

    @property
    def ok(self) -> bool:
        return self.user is not None


def authenticate(users: list[User], username: str, password: str) -> AuthResult:
    """Check username (case-insensitive) + password and the account status."""
    user = next((u for u in users if u.name.lower() == (username or "").strip().lower()), None)
    # Always run one hash so response time does not reveal whether the user exists.
    valid = verify_password(password, user.password_hash if user else _DUMMY_HASH)
    if user is None or not valid:
        return AuthResult(None, "Invalid username or password.")
    if not user.is_active:
        return AuthResult(None, "This account is suspended. Contact an administrator.")
    return AuthResult(user, f"Welcome, {user.name}.")
