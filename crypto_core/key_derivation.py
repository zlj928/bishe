import os
import hashlib
from typing import Tuple

from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend


DEFAULT_ITERATIONS = 300_000


def derive_key(password: str, salt: bytes, iterations: int = DEFAULT_ITERATIONS) -> bytes:
    """
    Derive a 256-bit key from the given password and salt using PBKDF2-HMAC-SHA256.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
        backend=default_backend(),
    )
    return kdf.derive(password.encode("utf-8"))


def hash_key(derived_key: bytes) -> bytes:
    """
    Hash the derived key using SHA-256 for storage/verification.
    """
    return hashlib.sha256(derived_key).digest()


def create_user_credentials(password: str) -> Tuple[bytes, bytes, int]:
    """
    Generate salt, key hash and iterations for a new user.
    """
    salt = os.urandom(32)
    iterations = DEFAULT_ITERATIONS
    key = derive_key(password, salt, iterations)
    key_h = hash_key(key)
    return salt, key_h, iterations


def verify_password(password: str, salt: bytes, key_hash: bytes, iterations: int) -> bytes | None:
    """
    Verify user password against stored salt + key_hash.
    Returns the derived key on success, otherwise None.
    """
    try:
        key = derive_key(password, salt, iterations)
        if hash_key(key) == key_hash:
            return key
    except Exception:
        return None
    return None

