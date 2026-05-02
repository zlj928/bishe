import os
import json
from typing import Tuple, Dict, Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def encrypt_payload(key: bytes, payload: Dict[str, Any]) -> Tuple[bytes, bytes, bytes]:
    """
    Encrypt a JSON-serializable payload with AES-256-GCM.
    Returns (iv, ciphertext, tag).
    """
    aesgcm = AESGCM(key)
    iv = os.urandom(12)  # 96-bit nonce as recommended for GCM
    data = json.dumps(payload).encode("utf-8")
    combined = aesgcm.encrypt(iv, data, None)
    tag = combined[-16:]
    ciphertext = combined[:-16]
    return iv, ciphertext, tag


def decrypt_payload(key: bytes, iv: bytes, ciphertext: bytes, tag: bytes) -> Dict[str, Any]:
    """
    Decrypt AES-256-GCM payload previously encrypted with encrypt_payload.
    """
    aesgcm = AESGCM(key)
    combined = ciphertext + tag
    data = aesgcm.decrypt(iv, combined, None)
    return json.loads(data.decode("utf-8"))

