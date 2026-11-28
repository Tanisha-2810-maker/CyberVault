import base64
import hashlib
import hmac
import os
import secrets
import struct
import time
from typing import List, Tuple
from urllib.parse import quote
from cryptography.fernet import Fernet
from app.core.config import settings


def _get_fernet() -> Fernet:
    key_bytes = hashlib.sha256(settings.SECRET_KEY.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(key_bytes))


def generate_totp_secret() -> str:
    """Generate a 160-bit random Base32-encoded TOTP secret."""
    return base64.b32encode(os.urandom(20)).decode("ascii").rstrip("=")


def encrypt_totp_secret(secret: str) -> str:
    return _get_fernet().encrypt(secret.encode("utf-8")).decode("ascii")


def decrypt_totp_secret(enc_secret: str) -> str:
    return _get_fernet().decrypt(enc_secret.encode("ascii")).decode("utf-8")


def build_otpauth_uri(secret: str, email: str, issuer: str = "CyberVault") -> str:
    label = quote(f"{issuer}:{email}")
    return f"otpauth://totp/{label}?secret={secret}&issuer={quote(issuer)}&algorithm=SHA1&digits=6&period=30"


def _hotp(secret: str, counter: int) -> str:
    padded = secret.upper() + "=" * ((8 - len(secret) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code_int:06d}"


def verify_totp_code(secret: str, code: str, window: int = 1) -> bool:
    """Verify a 6-digit RFC 6238 TOTP code with ±window 30s tolerance."""
    cleaned = code.strip().replace(" ", "")
    if not cleaned.isdigit() or len(cleaned) != 6:
        return False
    current_step = int(time.time() // 30)
    for offset in range(-window, window + 1):
        if hmac.compare_digest(_hotp(secret, current_step + offset), cleaned):
            return True
    return False


def generate_recovery_codes(count: int = 8) -> Tuple[List[str], List[str]]:
    """
    Generate single-use MFA recovery codes and their SHA-256 hashes.
    Only the hashes are persisted in the database.
    """
    plain_codes: List[str] = []
    hashed_codes: List[str] = []
    for _ in range(count):
        raw = f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
        plain_codes.append(raw)
        hashed_codes.append(hashlib.sha256(raw.encode("utf-8")).hexdigest())
    return plain_codes, hashed_codes


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()
