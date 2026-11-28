import os
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from argon2.low_level import hash_secret_raw, Type

def derive_kek_argon2id(passphrase: str, salt: bytes) -> bytes:
    """Derive a 256-bit KEK from vault passphrase using Argon2id."""
    return hash_secret_raw(
        secret=passphrase.encode("utf-8"),
        salt=salt,
        time_cost=3,
        memory_cost=65536,
        parallelism=4,
        hash_len=32,
        type=Type.ID
    )

def test_client_side_crypto_pipeline():
    """
    Test exact client-side zero-knowledge cryptographic workflow:
    1. Generate random 256-bit DEK
    2. Encrypt plaintext using AES-256-GCM with 96-bit nonce
    3. Derive 256-bit KEK from vault passphrase using Argon2id
    4. Wrap DEK under KEK using AES-256-GCM
    5. Test successful decryption with correct passphrase
    6. Test decryption failure with wrong passphrase
    7. Test decryption failure with corrupted ciphertext (tampering)
    """
    original_plaintext = b"CONFIDENTIAL CYBERVAULT PAYLOAD: Quantum-Resistant Zero-Knowledge Cloud Storage 2026"
    vault_passphrase = "UltraSecureVaultPassphrase!99#"
    wrong_passphrase = "WrongPassphrase!99#"

    # Step 1: Generate 256-bit DEK
    dek = AESGCM.generate_key(bit_length=256)

    # Step 2: Encrypt plaintext with DEK and unique 96-bit nonce
    file_nonce = os.urandom(12)
    aesgcm_dek = AESGCM(dek)
    ciphertext = aesgcm_dek.encrypt(file_nonce, original_plaintext, associated_data=None)

    # Verify ciphertext is scrambled and authenticated
    assert ciphertext != original_plaintext
    assert original_plaintext not in ciphertext

    # Step 3: Derive KEK from vault passphrase using Argon2id
    argon2_salt = os.urandom(16)
    kek = derive_kek_argon2id(vault_passphrase, argon2_salt)
    assert len(kek) == 32 # 256-bit key

    # Step 4: Wrap DEK under KEK using separate wrapping nonce
    wrapping_nonce = os.urandom(12)
    aesgcm_kek = AESGCM(kek)
    wrapped_dek = aesgcm_kek.encrypt(wrapping_nonce, dek, associated_data=None)

    # -----------------------------
    # Step 5: Test Successful Decryption
    # -----------------------------
    kek_recovered = derive_kek_argon2id(vault_passphrase, argon2_salt)
    aesgcm_kek_recover = AESGCM(kek_recovered)
    unwrapped_dek = aesgcm_kek_recover.decrypt(wrapping_nonce, wrapped_dek, associated_data=None)
    assert unwrapped_dek == dek

    aesgcm_file_recover = AESGCM(unwrapped_dek)
    decrypted_plaintext = aesgcm_file_recover.decrypt(file_nonce, ciphertext, associated_data=None)
    assert decrypted_plaintext == original_plaintext

    # -----------------------------
    # Step 6: Test Wrong Passphrase Rejection
    # -----------------------------
    wrong_kek = derive_kek_argon2id(wrong_passphrase, argon2_salt)
    aesgcm_wrong_kek = AESGCM(wrong_kek)
    with pytest.raises(Exception):
        # Must fail AES-GCM tag verification
        aesgcm_wrong_kek.decrypt(wrapping_nonce, wrapped_dek, associated_data=None)

    # -----------------------------
    # Step 7: Test Ciphertext Tampering Rejection
    # -----------------------------
    # Flip a single bit in the ciphertext
    tampered_bytes = bytearray(ciphertext)
    tampered_bytes[10] ^= 0x01
    tampered_ciphertext = bytes(tampered_bytes)

    with pytest.raises(Exception):
        # Authenticated encryption must reject tampered bytes
        aesgcm_file_recover.decrypt(file_nonce, tampered_ciphertext, associated_data=None)
