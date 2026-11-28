from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.core.database import get_db
from app.api.deps import get_current_user
from app.models.user import User
from app.models.pqc import UserPublicKey, DeviceRegistry

router = APIRouter(prefix="/security", tags=["Security Center"])

@router.get("/status")
async def get_security_status(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    # Query user active PQC key
    key_stmt = select(UserPublicKey).where(
        UserPublicKey.user_id == current_user.id,
        UserPublicKey.revoked_at.is_(None)
    )
    active_key = (await db.execute(key_stmt)).scalar_one_or_none()

    # Query device count
    dev_stmt = select(func.count(DeviceRegistry.id)).where(DeviceRegistry.user_id == current_user.id)
    device_count = (await db.execute(dev_stmt)).scalar() or 0

    return {
        "status": "OPERATIONAL",
        "zero_knowledge_guarantee": True,
        "post_quantum_algorithms": {
            "key_establishment": {
                "algorithm": "ML-KEM-768 (FIPS 203)",
                "standard": "NIST FIPS 203 Module-Lattice-Based Key-Encapsulation Mechanism",
                "security_category": "NIST Security Category 3 (equivalent to AES-192 against classical / AES-128 quantum)",
                "public_key_size_bytes": 1184,
                "ciphertext_size_bytes": 1088,
                "shared_secret_size_bytes": 32
            },
            "digital_signatures": {
                "algorithm": "ML-DSA-65 (FIPS 204)",
                "standard": "NIST FIPS 204 Module-Lattice-Based Digital Signature Algorithm",
                "security_category": "NIST Security Category 3",
                "public_key_size_bytes": 1952,
                "signature_size_bytes": 3309
            },
            "key_derivation": {
                "algorithm": "HKDF-SHA256 (RFC 5869)",
                "purpose": "Extract-and-Expand 256-bit Key Encryption Key from ML-KEM shared secret"
            }
        },
        "symmetric_encryption": {
            "algorithm": "AES-256-GCM (NIST SP 800-38D)",
            "key_length_bits": 256,
            "nonce_length_bits": 96,
            "nonce_policy": "Cryptographically secure CSPRNG unique per operation (no reuse)",
            "post_quantum_margin": "128 bits post-quantum security margin against Grover's quantum search"
        },
        "vault_kdf": {
            "algorithm": "Argon2id (RFC 9106)",
            "memory_kib": 65536,
            "iterations": 3,
            "parallelism": 4,
            "purpose": "Protects private keys and personal file DEK envelopes on local client"
        },
        "user_key_management": {
            "has_active_pqc_key": active_key is not None,
            "key_version": active_key.key_version if active_key else None,
            "algorithm": active_key.algorithm if active_key else None,
            "public_key_registered_at": active_key.created_at.isoformat() if active_key else None,
            "registered_devices_count": device_count
        },
        "user_account": {
            "user_id": current_user.id,
            "email": current_user.email,
            "registered_at": current_user.created_at.isoformat()
        }
    }
