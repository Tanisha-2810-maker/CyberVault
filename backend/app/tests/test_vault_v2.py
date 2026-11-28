import hashlib
import json
import os
import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from httpx import AsyncClient
from sqlalchemy import select, delete

from app.core.merkle import compute_merkle_root, generate_inclusion_proof, verify_inclusion_proof
from app.models.vault_v2 import SecurityAuditEvent
from app.services.audit_service import verify_audit_chain


# ---------------------------------------------------------------------------
# 1. Encryption & AAD Unit Tests
# ---------------------------------------------------------------------------
def test_aes_gcm_aad_and_nonce_uniqueness():
    dek1 = AESGCM.generate_key(bit_length=256)
    dek2 = AESGCM.generate_key(bit_length=256)
    assert dek1 != dek2

    nonces = {os.urandom(12) for _ in range(100)}
    assert len(nonces) == 100

    aes = AESGCM(dek1)
    nonce = os.urandom(12)
    aad = b"CyberVault-v2:file-1:v1:chunk:0:AES-256-GCM"
    plaintext = b"Synthetic confidential payload for CyberVault 2.0 testing"
    ct = aes.encrypt(nonce, plaintext, aad)

    assert aes.decrypt(nonce, ct, aad) == plaintext

    # Wrong key rejection
    with pytest.raises(InvalidTag):
        AESGCM(dek2).decrypt(nonce, ct, aad)

    # AAD tampering rejection (e.g., chunk reordering or version swap)
    with pytest.raises(InvalidTag):
        aes.decrypt(nonce, ct, b"CyberVault-v2:file-1:v1:chunk:1:AES-256-GCM")

    # Modified ciphertext rejection
    tampered = bytearray(ct)
    tampered[0] ^= 0xFF
    with pytest.raises(InvalidTag):
        aes.decrypt(nonce, bytes(tampered), aad)


# ---------------------------------------------------------------------------
# 2. Merkle Tree Integrity Unit Tests
# ---------------------------------------------------------------------------
def test_merkle_tree_proofs_and_tamper_detection():
    chunks = [f"encrypted-chunk-{i}".encode() for i in range(7)]
    leaves = [hashlib.sha256(c).hexdigest() for c in chunks]
    root = compute_merkle_root(leaves)

    for idx in range(len(leaves)):
        proof = generate_inclusion_proof(leaves, idx)
        assert verify_inclusion_proof(leaves[idx], idx, proof, root) is True

        # Modified leaf must fail verification
        bad_leaf = hashlib.sha256(b"tampered-chunk").hexdigest()
        assert verify_inclusion_proof(bad_leaf, idx, proof, root) is False

    # Reordered leaves must produce a different root
    reordered = list(reversed(leaves))
    assert compute_merkle_root(reordered) != root


# ---------------------------------------------------------------------------
# 3. End-to-End Chunked Upload, Resumption, Versioning, Restoration & Sharing
# ---------------------------------------------------------------------------
async def _register_and_login(client: AsyncClient, name: str, email: str):
    await client.post("/api/v1/auth/register", json={
        "name": name,
        "email": email,
        "password": "StrongTestPassword!2026",
        "confirm_password": "StrongTestPassword!2026",
    })
    res = await client.post("/api/v1/auth/login", json={
        "email": email,
        "password": "StrongTestPassword!2026",
    })
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


async def _upload_chunked_version(
    client: AsyncClient,
    headers: dict,
    filename: str,
    chunks_pt: list[bytes],
    file_id: str | None = None,
    restored_from: int | None = None,
):
    dek = AESGCM.generate_key(bit_length=256)
    aes = AESGCM(dek)
    total_size = sum(len(c) for c in chunks_pt)

    init_res = await client.post("/api/v1/vault/uploads/init", headers=headers, json={
        "file_id": file_id,
        "original_filename": filename,
        "mime_type": "application/octet-stream",
        "total_size": total_size,
        "chunk_size": max(len(c) for c in chunks_pt),
        "total_chunks": len(chunks_pt),
    })
    assert init_res.status_code == 201, init_res.text
    session = init_res.json()
    session_id = session["id"]
    ver_num = session["target_version_number"]

    ct_chunks = []
    leaf_hashes = []
    nonces = []

    # Upload all except last chunk first to test resumability
    for idx, pt in enumerate(chunks_pt):
        nonce = os.urandom(12)
        aad = f"CyberVault-v2:{file_id or 'new'}:v{ver_num}:chunk:{idx}:AES-256-GCM".encode()
        ct = aes.encrypt(nonce, pt, aad)
        c_hash = hashlib.sha256(ct).hexdigest()
        ct_chunks.append(ct)
        leaf_hashes.append(c_hash)
        nonces.append(nonce.hex())

        if idx < len(chunks_pt) - 1:
            up_res = await client.put(
                f"/api/v1/vault/uploads/{session_id}/chunks/{idx}",
                headers=headers,
                data={"nonce": nonce.hex(), "ciphertext_hash": c_hash, "plaintext_size": str(len(pt))},
                files={"encrypted_chunk": (f"c{idx}.bin", ct, "application/octet-stream")},
            )
            assert up_res.status_code == 200

    # Check status mid-upload (interrupted upload resume check)
    if len(chunks_pt) > 1:
        status_res = await client.get(f"/api/v1/vault/uploads/{session_id}/status", headers=headers)
        assert status_res.status_code == 200
        assert status_res.json()["missing_chunk_indices"] == [len(chunks_pt) - 1]

        # Attempt finalize early -> must fail
        early_fin = await client.post(f"/api/v1/vault/uploads/{session_id}/finalize", headers=headers, json={
            "encrypted_manifest": "{}",
            "manifest_hash": hashlib.sha256(b"{}").hexdigest(),
            "merkle_root": "0" * 64,
            "ciphertext_hash": "0" * 64,
            "nonce": nonces[0],
            "wrapped_dek": "aa" * 48,
            "wrapping_nonce": "bb" * 12,
            "argon2_salt": "cc" * 16,
        })
        assert early_fin.status_code == 400

    # Upload final missing chunk
    last_idx = len(chunks_pt) - 1
    res_last = await client.put(
        f"/api/v1/vault/uploads/{session_id}/chunks/{last_idx}",
        headers=headers,
        data={
            "nonce": nonces[last_idx],
            "ciphertext_hash": leaf_hashes[last_idx],
            "plaintext_size": str(len(chunks_pt[last_idx])),
        },
        files={"encrypted_chunk": (f"c{last_idx}.bin", ct_chunks[last_idx], "application/octet-stream")},
    )
    assert res_last.status_code == 200

    merkle_root = compute_merkle_root(leaf_hashes)
    full_ct_hash = hashlib.sha256(b"".join(ct_chunks)).hexdigest()
    manifest_str = json.dumps({"version": ver_num, "merkle_root": merkle_root, "chunks": len(chunks_pt)})
    manifest_hash = hashlib.sha256(manifest_str.encode()).hexdigest()

    fin_res = await client.post(f"/api/v1/vault/uploads/{session_id}/finalize", headers=headers, json={
        "encrypted_manifest": manifest_str,
        "manifest_hash": manifest_hash,
        "merkle_root": merkle_root,
        "ciphertext_hash": full_ct_hash,
        "nonce": nonces[0],
        "wrapped_dek": os.urandom(48).hex(),
        "wrapping_nonce": os.urandom(12).hex(),
        "argon2_salt": os.urandom(16).hex(),
        "restored_from_version": restored_from,
    })
    assert fin_res.status_code == 201, fin_res.text
    return fin_res.json(), dek, ct_chunks, nonces


@pytest.mark.asyncio
async def test_vault_v2_chunking_versioning_merkle_and_resilience(client: AsyncClient):
    owner_headers = await _register_and_login(client, "Owner V2", "owner.v2@test.io")
    other_headers = await _register_and_login(client, "Other V2", "other.v2@test.io")

    # Register PQC keys for key envelope test
    await client.post("/api/v1/pqc/keys", headers=owner_headers, json={
        "kem_public_key": "11" * 1184,
        "signature_public_key": "22" * 1952,
        "device_name": "Owner Device",
    })
    await client.post("/api/v1/pqc/keys", headers=other_headers, json={
        "kem_public_key": "33" * 1184,
        "signature_public_key": "44" * 1952,
        "device_name": "Recipient Device",
    })

    # 1. Upload Version 1 (3 encrypted chunks with resume check)
    v1_data, dek1, _, _ = await _upload_chunked_version(
        client, owner_headers, "report.pdf", [b"chunk-0-v1", b"chunk-1-v1", b"chunk-2-v1"]
    )
    file_id = v1_data["file_id"]
    assert v1_data["version_number"] == 1
    assert v1_data["chunk_count"] == 3

    # 2. Verify Merkle proof endpoint for chunk 1
    proof_res = await client.get(f"/api/v1/vault/files/{file_id}/versions/1/chunks/1/proof", headers=owner_headers)
    assert proof_res.status_code == 200
    assert proof_res.json()["verified"] is True

    # 3. Upload Version 2 with independent DEK
    v2_data, dek2, _, _ = await _upload_chunked_version(
        client, owner_headers, "report.pdf", [b"chunk-0-v2-updated", b"chunk-1-v2"], file_id=file_id
    )
    assert v2_data["version_number"] == 2
    assert dek1 != dek2
    assert v2_data["wrapped_dek"] != v1_data["wrapped_dek"]

    # 4. Client-side restoration of Version 1 as Version 3
    v3_data, dek3, _, _ = await _upload_chunked_version(
        client, owner_headers, "report.pdf", [b"chunk-0-v1", b"chunk-1-v1", b"chunk-2-v1"],
        file_id=file_id, restored_from=1
    )
    assert v3_data["version_number"] == 3
    assert v3_data["restored_from_version"] == 1
    assert dek3 != dek1

    versions_res = await client.get(f"/api/v1/vault/files/{file_id}/versions", headers=owner_headers)
    assert versions_res.status_code == 200
    assert [v["version_number"] for v in versions_res.json()] == [3, 2, 1]

    # 5. Version-bound key envelope & revocation
    env_res = await client.post("/api/v1/vault/envelopes", headers=owner_headers, json={
        "file_version_id": v3_data["id"],
        "recipient_email": "other.v2@test.io",
        "encrypted_dek": "aa" * 48,
        "encapsulated_key": "bb" * 1088,
        "signature": "cc" * 64,
    })
    assert env_res.status_code == 201
    env_id = env_res.json()["id"]

    rev_res = await client.post(f"/api/v1/vault/envelopes/{env_id}/revoke", headers=owner_headers)
    assert rev_res.status_code == 200
    assert rev_res.json()["status"] == "revoked"

    # Unauthorized user cannot list owner's versions
    unauth_res = await client.get(f"/api/v1/vault/files/{file_id}/versions", headers=other_headers)
    assert unauth_res.status_code == 404

    # 6. Storage health & encrypted backup / restore
    health_res = await client.get("/api/v1/resilience/health", headers=owner_headers)
    assert health_res.status_code == 200
    assert health_res.json()["status"] == "healthy"

    backup_res = await client.get("/api/v1/resilience/backup/export", headers=owner_headers)
    assert backup_res.status_code == 200
    bundle = backup_res.json()
    assert bundle["files_count"] >= 1

    restore_res = await client.post("/api/v1/resilience/backup/restore", headers=owner_headers, json=bundle)
    assert restore_res.status_code == 200

    # Tampered backup rejected
    bad_bundle = dict(bundle)
    bad_bundle["files_count"] = 999
    bad_restore = await client.post("/api/v1/resilience/backup/restore", headers=owner_headers, json=bad_bundle)
    assert bad_restore.status_code == 400

    # 7. Audit chain verification
    audit_res = await client.get("/api/v1/audit/verify", headers=owner_headers)
    assert audit_res.status_code == 200
    assert audit_res.json()["valid"] is True

    # 8. Backend reproducible benchmark endpoint
    bench_res = await client.get("/api/v1/benchmarks/run?repetitions=2", headers=owner_headers)
    assert bench_res.status_code == 200
    bench = bench_res.json()
    assert "aes_256_gcm" in bench
    assert bench["aes_256_gcm"]["64KB"]["encrypt"]["avg_ms"] >= 0


@pytest.mark.asyncio
async def test_audit_chain_tampering_detection():
    from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
    from app.core.database import Base
    from app.services.audit_service import record_audit_event

    engine = create_async_engine("sqlite+aiosqlite:///:memory:")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)

    Session = async_sessionmaker(bind=engine, class_=AsyncSession, expire_on_commit=False)
    async with Session() as db_session:
        await record_audit_event(db_session, "USER_LOGGED_IN", event_data={"note": "first"})
        await record_audit_event(db_session, "FILE_UPLOADED_ENCRYPTED", event_data={"password": "secret", "size": 100})
        await db_session.commit()

        valid_res = await verify_audit_chain(db_session)
        assert valid_res["valid"] is True
        assert valid_res["total_events"] == 2

        # Verify secret redaction
        ev2 = (await db_session.execute(select(SecurityAuditEvent).where(SecurityAuditEvent.sequence_number == 2))).scalar_one()
        assert "secret" not in ev2.event_data
        assert "[REDACTED]" in ev2.event_data

        # 1. Tamper with event_data directly in DB -> detected
        original_data = ev2.event_data
        ev2.event_data = '{"tampered":true}'
        await db_session.flush()
        tampered_res = await verify_audit_chain(db_session)
        assert tampered_res["valid"] is False
        assert tampered_res["broken_at_sequence"] == 2

        # 2. Restore data, forge signature -> detected
        ev2.event_data = original_data
        original_sig = ev2.signature
        ev2.signature = "0" * 64
        await db_session.flush()
        sig_res = await verify_audit_chain(db_session)
        assert sig_res["valid"] is False
        assert "signature" in sig_res["reason"].lower()

        # 3. Restore signature, delete event 1 -> sequence gap detected
        ev2.signature = original_sig
        await db_session.flush()
        await db_session.execute(delete(SecurityAuditEvent).where(SecurityAuditEvent.sequence_number == 1))
        await db_session.flush()
        deleted_res = await verify_audit_chain(db_session)
        assert deleted_res["valid"] is False

    await engine.dispose()
