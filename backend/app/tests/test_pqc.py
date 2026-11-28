import json
import hashlib
from datetime import datetime, timedelta, timezone
import pytest
from httpx import AsyncClient

@pytest.mark.asyncio
async def test_pqc_key_registration_rotation_revocation(client: AsyncClient):
    # 1. Register and login Alice
    await client.post("/api/v1/auth/register", json={
        "name": "Alice Quantum",
        "email": "alice.pqc@test.io",
        "password": "PasswordPQC123!",
        "confirm_password": "PasswordPQC123!"
    })
    alice_login = await client.post("/api/v1/auth/login", json={
        "email": "alice.pqc@test.io",
        "password": "PasswordPQC123!"
    })
    alice_token = alice_login.json()["access_token"]
    alice_headers = {"Authorization": f"Bearer {alice_token}"}

    # Mock ML-KEM-768 public key (1184 bytes = 2368 hex) & ML-DSA-65 public key (1952 bytes = 3904 hex)
    mock_kem_pk = "01" * 1184
    mock_dsa_pk = "02" * 1952

    # 2. Register PQC keys
    reg_res = await client.post(
        "/api/v1/pqc/keys",
        headers=alice_headers,
        json={
            "kem_public_key": mock_kem_pk,
            "signature_public_key": mock_dsa_pk,
            "device_name": "Alice MacBook Pro",
            "algorithm": "ML-KEM-768+ML-DSA-65"
        }
    )
    assert reg_res.status_code == 201, reg_res.text
    key_data = reg_res.json()
    assert key_data["key_version"] == 1
    assert key_data["kem_public_key"] == mock_kem_pk

    # 3. Query own active keys
    me_key_res = await client.get("/api/v1/pqc/keys/me", headers=alice_headers)
    assert me_key_res.status_code == 200
    assert me_key_res.json()["key_version"] == 1

    # 4. Check device registry
    devices_res = await client.get("/api/v1/pqc/devices", headers=alice_headers)
    assert devices_res.status_code == 200
    devices = devices_res.json()
    assert len(devices) == 1
    assert devices[0]["device_name"] == "Alice MacBook Pro"

    # 5. Rotate keys to v2
    new_kem_pk = "03" * 1184
    new_dsa_pk = "04" * 1952
    rot_res = await client.post(
        "/api/v1/pqc/keys/rotate",
        headers=alice_headers,
        json={
            "new_kem_public_key": new_kem_pk,
            "new_signature_public_key": new_dsa_pk,
            "device_name": "Alice iPhone"
        }
    )
    assert rot_res.status_code == 200
    rot_data = rot_res.json()
    assert rot_data["key_version"] == 2
    assert rot_data["kem_public_key"] == new_kem_pk

    # 6. Check key history
    hist_res = await client.get("/api/v1/pqc/history", headers=alice_headers)
    assert hist_res.status_code == 200
    history = hist_res.json()
    assert len(history) == 2

    # 7. Revoke active keys
    revoke_res = await client.post("/api/v1/pqc/keys/revoke", headers=alice_headers)
    assert revoke_res.status_code == 200

    # 8. Querying active key now returns null
    me_revoked = await client.get("/api/v1/pqc/keys/me", headers=alice_headers)
    assert me_revoked.status_code == 200
    assert me_revoked.json() is None

@pytest.mark.asyncio
async def test_pqc_secure_file_sharing_workflow(client: AsyncClient):
    # Register and login Alice (Sender)
    await client.post("/api/v1/auth/register", json={
        "name": "Alice Sender",
        "email": "alice.sender@test.io",
        "password": "PasswordPQC123!",
        "confirm_password": "PasswordPQC123!"
    })
    alice_login = await client.post("/api/v1/auth/login", json={
        "email": "alice.sender@test.io",
        "password": "PasswordPQC123!"
    })
    alice_token = alice_login.json()["access_token"]
    alice_headers = {"Authorization": f"Bearer {alice_token}"}

    # Register and login Bob (Recipient)
    await client.post("/api/v1/auth/register", json={
        "name": "Bob Recipient",
        "email": "bob.recipient@test.io",
        "password": "PasswordPQC123!",
        "confirm_password": "PasswordPQC123!"
    })
    bob_login = await client.post("/api/v1/auth/login", json={
        "email": "bob.recipient@test.io",
        "password": "PasswordPQC123!"
    })
    bob_token = bob_login.json()["access_token"]
    bob_headers = {"Authorization": f"Bearer {bob_token}"}

    # Register and login Eve (Unauthorized eavesdropper)
    await client.post("/api/v1/auth/register", json={
        "name": "Eve Attacker",
        "email": "eve.attacker@test.io",
        "password": "PasswordPQC123!",
        "confirm_password": "PasswordPQC123!"
    })
    eve_login = await client.post("/api/v1/auth/login", json={
        "email": "eve.attacker@test.io",
        "password": "PasswordPQC123!"
    })
    eve_token = eve_login.json()["access_token"]
    eve_headers = {"Authorization": f"Bearer {eve_token}"}

    # 1. Register PQC keys for Alice and Bob
    alice_dsa_pk = "01" * 1952
    await client.post("/api/v1/pqc/keys", headers=alice_headers, json={
        "kem_public_key": "02" * 1184,
        "signature_public_key": alice_dsa_pk,
        "device_name": "Alice Terminal"
    })

    bob_kem_pk = "03" * 1184
    bob_dsa_pk = "04" * 1952
    await client.post("/api/v1/pqc/keys", headers=bob_headers, json={
        "kem_public_key": bob_kem_pk,
        "signature_public_key": bob_dsa_pk,
        "device_name": "Bob Terminal"
    })

    # 2. Alice uploads an encrypted file
    ciphertext = b"Confidential_Quantum_Encrypted_Data_Payload_Bytes_12345"
    file_metadata = {
        "original_filename": "q_patent_2026.pdf",
        "file_size": 2048,
        "mime_type": "application/pdf",
        "encryption_algorithm": "AES-256-GCM",
        "nonce": "112233445566778899aabbcc",
        "wrapped_dek": "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
        "wrapping_nonce": "998877665544332211001122",
        "argon2_salt": "00112233445566778899aabbccddeeff",
        "sha256_checksum": hashlib.sha256(ciphertext).hexdigest()
    }
    upload_res = await client.post(
        "/api/v1/files/upload",
        headers=alice_headers,
        data={"metadata": json.dumps(file_metadata)},
        files={"encrypted_blob": ("file.enc", ciphertext, "application/octet-stream")}
    )
    assert upload_res.status_code == 201
    file_id = upload_res.json()["id"]

    # 3. Alice looks up Bob's active ML-KEM public key
    bob_key_res = await client.get("/api/v1/pqc/keys/user/bob.recipient@test.io", headers=alice_headers)
    assert bob_key_res.status_code == 200
    assert bob_key_res.json()["kem_public_key"] == bob_kem_pk

    # 4. Alice shares file with Bob (ML-KEM ciphertext + ML-DSA signature)
    share_payload = {
        "file_id": file_id,
        "recipient_email": "bob.recipient@test.io",
        "encrypted_key_envelope": "enc_dek_under_hkdf_wrapped_hex_string_sample",
        "encapsulated_key": "ml_kem_768_ciphertext_1088_bytes_hex_sample",
        "signature": "ml_dsa_65_signature_3309_bytes_hex_sample",
        "permission": "read",
        "expires_at": (datetime.now(timezone.utc) + timedelta(days=7)).isoformat()
    }
    share_res = await client.post("/api/v1/shares", headers=alice_headers, json=share_payload)
    assert share_res.status_code == 201, share_res.text
    share_data = share_res.json()
    share_id = share_data["id"]
    assert share_data["recipient_email"] == "bob.recipient@test.io"
    assert share_data["sender_signature_public_key"] == alice_dsa_pk

    # 5. Bob queries shares shared with him
    bob_shares_res = await client.get("/api/v1/shares/shared-with-me", headers=bob_headers)
    assert bob_shares_res.status_code == 200
    bob_shares = bob_shares_res.json()
    assert len(bob_shares) == 1
    assert bob_shares[0]["id"] == share_id
    assert bob_shares[0]["file_name"] == "q_patent_2026.pdf"

    # 6. Bob downloads the shared encrypted file and receives cryptographic headers
    bob_download = await client.get(f"/api/v1/shares/{share_id}/download", headers=bob_headers)
    assert bob_download.status_code == 200
    assert bob_download.content == ciphertext
    assert bob_download.headers["X-Share-Encrypted-Envelope"] == share_payload["encrypted_key_envelope"]
    assert bob_download.headers["X-Share-Encapsulated-Key"] == share_payload["encapsulated_key"]
    assert bob_download.headers["X-Share-Signature"] == share_payload["signature"]
    assert bob_download.headers["X-Sender-DSA-Public-Key"] == alice_dsa_pk

    # 7. Eve (unauthorized attacker) attempts to download the share
    eve_attempt = await client.get(f"/api/v1/shares/{share_id}/download", headers=eve_headers)
    assert eve_attempt.status_code == 403, "Unauthorized user Eve must be denied access"

    # 8. Alice revokes the share
    revoke_share_res = await client.post(f"/api/v1/shares/{share_id}/revoke", headers=alice_headers)
    assert revoke_share_res.status_code == 200

    # 9. Bob attempts to download revoked share -> rejected with 403
    bob_revoked_attempt = await client.get(f"/api/v1/shares/{share_id}/download", headers=bob_headers)
    assert bob_revoked_attempt.status_code == 403
    assert "revoked" in bob_revoked_attempt.json()["detail"].lower()
