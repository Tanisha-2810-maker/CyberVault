import json
import hashlib
import pytest
from httpx import AsyncClient

@pytest.mark.asyncio
async def test_file_upload_download_delete_and_isolation(client: AsyncClient):
    # Register and login User 1 (Alice)
    await client.post("/api/v1/auth/register", json={
        "name": "Alice Vault",
        "email": "alice.vault@test.io",
        "password": "PasswordVault123!",
        "confirm_password": "PasswordVault123!"
    })
    alice_login = await client.post("/api/v1/auth/login", json={
        "email": "alice.vault@test.io",
        "password": "PasswordVault123!"
    })
    alice_token = alice_login.json()["access_token"]
    alice_headers = {"Authorization": f"Bearer {alice_token}"}

    # Register and login User 2 (Eve)
    await client.post("/api/v1/auth/register", json={
        "name": "Eve Snooper",
        "email": "eve@test.io",
        "password": "PasswordVault123!",
        "confirm_password": "PasswordVault123!"
    })
    eve_login = await client.post("/api/v1/auth/login", json={
        "email": "eve@test.io",
        "password": "PasswordVault123!"
    })
    eve_token = eve_login.json()["access_token"]
    eve_headers = {"Authorization": f"Bearer {eve_token}"}

    # Encrypted mock payload and envelope
    mock_ciphertext = b"\xde\xad\xbe\xef\xca\xfe\xba\xbe\x01\x02\x03\x04\x05\x06\x07\x08" * 8
    checksum = hashlib.sha256(mock_ciphertext).hexdigest()

    metadata = {
        "original_filename": "top_secret_patent.pdf",
        "file_size": 1024,
        "mime_type": "application/pdf",
        "encryption_algorithm": "AES-256-GCM",
        "nonce": "a1b2c3d4e5f60718293a4b5c",
        "wrapped_dek": "112233445566778899aabbccddeeff00112233445566778899aabbccddeeff00",
        "wrapping_nonce": "f0e1d2c3b4a5968778695a4b",
        "argon2_salt": "0102030405060708090a0b0c0d0e0f10",
        "sha256_checksum": checksum
    }

    # 1. Alice uploads encrypted file
    upload_res = await client.post(
        "/api/v1/files/upload",
        headers=alice_headers,
        data={"metadata": json.dumps(metadata)},
        files={"encrypted_blob": ("ciphertext.enc", mock_ciphertext, "application/octet-stream")}
    )
    assert upload_res.status_code == 201, upload_res.text
    file_record = upload_res.json()
    file_id = file_record["id"]
    assert file_record["original_filename"] == "top_secret_patent.pdf"
    assert file_record["encrypted_size"] == len(mock_ciphertext)

    # 2. Verify list files
    list_res = await client.get("/api/v1/files", headers=alice_headers)
    assert list_res.status_code == 200
    assert len(list_res.json()) == 1

    # 3. Eve tries to download Alice's file (Unauthorized / File Isolation)
    eve_attempt = await client.get(f"/api/v1/files/{file_id}/download", headers=eve_headers)
    assert eve_attempt.status_code in [404, 403], "Eve should not be able to access Alice's file"

    # 4. Eve tries to delete Alice's file
    eve_del_attempt = await client.delete(f"/api/v1/files/{file_id}", headers=eve_headers)
    assert eve_del_attempt.status_code in [404, 403]

    # 5. Alice downloads her encrypted file and receives cryptographic envelope
    alice_download = await client.get(f"/api/v1/files/{file_id}/download", headers=alice_headers)
    assert alice_download.status_code == 200
    assert alice_download.content == mock_ciphertext
    assert alice_download.headers["X-Enc-Nonce"] == metadata["nonce"]
    assert alice_download.headers["X-Enc-Wrapped-DEK"] == metadata["wrapped_dek"]
    assert alice_download.headers["X-Enc-Argon2-Salt"] == metadata["argon2_salt"]

    # 6. Verify ciphertext is NOT plaintext
    assert b"top_secret" not in alice_download.content

    # 7. Alice deletes her file
    del_res = await client.delete(f"/api/v1/files/{file_id}", headers=alice_headers)
    assert del_res.status_code == 200

    # 8. Subsequent download fails with 404
    post_del_download = await client.get(f"/api/v1/files/{file_id}/download", headers=alice_headers)
    assert post_del_download.status_code == 404

@pytest.mark.asyncio
async def test_file_tampering_and_empty_payload(client: AsyncClient):
    # Register and login
    await client.post("/api/v1/auth/register", json={
        "name": "Tamper Test",
        "email": "tamper@test.io",
        "password": "PasswordVault123!",
        "confirm_password": "PasswordVault123!"
    })
    login_res = await client.post("/api/v1/auth/login", json={
        "email": "tamper@test.io",
        "password": "PasswordVault123!"
    })
    token = login_res.json()["access_token"]
    headers = {"Authorization": f"Bearer {token}"}

    mock_ciphertext = b"encrypted_bytes_payload"
    correct_checksum = hashlib.sha256(mock_ciphertext).hexdigest()
    bad_checksum = "0" * 64

    # 1. Test tampering detection via checksum mismatch
    tampered_metadata = {
        "original_filename": "financial_records.xlsx",
        "file_size": 500,
        "nonce": "112233445566778899001122",
        "wrapped_dek": "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
        "wrapping_nonce": "998877665544332211001122",
        "argon2_salt": "00112233445566778899aabbccddeeff",
        "sha256_checksum": bad_checksum # deliberate corrupted checksum
    }

    tamper_res = await client.post(
        "/api/v1/files/upload",
        headers=headers,
        data={"metadata": json.dumps(tampered_metadata)},
        files={"encrypted_blob": ("file.enc", mock_ciphertext, "application/octet-stream")}
    )
    assert tamper_res.status_code == 400
    assert "checksum mismatch" in tamper_res.json()["detail"].lower()

    # 2. Test empty file payload rejection
    empty_metadata = {
        "original_filename": "empty.txt",
        "file_size": 0,
        "nonce": "112233445566778899001122",
        "wrapped_dek": "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
        "wrapping_nonce": "998877665544332211001122",
        "argon2_salt": "00112233445566778899aabbccddeeff",
        "sha256_checksum": hashlib.sha256(b"").hexdigest()
    }
    empty_res = await client.post(
        "/api/v1/files/upload",
        headers=headers,
        data={"metadata": json.dumps(empty_metadata)},
        files={"encrypted_blob": ("empty.enc", b"", "application/octet-stream")}
    )
    assert empty_res.status_code == 400
