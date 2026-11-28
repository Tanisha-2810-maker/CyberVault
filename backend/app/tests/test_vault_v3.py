import hashlib
import pytest
from httpx import AsyncClient
from sqlalchemy import select

from app.core.totp import _hotp
from app.models.user import User


async def _register_and_login(client: AsyncClient, name: str, email: str):
    await client.post("/api/v1/auth/register", json={
        "name": name,
        "email": email,
        "password": "StrongV3Password!2026",
        "confirm_password": "StrongV3Password!2026",
    })
    res = await client.post("/api/v1/auth/login", json={
        "email": email,
        "password": "StrongV3Password!2026",
    })
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


@pytest.mark.asyncio
async def test_mfa_totp_recovery_and_sessions(client: AsyncClient):
    headers = await _register_and_login(client, "MFA User", "mfa.user@test.io")

    # 1. Setup MFA
    setup_res = await client.post("/api/v1/account/mfa/setup", headers=headers)
    assert setup_res.status_code == 200
    secret = setup_res.json()["secret"]
    assert "otpauth://totp/" in setup_res.json()["otpauth_uri"]

    # Generate valid 6-digit TOTP code for current 30s step
    import time
    code = _hotp(secret, int(time.time() // 30))

    # 2. Enable MFA -> returns 8 recovery codes
    enable_res = await client.post("/api/v1/account/mfa/enable", headers=headers, json={"code": code})
    assert enable_res.status_code == 200
    recovery_codes = enable_res.json()["recovery_codes"]
    assert len(recovery_codes) == 8

    # 3. Login without mfa_code -> MFA_REQUIRED
    no_mfa = await client.post("/api/v1/auth/login", json={
        "email": "mfa.user@test.io",
        "password": "StrongV3Password!2026",
    })
    assert no_mfa.status_code == 401
    assert no_mfa.json()["detail"] == "MFA_REQUIRED"

    # 4. Login with valid TOTP code -> succeeds
    ok_mfa = await client.post("/api/v1/auth/login", json={
        "email": "mfa.user@test.io",
        "password": "StrongV3Password!2026",
        "mfa_code": _hotp(secret, int(time.time() // 30)),
    })
    assert ok_mfa.status_code == 200
    new_headers = {"Authorization": f"Bearer {ok_mfa.json()['access_token']}"}

    # 5. Login with single-use recovery code -> succeeds once, fails second time
    rec_ok = await client.post("/api/v1/auth/login", json={
        "email": "mfa.user@test.io",
        "password": "StrongV3Password!2026",
        "mfa_code": recovery_codes[0],
    })
    assert rec_ok.status_code == 200
    rec_reuse = await client.post("/api/v1/auth/login", json={
        "email": "mfa.user@test.io",
        "password": "StrongV3Password!2026",
        "mfa_code": recovery_codes[0],
    })
    assert rec_reuse.status_code == 401

    # 6. Active sessions listing & revocation
    sess_res = await client.get("/api/v1/account/sessions", headers=new_headers)
    assert sess_res.status_code == 200
    sessions = sess_res.json()
    assert len(sessions) >= 2
    current_sess = next(s for s in sessions if s["is_current"])

    rev_res = await client.post(f"/api/v1/account/sessions/{current_sess['id']}/revoke", headers=new_headers)
    assert rev_res.status_code == 200

    # Revoked session token must now be rejected
    denied = await client.get("/api/v1/account/mfa/status", headers=new_headers)
    assert denied.status_code == 401

    # 7. Privacy-preserving password reset (uniform for existing and non-existing email)
    pr1 = await client.post("/api/v1/account/password-reset/request", json={"email": "mfa.user@test.io"})
    pr2 = await client.post("/api/v1/account/password-reset/request", json={"email": "nobody@test.io"})
    assert pr1.status_code == 200 and pr2.status_code == 200
    assert pr1.json()["message"] == pr2.json()["message"]


@pytest.mark.asyncio
async def test_folders_recycle_bin_share_links_notifications_and_quotas(client: AsyncClient):
    headers = await _register_and_login(client, "Enterprise User", "ent.user@test.io")
    other_headers = await _register_and_login(client, "Other User", "other.ent@test.io")

    # 1. Create & rename folder
    fld_res = await client.post("/api/v1/enterprise/folders", headers=headers, json={"name": "Tax 2026"})
    assert fld_res.status_code == 201
    folder_id = fld_res.json()["id"]

    ren_res = await client.patch(f"/api/v1/enterprise/folders/{folder_id}", headers=headers, json={"name": "Legal 2026"})
    assert ren_res.status_code == 200
    assert ren_res.json()["name"] == "Legal 2026"

    # 2. Upload file into folder
    ct = b"Encrypted_Enterprise_Payload_Bytes"
    meta = {
        "original_filename": "contract.pdf",
        "file_size": 512,
        "mime_type": "application/pdf",
        "encryption_algorithm": "AES-256-GCM",
        "nonce": "112233445566778899aabbcc",
        "wrapped_dek": "aa" * 32,
        "wrapping_nonce": "998877665544332211001122",
        "argon2_salt": "00112233445566778899aabbccddeeff",
        "sha256_checksum": hashlib.sha256(ct).hexdigest(),
        "folder_id": folder_id,
    }
    import json
    up_res = await client.post(
        "/api/v1/files/upload",
        headers=headers,
        data={"metadata": json.dumps(meta)},
        files={"encrypted_blob": ("contract.enc", ct, "application/octet-stream")},
    )
    assert up_res.status_code == 201
    file_id = up_res.json()["id"]
    assert up_res.json()["folder_id"] == folder_id

    # Cross-user folder access must fail
    assert (await client.post(f"/api/v1/enterprise/files/{file_id}/star", headers=other_headers)).status_code == 404

    # 3. Star file
    star_res = await client.post(f"/api/v1/enterprise/files/{file_id}/star", headers=headers)
    assert star_res.status_code == 200
    assert star_res.json()["is_starred"] is True

    # 4. External Share Link (password-protected + one-time)
    link_res = await client.post("/api/v1/enterprise/share-links", headers=headers, json={
        "file_id": file_id,
        "password": "LinkSecretPassword!",
        "one_time": True,
        "expires_hours": 24,
    })
    assert link_res.status_code == 201
    token = link_res.json()["access_token"]
    link_id = link_res.json()["id"]

    # Wrong password rejected
    bad_pw = await client.post(f"/api/v1/enterprise/share-links/access/{token}", json={"password": "wrong"})
    assert bad_pw.status_code == 401

    # Correct password succeeds once, second attempt rejected (one_time=True)
    ok_link = await client.post(f"/api/v1/enterprise/share-links/access/{token}", json={"password": "LinkSecretPassword!"})
    assert ok_link.status_code == 200
    assert ok_link.json()["file_id"] == file_id
    second_use = await client.post(f"/api/v1/enterprise/share-links/access/{token}", json={"password": "LinkSecretPassword!"})
    assert second_use.status_code == 410

    # Revoke link
    assert (await client.post(f"/api/v1/enterprise/share-links/{link_id}/revoke", headers=headers)).status_code == 200

    # 5. Recycle Bin (soft delete -> list -> restore -> soft delete -> permanent delete)
    assert (await client.post(f"/api/v1/enterprise/files/{file_id}/trash", headers=headers)).status_code == 200
    assert len((await client.get("/api/v1/files", headers=headers)).json()) == 0
    assert len((await client.get("/api/v1/enterprise/recycle-bin", headers=headers)).json()) == 1

    assert (await client.post(f"/api/v1/enterprise/recycle-bin/{file_id}/restore", headers=headers)).status_code == 200
    assert len((await client.get("/api/v1/files", headers=headers)).json()) == 1

    assert (await client.post(f"/api/v1/enterprise/files/{file_id}/trash", headers=headers)).status_code == 200
    assert (await client.delete(f"/api/v1/enterprise/recycle-bin/{file_id}", headers=headers)).status_code == 200
    assert len((await client.get("/api/v1/enterprise/recycle-bin", headers=headers)).json()) == 0

    # 6. Storage Usage, Notifications & Security Center Overview
    usage = await client.get("/api/v1/enterprise/storage/usage", headers=headers)
    assert usage.status_code == 200
    assert usage.json()["quota_bytes"] == 1073741824

    notifs = await client.get("/api/v1/enterprise/notifications", headers=headers)
    assert notifs.status_code == 200
    assert len(notifs.json()) >= 1
    assert (await client.post("/api/v1/enterprise/notifications/read-all", headers=headers)).status_code == 200

    sec_ov = await client.get("/api/v1/enterprise/security/overview", headers=headers)
    assert sec_ov.status_code == 200
    assert sec_ov.json()["measurable_checks"]["total"] == 4
