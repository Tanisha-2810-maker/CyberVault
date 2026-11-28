import pytest
from httpx import AsyncClient

@pytest.mark.asyncio
async def test_user_registration_and_login(client: AsyncClient):
    # 1. Register a new user
    register_payload = {
        "name": "Alice Cyber",
        "email": "alice@cybervault.io",
        "password": "SecurePassword123!",
        "confirm_password": "SecurePassword123!"
    }
    res = await client.post("/api/v1/auth/register", json=register_payload)
    assert res.status_code == 201, res.text
    data = res.json()
    assert data["name"] == "Alice Cyber"
    assert data["email"] == "alice@cybervault.io"
    assert "password" not in data
    assert "password_hash" not in data

    # 2. Reject duplicate email
    dup_res = await client.post("/api/v1/auth/register", json=register_payload)
    assert dup_res.status_code == 400
    assert "already exists" in dup_res.json()["detail"]

    # 3. Reject password mismatch
    mismatch_payload = {
        "name": "Bob",
        "email": "bob@cybervault.io",
        "password": "Password123!",
        "confirm_password": "DifferentPassword456!"
    }
    mismatch_res = await client.post("/api/v1/auth/register", json=mismatch_payload)
    assert mismatch_res.status_code == 422

    # 4. Login with correct credentials
    login_payload = {
        "email": "alice@cybervault.io",
        "password": "SecurePassword123!",
        "remember_me": True
    }
    login_res = await client.post("/api/v1/auth/login", json=login_payload)
    assert login_res.status_code == 200
    login_data = login_res.json()
    assert "access_token" in login_data
    assert "cybervault_session" in login_res.cookies

    token = login_data["access_token"]

    # 5. Get current profile using Bearer token
    me_res = await client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me_res.status_code == 200
    assert me_res.json()["email"] == "alice@cybervault.io"

    # 6. Reject wrong password
    bad_login = await client.post("/api/v1/auth/login", json={
        "email": "alice@cybervault.io",
        "password": "WrongPassword!"
    })
    assert bad_login.status_code == 401
