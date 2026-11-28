import json
from datetime import datetime, timedelta, timezone
from typing import List
from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy import select, desc
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.core.database import get_db
from app.core.security import decode_access_token, hash_password
from app.core.totp import (
    build_otpauth_uri,
    decrypt_totp_secret,
    encrypt_totp_secret,
    generate_recovery_codes,
    generate_totp_secret,
    hash_token,
    verify_totp_code,
)
from app.models.user import User
from app.models.vault_v3 import PasswordResetToken, UserSession
from app.schemas.vault_v3 import (
    MfaVerifyRequest,
    PasswordResetConfirmRequest,
    PasswordResetRequest,
    SessionResponse,
)
from app.services.audit_service import record_audit_event
from app.services.enterprise_service import create_notification

router = APIRouter(prefix="/account", tags=["Account Security, MFA & Sessions"])


@router.get("/mfa/status")
async def get_mfa_status(current_user: User = Depends(get_current_user)):
    hashes = json.loads(current_user.mfa_recovery_hashes or "[]")
    return {
        "mfa_enabled": current_user.mfa_enabled,
        "recovery_codes_remaining": len(hashes),
    }


@router.post("/mfa/setup")
async def setup_mfa(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    if current_user.mfa_enabled:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA is already enabled")

    secret = generate_totp_secret()
    current_user.mfa_secret_enc = encrypt_totp_secret(secret)
    await db.flush()

    return {
        "secret": secret,
        "otpauth_uri": build_otpauth_uri(secret, current_user.email),
    }


@router.post("/mfa/enable")
async def enable_mfa(
    data: MfaVerifyRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    if not current_user.mfa_secret_enc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Initialize MFA setup first")

    secret = decrypt_totp_secret(current_user.mfa_secret_enc)
    if not verify_totp_code(secret, data.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid 6-digit TOTP verification code")

    plain_codes, hashed_codes = generate_recovery_codes(8)
    current_user.mfa_enabled = True
    current_user.mfa_recovery_hashes = json.dumps(hashed_codes)
    await db.flush()

    await record_audit_event(db, "MFA_ENABLED", user_id=current_user.id, resource_id=current_user.id)
    await create_notification(
        db,
        current_user.id,
        "Two-Factor Authentication Enabled",
        "TOTP MFA is now protecting your CyberVault account.",
        category="security",
        severity="success",
        target_page="security",
    )
    return {"mfa_enabled": True, "recovery_codes": plain_codes}


@router.post("/mfa/disable")
async def disable_mfa(
    data: MfaVerifyRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    if not current_user.mfa_enabled or not current_user.mfa_secret_enc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="MFA is not enabled")

    secret = decrypt_totp_secret(current_user.mfa_secret_enc)
    if not verify_totp_code(secret, data.code):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid TOTP verification code")

    current_user.mfa_enabled = False
    current_user.mfa_secret_enc = None
    current_user.mfa_recovery_hashes = None
    await db.flush()

    await record_audit_event(db, "MFA_DISABLED", user_id=current_user.id, resource_id=current_user.id)
    await create_notification(
        db,
        current_user.id,
        "Two-Factor Authentication Disabled",
        "TOTP MFA was disabled on your account.",
        category="security",
        severity="warning",
        target_page="security",
    )
    return {"mfa_enabled": False}


# ---------------------------------------------------------------------------
# Active Sessions Management
# ---------------------------------------------------------------------------
@router.get("/sessions", response_model=List[SessionResponse])
async def list_active_sessions(
    request: Request,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    token = None
    auth_hdr = request.headers.get("Authorization", "")
    if auth_hdr.startswith("Bearer "):
        token = auth_hdr.split(" ", 1)[1]
    else:
        token = request.cookies.get("cybervault_session")
    payload = decode_access_token(token) if token else None
    current_jti = payload.get("jti") if payload else None

    sessions = list(
        (
            await db.execute(
                select(UserSession)
                .where(UserSession.user_id == current_user.id)
                .order_by(desc(UserSession.last_active))
            )
        )
        .scalars()
        .all()
    )
    return [
        SessionResponse(
            id=s.id,
            device_label=s.device_label,
            ip_address=s.ip_address,
            is_revoked=s.is_revoked,
            is_current=(s.token_jti == current_jti),
            created_at=s.created_at,
            last_active=s.last_active,
            expires_at=s.expires_at,
        )
        for s in sessions
    ]


@router.post("/sessions/{session_id}/revoke")
async def revoke_session(
    session_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    sess = (
        await db.execute(
            select(UserSession).where(UserSession.id == session_id, UserSession.user_id == current_user.id)
        )
    ).scalar_one_or_none()
    if not sess:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Session not found")
    sess.is_revoked = True
    await db.flush()
    await record_audit_event(db, "SESSION_REVOKED", user_id=current_user.id, resource_id=sess.id)
    return {"message": "Session revoked"}


@router.post("/sessions/revoke-all")
async def revoke_all_sessions(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    sessions = list(
        (
            await db.execute(
                select(UserSession).where(UserSession.user_id == current_user.id, UserSession.is_revoked.is_(False))
            )
        )
        .scalars()
        .all()
    )
    for s in sessions:
        s.is_revoked = True
    await db.flush()
    await record_audit_event(db, "ALL_SESSIONS_REVOKED", user_id=current_user.id)
    return {"revoked_count": len(sessions)}


# ---------------------------------------------------------------------------
# Privacy-Preserving Password Reset
# ---------------------------------------------------------------------------
@router.post("/password-reset/request")
async def request_password_reset(
    data: PasswordResetRequest,
    db: AsyncSession = Depends(get_db),
):
    """
    Always returns a uniform response regardless of whether the email exists.
    Zero-knowledge note: resetting an account password does NOT recover encrypted files
    protected by the user's separate client-side Vault Passphrase.
    """
    import secrets
    user = (await db.execute(select(User).where(User.email == data.email.lower().strip()))).scalar_one_or_none()
    if user:
        raw_token = secrets.token_urlsafe(32)
        db.add(PasswordResetToken(
            user_id=user.id,
            token_hash=hash_token(raw_token),
            expires_at=datetime.now(timezone.utc) + timedelta(minutes=30),
        ))
        await db.flush()
        await record_audit_event(db, "PASSWORD_RESET_REQUESTED", user_id=user.id)
    return {
        "message": "If an account with that email exists, password reset instructions have been processed.",
        "zero_knowledge_notice": "Resetting your login password does not reset or recover your client-side Vault Passphrase.",
    }


@router.post("/password-reset/confirm")
async def confirm_password_reset(
    data: PasswordResetConfirmRequest,
    db: AsyncSession = Depends(get_db),
):
    t_hash = hash_token(data.token)
    rec = (await db.execute(select(PasswordResetToken).where(PasswordResetToken.token_hash == t_hash))).scalar_one_or_none()
    if not rec or rec.used:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid or already used reset token")

    exp = rec.expires_at.replace(tzinfo=timezone.utc) if rec.expires_at.tzinfo is None else rec.expires_at
    if exp < datetime.now(timezone.utc):
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Reset token has expired")

    user = await db.get(User, rec.user_id)
    if not user:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")

    user.password_hash = hash_password(data.new_password)
    rec.used = True
    await db.flush()
    await record_audit_event(db, "PASSWORD_RESET_COMPLETED", user_id=user.id)
    return {"message": "Password updated successfully"}
