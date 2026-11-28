import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Optional, Tuple
from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.core.security import hash_password, verify_password, create_access_token
from app.core.totp import decrypt_totp_secret, verify_totp_code
from app.models.user import User
from app.models.vault_v3 import UserSession
from app.schemas.auth import UserRegister, UserLogin
from app.services.activity_service import log_activity
from app.services.audit_service import record_audit_event
from app.services.enterprise_service import create_notification
from app.core.config import settings

async def register_user(db: AsyncSession, data: UserRegister) -> User:
    # Check if email is already taken
    stmt = select(User).where(User.email == data.email.lower())
    existing = (await db.execute(stmt)).scalar_one_or_none()
    if existing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="An account with this email address already exists"
        )

    # Hash password with Argon2id
    pwd_hash = hash_password(data.password)

    user = User(
        name=data.name.strip(),
        email=data.email.lower().strip(),
        password_hash=pwd_hash
    )
    db.add(user)
    await db.flush()

    await log_activity(
        db=db,
        user_id=user.id,
        action="USER_REGISTERED",
        details="User account registered successfully"
    )
    await record_audit_event(
        db=db,
        event_type="USER_REGISTERED",
        user_id=user.id,
        resource_id=user.id,
    )

    return user

async def authenticate_user(
    db: AsyncSession,
    data: UserLogin,
    ip_address: str = "unknown",
    user_agent: str = "Web Browser",
) -> Tuple[User, str]:
    stmt = select(User).where(User.email == data.email.lower().strip())
    user = (await db.execute(stmt)).scalar_one_or_none()
    
    if not user or not verify_password(data.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Check MFA if enabled
    if user.mfa_enabled and user.mfa_secret_enc:
        if not data.mfa_code:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="MFA_REQUIRED",
                headers={"WWW-Authenticate": "Bearer"},
            )
        secret = decrypt_totp_secret(user.mfa_secret_enc)
        valid_totp = verify_totp_code(secret, data.mfa_code)
        if not valid_totp:
            # Check single-use recovery codes
            code_hash = hashlib.sha256(data.mfa_code.strip().upper().encode("utf-8")).hexdigest()
            stored_hashes = json.loads(user.mfa_recovery_hashes or "[]")
            if code_hash in stored_hashes:
                stored_hashes.remove(code_hash)
                user.mfa_recovery_hashes = json.dumps(stored_hashes)
            else:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Invalid MFA verification code",
                    headers={"WWW-Authenticate": "Bearer"},
                )

    user.failed_login_attempts = 0
    jti = uuid.uuid4().hex
    expires = timedelta(days=7) if data.remember_me else timedelta(minutes=settings.ACCESS_TOKEN_EXPIRE_MINUTES)
    token = create_access_token(data={"sub": user.id, "email": user.email, "jti": jti}, expires_delta=expires)

    now = datetime.now(timezone.utc)
    db.add(UserSession(
        user_id=user.id,
        token_jti=jti,
        device_label=user_agent[:120] if user_agent else "Web Browser",
        ip_address=ip_address,
        created_at=now,
        last_active=now,
        expires_at=now + expires,
    ))

    await log_activity(
        db=db,
        user_id=user.id,
        action="USER_LOGGED_IN",
        details="User session authenticated successfully"
    )
    await record_audit_event(
        db=db,
        event_type="USER_LOGGED_IN",
        user_id=user.id,
        resource_id=user.id,
        event_data={"ip": ip_address},
    )
    await create_notification(
        db=db,
        user_id=user.id,
        title="New Session Authenticated",
        message=f"Login detected from {ip_address} ({user_agent[:60]}).",
        category="security",
        severity="info",
        target_page="devices",
    )

    return user, token
