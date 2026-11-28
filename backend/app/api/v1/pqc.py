from typing import List, Optional
from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.core.database import get_db
from app.api.deps import get_current_user
from app.models.user import User
from app.models.pqc import UserPublicKey, DeviceRegistry, KeyHistory
from app.schemas.pqc import (
    RegisterPublicKeyRequest,
    UserPublicKeyResponse,
    RotateKeyRequest,
    DeviceResponse,
    KeyHistoryResponse
)
from app.services.pqc_service import (
    register_public_keys,
    get_user_active_key,
    get_public_key_by_email,
    rotate_public_keys,
    revoke_public_keys
)

router = APIRouter(prefix="/pqc", tags=["Post-Quantum Cryptography & Key Management"])

@router.post("/keys", response_model=UserPublicKeyResponse, status_code=status.HTTP_201_CREATED)
async def register_keys(
    data: RegisterPublicKeyRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    key = await register_public_keys(db, current_user, data)
    return UserPublicKeyResponse(
        id=key.id,
        user_id=key.user_id,
        user_email=current_user.email,
        user_name=current_user.name,
        kem_public_key=key.kem_public_key,
        signature_public_key=key.signature_public_key,
        key_version=key.key_version,
        algorithm=key.algorithm,
        created_at=key.created_at,
        revoked_at=key.revoked_at
    )

@router.get("/keys/me", response_model=Optional[UserPublicKeyResponse])
async def get_my_active_key(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    key = await get_user_active_key(db, current_user.id)
    if not key:
        return None
    return UserPublicKeyResponse(
        id=key.id,
        user_id=key.user_id,
        user_email=current_user.email,
        user_name=current_user.name,
        kem_public_key=key.kem_public_key,
        signature_public_key=key.signature_public_key,
        key_version=key.key_version,
        algorithm=key.algorithm,
        created_at=key.created_at,
        revoked_at=key.revoked_at
    )

@router.get("/keys/user/{email}", response_model=UserPublicKeyResponse)
async def get_recipient_key(
    email: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    recipient, key = await get_public_key_by_email(db, email)
    return UserPublicKeyResponse(
        id=key.id,
        user_id=recipient.id,
        user_email=recipient.email,
        user_name=recipient.name,
        kem_public_key=key.kem_public_key,
        signature_public_key=key.signature_public_key,
        key_version=key.key_version,
        algorithm=key.algorithm,
        created_at=key.created_at,
        revoked_at=key.revoked_at
    )

@router.post("/keys/rotate", response_model=UserPublicKeyResponse)
async def rotate_keys(
    data: RotateKeyRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    new_key = await rotate_public_keys(db, current_user, data)
    return UserPublicKeyResponse(
        id=new_key.id,
        user_id=new_key.user_id,
        user_email=current_user.email,
        user_name=current_user.name,
        kem_public_key=new_key.kem_public_key,
        signature_public_key=new_key.signature_public_key,
        key_version=new_key.key_version,
        algorithm=new_key.algorithm,
        created_at=new_key.created_at,
        revoked_at=new_key.revoked_at
    )

@router.post("/keys/revoke")
async def revoke_keys(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    await revoke_public_keys(db, current_user)
    return {"message": "Active post-quantum keys revoked successfully. Future file sharing requests will be blocked."}

@router.get("/devices", response_model=List[DeviceResponse])
async def list_devices(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    stmt = select(DeviceRegistry).where(DeviceRegistry.user_id == current_user.id)
    devices = (await db.execute(stmt)).scalars().all()
    return list(devices)

@router.get("/history", response_model=List[KeyHistoryResponse])
async def list_key_history(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    stmt = select(KeyHistory).where(KeyHistory.user_id == current_user.id).order_by(KeyHistory.key_version.desc())
    history = (await db.execute(stmt)).scalars().all()
    return list(history)
