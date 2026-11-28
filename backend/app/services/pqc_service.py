from datetime import datetime, timezone
from typing import List, Optional, Tuple
from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc
from app.models.user import User
from app.models.file import EncryptedFile
from app.models.pqc import UserPublicKey, SharedFile, KeyHistory, DeviceRegistry
from app.schemas.pqc import RegisterPublicKeyRequest, RotateKeyRequest, ShareFileRequest
from app.services.activity_service import log_activity
from app.storage.minio_client import storage_service

def is_expired(expires_at: Optional[datetime]) -> bool:
    """Helper to check expiration safely with naive and aware datetimes."""
    if not expires_at:
        return False
    now = datetime.now(timezone.utc)
    if expires_at.tzinfo is None:
        return expires_at < now.replace(tzinfo=None)
    return expires_at < now

async def register_public_keys(
    db: AsyncSession,
    user: User,
    data: RegisterPublicKeyRequest
) -> UserPublicKey:
    """Register or update user post-quantum public keys."""
    # Check for existing active key
    stmt = select(UserPublicKey).where(
        UserPublicKey.user_id == user.id,
        UserPublicKey.revoked_at.is_(None)
    )
    existing_key = (await db.execute(stmt)).scalar_one_or_none()

    if existing_key:
        # Update existing active key
        existing_key.kem_public_key = data.kem_public_key
        existing_key.signature_public_key = data.signature_public_key
        existing_key.algorithm = data.algorithm
        active_key = existing_key
    else:
        active_key = UserPublicKey(
            user_id=user.id,
            kem_public_key=data.kem_public_key,
            signature_public_key=data.signature_public_key,
            key_version=1,
            algorithm=data.algorithm
        )
        db.add(active_key)
        await db.flush()

        # Add history entry
        history = KeyHistory(
            user_id=user.id,
            key_version=active_key.key_version,
            algorithm=active_key.algorithm,
            status="active"
        )
        db.add(history)

    # Register/update device
    device_stmt = select(DeviceRegistry).where(
        DeviceRegistry.user_id == user.id,
        DeviceRegistry.device_name == data.device_name
    )
    device = (await db.execute(device_stmt)).scalar_one_or_none()
    now = datetime.now(timezone.utc)
    if device:
        device.last_active = now
        device.public_key_reference = f"v{active_key.key_version}"
    else:
        device = DeviceRegistry(
            user_id=user.id,
            device_name=data.device_name,
            public_key_reference=f"v{active_key.key_version}",
            created_at=now,
            last_active=now
        )
        db.add(device)

    await db.flush()

    await log_activity(
        db=db,
        user_id=user.id,
        action="PQC_KEYS_REGISTERED",
        details=f"Registered ML-KEM-768 and ML-DSA-65 keys (v{active_key.key_version}) for device: {data.device_name}"
    )

    return active_key

async def get_user_active_key(db: AsyncSession, user_id: str) -> Optional[UserPublicKey]:
    stmt = select(UserPublicKey).where(
        UserPublicKey.user_id == user_id,
        UserPublicKey.revoked_at.is_(None)
    )
    return (await db.execute(stmt)).scalar_one_or_none()

async def get_public_key_by_email(db: AsyncSession, email: str) -> Tuple[User, UserPublicKey]:
    stmt = select(User).where(User.email == email.lower().strip())
    recipient = (await db.execute(stmt)).scalar_one_or_none()
    if not recipient:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Recipient user with email '{email}' was not found"
        )

    key_stmt = select(UserPublicKey).where(
        UserPublicKey.user_id == recipient.id,
        UserPublicKey.revoked_at.is_(None)
    )
    key = (await db.execute(key_stmt)).scalar_one_or_none()
    if not key:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Recipient '{email}' has not registered post-quantum (ML-KEM-768) public keys yet."
        )

    return recipient, key

async def rotate_public_keys(
    db: AsyncSession,
    user: User,
    data: RotateKeyRequest
) -> UserPublicKey:
    stmt = select(UserPublicKey).where(
        UserPublicKey.user_id == user.id,
        UserPublicKey.revoked_at.is_(None)
    )
    current_key = (await db.execute(stmt)).scalar_one_or_none()

    new_version = (current_key.key_version + 1) if current_key else 1
    now = datetime.now(timezone.utc)

    if current_key:
        current_key.revoked_at = now
        # Update history
        hist_stmt = select(KeyHistory).where(
            KeyHistory.user_id == user.id,
            KeyHistory.key_version == current_key.key_version
        )
        hist = (await db.execute(hist_stmt)).scalar_one_or_none()
        if hist:
            hist.status = "rotated"

    new_key = UserPublicKey(
        user_id=user.id,
        kem_public_key=data.new_kem_public_key,
        signature_public_key=data.new_signature_public_key,
        key_version=new_version,
        algorithm="ML-KEM-768+ML-DSA-65",
        created_at=now
    )
    db.add(new_key)
    await db.flush()

    new_history = KeyHistory(
        user_id=user.id,
        key_version=new_version,
        algorithm="ML-KEM-768+ML-DSA-65",
        status="active",
        created_at=now
    )
    db.add(new_history)

    # Device record
    device_name = data.device_name or "Rotated Key Device"
    device = DeviceRegistry(
        user_id=user.id,
        device_name=device_name,
        public_key_reference=f"v{new_version}",
        created_at=now,
        last_active=now
    )
    db.add(device)
    await db.flush()

    await log_activity(
        db=db,
        user_id=user.id,
        action="PQC_KEYS_ROTATED",
        details=f"Rotated post-quantum keys to version {new_version}"
    )

    return new_key

async def revoke_public_keys(db: AsyncSession, user: User) -> bool:
    stmt = select(UserPublicKey).where(
        UserPublicKey.user_id == user.id,
        UserPublicKey.revoked_at.is_(None)
    )
    current_key = (await db.execute(stmt)).scalar_one_or_none()
    if not current_key:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No active public keys found to revoke"
        )

    now = datetime.now(timezone.utc)
    current_key.revoked_at = now

    hist_stmt = select(KeyHistory).where(
        KeyHistory.user_id == user.id,
        KeyHistory.key_version == current_key.key_version
    )
    hist = (await db.execute(hist_stmt)).scalar_one_or_none()
    if hist:
        hist.status = "revoked"

    await db.flush()

    await log_activity(
        db=db,
        user_id=user.id,
        action="PQC_KEYS_REVOKED",
        details=f"Revoked post-quantum keys (v{current_key.key_version})"
    )
    return True

async def create_file_share(
    db: AsyncSession,
    sender: User,
    data: ShareFileRequest
) -> SharedFile:
    # 1. Verify file exists and belongs to sender
    file_stmt = select(EncryptedFile).where(
        EncryptedFile.id == data.file_id,
        EncryptedFile.owner_id == sender.id
    )
    file_record = (await db.execute(file_stmt)).scalar_one_or_none()
    if not file_record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="File not found or access denied (you must own the file to share it)"
        )

    # 2. Verify recipient
    recipient, recipient_key = await get_public_key_by_email(db, data.recipient_email)
    if recipient.id == sender.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot share file with yourself"
        )

    # 3. Check for existing active share of the same file
    existing_stmt = select(SharedFile).where(
        SharedFile.file_id == data.file_id,
        SharedFile.recipient_id == recipient.id,
        SharedFile.status == "active"
    )
    existing_share = (await db.execute(existing_stmt)).scalar_one_or_none()
    if existing_share:
        # Update existing share
        existing_share.encrypted_key_envelope = data.encrypted_key_envelope
        existing_share.encapsulated_key = data.encapsulated_key
        existing_share.signature = data.signature
        existing_share.permission = data.permission
        existing_share.expires_at = data.expires_at
        existing_share.created_at = datetime.now(timezone.utc)
        share_record = existing_share
    else:
        share_record = SharedFile(
            file_id=data.file_id,
            sender_id=sender.id,
            recipient_id=recipient.id,
            encrypted_key_envelope=data.encrypted_key_envelope,
            encapsulated_key=data.encapsulated_key,
            signature=data.signature,
            permission=data.permission,
            expires_at=data.expires_at,
            status="active"
        )
        db.add(share_record)

    await db.flush()

    await log_activity(
        db=db,
        user_id=sender.id,
        action="FILE_SHARED_PQC",
        file_id=file_record.id,
        file_name=file_record.original_filename,
        details=f"Shared with {recipient.email} using ML-KEM-768 encapsulation and ML-DSA-65 signature"
    )

    return share_record

async def list_shares_by_me(db: AsyncSession, sender: User) -> List[SharedFile]:
    stmt = (
        select(SharedFile)
        .where(SharedFile.sender_id == sender.id)
        .order_by(desc(SharedFile.created_at))
    )
    result = await db.execute(stmt)
    return list(result.scalars().all())

async def list_shares_with_me(db: AsyncSession, recipient: User) -> List[SharedFile]:
    stmt = (
        select(SharedFile)
        .where(SharedFile.recipient_id == recipient.id)
        .order_by(desc(SharedFile.created_at))
    )
    result = await db.execute(stmt)
    shares = list(result.scalars().all())

    # Update expired statuses
    for s in shares:
        if s.status == "active" and is_expired(s.expires_at):
            s.status = "expired"

    await db.flush()
    return shares

async def get_share_detail(db: AsyncSession, user: User, share_id: str) -> SharedFile:
    stmt = select(SharedFile).where(SharedFile.id == share_id)
    share = (await db.execute(stmt)).scalar_one_or_none()
    if not share:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Shared file record not found"
        )

    # Check access permission
    if share.sender_id != user.id and share.recipient_id != user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Access denied to this shared file record"
        )

    if share.status == "active" and is_expired(share.expires_at):
        share.status = "expired"
        await db.flush()

    return share

async def revoke_file_share(db: AsyncSession, sender: User, share_id: str) -> bool:
    stmt = select(SharedFile).where(
        SharedFile.id == share_id,
        SharedFile.sender_id == sender.id
    )
    share = (await db.execute(stmt)).scalar_one_or_none()
    if not share:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Share record not found or access denied"
        )

    share.status = "revoked"
    await db.flush()

    await log_activity(
        db=db,
        user_id=sender.id,
        action="FILE_SHARE_REVOKED",
        file_id=share.file_id,
        details=f"Revoked file sharing access for share ID {share_id}"
    )
    return True

async def download_shared_file_payload(
    db: AsyncSession,
    user: User,
    share_id: str
) -> Tuple[SharedFile, EncryptedFile, bytes]:
    share = await get_share_detail(db, user, share_id)

    if share.recipient_id != user.id and share.sender_id != user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You do not have access to this shared file"
        )

    if share.status != "active":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Shared file access is {share.status}"
        )

    if is_expired(share.expires_at):
        share.status = "expired"
        await db.flush()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Shared file access invitation has expired"
        )

    file_stmt = select(EncryptedFile).where(EncryptedFile.id == share.file_id)
    file_record = (await db.execute(file_stmt)).scalar_one_or_none()
    if not file_record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Underlying encrypted file was deleted by owner"
        )

    encrypted_bytes = storage_service.download_encrypted_file(file_record.encrypted_object_key)

    await log_activity(
        db=db,
        user_id=user.id,
        action="SHARED_FILE_DOWNLOADED",
        file_id=file_record.id,
        file_name=file_record.original_filename,
        details=f"Downloaded shared file using ML-KEM-768 decapsulation envelope (Share ID: {share.id})"
    )

    return share, file_record, encrypted_bytes
