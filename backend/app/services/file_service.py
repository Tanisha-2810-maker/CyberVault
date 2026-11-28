import uuid
import hashlib
from typing import List, Optional, Tuple
from fastapi import HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc
from app.models.file import EncryptedFile
from app.models.user import User
from app.schemas.file import FileUploadMetadata
from app.storage.minio_client import storage_service
from app.services.activity_service import log_activity
from app.services.audit_service import record_audit_event

async def upload_encrypted_file(
    db: AsyncSession,
    user: User,
    metadata: FileUploadMetadata,
    encrypted_data: bytes
) -> EncryptedFile:
    if not encrypted_data or len(encrypted_data) == 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Encrypted payload cannot be empty"
        )

    # Verify SHA-256 integrity checksum if provided
    actual_checksum = hashlib.sha256(encrypted_data).hexdigest()
    if metadata.sha256_checksum:
        if actual_checksum.lower() != metadata.sha256_checksum.lower():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Encrypted data integrity checksum mismatch (transmission corrupted)"
            )

    # Enforce user storage quota server-side
    from app.services.enterprise_service import enforce_storage_quota
    await enforce_storage_quota(db, user, len(encrypted_data))

    # Generate a random, cryptographically unpredictable object key
    random_object_key = f"enc_{uuid.uuid4().hex}_{uuid.uuid4().hex[:12]}.bin"

    # Store encrypted bytes in MinIO (or fallback storage)
    encrypted_size = storage_service.upload_encrypted_file(
        object_key=random_object_key,
        data=encrypted_data,
        content_type="application/octet-stream"
    )

    file_record = EncryptedFile(
        owner_id=user.id,
        folder_id=metadata.folder_id,
        original_filename=metadata.original_filename,
        file_size=metadata.file_size,
        encrypted_size=encrypted_size,
        mime_type=metadata.mime_type,
        encrypted_object_key=random_object_key,
        encryption_algorithm=metadata.encryption_algorithm,
        nonce=metadata.nonce,
        wrapped_dek=metadata.wrapped_dek,
        wrapping_nonce=metadata.wrapping_nonce,
        argon2_salt=metadata.argon2_salt,
        sha256_checksum=actual_checksum,
        client_fingerprint=metadata.client_fingerprint,
    )

    db.add(file_record)
    await db.flush()

    await log_activity(
        db=db,
        user_id=user.id,
        action="FILE_UPLOADED_ENCRYPTED",
        file_id=file_record.id,
        file_name=file_record.original_filename,
        details=f"Stored encrypted payload ({encrypted_size} bytes, algorithm: {metadata.encryption_algorithm})"
    )
    await record_audit_event(
        db=db,
        event_type="FILE_UPLOADED_ENCRYPTED",
        user_id=user.id,
        resource_id=file_record.id,
        event_data={"encrypted_size": encrypted_size, "algorithm": metadata.encryption_algorithm},
    )

    return file_record

async def list_user_files(db: AsyncSession, user: User) -> List[EncryptedFile]:
    stmt = (
        select(EncryptedFile)
        .where(EncryptedFile.owner_id == user.id, EncryptedFile.is_deleted.is_(False))
        .order_by(desc(EncryptedFile.created_at))
    )
    result = await db.execute(stmt)
    return list(result.scalars().all())

async def get_file_metadata(db: AsyncSession, user: User, file_id: str) -> EncryptedFile:
    stmt = (
        select(EncryptedFile)
        .where(EncryptedFile.id == file_id, EncryptedFile.owner_id == user.id)
    )
    result = await db.execute(stmt)
    file_record = result.scalar_one_or_none()

    if not file_record:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="File not found or access denied"
        )
    return file_record

async def download_file_payload(db: AsyncSession, user: User, file_id: str) -> Tuple[EncryptedFile, bytes]:
    file_record = await get_file_metadata(db, user, file_id)
    
    try:
        encrypted_bytes = storage_service.download_encrypted_file(file_record.encrypted_object_key)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Failed to retrieve encrypted object from storage: {str(e)}"
        )

    await log_activity(
        db=db,
        user_id=user.id,
        action="FILE_DOWNLOADED_FOR_DECRYPTION",
        file_id=file_record.id,
        file_name=file_record.original_filename,
        details="Encrypted object and envelope retrieved for client-side decryption"
    )

    return file_record, encrypted_bytes

async def delete_user_file(db: AsyncSession, user: User, file_id: str) -> bool:
    file_record = await get_file_metadata(db, user, file_id)
    
    # Remove from storage
    storage_service.delete_encrypted_file(file_record.encrypted_object_key)
    
    filename = file_record.original_filename
    await db.delete(file_record)
    await db.flush()

    await log_activity(
        db=db,
        user_id=user.id,
        action="FILE_DELETED",
        file_id=file_id,
        file_name=filename,
        details="File record and encrypted object deleted permanently"
    )

    return True
