from typing import List
from fastapi import APIRouter, Depends, HTTPException, status, Response
from fastapi.responses import Response as RawResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.core.database import get_db
from app.api.deps import get_current_user
from app.models.user import User
from app.models.file import EncryptedFile
from app.models.pqc import SharedFile, UserPublicKey
from app.schemas.pqc import ShareFileRequest, SharedFileResponse
from app.services.pqc_service import (
    create_file_share,
    list_shares_by_me,
    list_shares_with_me,
    get_share_detail,
    revoke_file_share,
    download_shared_file_payload
)

router = APIRouter(prefix="/shares", tags=["Post-Quantum Secure File Sharing"])

async def build_shared_file_response(db: AsyncSession, share: SharedFile) -> SharedFileResponse:
    # Load related models if not eagerly loaded
    file_record = await db.get(EncryptedFile, share.file_id)
    sender = await db.get(User, share.sender_id)
    recipient = await db.get(User, share.recipient_id)

    # Get all sender ML-DSA public keys
    all_keys_stmt = select(UserPublicKey).where(
        UserPublicKey.user_id == share.sender_id
    ).order_by(UserPublicKey.key_version.desc())
    all_sender_keys = list((await db.execute(all_keys_stmt)).scalars().all())

    # Get sender's ML-DSA public key that signed this share envelope (active at creation time)
    sender_key_stmt = select(UserPublicKey).where(
        UserPublicKey.user_id == share.sender_id,
        UserPublicKey.created_at <= share.created_at
    ).order_by(UserPublicKey.key_version.desc())
    sender_key = (await db.execute(sender_key_stmt)).scalars().first()
    if not sender_key and all_sender_keys:
        sender_key = all_sender_keys[-1] # fallback to oldest key

    return SharedFileResponse(
        id=share.id,
        file_id=share.file_id,
        file_name=file_record.original_filename if file_record else "Unknown",
        file_size=file_record.file_size if file_record else 0,
        mime_type=file_record.mime_type if file_record else "application/octet-stream",
        file_nonce=file_record.nonce if file_record else "",
        sender_id=share.sender_id,
        sender_name=sender.name if sender else "Unknown",
        sender_email=sender.email if sender else "Unknown",
        recipient_id=share.recipient_id,
        recipient_name=recipient.name if recipient else "Unknown",
        recipient_email=recipient.email if recipient else "Unknown",
        encrypted_key_envelope=share.encrypted_key_envelope,
        encapsulated_key=share.encapsulated_key,
        signature=share.signature,
        sender_signature_public_key=sender_key.signature_public_key if sender_key else "",
        sender_signature_public_keys=[k.signature_public_key for k in all_sender_keys],
        permission=share.permission,
        expires_at=share.expires_at,
        status=share.status,
        created_at=share.created_at
    )

@router.post("", response_model=SharedFileResponse, status_code=status.HTTP_201_CREATED)
async def share_file(
    data: ShareFileRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    share = await create_file_share(db, current_user, data)
    return await build_shared_file_response(db, share)

@router.get("/shared-by-me", response_model=List[SharedFileResponse])
async def get_shares_by_me(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    shares = await list_shares_by_me(db, current_user)
    return [await build_shared_file_response(db, s) for s in shares]

@router.get("/shared-with-me", response_model=List[SharedFileResponse])
async def get_shares_with_me(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    shares = await list_shares_with_me(db, current_user)
    return [await build_shared_file_response(db, s) for s in shares]

@router.get("/{share_id}", response_model=SharedFileResponse)
async def get_share(
    share_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    share = await get_share_detail(db, current_user, share_id)
    return await build_shared_file_response(db, share)

@router.get("/{share_id}/download")
async def download_shared_file(
    share_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    share, file_record, encrypted_bytes = await download_shared_file_payload(db, current_user, share_id)

    # Get all sender ML-DSA public keys
    all_keys_stmt = select(UserPublicKey).where(
        UserPublicKey.user_id == share.sender_id
    ).order_by(UserPublicKey.key_version.desc())
    all_sender_keys = list((await db.execute(all_keys_stmt)).scalars().all())

    # Get sender's ML-DSA verification key that was valid when this share was created
    sender_key_stmt = select(UserPublicKey).where(
        UserPublicKey.user_id == share.sender_id,
        UserPublicKey.created_at <= share.created_at
    ).order_by(UserPublicKey.key_version.desc())
    sender_key = (await db.execute(sender_key_stmt)).scalars().first()
    if not sender_key and all_sender_keys:
        sender_key = all_sender_keys[-1]

    candidate_pks_header = ",".join([k.signature_public_key for k in all_sender_keys])

    headers = {
        "Content-Disposition": f'attachment; filename="{file_record.original_filename}.enc"',
        "Content-Type": "application/octet-stream",
        "X-Original-Filename": file_record.original_filename,
        "X-Original-Size": str(file_record.file_size),
        "X-Encrypted-Size": str(file_record.encrypted_size),
        "X-Mime-Type": file_record.mime_type,
        "X-Enc-Algorithm": file_record.encryption_algorithm,
        "X-File-Nonce": file_record.nonce,
        "X-Share-Id": share.id,
        "X-Share-Encrypted-Envelope": share.encrypted_key_envelope,
        "X-Share-Encapsulated-Key": share.encapsulated_key,
        "X-Share-Signature": share.signature,
        "X-Sender-DSA-Public-Key": sender_key.signature_public_key if sender_key else "",
        "X-Sender-DSA-Public-Keys": candidate_pks_header,
        "Access-Control-Expose-Headers": (
            "Content-Disposition, X-Original-Filename, X-Original-Size, "
            "X-Encrypted-Size, X-Mime-Type, X-Enc-Algorithm, X-File-Nonce, "
            "X-Share-Id, X-Share-Encrypted-Envelope, X-Share-Encapsulated-Key, "
            "X-Share-Signature, X-Sender-DSA-Public-Key, X-Sender-DSA-Public-Keys"
        )
    }

    return RawResponse(
        content=encrypted_bytes,
        media_type="application/octet-stream",
        headers=headers
    )

@router.post("/{share_id}/revoke")
async def revoke_share(
    share_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    await revoke_file_share(db, current_user, share_id)
    return {"message": "File sharing access revoked successfully. Recipient can no longer download the file."}
