import json
from typing import List
from fastapi import APIRouter, Depends, UploadFile, File, Form, HTTPException, Response, status
from fastapi.responses import Response as RawResponse
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.database import get_db
from app.core.config import settings
from app.api.deps import get_current_user
from app.models.user import User
from app.schemas.file import FileResponse, FileUploadMetadata
from app.services.file_service import (
    upload_encrypted_file,
    list_user_files,
    get_file_metadata,
    download_file_payload,
    delete_user_file
)

router = APIRouter(prefix="/files", tags=["Files"])

@router.post("/upload", response_model=FileResponse, status_code=status.HTTP_201_CREATED)
async def upload_file(
    metadata: str = Form(..., description="JSON string containing FileUploadMetadata"),
    encrypted_blob: UploadFile = File(..., description="Client-side encrypted file payload"),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    try:
        meta_dict = json.loads(metadata)
        meta_obj = FileUploadMetadata(**meta_dict)
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Invalid cryptographic metadata envelope: {str(e)}"
        )

    # Read encrypted binary payload
    contents = await encrypted_blob.read()
    
    # Check max file size limit
    max_bytes = settings.MAX_UPLOAD_SIZE_MB * 1024 * 1024
    if len(contents) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Encrypted payload exceeds maximum permitted size of {settings.MAX_UPLOAD_SIZE_MB}MB"
        )

    file_record = await upload_encrypted_file(
        db=db,
        user=current_user,
        metadata=meta_obj,
        encrypted_data=contents
    )

    return file_record

@router.get("", response_model=List[FileResponse])
async def list_files(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    files = await list_user_files(db, current_user)
    return files

@router.get("/{file_id}", response_model=FileResponse)
async def get_file_info(
    file_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    return await get_file_metadata(db, current_user, file_id)

@router.get("/{file_id}/download")
async def download_file(
    file_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    """
    Download the encrypted payload along with cryptographic envelope parameters
    in custom response headers for client-side decryption.
    """
    file_record, encrypted_bytes = await download_file_payload(db, current_user, file_id)

    headers = {
        "Content-Disposition": f'attachment; filename="{file_record.original_filename}.enc"',
        "Content-Type": "application/octet-stream",
        "X-Original-Filename": file_record.original_filename,
        "X-Original-Size": str(file_record.file_size),
        "X-Encrypted-Size": str(file_record.encrypted_size),
        "X-Mime-Type": file_record.mime_type,
        "X-Enc-Algorithm": file_record.encryption_algorithm,
        "X-Enc-Nonce": file_record.nonce,
        "X-Enc-Wrapped-DEK": file_record.wrapped_dek,
        "X-Enc-Wrapping-Nonce": file_record.wrapping_nonce,
        "X-Enc-Argon2-Salt": file_record.argon2_salt,
        "Access-Control-Expose-Headers": (
            "Content-Disposition, X-Original-Filename, X-Original-Size, "
            "X-Encrypted-Size, X-Mime-Type, X-Enc-Algorithm, X-Enc-Nonce, "
            "X-Enc-Wrapped-DEK, X-Enc-Wrapping-Nonce, X-Enc-Argon2-Salt"
        )
    }

    return RawResponse(
        content=encrypted_bytes,
        media_type="application/octet-stream",
        headers=headers
    )

@router.delete("/{file_id}")
async def delete_file(
    file_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    await delete_user_file(db, current_user, file_id)
    return {"message": "Encrypted file deleted successfully", "file_id": file_id}
