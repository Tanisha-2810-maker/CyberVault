import json
from typing import List
from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile, status
from fastapi.responses import Response as RawResponse
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.core.database import get_db
from app.models.user import User
from app.schemas.vault_v2 import (
    FileChunkResponse,
    FileVersionResponse,
    KeyEnvelopeCreateRequest,
    KeyEnvelopeResponse,
    MerkleProofResponse,
    UploadSessionFinalizeRequest,
    UploadSessionInitRequest,
    UploadSessionResponse,
)
from app.services.vault_v2_service import (
    abort_upload_session,
    create_key_envelope,
    download_version_chunk,
    finalize_upload_session,
    get_chunk_merkle_proof,
    get_file_version_chunks,
    get_upload_session_status,
    initiate_upload_session,
    list_file_versions,
    revoke_key_envelope,
    upload_encrypted_chunk,
)

router = APIRouter(prefix="/vault", tags=["CyberVault 2.0 Engine"])


@router.post("/uploads/init", response_model=UploadSessionResponse, status_code=status.HTTP_201_CREATED)
async def init_chunked_upload(
    data: UploadSessionInitRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await initiate_upload_session(db, current_user, data)


@router.put("/uploads/{session_id}/chunks/{chunk_index}", response_model=UploadSessionResponse)
async def put_encrypted_chunk(
    session_id: str,
    chunk_index: int,
    nonce: str = Form(...),
    ciphertext_hash: str = Form(...),
    plaintext_size: int = Form(...),
    encrypted_chunk: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    chunk_bytes = await encrypted_chunk.read()
    return await upload_encrypted_chunk(
        db=db,
        user=current_user,
        session_id=session_id,
        chunk_index=chunk_index,
        nonce=nonce,
        ciphertext_hash=ciphertext_hash,
        plaintext_size=plaintext_size,
        chunk_bytes=chunk_bytes,
    )


@router.get("/uploads/{session_id}/status", response_model=UploadSessionResponse)
async def get_upload_status(
    session_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await get_upload_session_status(db, current_user, session_id)


@router.post("/uploads/{session_id}/finalize", response_model=FileVersionResponse, status_code=status.HTTP_201_CREATED)
async def finalize_chunked_upload(
    session_id: str,
    data: UploadSessionFinalizeRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await finalize_upload_session(db, current_user, session_id, data)


@router.delete("/uploads/{session_id}")
async def cancel_upload_session(
    session_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    await abort_upload_session(db, current_user, session_id)
    return {"message": "Upload session aborted and staged encrypted chunks cleaned up"}


@router.get("/files/{file_id}/versions", response_model=List[FileVersionResponse])
async def get_file_versions(
    file_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await list_file_versions(db, current_user, file_id)


@router.get("/files/{file_id}/versions/{version_number}/chunks", response_model=List[FileChunkResponse])
async def list_version_chunks(
    file_id: str,
    version_number: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    _, chunks = await get_file_version_chunks(db, current_user, file_id, version_number)
    return chunks


@router.get("/files/{file_id}/versions/{version_number}/chunks/{chunk_index}")
async def get_version_chunk_payload(
    file_id: str,
    version_number: int,
    chunk_index: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    version, chunk, chunk_bytes, proof = await download_version_chunk(
        db, current_user, file_id, version_number, chunk_index
    )
    headers = {
        "Content-Type": "application/octet-stream",
        "X-Chunk-Index": str(chunk.chunk_index),
        "X-Chunk-Nonce": chunk.nonce,
        "X-Chunk-Hash": chunk.ciphertext_hash,
        "X-Merkle-Root": version.merkle_root,
        "X-Merkle-Proof": json.dumps(proof),
        "Access-Control-Expose-Headers": (
            "X-Chunk-Index, X-Chunk-Nonce, X-Chunk-Hash, X-Merkle-Root, X-Merkle-Proof"
        ),
    }
    return RawResponse(content=chunk_bytes, media_type="application/octet-stream", headers=headers)


@router.get("/files/{file_id}/versions/{version_number}/chunks/{chunk_index}/proof", response_model=MerkleProofResponse)
async def verify_chunk_merkle_proof(
    file_id: str,
    version_number: int,
    chunk_index: int,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await get_chunk_merkle_proof(db, current_user, file_id, version_number, chunk_index)


@router.post("/envelopes", response_model=KeyEnvelopeResponse, status_code=status.HTTP_201_CREATED)
async def issue_key_envelope(
    data: KeyEnvelopeCreateRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await create_key_envelope(db, current_user, data)


@router.post("/envelopes/{envelope_id}/revoke", response_model=KeyEnvelopeResponse)
async def revoke_envelope(
    envelope_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await revoke_key_envelope(db, current_user, envelope_id)
