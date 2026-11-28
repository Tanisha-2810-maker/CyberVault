import hashlib
import json
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from fastapi import HTTPException, status
from sqlalchemy import select, desc
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.merkle import (
    compute_merkle_root,
    generate_inclusion_proof,
    verify_inclusion_proof,
)
from app.models.file import EncryptedFile
from app.models.user import User
from app.models.vault_v2 import (
    FileChunk,
    FileVersion,
    KeyEnvelope,
    UploadSession,
)
from app.schemas.vault_v2 import (
    KeyEnvelopeCreateRequest,
    UploadSessionFinalizeRequest,
    UploadSessionInitRequest,
)
from app.services.activity_service import log_activity
from app.services.audit_service import record_audit_event
from app.services.pqc_service import get_public_key_by_email
from app.storage.minio_client import storage_service


def _session_to_dict(session: UploadSession) -> Dict[str, Any]:
    uploaded = sorted(json.loads(session.uploaded_chunk_indices or "[]"))
    uploaded_set = set(uploaded)
    missing = [i for i in range(session.total_chunks) if i not in uploaded_set]
    return {
        "id": session.id,
        "file_id": session.file_id,
        "target_version_number": session.target_version_number,
        "original_filename": session.original_filename,
        "total_size": session.total_size,
        "chunk_size": session.chunk_size,
        "total_chunks": session.total_chunks,
        "completed_chunks": session.completed_chunks,
        "uploaded_chunk_indices": uploaded,
        "missing_chunk_indices": missing,
        "upload_status": session.upload_status,
        "created_at": session.created_at,
        "expires_at": session.expires_at,
    }


async def initiate_upload_session(
    db: AsyncSession,
    user: User,
    data: UploadSessionInitRequest,
) -> Dict[str, Any]:
    target_version = 1
    if data.file_id:
        file_stmt = select(EncryptedFile).where(
            EncryptedFile.id == data.file_id,
            EncryptedFile.owner_id == user.id,
        )
        existing_file = (await db.execute(file_stmt)).scalar_one_or_none()
        if not existing_file:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Target file not found or access denied",
            )
        ver_stmt = (
            select(FileVersion)
            .where(FileVersion.file_id == existing_file.id)
            .order_by(desc(FileVersion.version_number))
            .limit(1)
        )
        latest_ver = (await db.execute(ver_stmt)).scalar_one_or_none()
        target_version = (latest_ver.version_number + 1) if latest_ver else (existing_file.current_version + 1)

    now = datetime.now(timezone.utc)
    session = UploadSession(
        user_id=user.id,
        file_id=data.file_id,
        target_version_number=target_version,
        original_filename=data.original_filename,
        mime_type=data.mime_type,
        total_size=data.total_size,
        chunk_size=data.chunk_size,
        total_chunks=data.total_chunks,
        completed_chunks=0,
        uploaded_chunk_indices="[]",
        staged_chunks_meta="{}",
        upload_status="initiated",
        created_at=now,
        expires_at=now + timedelta(hours=24),
    )
    db.add(session)
    await db.flush()

    await record_audit_event(
        db=db,
        event_type="UPLOAD_SESSION_INITIATED",
        user_id=user.id,
        resource_id=session.id,
        event_data={
            "file_id": data.file_id,
            "target_version": target_version,
            "total_chunks": data.total_chunks,
            "total_size": data.total_size,
        },
    )

    return _session_to_dict(session)


async def upload_encrypted_chunk(
    db: AsyncSession,
    user: User,
    session_id: str,
    chunk_index: int,
    nonce: str,
    ciphertext_hash: str,
    plaintext_size: int,
    chunk_bytes: bytes,
) -> Dict[str, Any]:
    stmt = select(UploadSession).where(
        UploadSession.id == session_id,
        UploadSession.user_id == user.id,
    )
    session = (await db.execute(stmt)).scalar_one_or_none()
    if not session:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Upload session not found")

    if session.upload_status in ("completed", "aborted", "expired"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Upload session is already {session.upload_status}",
        )

    exp = session.expires_at
    if exp.tzinfo is None:
        exp = exp.replace(tzinfo=timezone.utc)
    if exp < datetime.now(timezone.utc):
        session.upload_status = "expired"
        await db.flush()
        raise HTTPException(status_code=status.HTTP_410_GONE, detail="Upload session has expired")

    if chunk_index < 0 or chunk_index >= session.total_chunks:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid chunk index {chunk_index}; expected 0..{session.total_chunks - 1}",
        )

    if not chunk_bytes:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Encrypted chunk payload cannot be empty")

    actual_hash = hashlib.sha256(chunk_bytes).hexdigest()
    if actual_hash.lower() != ciphertext_hash.lower():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Chunk {chunk_index} ciphertext hash mismatch (transmission corrupted)",
        )

    staged_meta: Dict[str, Any] = json.loads(session.staged_chunks_meta or "{}")
    idx_key = str(chunk_index)

    # If retrying an already-uploaded chunk, remove previous object cleanly
    if idx_key in staged_meta and staged_meta[idx_key].get("ref"):
        storage_service.delete_encrypted_file(staged_meta[idx_key]["ref"])

    chunk_obj_key = f"chunks/{session.id}/chunk_{chunk_index:06d}_{uuid.uuid4().hex[:10]}.bin"
    stored_size = storage_service.upload_encrypted_file(chunk_obj_key, chunk_bytes)

    staged_meta[idx_key] = {
        "ref": chunk_obj_key,
        "nonce": nonce,
        "hash": actual_hash,
        "size": stored_size,
        "pt_size": plaintext_size,
    }

    uploaded_indices = sorted(int(k) for k in staged_meta.keys())
    session.staged_chunks_meta = json.dumps(staged_meta)
    session.uploaded_chunk_indices = json.dumps(uploaded_indices)
    session.completed_chunks = len(uploaded_indices)
    session.upload_status = "uploading"
    await db.flush()

    return _session_to_dict(session)


async def get_upload_session_status(
    db: AsyncSession,
    user: User,
    session_id: str,
) -> Dict[str, Any]:
    stmt = select(UploadSession).where(
        UploadSession.id == session_id,
        UploadSession.user_id == user.id,
    )
    session = (await db.execute(stmt)).scalar_one_or_none()
    if not session:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Upload session not found")
    return _session_to_dict(session)


async def finalize_upload_session(
    db: AsyncSession,
    user: User,
    session_id: str,
    data: UploadSessionFinalizeRequest,
) -> FileVersion:
    stmt = select(UploadSession).where(
        UploadSession.id == session_id,
        UploadSession.user_id == user.id,
    )
    session = (await db.execute(stmt)).scalar_one_or_none()
    if not session:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Upload session not found")

    if session.upload_status in ("completed", "aborted", "expired"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Cannot finalize upload session in state '{session.upload_status}'",
        )

    staged_meta: Dict[str, Any] = json.loads(session.staged_chunks_meta or "{}")
    missing = [i for i in range(session.total_chunks) if str(i) not in staged_meta]
    if missing:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Incomplete upload: missing chunks {missing[:10]}",
        )

    # Verify manifest hash
    actual_manifest_hash = hashlib.sha256(data.encrypted_manifest.encode("utf-8")).hexdigest()
    if actual_manifest_hash.lower() != data.manifest_hash.lower():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Manifest hash verification failed",
        )

    # Recompute Merkle root from ordered chunk hashes
    ordered_hashes = [staged_meta[str(i)]["hash"] for i in range(session.total_chunks)]
    computed_root = compute_merkle_root(ordered_hashes)
    if computed_root.lower() != data.merkle_root.lower():
        await record_audit_event(
            db=db,
            event_type="INTEGRITY_VERIFICATION_FAILED",
            user_id=user.id,
            resource_id=session.id,
            event_result="failure",
            event_data={"reason": "merkle_root_mismatch"},
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Merkle root verification failed: chunk ordering or content mismatch",
        )

    total_encrypted_size = sum(staged_meta[str(i)]["size"] for i in range(session.total_chunks))
    primary_obj_ref = staged_meta["0"]["ref"]

    # Create or update EncryptedFile master record
    if session.file_id:
        file_stmt = select(EncryptedFile).where(
            EncryptedFile.id == session.file_id,
            EncryptedFile.owner_id == user.id,
        )
        file_record = (await db.execute(file_stmt)).scalar_one_or_none()
        if not file_record:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Parent file not found")

        file_record.file_size = session.total_size
        file_record.encrypted_size = total_encrypted_size
        file_record.nonce = data.nonce
        file_record.wrapped_dek = data.wrapped_dek
        file_record.wrapping_nonce = data.wrapping_nonce
        file_record.argon2_salt = data.argon2_salt
        file_record.sha256_checksum = data.ciphertext_hash
        file_record.vault_version = 2
        file_record.current_version = session.target_version_number
    else:
        file_record = EncryptedFile(
            owner_id=user.id,
            original_filename=session.original_filename,
            file_size=session.total_size,
            mime_type=session.mime_type,
            encrypted_object_key=f"v2_manifest_{uuid.uuid4().hex[:16]}",
            encrypted_size=total_encrypted_size,
            encryption_algorithm=data.encryption_algorithm,
            nonce=data.nonce,
            wrapped_dek=data.wrapped_dek,
            wrapping_nonce=data.wrapping_nonce,
            argon2_salt=data.argon2_salt,
            sha256_checksum=data.ciphertext_hash,
            vault_version=2,
            current_version=session.target_version_number,
        )
        db.add(file_record)
        await db.flush()
        session.file_id = file_record.id

    version_record = FileVersion(
        file_id=file_record.id,
        version_number=session.target_version_number,
        encrypted_object_reference=primary_obj_ref,
        encrypted_manifest=data.encrypted_manifest,
        manifest_hash=actual_manifest_hash,
        ciphertext_hash=data.ciphertext_hash,
        merkle_root=computed_root,
        encryption_algorithm=data.encryption_algorithm,
        algorithm_version=data.algorithm_version,
        key_version=data.key_version,
        nonce=data.nonce,
        wrapped_dek=data.wrapped_dek,
        wrapping_nonce=data.wrapping_nonce,
        argon2_salt=data.argon2_salt,
        file_size=session.total_size,
        encrypted_size=total_encrypted_size,
        chunk_count=session.total_chunks,
        is_chunked=True,
        restored_from_version=data.restored_from_version,
    )
    db.add(version_record)
    await db.flush()

    for i in range(session.total_chunks):
        meta_i = staged_meta[str(i)]
        chunk_row = FileChunk(
            file_version_id=version_record.id,
            chunk_index=i,
            encrypted_object_reference=meta_i["ref"],
            nonce=meta_i["nonce"],
            ciphertext_hash=meta_i["hash"],
            chunk_size=meta_i["size"],
            plaintext_size=meta_i["pt_size"],
        )
        db.add(chunk_row)

    session.upload_status = "completed"
    await db.flush()

    event_name = "FILE_VERSION_RESTORED" if data.restored_from_version else "FILE_VERSION_CREATED"
    await record_audit_event(
        db=db,
        event_type=event_name,
        user_id=user.id,
        resource_id=file_record.id,
        event_data={
            "version_number": version_record.version_number,
            "chunk_count": version_record.chunk_count,
            "merkle_root": version_record.merkle_root,
            "restored_from": data.restored_from_version,
        },
    )
    await log_activity(
        db=db,
        user_id=user.id,
        action=event_name,
        file_id=file_record.id,
        file_name=file_record.original_filename,
        details=f"Created v{version_record.version_number} ({version_record.chunk_count} encrypted chunks, Merkle root: {computed_root[:16]}...)",
    )

    return version_record


async def abort_upload_session(db: AsyncSession, user: User, session_id: str) -> bool:
    stmt = select(UploadSession).where(
        UploadSession.id == session_id,
        UploadSession.user_id == user.id,
    )
    session = (await db.execute(stmt)).scalar_one_or_none()
    if not session:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Upload session not found")

    if session.upload_status == "completed":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Cannot abort a completed upload")

    staged_meta: Dict[str, Any] = json.loads(session.staged_chunks_meta or "{}")
    for info in staged_meta.values():
        if info.get("ref"):
            storage_service.delete_encrypted_file(info["ref"])

    session.upload_status = "aborted"
    session.staged_chunks_meta = "{}"
    await db.flush()

    await record_audit_event(
        db=db,
        event_type="UPLOAD_SESSION_ABORTED",
        user_id=user.id,
        resource_id=session.id,
    )
    return True


async def list_file_versions(
    db: AsyncSession,
    user: User,
    file_id: str,
) -> List[FileVersion]:
    file_stmt = select(EncryptedFile).where(
        EncryptedFile.id == file_id,
        EncryptedFile.owner_id == user.id,
    )
    file_record = (await db.execute(file_stmt)).scalar_one_or_none()
    if not file_record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found or access denied")

    ver_stmt = (
        select(FileVersion)
        .where(FileVersion.file_id == file_id)
        .order_by(desc(FileVersion.version_number))
    )
    return list((await db.execute(ver_stmt)).scalars().all())


async def get_file_version_chunks(
    db: AsyncSession,
    user: User,
    file_id: str,
    version_number: int,
) -> Tuple[FileVersion, List[FileChunk]]:
    file_stmt = select(EncryptedFile).where(
        EncryptedFile.id == file_id,
        EncryptedFile.owner_id == user.id,
    )
    file_record = (await db.execute(file_stmt)).scalar_one_or_none()
    if not file_record:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found or access denied")

    ver_stmt = select(FileVersion).where(
        FileVersion.file_id == file_id,
        FileVersion.version_number == version_number,
    )
    version = (await db.execute(ver_stmt)).scalar_one_or_none()
    if not version:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=f"Version {version_number} not found")

    chunks_stmt = (
        select(FileChunk)
        .where(FileChunk.file_version_id == version.id)
        .order_by(FileChunk.chunk_index.asc())
    )
    chunks = list((await db.execute(chunks_stmt)).scalars().all())
    return version, chunks


async def download_version_chunk(
    db: AsyncSession,
    user: User,
    file_id: str,
    version_number: int,
    chunk_index: int,
) -> Tuple[FileVersion, FileChunk, bytes, List[Dict[str, str]]]:
    version, chunks = await get_file_version_chunks(db, user, file_id, version_number)
    if chunk_index < 0 or chunk_index >= len(chunks):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Chunk index not found")

    target_chunk = chunks[chunk_index]
    try:
        chunk_bytes = storage_service.download_encrypted_file(target_chunk.encrypted_object_reference)
    except FileNotFoundError:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Encrypted chunk object missing from storage")

    leaf_hashes = [c.ciphertext_hash for c in chunks]
    proof = generate_inclusion_proof(leaf_hashes, chunk_index)

    return version, target_chunk, chunk_bytes, proof


async def get_chunk_merkle_proof(
    db: AsyncSession,
    user: User,
    file_id: str,
    version_number: int,
    chunk_index: int,
) -> Dict[str, Any]:
    version, chunks = await get_file_version_chunks(db, user, file_id, version_number)
    if chunk_index < 0 or chunk_index >= len(chunks):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Chunk index not found")

    leaf_hashes = [c.ciphertext_hash for c in chunks]
    target = chunks[chunk_index]
    proof = generate_inclusion_proof(leaf_hashes, chunk_index)

    # Also verify actual stored bytes against the stored leaf hash
    try:
        actual_bytes = storage_service.download_encrypted_file(target.encrypted_object_reference)
        actual_leaf_hash = hashlib.sha256(actual_bytes).hexdigest()
    except FileNotFoundError:
        actual_leaf_hash = ""

    verified = (
        actual_leaf_hash == target.ciphertext_hash
        and verify_inclusion_proof(actual_leaf_hash, chunk_index, proof, version.merkle_root)
    )

    if not verified:
        await record_audit_event(
            db=db,
            event_type="INTEGRITY_VERIFICATION_FAILED",
            user_id=user.id,
            resource_id=file_id,
            event_result="failure",
            event_data={"version": version_number, "chunk_index": chunk_index},
        )

    return {
        "file_id": file_id,
        "version_number": version_number,
        "chunk_index": chunk_index,
        "leaf_hash": target.ciphertext_hash,
        "merkle_root": version.merkle_root,
        "proof": proof,
        "verified": verified,
    }


async def create_key_envelope(
    db: AsyncSession,
    owner: User,
    data: KeyEnvelopeCreateRequest,
) -> KeyEnvelope:
    ver_stmt = select(FileVersion).where(FileVersion.id == data.file_version_id)
    version = (await db.execute(ver_stmt)).scalar_one_or_none()
    if not version:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File version not found")

    file_stmt = select(EncryptedFile).where(
        EncryptedFile.id == version.file_id,
        EncryptedFile.owner_id == owner.id,
    )
    if not (await db.execute(file_stmt)).scalar_one_or_none():
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Only the file owner can issue key envelopes")

    recipient, _ = await get_public_key_by_email(db, data.recipient_email)
    if recipient.id == owner.id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Cannot issue sharing envelope to yourself")

    envelope = KeyEnvelope(
        file_version_id=version.id,
        owner_id=owner.id,
        recipient_id=recipient.id,
        encrypted_dek=data.encrypted_dek,
        encapsulated_key=data.encapsulated_key,
        algorithm=data.algorithm,
        key_version=data.key_version,
        signature=data.signature,
        permission=data.permission,
        expires_at=data.expires_at,
        status="active",
    )
    db.add(envelope)
    await db.flush()

    await record_audit_event(
        db=db,
        event_type="KEY_ENVELOPE_ISSUED",
        user_id=owner.id,
        resource_id=version.id,
        event_data={"recipient_id": recipient.id, "algorithm": data.algorithm},
    )
    return envelope


async def revoke_key_envelope(
    db: AsyncSession,
    owner: User,
    envelope_id: str,
) -> KeyEnvelope:
    stmt = select(KeyEnvelope).where(
        KeyEnvelope.id == envelope_id,
        KeyEnvelope.owner_id == owner.id,
    )
    envelope = (await db.execute(stmt)).scalar_one_or_none()
    if not envelope:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Key envelope not found")

    envelope.status = "revoked"
    await db.flush()

    await record_audit_event(
        db=db,
        event_type="KEY_ENVELOPE_REVOKED",
        user_id=owner.id,
        resource_id=envelope.id,
        event_data={"recipient_id": envelope.recipient_id},
    )
    return envelope
