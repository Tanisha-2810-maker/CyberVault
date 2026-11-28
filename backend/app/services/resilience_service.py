import base64
import hashlib
import json
import os
from datetime import datetime, timezone
from typing import Any, Dict, List
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.file import EncryptedFile
from app.models.user import User
from app.models.vault_v2 import FileChunk, FileVersion, UploadSession
from app.services.audit_service import record_audit_event
from app.storage.minio_client import storage_service


def _list_local_objects() -> List[str]:
    base_dir = storage_service.local_dir
    if not os.path.exists(base_dir):
        return []
    found: List[str] = []
    for root, _, files in os.walk(base_dir):
        for fn in files:
            full = os.path.join(root, fn)
            rel = os.path.relpath(full, base_dir).replace("\\", "/")
            found.append(rel)
    return found


async def check_storage_health(db: AsyncSession) -> Dict[str, Any]:
    """
    Verify storage backend availability, metadata-to-object consistency,
    orphaned encrypted objects, and stale upload sessions.
    """
    v1_files = list((await db.execute(select(EncryptedFile))).scalars().all())
    chunks = list((await db.execute(select(FileChunk))).scalars().all())
    sessions = list((await db.execute(select(UploadSession))).scalars().all())

    referenced_keys = set()
    missing_objects: List[str] = []

    for f in v1_files:
        if f.vault_version == 1:
            referenced_keys.add(f.encrypted_object_key)
            try:
                storage_service.download_encrypted_file(f.encrypted_object_key)
            except Exception:
                missing_objects.append(f.encrypted_object_key)

    for c in chunks:
        referenced_keys.add(c.encrypted_object_reference)
        try:
            storage_service.download_encrypted_file(c.encrypted_object_reference)
        except Exception:
            missing_objects.append(c.encrypted_object_reference)

    for s in sessions:
        if s.upload_status in ("initiated", "uploading"):
            meta = json.loads(s.staged_chunks_meta or "{}")
            for item in meta.values():
                if item.get("ref"):
                    referenced_keys.add(item["ref"])

    local_objects = set(_list_local_objects()) if not storage_service.use_minio else set()
    orphaned_objects = sorted(local_objects - referenced_keys)

    now = datetime.now(timezone.utc)
    expired_sessions = []
    for s in sessions:
        exp = s.expires_at.replace(tzinfo=timezone.utc) if s.expires_at.tzinfo is None else s.expires_at
        if s.upload_status in ("initiated", "uploading") and exp < now:
            expired_sessions.append(s.id)

    return {
        "status": "healthy" if not missing_objects else "degraded",
        "storage_backend": "minio" if storage_service.use_minio else "local_encrypted_fs",
        "total_v1_objects_checked": sum(1 for f in v1_files if f.vault_version == 1),
        "total_v2_chunks_checked": len(chunks),
        "missing_objects_count": len(missing_objects),
        "missing_objects": missing_objects[:25],
        "orphaned_objects_count": len(orphaned_objects),
        "orphaned_objects": orphaned_objects[:25],
        "expired_upload_sessions_count": len(expired_sessions),
        "checked_at": now.isoformat(),
    }


async def cleanup_stale_uploads_and_orphans(db: AsyncSession, delete_orphans: bool = False) -> Dict[str, Any]:
    """
    Safely clean up expired upload sessions and optionally remove unreferenced orphaned objects.
    """
    now = datetime.now(timezone.utc)
    sessions = list((await db.execute(select(UploadSession))).scalars().all())
    cleaned_sessions = 0
    cleaned_chunks = 0

    for s in sessions:
        exp = s.expires_at.replace(tzinfo=timezone.utc) if s.expires_at.tzinfo is None else s.expires_at
        if s.upload_status in ("initiated", "uploading") and exp < now:
            meta = json.loads(s.staged_chunks_meta or "{}")
            for item in meta.values():
                if item.get("ref") and storage_service.delete_encrypted_file(item["ref"]):
                    cleaned_chunks += 1
            s.upload_status = "expired"
            s.staged_chunks_meta = "{}"
            cleaned_sessions += 1

    removed_orphans = 0
    if delete_orphans and not storage_service.use_minio:
        health = await check_storage_health(db)
        for orphan_key in health["orphaned_objects"]:
            if storage_service.delete_encrypted_file(orphan_key):
                removed_orphans += 1

    await db.flush()
    return {
        "cleaned_sessions": cleaned_sessions,
        "cleaned_staged_chunks": cleaned_chunks,
        "removed_orphans": removed_orphans,
    }


async def export_encrypted_vault_backup(db: AsyncSession, user: User) -> Dict[str, Any]:
    """
    Export all of a user's encrypted files, versions, and ciphertext blobs.
    Preserves zero-knowledge guarantees: NEVER creates or exports plaintext.
    """
    files = list(
        (await db.execute(select(EncryptedFile).where(EncryptedFile.owner_id == user.id))).scalars().all()
    )

    exported_files: List[Dict[str, Any]] = []
    for f in files:
        entry: Dict[str, Any] = {
            "id": f.id,
            "original_filename": f.original_filename,
            "file_size": f.file_size,
            "mime_type": f.mime_type,
            "vault_version": f.vault_version,
            "current_version": f.current_version,
            "encryption_algorithm": f.encryption_algorithm,
            "nonce": f.nonce,
            "wrapped_dek": f.wrapped_dek,
            "wrapping_nonce": f.wrapping_nonce,
            "argon2_salt": f.argon2_salt,
            "sha256_checksum": f.sha256_checksum,
            "encrypted_object_key": f.encrypted_object_key,
            "encrypted_size": f.encrypted_size,
            "versions": [],
        }

        if f.vault_version == 1:
            blob = storage_service.download_encrypted_file(f.encrypted_object_key)
            entry["ciphertext_b64"] = base64.b64encode(blob).decode("ascii")
        else:
            versions = list(
                (await db.execute(select(FileVersion).where(FileVersion.file_id == f.id))).scalars().all()
            )
            for v in versions:
                chunks = list(
                    (
                        await db.execute(
                            select(FileChunk)
                            .where(FileChunk.file_version_id == v.id)
                            .order_by(FileChunk.chunk_index.asc())
                        )
                    )
                    .scalars()
                    .all()
                )
                v_dict = {
                    "id": v.id,
                    "version_number": v.version_number,
                    "encrypted_manifest": v.encrypted_manifest,
                    "manifest_hash": v.manifest_hash,
                    "ciphertext_hash": v.ciphertext_hash,
                    "merkle_root": v.merkle_root,
                    "encryption_algorithm": v.encryption_algorithm,
                    "algorithm_version": v.algorithm_version,
                    "key_version": v.key_version,
                    "nonce": v.nonce,
                    "wrapped_dek": v.wrapped_dek,
                    "wrapping_nonce": v.wrapping_nonce,
                    "argon2_salt": v.argon2_salt,
                    "file_size": v.file_size,
                    "encrypted_size": v.encrypted_size,
                    "chunk_count": v.chunk_count,
                    "chunks": [],
                }
                for c in chunks:
                    c_bytes = storage_service.download_encrypted_file(c.encrypted_object_reference)
                    v_dict["chunks"].append({
                        "chunk_index": c.chunk_index,
                        "nonce": c.nonce,
                        "ciphertext_hash": c.ciphertext_hash,
                        "chunk_size": c.chunk_size,
                        "plaintext_size": c.plaintext_size,
                        "ciphertext_b64": base64.b64encode(c_bytes).decode("ascii"),
                    })
                entry["versions"].append(v_dict)

        exported_files.append(entry)

    bundle = {
        "backup_format": "cybervault-encrypted-backup-v2",
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "user_id": user.id,
        "files_count": len(exported_files),
        "files": exported_files,
    }
    canonical = json.dumps(bundle, sort_keys=True, separators=(",", ":"))
    bundle["bundle_sha256"] = hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    await record_audit_event(
        db=db,
        event_type="ENCRYPTED_BACKUP_EXPORTED",
        user_id=user.id,
        event_data={"files_count": len(exported_files), "bundle_sha256": bundle["bundle_sha256"]},
    )
    return bundle


async def restore_encrypted_vault_backup(
    db: AsyncSession,
    user: User,
    bundle: Dict[str, Any],
) -> Dict[str, Any]:
    """
    Restore encrypted ciphertext objects & envelopes from a CyberVault encrypted backup bundle.
    Verifies bundle integrity and per-object SHA-256 hashes before restoring.
    """
    expected_hash = bundle.get("bundle_sha256", "")
    verify_copy = {k: v for k, v in bundle.items() if k != "bundle_sha256"}
    actual_hash = hashlib.sha256(
        json.dumps(verify_copy, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    if expected_hash and actual_hash != expected_hash:
        raise ValueError("Encrypted backup bundle integrity check failed (bundle_sha256 mismatch)")

    restored_files = 0
    restored_chunks = 0

    for f_entry in bundle.get("files", []):
        existing = (
            await db.execute(
                select(EncryptedFile).where(
                    EncryptedFile.id == f_entry["id"],
                    EncryptedFile.owner_id == user.id,
                )
            )
        ).scalar_one_or_none()

        if f_entry.get("vault_version", 1) == 1 and "ciphertext_b64" in f_entry:
            raw_bytes = base64.b64decode(f_entry["ciphertext_b64"])
            if f_entry.get("sha256_checksum"):
                if hashlib.sha256(raw_bytes).hexdigest() != f_entry["sha256_checksum"]:
                    raise ValueError(f"Ciphertext hash mismatch while restoring {f_entry['original_filename']}")
            storage_service.upload_encrypted_file(f_entry["encrypted_object_key"], raw_bytes)

            if not existing:
                db.add(EncryptedFile(
                    id=f_entry["id"],
                    owner_id=user.id,
                    original_filename=f_entry["original_filename"],
                    file_size=f_entry["file_size"],
                    mime_type=f_entry["mime_type"],
                    encrypted_object_key=f_entry["encrypted_object_key"],
                    encrypted_size=len(raw_bytes),
                    encryption_algorithm=f_entry["encryption_algorithm"],
                    nonce=f_entry["nonce"],
                    wrapped_dek=f_entry["wrapped_dek"],
                    wrapping_nonce=f_entry["wrapping_nonce"],
                    argon2_salt=f_entry["argon2_salt"],
                    sha256_checksum=f_entry.get("sha256_checksum"),
                    vault_version=1,
                    current_version=1,
                ))
            restored_files += 1

        elif f_entry.get("vault_version") == 2:
            if not existing:
                existing = EncryptedFile(
                    id=f_entry["id"],
                    owner_id=user.id,
                    original_filename=f_entry["original_filename"],
                    file_size=f_entry["file_size"],
                    mime_type=f_entry["mime_type"],
                    encrypted_object_key=f_entry["encrypted_object_key"],
                    encrypted_size=f_entry["encrypted_size"],
                    encryption_algorithm=f_entry["encryption_algorithm"],
                    nonce=f_entry["nonce"],
                    wrapped_dek=f_entry["wrapped_dek"],
                    wrapping_nonce=f_entry["wrapping_nonce"],
                    argon2_salt=f_entry["argon2_salt"],
                    sha256_checksum=f_entry.get("sha256_checksum"),
                    vault_version=2,
                    current_version=f_entry.get("current_version", 1),
                )
                db.add(existing)
                await db.flush()

            for v_entry in f_entry.get("versions", []):
                ver_exists = (
                    await db.execute(select(FileVersion).where(FileVersion.id == v_entry["id"]))
                ).scalar_one_or_none()
                if not ver_exists:
                    first_ref = f"chunks/restored_{v_entry['id']}/chunk_000000.bin"
                    ver_obj = FileVersion(
                        id=v_entry["id"],
                        file_id=existing.id,
                        version_number=v_entry["version_number"],
                        encrypted_object_reference=first_ref,
                        encrypted_manifest=v_entry["encrypted_manifest"],
                        manifest_hash=v_entry["manifest_hash"],
                        ciphertext_hash=v_entry["ciphertext_hash"],
                        merkle_root=v_entry["merkle_root"],
                        encryption_algorithm=v_entry["encryption_algorithm"],
                        algorithm_version=v_entry.get("algorithm_version", 2),
                        key_version=v_entry.get("key_version", 1),
                        nonce=v_entry["nonce"],
                        wrapped_dek=v_entry["wrapped_dek"],
                        wrapping_nonce=v_entry["wrapping_nonce"],
                        argon2_salt=v_entry["argon2_salt"],
                        file_size=v_entry["file_size"],
                        encrypted_size=v_entry["encrypted_size"],
                        chunk_count=v_entry["chunk_count"],
                        is_chunked=True,
                    )
                    db.add(ver_obj)
                    await db.flush()

                    for c_entry in v_entry.get("chunks", []):
                        c_bytes = base64.b64decode(c_entry["ciphertext_b64"])
                        if hashlib.sha256(c_bytes).hexdigest() != c_entry["ciphertext_hash"]:
                            raise ValueError(f"Chunk {c_entry['chunk_index']} hash mismatch on restore")
                        c_ref = f"chunks/restored_{v_entry['id']}/chunk_{c_entry['chunk_index']:06d}.bin"
                        storage_service.upload_encrypted_file(c_ref, c_bytes)
                        db.add(FileChunk(
                            file_version_id=ver_obj.id,
                            chunk_index=c_entry["chunk_index"],
                            encrypted_object_reference=c_ref,
                            nonce=c_entry["nonce"],
                            ciphertext_hash=c_entry["ciphertext_hash"],
                            chunk_size=len(c_bytes),
                            plaintext_size=c_entry["plaintext_size"],
                        ))
                        restored_chunks += 1
            restored_files += 1

    await db.flush()
    await record_audit_event(
        db=db,
        event_type="ENCRYPTED_BACKUP_RESTORED",
        user_id=user.id,
        event_data={"restored_files": restored_files, "restored_chunks": restored_chunks},
    )
    return {
        "restored_files": restored_files,
        "restored_chunks": restored_chunks,
        "bundle_sha256": actual_hash,
    }
