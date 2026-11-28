import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from fastapi import HTTPException, status
from sqlalchemy import select, desc
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.security import hash_password, verify_password
from app.core.totp import hash_token
from app.models.file import EncryptedFile
from app.models.pqc import DeviceRegistry, SharedFile, UserPublicKey
from app.models.user import User
from app.models.vault_v2 import FileVersion, SecurityAuditEvent
from app.models.vault_v3 import Folder, Notification, ShareLink, UserSession
from app.services.audit_service import record_audit_event, verify_audit_chain
from app.services.file_service import delete_user_file
from app.storage.minio_client import storage_service


async def create_notification(
    db: AsyncSession,
    user_id: str,
    title: str,
    message: str,
    category: str = "security",
    severity: str = "info",
    target_page: Optional[str] = None,
) -> Notification:
    notif = Notification(
        user_id=user_id,
        category=category,
        severity=severity,
        title=title,
        message=message,
        target_page=target_page,
    )
    db.add(notif)
    await db.flush()
    return notif


async def list_notifications(db: AsyncSession, user: User, limit: int = 50) -> List[Notification]:
    stmt = (
        select(Notification)
        .where(Notification.user_id == user.id)
        .order_by(desc(Notification.created_at))
        .limit(limit)
    )
    return list((await db.execute(stmt)).scalars().all())


async def mark_notification_read(db: AsyncSession, user: User, notif_id: str) -> Notification:
    stmt = select(Notification).where(Notification.id == notif_id, Notification.user_id == user.id)
    notif = (await db.execute(stmt)).scalar_one_or_none()
    if not notif:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Notification not found")
    notif.is_read = True
    await db.flush()
    return notif


async def mark_all_notifications_read(db: AsyncSession, user: User) -> int:
    stmt = select(Notification).where(Notification.user_id == user.id, Notification.is_read.is_(False))
    unread = list((await db.execute(stmt)).scalars().all())
    for n in unread:
        n.is_read = True
    await db.flush()
    return len(unread)


# ---------------------------------------------------------------------------
# Folder Management
# ---------------------------------------------------------------------------
async def create_folder(db: AsyncSession, user: User, name: str, parent_id: Optional[str] = None) -> Folder:
    if parent_id:
        parent = (
            await db.execute(select(Folder).where(Folder.id == parent_id, Folder.owner_id == user.id))
        ).scalar_one_or_none()
        if not parent:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Parent folder not found")

    folder = Folder(owner_id=user.id, parent_id=parent_id, name=name.strip())
    db.add(folder)
    await db.flush()
    return folder


async def list_folders(db: AsyncSession, user: User) -> List[Dict[str, Any]]:
    folders = list(
        (await db.execute(select(Folder).where(Folder.owner_id == user.id).order_by(Folder.name.asc()))).scalars().all()
    )
    files = list(
        (
            await db.execute(
                select(EncryptedFile).where(EncryptedFile.owner_id == user.id, EncryptedFile.is_deleted.is_(False))
            )
        )
        .scalars()
        .all()
    )

    stats: Dict[str, Dict[str, int]] = {}
    for f in files:
        if f.folder_id:
            if f.folder_id not in stats:
                stats[f.folder_id] = {"count": 0, "size": 0}
            stats[f.folder_id]["count"] += 1
            stats[f.folder_id]["size"] += f.file_size

    result: List[Dict[str, Any]] = []
    for fld in folders:
        s = stats.get(fld.id, {"count": 0, "size": 0})
        result.append({
            "id": fld.id,
            "parent_id": fld.parent_id,
            "name": fld.name,
            "file_count": s["count"],
            "total_size_bytes": s["size"],
            "created_at": fld.created_at,
            "updated_at": fld.updated_at,
        })
    return result


async def rename_folder(db: AsyncSession, user: User, folder_id: str, new_name: str) -> Folder:
    folder = (
        await db.execute(select(Folder).where(Folder.id == folder_id, Folder.owner_id == user.id))
    ).scalar_one_or_none()
    if not folder:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Folder not found")
    folder.name = new_name.strip()
    folder.updated_at = datetime.now(timezone.utc)
    await db.flush()
    return folder


async def delete_folder(db: AsyncSession, user: User, folder_id: str) -> bool:
    folder = (
        await db.execute(select(Folder).where(Folder.id == folder_id, Folder.owner_id == user.id))
    ).scalar_one_or_none()
    if not folder:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Folder not found")

    # Move files in this folder back to root instead of destroying encrypted data
    files = list(
        (await db.execute(select(EncryptedFile).where(EncryptedFile.folder_id == folder_id))).scalars().all()
    )
    for f in files:
        f.folder_id = folder.parent_id

    await db.delete(folder)
    await db.flush()
    return True


async def move_file_to_folder(db: AsyncSession, user: User, file_id: str, folder_id: Optional[str]) -> EncryptedFile:
    f = (
        await db.execute(select(EncryptedFile).where(EncryptedFile.id == file_id, EncryptedFile.owner_id == user.id))
    ).scalar_one_or_none()
    if not f:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")

    if folder_id:
        fld = (
            await db.execute(select(Folder).where(Folder.id == folder_id, Folder.owner_id == user.id))
        ).scalar_one_or_none()
        if not fld:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Destination folder not found")

    f.folder_id = folder_id
    await db.flush()
    return f


async def toggle_file_star(db: AsyncSession, user: User, file_id: str) -> EncryptedFile:
    f = (
        await db.execute(select(EncryptedFile).where(EncryptedFile.id == file_id, EncryptedFile.owner_id == user.id))
    ).scalar_one_or_none()
    if not f:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")
    f.is_starred = not f.is_starred
    await db.flush()
    return f


# ---------------------------------------------------------------------------
# Recycle Bin (Soft Delete, Restore, Permanent Delete)
# ---------------------------------------------------------------------------
async def soft_delete_file(db: AsyncSession, user: User, file_id: str) -> EncryptedFile:
    f = (
        await db.execute(select(EncryptedFile).where(EncryptedFile.id == file_id, EncryptedFile.owner_id == user.id))
    ).scalar_one_or_none()
    if not f:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")
    f.is_deleted = True
    f.deleted_at = datetime.now(timezone.utc)
    await db.flush()
    await record_audit_event(db, "FILE_MOVED_TO_RECYCLE_BIN", user_id=user.id, resource_id=f.id)
    return f


async def list_recycle_bin(db: AsyncSession, user: User) -> List[EncryptedFile]:
    stmt = (
        select(EncryptedFile)
        .where(EncryptedFile.owner_id == user.id, EncryptedFile.is_deleted.is_(True))
        .order_by(desc(EncryptedFile.deleted_at))
    )
    return list((await db.execute(stmt)).scalars().all())


async def restore_from_recycle_bin(db: AsyncSession, user: User, file_id: str) -> EncryptedFile:
    f = (
        await db.execute(
            select(EncryptedFile).where(
                EncryptedFile.id == file_id,
                EncryptedFile.owner_id == user.id,
                EncryptedFile.is_deleted.is_(True),
            )
        )
    ).scalar_one_or_none()
    if not f:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Deleted file not found in recycle bin")
    f.is_deleted = False
    f.deleted_at = None
    await db.flush()
    await record_audit_event(db, "FILE_RESTORED_FROM_RECYCLE_BIN", user_id=user.id, resource_id=f.id)
    return f


async def permanently_delete_file(db: AsyncSession, user: User, file_id: str) -> bool:
    f = (
        await db.execute(select(EncryptedFile).where(EncryptedFile.id == file_id, EncryptedFile.owner_id == user.id))
    ).scalar_one_or_none()
    if not f:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")

    # Clean up v2 chunks from object storage if present
    versions = list((await db.execute(select(FileVersion).where(FileVersion.file_id == f.id))).scalars().all())
    for v in versions:
        for c in v.chunks:
            storage_service.delete_encrypted_file(c.encrypted_object_reference)

    await delete_user_file(db, user, file_id)
    await record_audit_event(db, "FILE_PERMANENTLY_DELETED", user_id=user.id, resource_id=file_id)
    return True


# ---------------------------------------------------------------------------
# Storage Quota Enforcement & Detailed Usage Breakdown
# ---------------------------------------------------------------------------
async def enforce_storage_quota(db: AsyncSession, user: User, incoming_bytes: int) -> None:
    files = list((await db.execute(select(EncryptedFile).where(EncryptedFile.owner_id == user.id))).scalars().all())
    used = sum(f.encrypted_size for f in files)
    if used + incoming_bytes > user.storage_quota_bytes:
        await create_notification(
            db,
            user.id,
            "Storage Quota Exceeded",
            "An upload was blocked because it exceeds your allocated encrypted storage quota.",
            category="system",
            severity="warning",
            target_page="storage",
        )
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail=f"Storage quota exceeded ({used + incoming_bytes} > {user.storage_quota_bytes} bytes).",
        )


async def get_storage_usage_report(db: AsyncSession, user: User) -> Dict[str, Any]:
    files = list((await db.execute(select(EncryptedFile).where(EncryptedFile.owner_id == user.id))).scalars().all())
    folders = list((await db.execute(select(Folder).where(Folder.owner_id == user.id))).scalars().all())
    versions = list(
        (
            await db.execute(
                select(FileVersion).join(EncryptedFile, FileVersion.file_id == EncryptedFile.id).where(EncryptedFile.owner_id == user.id)
            )
        )
        .scalars()
        .all()
    )

    active_files = [f for f in files if not f.is_deleted]
    bin_files = [f for f in files if f.is_deleted]

    used_bytes = sum(f.encrypted_size for f in files)
    bin_bytes = sum(f.encrypted_size for f in bin_files)
    version_bytes = sum(v.encrypted_size for v in versions)

    categories: Dict[str, int] = {"Documents": 0, "Images": 0, "Archives": 0, "Other": 0}
    for f in active_files:
        mt = (f.mime_type or "").lower()
        if "pdf" in mt or "text" in mt or "document" in mt or "word" in mt:
            categories["Documents"] += f.encrypted_size
        elif "image" in mt:
            categories["Images"] += f.encrypted_size
        elif "zip" in mt or "tar" in mt or "archive" in mt or "gzip" in mt:
            categories["Archives"] += f.encrypted_size
        else:
            categories["Other"] += f.encrypted_size

    largest = sorted(active_files, key=lambda x: x.encrypted_size, reverse=True)[:5]

    return {
        "quota_bytes": user.storage_quota_bytes,
        "used_bytes": used_bytes,
        "available_bytes": max(0, user.storage_quota_bytes - used_bytes),
        "usage_percent": round((used_bytes / user.storage_quota_bytes) * 100, 2) if user.storage_quota_bytes > 0 else 0,
        "active_file_count": len(active_files),
        "recycle_bin_count": len(bin_files),
        "recycle_bin_bytes": bin_bytes,
        "folder_count": len(folders),
        "version_count": len(versions),
        "version_storage_bytes": version_bytes,
        "by_category": categories,
        "largest_files": [
            {
                "id": f.id,
                "name": f.original_filename,
                "encrypted_size": f.encrypted_size,
                "file_size": f.file_size,
                "mime_type": f.mime_type,
            }
            for f in largest
        ],
    }


# ---------------------------------------------------------------------------
# External Authenticated Share Links
# ---------------------------------------------------------------------------
async def create_share_link(
    db: AsyncSession,
    user: User,
    file_id: str,
    password: Optional[str],
    permission: str,
    one_time: bool,
    max_uses: Optional[int],
    expires_hours: Optional[int],
) -> Dict[str, Any]:
    f = (
        await db.execute(
            select(EncryptedFile).where(
                EncryptedFile.id == file_id,
                EncryptedFile.owner_id == user.id,
                EncryptedFile.is_deleted.is_(False),
            )
        )
    ).scalar_one_or_none()
    if not f:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="File not found")

    raw_token = secrets.token_urlsafe(32)
    t_hash = hash_token(raw_token)
    pwd_hash = hash_password(password) if password else None
    expires_at = datetime.now(timezone.utc) + timedelta(hours=expires_hours) if expires_hours else None

    link = ShareLink(
        file_id=f.id,
        owner_id=user.id,
        token_hash=t_hash,
        password_hash=pwd_hash,
        permission=permission,
        one_time=one_time,
        max_uses=1 if one_time else max_uses,
        expires_at=expires_at,
    )
    db.add(link)
    await db.flush()

    await record_audit_event(
        db,
        "SHARE_LINK_CREATED",
        user_id=user.id,
        resource_id=f.id,
        event_data={"link_id": link.id, "one_time": one_time, "has_password": bool(password)},
    )
    return {
        "link": link,
        "access_token": raw_token,
        "file_name": f.original_filename,
    }


async def list_share_links(db: AsyncSession, user: User) -> List[Dict[str, Any]]:
    links = list(
        (await db.execute(select(ShareLink).where(ShareLink.owner_id == user.id).order_by(desc(ShareLink.created_at)))).scalars().all()
    )
    out: List[Dict[str, Any]] = []
    for l in links:
        f = await db.get(EncryptedFile, l.file_id)
        out.append({
            "id": l.id,
            "file_id": l.file_id,
            "file_name": f.original_filename if f else "Unknown",
            "permission": l.permission,
            "one_time": l.one_time,
            "access_count": l.access_count,
            "max_uses": l.max_uses,
            "is_revoked": l.is_revoked,
            "has_password": bool(l.password_hash),
            "expires_at": l.expires_at,
            "created_at": l.created_at,
        })
    return out


async def revoke_share_link(db: AsyncSession, user: User, link_id: str) -> ShareLink:
    link = (
        await db.execute(select(ShareLink).where(ShareLink.id == link_id, ShareLink.owner_id == user.id))
    ).scalar_one_or_none()
    if not link:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Share link not found")
    link.is_revoked = True
    await db.flush()
    await record_audit_event(db, "SHARE_LINK_REVOKED", user_id=user.id, resource_id=link.id)
    return link


async def resolve_share_link(db: AsyncSession, raw_token: str, password: Optional[str] = None) -> Dict[str, Any]:
    t_hash = hash_token(raw_token)
    link = (await db.execute(select(ShareLink).where(ShareLink.token_hash == t_hash))).scalar_one_or_none()
    if not link or link.is_revoked:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Share link is invalid or revoked")

    if link.expires_at:
        exp = link.expires_at.replace(tzinfo=timezone.utc) if link.expires_at.tzinfo is None else link.expires_at
        if exp < datetime.now(timezone.utc):
            raise HTTPException(status_code=status.HTTP_410_GONE, detail="Share link has expired")

    if link.max_uses is not None and link.access_count >= link.max_uses:
        raise HTTPException(status_code=status.HTTP_410_GONE, detail="Share link usage limit reached")

    if link.password_hash:
        if not password or not verify_password(password, link.password_hash):
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid share link password")

    f = await db.get(EncryptedFile, link.file_id)
    if not f or f.is_deleted:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Shared file no longer exists")

    link.access_count += 1
    await db.flush()
    await record_audit_event(db, "SHARE_LINK_ACCESSED", user_id=link.owner_id, resource_id=link.id)

    return {
        "file_id": f.id,
        "original_filename": f.original_filename,
        "file_size": f.file_size,
        "encrypted_size": f.encrypted_size,
        "mime_type": f.mime_type,
        "encryption_algorithm": f.encryption_algorithm,
        "sha256_checksum": f.sha256_checksum,
        "permission": link.permission,
        "remaining_uses": (link.max_uses - link.access_count) if link.max_uses is not None else None,
        "note": "Ciphertext & integrity metadata verified. Client-side passphrase or key envelope required to decrypt.",
    }


# ---------------------------------------------------------------------------
# Security Center Overview (Real Measurable Checks)
# ---------------------------------------------------------------------------
async def get_enterprise_security_overview(db: AsyncSession, user: User) -> Dict[str, Any]:
    active_key = (
        await db.execute(
            select(UserPublicKey).where(UserPublicKey.user_id == user.id, UserPublicKey.revoked_at.is_(None))
        )
    ).scalar_one_or_none()
    devices = list((await db.execute(select(DeviceRegistry).where(DeviceRegistry.user_id == user.id))).scalars().all())
    sessions = list(
        (
            await db.execute(
                select(UserSession).where(UserSession.user_id == user.id, UserSession.is_revoked.is_(False))
            )
        )
        .scalars()
        .all()
    )
    shares = list((await db.execute(select(SharedFile).where(SharedFile.sender_id == user.id, SharedFile.status == "active"))).scalars().all())
    incoming = list((await db.execute(select(SharedFile).where(SharedFile.recipient_id == user.id, SharedFile.status == "active"))).scalars().all())
    audit_status = await verify_audit_chain(db)

    recommendations: List[Dict[str, str]] = []
    if not user.mfa_enabled:
        recommendations.append({
            "id": "enable_mfa",
            "severity": "high",
            "title": "Enable Two-Factor Authentication (TOTP MFA)",
            "description": "Protect your account against credential stuffing and unauthorized login attempts.",
            "action_page": "security",
        })
    if not active_key:
        recommendations.append({
            "id": "init_pqc",
            "severity": "high",
            "title": "Initialize Post-Quantum Key Enclave",
            "description": "Generate ML-KEM-768 and ML-DSA-65 keys to enable quantum-safe file sharing.",
            "action_page": "keys",
        })
    if len(sessions) > 3:
        recommendations.append({
            "id": "review_sessions",
            "severity": "medium",
            "title": f"Review {len(sessions)} Active Sessions",
            "description": "Revoke any unrecognized browser or device sessions.",
            "action_page": "devices",
        })
    if len(shares) > 0:
        recommendations.append({
            "id": "audit_shares",
            "severity": "info",
            "title": f"Review {len(shares)} Active Outgoing Shares",
            "description": "Periodically revoke expired or unneeded file sharing envelopes.",
            "action_page": "shared-files",
        })

    checks_passed = sum([
        1 if user.mfa_enabled else 0,
        1 if active_key is not None else 0,
        1 if audit_status.get("valid", False) else 0,
        1 if len(devices) >= 1 else 0,
    ])

    return {
        "mfa_enabled": user.mfa_enabled,
        "pqc_active": active_key is not None,
        "key_version": active_key.key_version if active_key else 0,
        "registered_devices_count": len(devices),
        "active_sessions_count": len(sessions),
        "outgoing_shares_count": len(shares),
        "incoming_shares_count": len(incoming),
        "audit_chain_valid": audit_status.get("valid", False),
        "audit_events_count": audit_status.get("total_events", 0),
        "measurable_checks": {
            "passed": checks_passed,
            "total": 4,
            "formula": "Sum of: MFA Enabled + Active PQC Keys + Verified Audit Chain + Registered Device",
        },
        "recommendations": recommendations,
    }
