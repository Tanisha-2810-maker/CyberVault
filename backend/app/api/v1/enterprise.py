from typing import List
from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.core.database import get_db
from app.models.user import User
from app.schemas.file import FileResponse
from app.schemas.vault_v3 import (
    BulkFileActionRequest,
    FileMoveRequest,
    FolderCreateRequest,
    FolderRenameRequest,
    FolderResponse,
    NotificationResponse,
    ShareLinkAccessRequest,
    ShareLinkCreateRequest,
    ShareLinkResponse,
)
from app.services.enterprise_service import (
    create_folder,
    create_share_link,
    delete_folder,
    get_enterprise_security_overview,
    get_storage_usage_report,
    list_folders,
    list_notifications,
    list_recycle_bin,
    list_share_links,
    mark_all_notifications_read,
    mark_notification_read,
    move_file_to_folder,
    permanently_delete_file,
    resolve_share_link,
    restore_from_recycle_bin,
    revoke_share_link,
    rename_folder,
    soft_delete_file,
    toggle_file_star,
)

router = APIRouter(prefix="/enterprise", tags=["CyberVault 3.0 Enterprise Features"])


# ---------------------------------------------------------------------------
# Folders
# ---------------------------------------------------------------------------
@router.post("/folders", response_model=FolderResponse, status_code=status.HTTP_201_CREATED)
async def create_user_folder(
    data: FolderCreateRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    fld = await create_folder(db, current_user, data.name, data.parent_id)
    return FolderResponse(
        id=fld.id,
        parent_id=fld.parent_id,
        name=fld.name,
        file_count=0,
        total_size_bytes=0,
        created_at=fld.created_at,
        updated_at=fld.updated_at,
    )


@router.get("/folders", response_model=List[FolderResponse])
async def get_user_folders(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await list_folders(db, current_user)


@router.patch("/folders/{folder_id}", response_model=FolderResponse)
async def rename_user_folder(
    folder_id: str,
    data: FolderRenameRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    fld = await rename_folder(db, current_user, folder_id, data.name)
    return FolderResponse(
        id=fld.id,
        parent_id=fld.parent_id,
        name=fld.name,
        created_at=fld.created_at,
        updated_at=fld.updated_at,
    )


@router.delete("/folders/{folder_id}")
async def remove_user_folder(
    folder_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    await delete_folder(db, current_user, folder_id)
    return {"message": "Folder deleted (files preserved in parent directory)"}


# ---------------------------------------------------------------------------
# File Organization, Star, Bulk & Recycle Bin
# ---------------------------------------------------------------------------
@router.post("/files/{file_id}/move", response_model=FileResponse)
async def move_file(
    file_id: str,
    data: FileMoveRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await move_file_to_folder(db, current_user, file_id, data.folder_id)


@router.post("/files/{file_id}/star", response_model=FileResponse)
async def star_file(
    file_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await toggle_file_star(db, current_user, file_id)


@router.post("/files/bulk/move")
async def bulk_move_files(
    data: BulkFileActionRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    for fid in data.file_ids:
        await move_file_to_folder(db, current_user, fid, data.folder_id)
    return {"moved": len(data.file_ids)}


@router.post("/files/bulk/trash")
async def bulk_trash_files(
    data: BulkFileActionRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    for fid in data.file_ids:
        await soft_delete_file(db, current_user, fid)
    return {"trashed": len(data.file_ids)}


@router.post("/files/{file_id}/trash", response_model=FileResponse)
async def move_to_recycle_bin(
    file_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await soft_delete_file(db, current_user, file_id)


@router.get("/recycle-bin", response_model=List[FileResponse])
async def get_recycle_bin(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await list_recycle_bin(db, current_user)


@router.post("/recycle-bin/{file_id}/restore", response_model=FileResponse)
async def restore_file(
    file_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await restore_from_recycle_bin(db, current_user, file_id)


@router.delete("/recycle-bin/{file_id}")
async def permanent_delete(
    file_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    await permanently_delete_file(db, current_user, file_id)
    return {"message": "File permanently deleted from vault and object storage"}


# ---------------------------------------------------------------------------
# Storage Quota & Breakdown
# ---------------------------------------------------------------------------
@router.get("/storage/usage")
async def storage_usage_report(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await get_storage_usage_report(db, current_user)


# ---------------------------------------------------------------------------
# Notifications
# ---------------------------------------------------------------------------
@router.get("/notifications", response_model=List[NotificationResponse])
async def get_notifications(
    limit: int = Query(default=50, ge=1, le=200),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await list_notifications(db, current_user, limit=limit)


@router.post("/notifications/{notif_id}/read", response_model=NotificationResponse)
async def read_notification(
    notif_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await mark_notification_read(db, current_user, notif_id)


@router.post("/notifications/read-all")
async def read_all_notifications(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    count = await mark_all_notifications_read(db, current_user)
    return {"marked_read": count}


# ---------------------------------------------------------------------------
# External Authenticated Share Links
# ---------------------------------------------------------------------------
@router.post("/share-links", status_code=status.HTTP_201_CREATED)
async def create_external_share_link(
    data: ShareLinkCreateRequest,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    res = await create_share_link(
        db,
        current_user,
        data.file_id,
        data.password,
        data.permission,
        data.one_time,
        data.max_uses,
        data.expires_hours,
    )
    link = res["link"]
    return {
        "id": link.id,
        "file_id": link.file_id,
        "file_name": res["file_name"],
        "access_token": res["access_token"],
        "permission": link.permission,
        "one_time": link.one_time,
        "expires_at": link.expires_at,
    }


@router.get("/share-links", response_model=List[ShareLinkResponse])
async def get_external_share_links(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await list_share_links(db, current_user)


@router.post("/share-links/{link_id}/revoke")
async def revoke_external_share_link(
    link_id: str,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    await revoke_share_link(db, current_user, link_id)
    return {"message": "Share link revoked"}


@router.post("/share-links/access/{token}")
async def access_external_share_link(
    token: str,
    data: ShareLinkAccessRequest,
    db: AsyncSession = Depends(get_db),
):
    return await resolve_share_link(db, token, data.password)


# ---------------------------------------------------------------------------
# Security Center Overview
# ---------------------------------------------------------------------------
@router.get("/security/overview")
async def security_center_overview(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await get_enterprise_security_overview(db, current_user)
