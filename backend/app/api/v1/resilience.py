from typing import Any, Dict
from fastapi import APIRouter, Body, Depends, HTTPException, Query, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.core.database import get_db
from app.models.user import User
from app.services.resilience_service import (
    check_storage_health,
    cleanup_stale_uploads_and_orphans,
    export_encrypted_vault_backup,
    restore_encrypted_vault_backup,
)

router = APIRouter(prefix="/resilience", tags=["Storage Resilience & Backup"])


@router.get("/health")
async def storage_health_report(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await check_storage_health(db)


@router.post("/cleanup")
async def cleanup_storage(
    delete_orphans: bool = Query(default=False),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await cleanup_stale_uploads_and_orphans(db, delete_orphans=delete_orphans)


@router.get("/backup/export")
async def export_encrypted_backup(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await export_encrypted_vault_backup(db, current_user)


@router.post("/backup/restore")
async def restore_encrypted_backup(
    bundle: Dict[str, Any] = Body(...),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    try:
        return await restore_encrypted_vault_backup(db, current_user, bundle)
    except ValueError as e:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(e))
