from typing import List
from fastapi import APIRouter, Depends, Query
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import get_current_user
from app.core.database import get_db
from app.models.user import User
from app.schemas.vault_v2 import AuditChainVerifyResponse, AuditEventResponse
from app.services.audit_service import list_audit_events, verify_audit_chain

router = APIRouter(prefix="/audit", tags=["Tamper-Evident Audit"])


@router.get("/events", response_model=List[AuditEventResponse])
async def get_audit_events(
    limit: int = Query(default=100, ge=1, le=500),
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await list_audit_events(db, user_id=current_user.id, limit=limit)


@router.get("/verify", response_model=AuditChainVerifyResponse)
async def verify_audit_log_chain(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
):
    return await verify_audit_chain(db)
