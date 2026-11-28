from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func
from app.core.database import get_db
from app.api.deps import get_current_user
from app.models.user import User
from app.models.file import EncryptedFile
from app.models.pqc import SharedFile
from app.schemas.stats import DashboardStatsResponse
from app.schemas.activity import ActivityLogResponse
from app.services.activity_service import get_user_activities

router = APIRouter(prefix="/stats", tags=["Dashboard Statistics"])

@router.get("/dashboard", response_model=DashboardStatsResponse)
async def get_dashboard_stats(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    # Aggregate user files
    stmt = (
        select(
            func.count(EncryptedFile.id).label("total_files"),
            func.coalesce(func.sum(EncryptedFile.file_size), 0).label("total_plaintext_bytes"),
            func.coalesce(func.sum(EncryptedFile.encrypted_size), 0).label("total_encrypted_bytes")
        )
        .where(EncryptedFile.owner_id == current_user.id)
    )
    result = (await db.execute(stmt)).one()

    # Aggregate shared files count
    shared_stmt = select(func.count(SharedFile.id)).where(
        (SharedFile.recipient_id == current_user.id) | (SharedFile.sender_id == current_user.id),
        SharedFile.status == "active"
    )
    shared_count = (await db.execute(shared_stmt)).scalar() or 0

    # Recent activities
    recent_logs = await get_user_activities(db, current_user.id, limit=5)

    return DashboardStatsResponse(
        total_files=result.total_files,
        total_storage_bytes=result.total_plaintext_bytes,
        total_encrypted_bytes=result.total_encrypted_bytes,
        shared_files_count=shared_count,
        security_status="QUANTUM-RESISTANT (ML-KEM-768 + ML-DSA-65 + AES-256-GCM)",
        recent_activities=[ActivityLogResponse.model_validate(l) for l in recent_logs]
    )
