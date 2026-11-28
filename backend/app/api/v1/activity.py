from typing import List
from fastapi import APIRouter, Depends
from sqlalchemy.ext.asyncio import AsyncSession
from app.core.database import get_db
from app.api.deps import get_current_user
from app.models.user import User
from app.schemas.activity import ActivityLogResponse
from app.services.activity_service import get_user_activities

router = APIRouter(prefix="/activity", tags=["Activity Logs"])

@router.get("", response_model=List[ActivityLogResponse])
async def list_activity_logs(
    limit: int = 50,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db)
):
    logs = await get_user_activities(db, current_user.id, limit=limit)
    return logs
