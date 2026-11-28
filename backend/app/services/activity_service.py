from typing import Optional, List
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, desc
from app.models.activity import ActivityLog

async def log_activity(
    db: AsyncSession,
    user_id: str,
    action: str,
    file_id: Optional[str] = None,
    file_name: Optional[str] = None,
    details: Optional[str] = None
) -> ActivityLog:
    """Record an audit trail activity log."""
    activity = ActivityLog(
        user_id=user_id,
        action=action,
        file_id=file_id,
        file_name=file_name,
        details=details
    )
    db.add(activity)
    await db.flush()
    return activity

async def get_user_activities(
    db: AsyncSession,
    user_id: str,
    limit: int = 50
) -> List[ActivityLog]:
    stmt = (
        select(ActivityLog)
        .where(ActivityLog.user_id == user_id)
        .order_by(desc(ActivityLog.timestamp))
        .limit(limit)
    )
    result = await db.execute(stmt)
    return list(result.scalars().all())
