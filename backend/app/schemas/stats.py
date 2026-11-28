from pydantic import BaseModel
from typing import List
from app.schemas.activity import ActivityLogResponse

class DashboardStatsResponse(BaseModel):
    total_files: int
    total_storage_bytes: int
    total_encrypted_bytes: int
    shared_files_count: int
    security_status: str
    recent_activities: List[ActivityLogResponse]
