from pydantic import BaseModel, ConfigDict
from typing import Optional
from datetime import datetime

class ActivityLogResponse(BaseModel):
    id: str
    user_id: str
    action: str
    file_id: Optional[str] = None
    file_name: Optional[str] = None
    details: Optional[str] = None
    timestamp: datetime

    model_config = ConfigDict(from_attributes=True)
