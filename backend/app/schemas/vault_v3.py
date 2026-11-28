from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, ConfigDict, EmailStr


class FolderCreateRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)
    parent_id: Optional[str] = None


class FolderRenameRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=255)


class FolderResponse(BaseModel):
    id: str
    parent_id: Optional[str] = None
    name: str
    file_count: int = 0
    total_size_bytes: int = 0
    created_at: datetime
    updated_at: datetime

    model_config = ConfigDict(from_attributes=True)


class FileMoveRequest(BaseModel):
    folder_id: Optional[str] = None


class BulkFileActionRequest(BaseModel):
    file_ids: List[str] = Field(..., min_length=1)
    folder_id: Optional[str] = None


class MfaVerifyRequest(BaseModel):
    code: str = Field(..., min_length=6, max_length=32)


class PasswordResetRequest(BaseModel):
    email: EmailStr


class PasswordResetConfirmRequest(BaseModel):
    token: str = Field(..., min_length=16)
    new_password: str = Field(..., min_length=8)


class ShareLinkCreateRequest(BaseModel):
    file_id: str
    password: Optional[str] = None
    permission: str = Field(default="download")
    one_time: bool = Field(default=False)
    max_uses: Optional[int] = Field(default=None, ge=1)
    expires_hours: Optional[int] = Field(default=168, ge=1, le=8760)


class ShareLinkAccessRequest(BaseModel):
    password: Optional[str] = None


class ShareLinkResponse(BaseModel):
    id: str
    file_id: str
    file_name: str = ""
    permission: str
    one_time: bool
    access_count: int
    max_uses: Optional[int] = None
    is_revoked: bool
    has_password: bool = False
    expires_at: Optional[datetime] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class NotificationResponse(BaseModel):
    id: str
    category: str
    severity: str
    title: str
    message: str
    target_page: Optional[str] = None
    is_read: bool
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class SessionResponse(BaseModel):
    id: str
    device_label: str
    ip_address: str
    is_revoked: bool
    is_current: bool = False
    created_at: datetime
    last_active: datetime
    expires_at: datetime

    model_config = ConfigDict(from_attributes=True)
