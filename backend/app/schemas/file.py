from pydantic import BaseModel, Field, ConfigDict
from typing import Optional
from datetime import datetime

class FileUploadMetadata(BaseModel):
    original_filename: str = Field(..., min_length=1, max_length=512)
    file_size: int = Field(..., ge=0) # Original plaintext byte size
    mime_type: str = Field(default="application/octet-stream")
    encryption_algorithm: str = Field(default="AES-256-GCM")
    nonce: str = Field(..., min_length=12) # Hex or Base64 IV (96-bit nonce)
    wrapped_dek: str = Field(..., min_length=16) # Hex or Base64 encrypted DEK
    wrapping_nonce: str = Field(..., min_length=12) # Hex or Base64 IV used to wrap DEK
    argon2_salt: str = Field(..., min_length=16) # Hex or Base64 salt
    sha256_checksum: Optional[str] = None
    folder_id: Optional[str] = None
    client_fingerprint: Optional[str] = None

class FileResponse(BaseModel):
    id: str
    owner_id: str
    folder_id: Optional[str] = None
    original_filename: str
    file_size: int
    encrypted_size: int
    mime_type: str
    encryption_algorithm: str
    nonce: str
    wrapped_dek: str
    wrapping_nonce: str
    argon2_salt: str
    sha256_checksum: Optional[str] = None
    vault_version: int = 1
    current_version: int = 1
    is_starred: bool = False
    is_deleted: bool = False
    deleted_at: Optional[datetime] = None
    client_fingerprint: Optional[str] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)

class FileEnvelopeResponse(BaseModel):
    metadata: FileResponse
