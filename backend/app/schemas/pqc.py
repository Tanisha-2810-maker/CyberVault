from pydantic import BaseModel, Field, ConfigDict, EmailStr
from typing import Optional, List
from datetime import datetime

class RegisterPublicKeyRequest(BaseModel):
    kem_public_key: str = Field(..., min_length=100, description="Hex-encoded ML-KEM-768 public key")
    signature_public_key: str = Field(..., min_length=100, description="Hex-encoded ML-DSA-65 public key")
    device_name: str = Field(default="Browser Device", min_length=1, max_length=100)
    algorithm: str = Field(default="ML-KEM-768+ML-DSA-65")

class UserPublicKeyResponse(BaseModel):
    id: str
    user_id: str
    user_email: Optional[str] = None
    user_name: Optional[str] = None
    kem_public_key: str
    signature_public_key: str
    key_version: int
    algorithm: str
    created_at: datetime
    revoked_at: Optional[datetime] = None

    model_config = ConfigDict(from_attributes=True)

class RotateKeyRequest(BaseModel):
    new_kem_public_key: str = Field(..., min_length=100)
    new_signature_public_key: str = Field(..., min_length=100)
    device_name: Optional[str] = "Rotated Device Key"

class DeviceResponse(BaseModel):
    id: str
    device_name: str
    public_key_reference: str
    created_at: datetime
    last_active: datetime

    model_config = ConfigDict(from_attributes=True)

class KeyHistoryResponse(BaseModel):
    id: str
    key_version: int
    algorithm: str
    status: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)

class ShareFileRequest(BaseModel):
    file_id: str
    recipient_email: EmailStr
    encrypted_key_envelope: str = Field(..., description="DEK wrapped under HKDF-derived KEK with AES-256-GCM")
    encapsulated_key: str = Field(..., description="ML-KEM-768 ciphertext")
    signature: str = Field(..., description="ML-DSA-65 signature over envelope metadata")
    permission: str = Field(default="read")
    expires_at: Optional[datetime] = None

class SharedFileResponse(BaseModel):
    id: str
    file_id: str
    file_name: str
    file_size: int
    mime_type: str
    file_nonce: str = ""
    sender_id: str
    sender_name: str
    sender_email: str
    recipient_id: str
    recipient_name: str
    recipient_email: str
    encrypted_key_envelope: str
    encapsulated_key: str
    signature: str
    sender_signature_public_key: str
    sender_signature_public_keys: Optional[List[str]] = None
    permission: str
    expires_at: Optional[datetime] = None
    status: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)
