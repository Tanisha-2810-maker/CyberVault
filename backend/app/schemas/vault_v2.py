from datetime import datetime
from typing import Any, Dict, List, Optional
from pydantic import BaseModel, Field, ConfigDict, EmailStr


class UploadSessionInitRequest(BaseModel):
    file_id: Optional[str] = None
    original_filename: str = Field(..., min_length=1, max_length=512)
    mime_type: str = Field(default="application/octet-stream", max_length=255)
    total_size: int = Field(..., ge=0)
    chunk_size: int = Field(..., gt=0, le=64 * 1024 * 1024)
    total_chunks: int = Field(..., ge=1)


class UploadSessionResponse(BaseModel):
    id: str
    file_id: Optional[str] = None
    target_version_number: int
    original_filename: str
    total_size: int
    chunk_size: int
    total_chunks: int
    completed_chunks: int
    uploaded_chunk_indices: List[int]
    missing_chunk_indices: List[int]
    upload_status: str
    created_at: datetime
    expires_at: datetime


class UploadSessionFinalizeRequest(BaseModel):
    encrypted_manifest: str = Field(..., min_length=2)
    manifest_hash: str = Field(..., min_length=64, max_length=64)
    merkle_root: str = Field(..., min_length=64, max_length=64)
    ciphertext_hash: str = Field(..., min_length=64, max_length=64)
    encryption_algorithm: str = Field(default="AES-256-GCM")
    algorithm_version: int = Field(default=2)
    key_version: int = Field(default=1)
    nonce: str = Field(..., min_length=16, max_length=128)
    wrapped_dek: str = Field(..., min_length=32, max_length=512)
    wrapping_nonce: str = Field(..., min_length=16, max_length=128)
    argon2_salt: str = Field(..., min_length=16, max_length=128)
    restored_from_version: Optional[int] = None


class FileChunkResponse(BaseModel):
    id: str
    chunk_index: int
    nonce: str
    ciphertext_hash: str
    chunk_size: int
    plaintext_size: int

    model_config = ConfigDict(from_attributes=True)


class FileVersionResponse(BaseModel):
    id: str
    file_id: str
    version_number: int
    encrypted_manifest: str
    manifest_hash: str
    ciphertext_hash: str
    merkle_root: str
    encryption_algorithm: str
    algorithm_version: int
    key_version: int
    nonce: str
    wrapped_dek: str
    wrapping_nonce: str
    argon2_salt: str
    file_size: int
    encrypted_size: int
    chunk_count: int
    is_chunked: bool
    restored_from_version: Optional[int] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class MerkleProofResponse(BaseModel):
    file_id: str
    version_number: int
    chunk_index: int
    leaf_hash: str
    merkle_root: str
    proof: List[Dict[str, str]]
    verified: bool


class KeyEnvelopeCreateRequest(BaseModel):
    file_version_id: str
    recipient_email: EmailStr
    encrypted_dek: str
    encapsulated_key: str
    algorithm: str = Field(default="ML-KEM-768+HKDF-SHA256+AES-256-GCM")
    key_version: int = Field(default=1)
    signature: str
    permission: str = Field(default="read")
    expires_at: Optional[datetime] = None


class KeyEnvelopeResponse(BaseModel):
    id: str
    file_version_id: str
    owner_id: str
    recipient_id: str
    encrypted_dek: str
    encapsulated_key: str
    algorithm: str
    key_version: int
    signature: str
    permission: str
    status: str
    expires_at: Optional[datetime] = None
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AuditEventResponse(BaseModel):
    id: str
    sequence_number: int
    user_id: Optional[str] = None
    event_type: str
    resource_id: Optional[str] = None
    event_result: str
    event_data: str
    previous_hash: str
    event_hash: str
    signature: str
    created_at: datetime

    model_config = ConfigDict(from_attributes=True)


class AuditChainVerifyResponse(BaseModel):
    valid: bool
    total_events: int
    broken_at_sequence: Optional[int] = None
    reason: Optional[str] = None
    head_hash: Optional[str] = None
    trust_note: Optional[str] = None
