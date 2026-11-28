import uuid
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import (
    String,
    Integer,
    BigInteger,
    Boolean,
    DateTime,
    ForeignKey,
    Index,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base


class FileVersion(Base):
    """
    Immutable encrypted version of a file.
    Every update or restoration creates a new FileVersion with an independent DEK.
    """
    __tablename__ = "file_versions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    file_id: Mapped[str] = mapped_column(String(36), ForeignKey("files.id", ondelete="CASCADE"), nullable=False, index=True)
    version_number: Mapped[int] = mapped_column(Integer, nullable=False)

    # Storage & Manifest
    encrypted_object_reference: Mapped[str] = mapped_column(String(255), nullable=False)
    encrypted_manifest: Mapped[str] = mapped_column(Text, nullable=False)  # Canonical JSON manifest
    manifest_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    ciphertext_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    merkle_root: Mapped[str] = mapped_column(String(64), nullable=False)

    # Cryptographic Envelope Parameters (client-generated)
    encryption_algorithm: Mapped[str] = mapped_column(String(64), default="AES-256-GCM", nullable=False)
    algorithm_version: Mapped[int] = mapped_column(Integer, default=2, nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    nonce: Mapped[str] = mapped_column(String(128), nullable=False)
    wrapped_dek: Mapped[str] = mapped_column(String(512), nullable=False)
    wrapping_nonce: Mapped[str] = mapped_column(String(128), nullable=False)
    argon2_salt: Mapped[str] = mapped_column(String(128), nullable=False)

    # Sizing & Chunking
    file_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    encrypted_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    chunk_count: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    is_chunked: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    restored_from_version: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    # Relationships
    file = relationship("EncryptedFile", back_populates="versions")
    chunks = relationship("FileChunk", back_populates="file_version", cascade="all, delete-orphan", order_by="FileChunk.chunk_index")
    key_envelopes = relationship("KeyEnvelope", back_populates="file_version", cascade="all, delete-orphan")

    __table_args__ = (
        UniqueConstraint("file_id", "version_number", name="uq_file_version_number"),
        Index("ix_file_versions_file_ver", "file_id", "version_number"),
    )


class FileChunk(Base):
    """
    Individual encrypted chunk belonging to a FileVersion.
    Each chunk has a unique nonce and AAD binding (file_id:version:chunk_index).
    """
    __tablename__ = "file_chunks"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    file_version_id: Mapped[str] = mapped_column(String(36), ForeignKey("file_versions.id", ondelete="CASCADE"), nullable=False, index=True)
    chunk_index: Mapped[int] = mapped_column(Integer, nullable=False)
    encrypted_object_reference: Mapped[str] = mapped_column(String(255), unique=True, nullable=False)
    nonce: Mapped[str] = mapped_column(String(128), nullable=False)
    ciphertext_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    chunk_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    plaintext_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    file_version = relationship("FileVersion", back_populates="chunks")

    __table_args__ = (
        UniqueConstraint("file_version_id", "chunk_index", name="uq_version_chunk_index"),
        Index("ix_file_chunks_ver_idx", "file_version_id", "chunk_index"),
    )


class KeyEnvelope(Base):
    """
    Version-bound recipient key envelope for Zero-Knowledge Post-Quantum sharing.
    """
    __tablename__ = "key_envelopes"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    file_version_id: Mapped[str] = mapped_column(String(36), ForeignKey("file_versions.id", ondelete="CASCADE"), nullable=False, index=True)
    owner_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    recipient_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)

    encrypted_dek: Mapped[str] = mapped_column(Text, nullable=False)
    encapsulated_key: Mapped[str] = mapped_column(Text, nullable=False)
    algorithm: Mapped[str] = mapped_column(String(64), default="ML-KEM-768+HKDF-SHA256+AES-256-GCM", nullable=False)
    key_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    signature: Mapped[str] = mapped_column(Text, nullable=False)
    permission: Mapped[str] = mapped_column(String(32), default="read", nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False)  # active, revoked, expired
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    file_version = relationship("FileVersion", back_populates="key_envelopes")

    __table_args__ = (
        Index("ix_key_envelopes_recipient_status", "recipient_id", "status"),
    )


class UploadSession(Base):
    """
    Tracks resumable, chunked encrypted upload sessions.
    """
    __tablename__ = "upload_sessions"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    file_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("files.id", ondelete="SET NULL"), nullable=True, index=True)
    target_version_number: Mapped[int] = mapped_column(Integer, default=1, nullable=False)

    original_filename: Mapped[str] = mapped_column(String(512), nullable=False)
    mime_type: Mapped[str] = mapped_column(String(255), default="application/octet-stream", nullable=False)
    total_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    chunk_size: Mapped[int] = mapped_column(Integer, nullable=False)
    total_chunks: Mapped[int] = mapped_column(Integer, nullable=False)
    completed_chunks: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    uploaded_chunk_indices: Mapped[str] = mapped_column(Text, default="[]", nullable=False)  # JSON list of ints
    staged_chunks_meta: Mapped[str] = mapped_column(Text, default="{}", nullable=False)  # JSON dict {idx: {ref, hash, nonce, size, pt_size}}

    upload_status: Mapped[str] = mapped_column(String(32), default="initiated", nullable=False)  # initiated, uploading, completed, aborted, expired
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)

    __table_args__ = (
        Index("ix_upload_sessions_user_status", "user_id", "upload_status"),
    )


class SecurityAuditEvent(Base):
    """
    Tamper-evident hash-chained security audit log with HMAC checkpoint signature.
    Never stores secrets, passwords, private keys, DEKs, or plaintext.
    """
    __tablename__ = "security_audit_events"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    sequence_number: Mapped[int] = mapped_column(Integer, nullable=False, unique=True, index=True)
    user_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    event_type: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    resource_id: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    event_result: Mapped[str] = mapped_column(String(32), default="success", nullable=False)  # success, failure, denied
    event_data: Mapped[str] = mapped_column(Text, default="{}", nullable=False)  # Sanitized JSON

    previous_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    event_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    signature: Mapped[str] = mapped_column(String(128), nullable=False)  # HMAC-SHA256 server checkpoint

    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    __table_args__ = (
        Index("ix_audit_events_user_seq", "user_id", "sequence_number"),
    )
