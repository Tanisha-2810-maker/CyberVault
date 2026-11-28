import uuid
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import String, BigInteger, Integer, Boolean, DateTime, ForeignKey, Index
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base

class EncryptedFile(Base):
    __tablename__ = "files"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    owner_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    folder_id: Mapped[Optional[str]] = mapped_column(String(36), ForeignKey("folders.id", ondelete="SET NULL"), nullable=True, index=True)
    
    # Original metadata (client-reported)
    original_filename: Mapped[str] = mapped_column(String(512), nullable=False)
    file_size: Mapped[int] = mapped_column(BigInteger, nullable=False) # Original plaintext size in bytes
    mime_type: Mapped[str] = mapped_column(String(255), default="application/octet-stream")
    
    # Storage details
    encrypted_object_key: Mapped[str] = mapped_column(String(255), unique=True, nullable=False, index=True)
    encrypted_size: Mapped[int] = mapped_column(BigInteger, nullable=False) # Ciphertext size in bytes
    
    # Cryptographic Envelope Parameters (all generated/wrapped on the client)
    encryption_algorithm: Mapped[str] = mapped_column(String(64), default="AES-256-GCM")
    nonce: Mapped[str] = mapped_column(String(128), nullable=False) # Hex or Base64 IV for ciphertext
    wrapped_dek: Mapped[str] = mapped_column(String(512), nullable=False) # Hex or Base64 DEK encrypted under KEK
    wrapping_nonce: Mapped[str] = mapped_column(String(128), nullable=False) # Hex or Base64 IV used to wrap DEK
    argon2_salt: Mapped[str] = mapped_column(String(128), nullable=False) # Hex or Base64 salt used to derive KEK from vault passphrase
    sha256_checksum: Mapped[str] = mapped_column(String(64), nullable=True) # SHA-256 of encrypted blob for transport integrity

    # CyberVault 2.0 & 3.0 metadata (defaults preserve v1 compatibility)
    vault_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    current_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    is_starred: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False)
    is_deleted: Mapped[bool] = mapped_column(Boolean, default=False, nullable=False, index=True)
    deleted_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    client_fingerprint: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    # Relationships
    owner = relationship("User", back_populates="files")
    versions = relationship("FileVersion", back_populates="file", cascade="all, delete-orphan", order_by="FileVersion.version_number.desc()")

    __table_args__ = (
        Index("ix_files_owner_created", "owner_id", "created_at"),
    )
