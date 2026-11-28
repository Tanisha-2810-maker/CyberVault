import uuid
from datetime import datetime, timezone
from typing import Optional
from sqlalchemy import String, Integer, DateTime, ForeignKey, Index, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.core.database import Base

class UserPublicKey(Base):
    __tablename__ = "user_public_keys"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    kem_public_key: Mapped[str] = mapped_column(Text, nullable=False) # Hex-encoded ML-KEM-768 public key (1184 bytes = 2368 hex)
    signature_public_key: Mapped[str] = mapped_column(Text, nullable=False) # Hex-encoded ML-DSA-65 public key (1952 bytes = 3904 hex)
    key_version: Mapped[int] = mapped_column(Integer, default=1, nullable=False)
    algorithm: Mapped[str] = mapped_column(String(64), default="ML-KEM-768+ML-DSA-65", nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    revoked_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)

    # Relationships
    user = relationship("User", backref="public_keys")

    __table_args__ = (
        Index("ix_user_public_keys_active", "user_id", "revoked_at"),
    )

class SharedFile(Base):
    __tablename__ = "shared_files"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    file_id: Mapped[str] = mapped_column(String(36), ForeignKey("files.id", ondelete="CASCADE"), nullable=False, index=True)
    sender_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    recipient_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    
    # Cryptographic Envelope
    encrypted_key_envelope: Mapped[str] = mapped_column(Text, nullable=False) # Wrapped DEK + nonce under KEK_PQC
    encapsulated_key: Mapped[str] = mapped_column(Text, nullable=False) # ML-KEM-768 ciphertext (1088 bytes = 2176 hex)
    signature: Mapped[str] = mapped_column(Text, nullable=False) # ML-DSA-65 signature over envelope parameters
    
    permission: Mapped[str] = mapped_column(String(32), default="read", nullable=False)
    expires_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False) # active, revoked, expired
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    # Relationships
    file = relationship("EncryptedFile", backref="shares")
    sender = relationship("User", foreign_keys=[sender_id], backref="sent_shares")
    recipient = relationship("User", foreign_keys=[recipient_id], backref="received_shares")

    __table_args__ = (
        Index("ix_shared_files_recipient_status", "recipient_id", "status"),
        Index("ix_shared_files_sender", "sender_id"),
    )

class KeyHistory(Base):
    __tablename__ = "key_history"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    key_version: Mapped[int] = mapped_column(Integer, nullable=False)
    algorithm: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), default="active", nullable=False) # active, rotated, revoked
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    user = relationship("User", backref="key_history")

class DeviceRegistry(Base):
    __tablename__ = "device_registry"

    id: Mapped[str] = mapped_column(String(36), primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id: Mapped[str] = mapped_column(String(36), ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    device_name: Mapped[str] = mapped_column(String(255), nullable=False)
    public_key_reference: Mapped[str] = mapped_column(String(255), nullable=False) # Key version or ID
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_active: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))

    user = relationship("User", backref="devices")
