from typing import AsyncGenerator
from sqlalchemy.ext.asyncio import create_async_engine, async_sessionmaker, AsyncSession
from sqlalchemy.orm import DeclarativeBase
from app.core.config import settings

# Setup engine with fallback / options
connect_args = {}
if "sqlite" in settings.DATABASE_URL:
    connect_args["check_same_thread"] = False

engine = create_async_engine(
    settings.DATABASE_URL,
    echo=False,
    connect_args=connect_args if "sqlite" in settings.DATABASE_URL else {}
)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autocommit=False,
    autoflush=False
)

class Base(DeclarativeBase):
    pass

async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()

async def init_db() -> None:
    """Create database tables if they do not exist and run safe column migrations."""
    from sqlalchemy import text
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        # Non-destructive column migration for existing cybervault.db files
        try:
            if "sqlite" in settings.DATABASE_URL:
                res = await conn.execute(text("PRAGMA table_info(files)"))
                cols = {row[1] for row in res.fetchall()}
                if "vault_version" not in cols:
                    await conn.execute(text("ALTER TABLE files ADD COLUMN vault_version INTEGER NOT NULL DEFAULT 1"))
                if "current_version" not in cols:
                    await conn.execute(text("ALTER TABLE files ADD COLUMN current_version INTEGER NOT NULL DEFAULT 1"))
                if "folder_id" not in cols:
                    await conn.execute(text("ALTER TABLE files ADD COLUMN folder_id VARCHAR(36)"))
                if "is_starred" not in cols:
                    await conn.execute(text("ALTER TABLE files ADD COLUMN is_starred BOOLEAN NOT NULL DEFAULT 0"))
                if "is_deleted" not in cols:
                    await conn.execute(text("ALTER TABLE files ADD COLUMN is_deleted BOOLEAN NOT NULL DEFAULT 0"))
                if "deleted_at" not in cols:
                    await conn.execute(text("ALTER TABLE files ADD COLUMN deleted_at DATETIME"))
                if "client_fingerprint" not in cols:
                    await conn.execute(text("ALTER TABLE files ADD COLUMN client_fingerprint VARCHAR(64)"))

                ures = await conn.execute(text("PRAGMA table_info(users)"))
                ucols = {row[1] for row in ures.fetchall()}
                if "role" not in ucols:
                    await conn.execute(text("ALTER TABLE users ADD COLUMN role VARCHAR(32) NOT NULL DEFAULT 'user'"))
                if "storage_quota_bytes" not in ucols:
                    await conn.execute(text("ALTER TABLE users ADD COLUMN storage_quota_bytes BIGINT NOT NULL DEFAULT 1073741824"))
                if "mfa_enabled" not in ucols:
                    await conn.execute(text("ALTER TABLE users ADD COLUMN mfa_enabled BOOLEAN NOT NULL DEFAULT 0"))
                if "mfa_secret_enc" not in ucols:
                    await conn.execute(text("ALTER TABLE users ADD COLUMN mfa_secret_enc VARCHAR(512)"))
                if "mfa_recovery_hashes" not in ucols:
                    await conn.execute(text("ALTER TABLE users ADD COLUMN mfa_recovery_hashes TEXT"))
                if "failed_login_attempts" not in ucols:
                    await conn.execute(text("ALTER TABLE users ADD COLUMN failed_login_attempts INTEGER NOT NULL DEFAULT 0"))
                if "locked_until" not in ucols:
                    await conn.execute(text("ALTER TABLE users ADD COLUMN locked_until DATETIME"))
            else:
                await conn.execute(text("ALTER TABLE files ADD COLUMN IF NOT EXISTS vault_version INTEGER NOT NULL DEFAULT 1"))
                await conn.execute(text("ALTER TABLE files ADD COLUMN IF NOT EXISTS current_version INTEGER NOT NULL DEFAULT 1"))
                await conn.execute(text("ALTER TABLE files ADD COLUMN IF NOT EXISTS folder_id VARCHAR(36)"))
                await conn.execute(text("ALTER TABLE files ADD COLUMN IF NOT EXISTS is_starred BOOLEAN NOT NULL DEFAULT FALSE"))
                await conn.execute(text("ALTER TABLE files ADD COLUMN IF NOT EXISTS is_deleted BOOLEAN NOT NULL DEFAULT FALSE"))
                await conn.execute(text("ALTER TABLE files ADD COLUMN IF NOT EXISTS deleted_at TIMESTAMPTZ"))
                await conn.execute(text("ALTER TABLE files ADD COLUMN IF NOT EXISTS client_fingerprint VARCHAR(64)"))
        except Exception:
            pass
