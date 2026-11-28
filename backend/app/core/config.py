from typing import List, Optional
from pydantic_settings import BaseSettings
from pydantic import Field
import os

class Settings(BaseSettings):
    ENVIRONMENT: str = Field(default="development")
    APP_NAME: str = Field(default="CyberVault")
    
    # Security
    SECRET_KEY: str = Field(default="cybervault-super-secret-development-key-change-in-production-min32chars")
    ALGORITHM: str = Field(default="HS256")
    ACCESS_TOKEN_EXPIRE_MINUTES: int = Field(default=120)
    COOKIE_NAME: str = Field(default="cybervault_session")
    COOKIE_SECURE: bool = Field(default=False)
    COOKIE_SAMESITE: str = Field(default="lax")
    
    # CORS
    FRONTEND_URL: str = Field(default="http://localhost:5173")
    ALLOWED_ORIGINS: List[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
        "http://localhost:3000",
        "http://localhost:8000"
    ]
    
    # Database
    DATABASE_URL: str = Field(
        default="sqlite+aiosqlite:///./cybervault.db"
    )
    
    # MinIO / Object Storage
    STORAGE_BACKEND: str = Field(default="minio") # 'minio' or 'local'
    MINIO_ENDPOINT: str = Field(default="localhost:9000")
    MINIO_ROOT_USER: str = Field(default="minioadmin")
    MINIO_ROOT_PASSWORD: str = Field(default="minioadmin_secure_secret")
    MINIO_BUCKET_NAME: str = Field(default="cybervault-encrypted-vault")
    MINIO_USE_SSL: bool = Field(default=False)
    STORAGE_LOCAL_DIR: str = Field(default="./storage_data")
    
    # Upload limits
    MAX_UPLOAD_SIZE_MB: int = Field(default=50)

    model_config = {
        "env_file": [".env", "../.env"],
        "extra": "ignore"
    }

    def get_allowed_origins(self) -> List[str]:
        origins = list(self.ALLOWED_ORIGINS)
        if self.FRONTEND_URL and self.FRONTEND_URL not in origins:
            origins.append(self.FRONTEND_URL)
        return origins

    def validate_production_settings(self) -> None:
        if self.ENVIRONMENT.lower() == "production":
            if "cybervault-super-secret-development-key" in self.SECRET_KEY or len(self.SECRET_KEY) < 32:
                raise RuntimeError("FATAL: Production requires a strong unique SECRET_KEY (>=32 chars).")
            if not self.COOKIE_SECURE:
                raise RuntimeError("FATAL: COOKIE_SECURE must be True in production (HTTPS).")

settings = Settings()
