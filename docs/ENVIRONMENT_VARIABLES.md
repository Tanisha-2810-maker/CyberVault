# CyberVault 3.0 — Environment Variables Reference

## Backend Variables (`backend/.env` or Container Environment)

| Variable | Required in Prod | Default (Dev) | Description |
| :--- | :--- | :--- | :--- |
| `ENVIRONMENT` | **Yes** (`production`) | `development` | Enables strict secret validation, disables `/docs` & `/redoc`, enforces HTTPS security headers. |
| `SECRET_KEY` | **Yes** (>=32 chars) | Dev placeholder | JWT signing key, audit HMAC checkpoint key, and TOTP secret encryption key. Generate with `python -c "import secrets; print(secrets.token_hex(32))"`. |
| `COOKIE_SECURE` | **Yes** (`true`) | `false` | Marks `cybervault_session` HttpOnly cookie as `Secure` (HTTPS-only). Required `true` in production. |
| `COOKIE_SAMESITE` | No | `lax` | Use `none` (with `COOKIE_SECURE=true`) if frontend and backend are on different domains. |
| `FRONTEND_URL` | **Yes** | `http://localhost:5173` | Production frontend origin automatically added to CORS `ALLOWED_ORIGINS`. |
| `DATABASE_URL` | **Yes** | `sqlite+aiosqlite:///./cybervault.db` | Async SQLAlchemy connection string (`postgresql+asyncpg://user:pass@host:5432/db?ssl=require`). |
| `STORAGE_BACKEND` | **Yes** (`minio`) | `minio` | Use `minio` (S3-compatible) in production. `local` is for local development only. |
| `MINIO_ENDPOINT` | **Yes** | `localhost:9000` | S3/MinIO endpoint hostname and port. |
| `MINIO_ROOT_USER` | **Yes** | `minioadmin` | S3/MinIO access key (never expose to frontend). |
| `MINIO_ROOT_PASSWORD` | **Yes** | `minioadmin_secure_secret` | S3/MinIO secret key (never expose to frontend). |
| `MINIO_BUCKET_NAME` | **Yes** | `cybervault-encrypted-vault` | Private object storage bucket for encrypted blobs & chunks. |
| `MINIO_USE_SSL` | **Yes** (`true`) | `false` | Enable TLS when connecting to S3/MinIO in production. |
| `MAX_UPLOAD_SIZE_MB` | No | `50` | Maximum single-request upload size in MB. |

## Frontend Build Variables (`frontend/.env`)

| Variable | Required in Prod | Default (Dev) | Description |
| :--- | :--- | :--- | :--- |
| `VITE_API_URL` | **Yes** (if cross-origin) | Empty (uses `/api/v1` proxy) | Public HTTPS URL of the backend API (e.g., `https://api.cybervault.example.com`). **Never put backend secrets in `VITE_` variables.** |
