# CyberVault 3.0 — Final Release & Readiness Report

**Release Version**: 3.0.0  
**Architecture**: Monorepo (`backend/` FastAPI + SQLAlchemy Async + MinIO S3, `frontend/` React 18 + TypeScript + Vite + Tailwind CSS)

## 1. Release Audit Findings & Remediation

| Severity | Finding | Remediation Applied |
| :--- | :--- | :--- |
| **Critical** | Default development `SECRET_KEY` and `COOKIE_SECURE=False` could accidentally be used in `ENVIRONMENT=production`. | Added `Settings.validate_production_settings()` in `backend/app/core/config.py` that fails closed on startup if `ENVIRONMENT=production` uses the default secret or insecure cookies. |
| **High** | Local storage fallback lacked canonical path-traversal validation on `object_key`. | Added `_safe_local_path()` in `backend/app/storage/minio_client.py` enforcing `os.path.realpath` containment inside `STORAGE_LOCAL_DIR`. |
| **High** | Frontend `API_BASE` was hardcoded to `/api/v1` (breaking cross-origin production hosting). | Updated `frontend/src/services/api.ts` to read `VITE_API_URL` when set, falling back to `/api/v1` in dev. |
| **High** | Dashboard Audit Chain card displayed `VERIFIED` even when `audit_events_count === 0` or overview failed to load. | Updated `frontend/src/pages/DashboardPage.tsx` to display `UNKNOWN`, `NOT CHECKED`, `VERIFIED`, or `BROKEN` accurately. |
| **Medium** | Production API lacked HTTP security headers and exposed `/docs` in production. | Added `security_headers_middleware` (`nosniff`, `DENY`, `HSTS`, `Referrer-Policy`, `Permissions-Policy`) and disabled `/docs` & `/redoc` when `ENVIRONMENT=production` in `backend/app/main.py`. |
| **Medium** | `list_active_sessions` checked cookie before `Authorization` header (inconsistent with `deps.py`). | Unified token precedence (`Bearer` header first, then cookie) in `backend/app/api/v1/mfa.py`. |
| **Low** | Backend Docker container ran as `root` without `HEALTHCHECK`. | Updated `backend/Dockerfile` to run as non-root `appuser` (`UID 10001`) and added `HEALTHCHECK` against `/health`. |

## 2. Cryptographic Verification Summary
- **Client-Side Only**: AES-256-GCM + AAD, Argon2id (64 MB, t=3, p=4), HKDF-SHA256, ML-KEM-768 (FIPS 203), ML-DSA-65 (FIPS 204), and SHA-256 Merkle trees run exclusively in browser/Node runtime.
- **Zero-Knowledge Guarantees**: Server never receives plaintext files, plaintext DEKs, vault passphrases, or plaintext private keys.
- **Known Limitations**:
  - Revocation blocks future retrieval but cannot erase plaintext/keys already downloaded by a recipient prior to revocation.
  - Server-held HMAC-SHA256 audit chains detect database tampering, though a privileged admin holding `SECRET_KEY` could recompute the chain unless anchored externally.
  - Password reset tokens are persisted in `password_reset_tokens`, but outbound SMTP email delivery is not configured.
