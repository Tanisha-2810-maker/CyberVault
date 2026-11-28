# CyberVault 3.0 — Production Security Checklist

- [x] **No Plaintext DEKs on Server**: All DEKs are generated and wrapped client-side under Argon2id (64 MB) KEK or ML-KEM-768 + HKDF-SHA256.
- [x] **No Plaintext Private Keys in DB**: ML-KEM-768 and ML-DSA-65 private keys are encrypted in browser storage; only public keys are stored in `user_public_keys`.
- [x] **No Plaintext Files Uploaded**: Both v1 single-blob and v2 chunked uploads encrypt payloads locally using AES-256-GCM before transmission.
- [x] **Fail-Closed Production Secrets**: `Settings.validate_production_settings()` blocks startup if `ENVIRONMENT=production` uses the dev `SECRET_KEY` or `COOKIE_SECURE=False`.
- [x] **Security Headers**: `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Permissions-Policy`, and `Strict-Transport-Security` enforced in `backend/app/main.py`.
- [x] **Swagger Disabled in Production**: `/docs`, `/redoc`, and `/openapi.json` return 404 when `ENVIRONMENT=production`.
- [x] **Path Traversal Prevention**: `_safe_local_path` in `minio_client.py` enforces canonical path containment.
- [x] **Session Revocation**: `get_current_user` validates `jti` against `user_sessions.is_revoked` on every authenticated request.
- [x] **TOTP MFA & Hashed Recovery Codes**: Secrets encrypted with Fernet; recovery codes stored as SHA-256 hashes only.
- [x] **Quota Enforcement**: `enforce_storage_quota()` rejects uploads exceeding `storage_quota_bytes` with HTTP `413`.
- [ ] **TLS Termination**: Configure HTTPS at your reverse proxy / load balancer (Caddy, Nginx, Cloudflare, or PaaS edge) before opening public traffic.
- [ ] **Secret Rotation**: Rotate `SECRET_KEY` and S3 credentials periodically (note: rotating `SECRET_KEY` invalidates active JWTs and requires re-anchoring/re-signing existing HMAC audit checkpoints).
