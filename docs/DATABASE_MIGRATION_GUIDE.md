# CyberVault 3.0 — Database Migration Guide

## Automatic Non-Destructive Schema Initialization
On startup (`lifespan` in `backend/app/main.py`), `init_db()` in `backend/app/core/database.py` executes:
1. `Base.metadata.create_all` — creates any missing tables (`users`, `files`, `activity_logs`, `user_public_keys`, `shared_files`, `key_history`, `device_registry`, `file_versions`, `file_chunks`, `key_envelopes`, `upload_sessions`, `security_audit_events`, `folders`, `user_sessions`, `share_links`, `notifications`, `password_reset_tokens`).
2. Non-destructive `ALTER TABLE` column checks on `files` (`vault_version`, `current_version`, `folder_id`, `is_starred`, `is_deleted`, `deleted_at`, `client_fingerprint`) and `users` (`role`, `storage_quota_bytes`, `mfa_enabled`, `mfa_secret_enc`, `mfa_recovery_hashes`, `failed_login_attempts`, `locked_until`) so existing SQLite (`cybervault.db`) and PostgreSQL records are preserved without data loss.

## Backup & Restore
- **Database Backup**:
  - SQLite: `sqlite3 backend/cybervault.db ".backup 'cybervault_backup.db'"`
  - PostgreSQL: `pg_dump "$DATABASE_URL" > cybervault_pg_backup.sql`
- **Zero-Knowledge Encrypted Vault Backup**:
  - Authenticated users can export and restore ciphertext + encrypted manifests via `GET /api/v1/resilience/backup/export` and `POST /api/v1/resilience/backup/restore`.
