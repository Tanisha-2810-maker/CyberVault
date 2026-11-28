# CyberVault 3.0 — Automated Test & Build Report

## 1. Backend Test Suite (`python -m pytest app/tests -v`)
- **Result**: **12/12 PASSED** (0 failed, 0 skipped)
- **Covered Suites**:
  - `test_auth.py`: User registration, Argon2id password verification, JWT login.
  - `test_crypto_verification.py`: End-to-end client-side AES-256-GCM + Argon2id pipeline.
  - `test_files.py`: File upload, download, delete, cross-user isolation, tampering & empty payload rejection.
  - `test_pqc.py`: ML-KEM-768 / ML-DSA-65 key registration, rotation, revocation, sharing, unauthorized access denial, share revocation.
  - `test_vault_v2.py`: AES-GCM AAD tampering & nonce uniqueness, Merkle tree inclusion proofs & tamper detection, resumable chunked uploads, file versioning & restoration, key envelope revocation, storage health, encrypted backup/restore, audit hash-chain tampering & deletion detection, backend benchmarks.
  - `test_vault_v3.py`: TOTP MFA setup/enable/login/recovery codes, session revocation, privacy-preserving password reset, folders, Recycle Bin soft-delete/restore/permanent-delete, password-protected one-time share links, notifications, quotas, and security overview.

## 2. Frontend Cryptographic Test Suite (`npx vitest run`)
- **Result**: **16/16 PASSED** across 3 test files (`vault_v2.test.ts`, `pqc.test.ts`, `crypto.test.ts`).

## 3. Frontend Production Build (`npm run build`)
- **Result**: `tsc && vite build` succeeded with 0 TypeScript or bundler errors.
- **Note on Deployment**: Build and automated tests pass locally; live public deployment requires provisioning your production PostgreSQL, S3/MinIO bucket, and HTTPS domain per `docs/DEPLOYMENT_GUIDE.md`.
