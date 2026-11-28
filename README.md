# CyberVault 2.0 — Quantum-Resistant Zero-Knowledge Cloud Storage

CyberVault is a zero-knowledge encrypted cloud storage platform combining client-side envelope encryption (**AES-256-GCM + AAD**, **Argon2id**, **HKDF-SHA256**), **SHA-256 Merkle tree integrity verification**, **chunked resumable uploads**, **immutable file versioning**, **tamper-evident hash-chained audit logs**, and **Post-Quantum Cryptography (ML-KEM-768 FIPS 203 & ML-DSA-65 FIPS 204)**.

---

## Architecture Overview

- **Backend**: FastAPI, Async SQLAlchemy (SQLite / PostgreSQL), MinIO S3 (with local encrypted object fallback), `cryptography`, `argon2-cffi`, `pyjwt`.
- **Frontend**: React 18, TypeScript, Vite, Tailwind CSS, WebCrypto API, `hash-wasm` (Argon2id), `@noble/post-quantum` (ML-KEM-768 & ML-DSA-65), `@noble/curves` (X25519).

### Key Capabilities (v2.0)

1. **Envelope Encryption & AAD**: Fresh 256-bit DEK per file version, AES-256-GCM with AAD (`CyberVault-v2:<fileId>:v<ver>:chunk:<idx>:AES-256-GCM`), wrapped under Argon2id (64 MB) KEK.
2. **Resumable Chunked Uploads**: `POST /api/v1/vault/uploads/init`, `PUT .../chunks/{idx}`, `GET .../status`, `POST .../finalize`, `DELETE .../uploads/{id}`.
3. **File Versioning & Restoration**: Immutable `FileVersion` and `FileChunk` records; client-side re-encrypted restoration creates a new version with a fresh DEK.
4. **Merkle Tree Integrity**: Domain-separated SHA-256 Merkle roots and chunk inclusion proof verification (`/api/v1/vault/files/{id}/versions/{ver}/chunks/{idx}/proof`).
5. **Post-Quantum Secure Sharing**: ML-KEM-768 key encapsulation + HKDF-SHA256 + ML-DSA-65 envelope signatures + version-bound `KeyEnvelope` revocation.
6. **Tamper-Evident Audit Chain**: Hash-chained `SecurityAuditEvent` log with HMAC-SHA256 checkpoints and `/api/v1/audit/verify`.
7. **Storage Resilience & Encrypted Backups**: Health checks, stale upload cleanup, encrypted backup export/restore (`/api/v1/resilience/*`).
8. **Reproducible Benchmarks**: Real backend cryptographic benchmark suite (`/api/v1/benchmarks/run`).

---

## Quick Start & Development

### 1. Backend Setup
```powershell
cd backend
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8000
```

### 2. Frontend Setup
```powershell
cd frontend
npm install
npm run dev
```

---

## Automated Testing

### Backend Security & Integration Tests
```powershell
cd backend
python -m pytest app/tests -v
```

### Frontend Cryptographic Tests & Production Build
```powershell
cd frontend
npx vitest run
npm run build
```

---

## Demonstration Workflow (Two Test Users)

1. **Register & Sign In User A (`tanisha@example.com`) and User B (`srishti@example.com`)**: Both browsers automatically generate and publish ML-KEM-768 & ML-DSA-65 public keys.
2. **Upload & Version**: User A uploads `report.pdf` (creates Version 1 with a unique DEK and Merkle root), then uploads an update (creates Version 2 with an independent DEK).
3. **Verify Integrity**: Query `/api/v1/vault/files/{id}/versions/1/chunks/0/proof` to verify Merkle inclusion proof.
4. **Post-Quantum Share**: User A shares `report.pdf` with `srishti@example.com`. Browser encapsulates DEK with Srishti's ML-KEM-768 public key and signs with Tanisha's ML-DSA-65 key.
5. **Decrypt & Verify**: User B opens **Shared Files**, clicks **Decrypt & Download**; browser verifies ML-DSA-65 signature, decapsulates DEK, and decrypts locally.
6. **Audit & Benchmark**: Query `/api/v1/audit/verify` and `/api/v1/benchmarks/run` to inspect the verified hash chain and live hardware cryptographic timings.

See [docs/SECURITY_ARCHITECTURE.md](docs/SECURITY_ARCHITECTURE.md) for the full threat model and security assumptions.
