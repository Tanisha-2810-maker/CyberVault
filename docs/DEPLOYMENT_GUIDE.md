# CyberVault 3.0 — Manual Production Deployment Guide

## 1. Repository Structure
This is a monorepo with two independent services:
- **Backend (`backend/`)**: Python 3.11+ / FastAPI / Uvicorn / Async SQLAlchemy / MinIO S3
- **Frontend (`frontend/`)**: React 18 / TypeScript / Vite 5 static SPA

---

## 2. Recommended Production Hosting Architecture
- **Database**: Managed PostgreSQL (`DATABASE_URL=postgresql+asyncpg://...`)
- **Object Storage**: S3-compatible storage (MinIO, AWS S3, Cloudflare R2, or Backblaze B2 via `STORAGE_BACKEND=minio`)
- **Backend**: Containerized FastAPI on Railway / Render / Fly.io / VPS (`backend/Dockerfile`)
- **Frontend**: Static SPA on Vercel / Cloudflare Pages / Netlify / Nginx (`frontend/dist`)

---

## 3. Backend Deployment Steps
1. Provision a PostgreSQL database and an S3-compatible bucket (e.g., `cybervault-encrypted-vault`).
2. Set all required environment variables (see `docs/ENVIRONMENT_VARIABLES.md`), including:
   - `ENVIRONMENT=production`
   - `SECRET_KEY=<64-char random hex>`
   - `COOKIE_SECURE=true`
   - `FRONTEND_URL=https://your-frontend-domain.com`
3. Install dependencies and start:
   ```bash
   cd backend
   pip install -r requirements.txt
   uvicorn app.main:app --host 0.0.0.0 --port 8000 --workers 2
   ```
4. Verify backend health:
   ```bash
   curl https://your-backend-domain.com/health
   # Expected: {"status":"healthy","database":"connected",...}
   ```

---

## 4. Frontend Deployment Steps
1. Set build environment variable:
   - `VITE_API_URL=https://your-backend-domain.com`
2. Build the production static bundle:
   ```bash
   cd frontend
   npm ci
   npm run build
   ```
3. Deploy `frontend/dist/` to your static host (Vercel/Cloudflare Pages/Nginx).

---

## 5. Docker Compose Deployment (Single-Host / Self-Hosted)
```bash
cp .env.example .env
# Edit .env with strong SECRET_KEY, MINIO_ROOT_PASSWORD, and COOKIE_SECURE=true behind HTTPS reverse proxy
docker compose up -d --build
```
Services exposed:
- Frontend: `http://localhost:5173`
- Backend API: `http://localhost:8000`
- MinIO Console: `http://localhost:9001`

---

## 6. Post-Deployment Verification Checklist
1. Open `https://your-backend-domain.com/health` → confirm `"status": "healthy"` and `"database": "connected"`.
2. Register two test accounts in the browser, verify PQC keys initialize in **Security Center**.
3. Upload a file, refresh, and **Decrypt & Download**; verify SHA-256 matches the original file.
4. Share the file between the two accounts and verify ML-DSA-65 signature + decryption succeed.
5. Enable TOTP MFA in **Security Center**, log out, and log back in with the 6-digit TOTP code.
