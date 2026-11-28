from contextlib import asynccontextmanager
import time
from collections import defaultdict
from fastapi import FastAPI, Request, Response, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.core.config import settings
from app.core.database import init_db
from app.api.v1 import auth, files, activity, stats, security, pqc, shares, vault_v2, audit, resilience, benchmarks, mfa, enterprise

# Simple in-memory sliding window rate limiter
RATE_LIMIT_BUCKET = defaultdict(list)
RATE_LIMIT_WINDOW = 60 # seconds
RATE_LIMIT_MAX_REQUESTS = 600 # requests per window per IP (supports multi-chunk uploads)

@asynccontextmanager
async def lifespan(app: FastAPI):
    settings.validate_production_settings()
    # Initialize DB schema
    await init_db()
    yield

is_prod = settings.ENVIRONMENT.lower() == "production"

app = FastAPI(
    title=settings.APP_NAME,
    description="CyberVault: Quantum-Resistant Zero-Knowledge Cloud Storage with Client-Side Encryption",
    version="3.0.0",
    docs_url=None if is_prod else "/docs",
    redoc_url=None if is_prod else "/redoc",
    openapi_url=None if is_prod else "/openapi.json",
    lifespan=lifespan
)

# Security Headers Middleware
@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    if is_prod or settings.COOKIE_SECURE:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response

# CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.get_allowed_origins(),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=[
        "Content-Disposition",
        "X-Original-Filename",
        "X-Original-Size",
        "X-Encrypted-Size",
        "X-Mime-Type",
        "X-Enc-Algorithm",
        "X-Enc-Nonce",
        "X-Enc-Wrapped-DEK",
        "X-Enc-Wrapping-Nonce",
        "X-Enc-Argon2-Salt",
        "X-File-Nonce",
        "X-Share-Id",
        "X-Share-Encrypted-Envelope",
        "X-Share-Encapsulated-Key",
        "X-Share-Signature",
        "X-Sender-DSA-Public-Key"
    ]
)

# Rate limiting middleware
@app.middleware("http")
async def rate_limit_middleware(request: Request, call_next):
    # Skip rate limiting for static / health endpoints
    if request.url.path in ["/health", "/", "/docs", "/openapi.json"]:
        return await call_next(request)

    client_ip = request.client.host if request.client else "unknown"
    now = time.time()
    
    # Prune old timestamps
    timestamps = [t for t in RATE_LIMIT_BUCKET[client_ip] if now - t < RATE_LIMIT_WINDOW]
    timestamps.append(now)
    RATE_LIMIT_BUCKET[client_ip] = timestamps

    if len(timestamps) > RATE_LIMIT_MAX_REQUESTS:
        return JSONResponse(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            content={"detail": "Too many requests. Please slow down and try again."}
        )

    response = await call_next(request)
    return response

# Include Routers
app.include_router(auth.router, prefix="/api/v1")
app.include_router(files.router, prefix="/api/v1")
app.include_router(activity.router, prefix="/api/v1")
app.include_router(stats.router, prefix="/api/v1")
app.include_router(security.router, prefix="/api/v1")
app.include_router(pqc.router, prefix="/api/v1")
app.include_router(shares.router, prefix="/api/v1")
app.include_router(vault_v2.router, prefix="/api/v1")
app.include_router(audit.router, prefix="/api/v1")
app.include_router(resilience.router, prefix="/api/v1")
app.include_router(benchmarks.router, prefix="/api/v1")
app.include_router(mfa.router, prefix="/api/v1")
app.include_router(enterprise.router, prefix="/api/v1")

@app.get("/health", tags=["Health"])
async def health_check():
    from sqlalchemy import text
    from app.core.database import engine
    db_ok = False
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        db_ok = True
    except Exception:
        db_ok = False

    return {
        "status": "healthy" if db_ok else "degraded",
        "database": "connected" if db_ok else "disconnected",
        "application": settings.APP_NAME,
        "version": "3.0.0",
        "environment": settings.ENVIRONMENT,
        "storage_mode": settings.STORAGE_BACKEND
    }

@app.get("/", tags=["Root"])
async def root():
    return {
        "name": settings.APP_NAME,
        "description": "Zero-Knowledge Cryptographic Cloud Storage API",
        "docs_url": "/docs",
        "health_url": "/health"
    }
