from fastapi import APIRouter, Depends, Query
from app.api.deps import get_current_user
from app.models.user import User
from app.services.benchmark_service import run_reproducible_benchmarks

router = APIRouter(prefix="/benchmarks", tags=["Cryptographic Benchmarks"])


@router.get("/run")
async def execute_backend_benchmarks(
    repetitions: int = Query(default=3, ge=1, le=20),
    current_user: User = Depends(get_current_user),
):
    return run_reproducible_benchmarks(repetitions=repetitions)
