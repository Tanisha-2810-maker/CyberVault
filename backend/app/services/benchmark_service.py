import hashlib
import importlib.metadata
import os
import platform
import statistics
import time
import tracemalloc
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List

import argon2
import cryptography
from argon2.low_level import Type as Argon2Type, hash_secret_raw
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.core.merkle import (
    compute_merkle_root,
    generate_inclusion_proof,
    verify_inclusion_proof,
)


def _measure(fn: Callable[[], Any], repetitions: int) -> Dict[str, float]:
    timings_ms: List[float] = []
    tracemalloc.start()
    for _ in range(repetitions):
        t0 = time.perf_counter_ns()
        fn()
        t1 = time.perf_counter_ns()
        timings_ms.append((t1 - t0) / 1_000_000.0)
    _, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()

    return {
        "repetitions": repetitions,
        "avg_ms": round(statistics.mean(timings_ms), 4),
        "median_ms": round(statistics.median(timings_ms), 4),
        "min_ms": round(min(timings_ms), 4),
        "max_ms": round(max(timings_ms), 4),
        "peak_memory_kb": round(peak_bytes / 1024.0, 2),
    }


def run_reproducible_benchmarks(repetitions: int = 5) -> Dict[str, Any]:
    """
    Execute real, reproducible backend cryptographic benchmarks across:
    - AES-256-GCM encryption/decryption (64 KB, 1 MB, 4 MB)
    - Argon2id (64 MB, t=3, p=4) & HKDF-SHA256
    - Key wrapping/unwrapping (AES-256-GCM)
    - SHA-256 & Merkle tree build / inclusion proof / verification
    - Classical X25519 baseline (with explicit Shor vulnerability note vs ML-KEM-768)
    """
    reps = max(1, min(repetitions, 20))
    env = {
        "os": platform.platform(),
        "machine": platform.machine(),
        "processor": platform.processor() or "unknown",
        "cpu_cores": os.cpu_count() or 1,
        "python_version": platform.python_version(),
        "cryptography_version": cryptography.__version__,
        "argon2_cffi_version": importlib.metadata.version("argon2-cffi"),
        "executed_at": datetime.now(timezone.utc).isoformat(),
    }

    # 1. AES-256-GCM across payload sizes
    aes_results: Dict[str, Any] = {}
    key = os.urandom(32)
    aesgcm = AESGCM(key)
    aad = b"cybervault-v2-benchmark-aad"

    for label, size_bytes in [("64KB", 64 * 1024), ("1MB", 1024 * 1024), ("4MB", 4 * 1024 * 1024)]:
        payload = os.urandom(size_bytes)
        nonce = os.urandom(12)
        enc_stats = _measure(lambda: aesgcm.encrypt(nonce, payload, aad), reps)
        ct = aesgcm.encrypt(nonce, payload, aad)
        dec_stats = _measure(lambda: aesgcm.decrypt(nonce, ct, aad), reps)

        mb = size_bytes / (1024 * 1024)
        enc_stats["throughput_mb_s"] = round(mb / (enc_stats["avg_ms"] / 1000.0), 2) if enc_stats["avg_ms"] > 0 else 0.0
        dec_stats["throughput_mb_s"] = round(mb / (dec_stats["avg_ms"] / 1000.0), 2) if dec_stats["avg_ms"] > 0 else 0.0
        aes_results[label] = {
            "size_bytes": size_bytes,
            "encrypt": enc_stats,
            "decrypt": dec_stats,
        }

    # 2. Key Management: Argon2id (64 MB), HKDF-SHA256, DEK Wrap/Unwrap
    salt = os.urandom(16)
    argon2_stats = _measure(
        lambda: hash_secret_raw(
            secret=b"BenchmarkVaultPassphrase!2026",
            salt=salt,
            time_cost=3,
            memory_cost=65536,
            parallelism=4,
            hash_len=32,
            type=Argon2Type.ID,
        ),
        min(reps, 3),  # 64MB per call; cap to keep response fast
    )

    shared_secret = os.urandom(32)
    hkdf_stats = _measure(
        lambda: HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=b"\x00" * 32,
            info=b"CyberVault-v2-DEK-Wrap",
        ).derive(shared_secret),
        reps * 10,
    )

    dek = os.urandom(32)
    wrap_nonce = os.urandom(12)
    wrap_stats = _measure(lambda: aesgcm.encrypt(wrap_nonce, dek, b"wrap-aad"), reps * 10)
    wrapped_dek = aesgcm.encrypt(wrap_nonce, dek, b"wrap-aad")
    unwrap_stats = _measure(lambda: aesgcm.decrypt(wrap_nonce, wrapped_dek, b"wrap-aad"), reps * 10)

    # 3. Integrity: SHA-256 + Merkle Tree (64 leaves & 256 leaves)
    sha_payload = os.urandom(1024 * 1024)
    sha_stats = _measure(lambda: hashlib.sha256(sha_payload).hexdigest(), reps)
    sha_stats["throughput_mb_s"] = round(1.0 / (sha_stats["avg_ms"] / 1000.0), 2) if sha_stats["avg_ms"] > 0 else 0.0

    merkle_results: Dict[str, Any] = {}
    for leaf_count in [64, 256]:
        leaves = [hashlib.sha256(f"chunk-{i}".encode()).hexdigest() for i in range(leaf_count)]
        build_stats = _measure(lambda: compute_merkle_root(leaves), reps * 5)
        root = compute_merkle_root(leaves)
        proof_gen_stats = _measure(lambda: generate_inclusion_proof(leaves, leaf_count // 2), reps * 5)
        proof = generate_inclusion_proof(leaves, leaf_count // 2)
        proof_ver_stats = _measure(
            lambda: verify_inclusion_proof(leaves[leaf_count // 2], leaf_count // 2, proof, root),
            reps * 5,
        )
        merkle_results[f"{leaf_count}_leaves"] = {
            "build_tree": build_stats,
            "generate_proof": proof_gen_stats,
            "verify_proof": proof_ver_stats,
        }

    # 4. Classical X25519 baseline
    def _x25519_exchange():
        priv_a = x25519.X25519PrivateKey.generate()
        priv_b = x25519.X25519PrivateKey.generate()
        priv_a.exchange(priv_b.public_key())

    x25519_stats = _measure(_x25519_exchange, reps * 5)

    return {
        "environment": env,
        "aes_256_gcm": aes_results,
        "key_management": {
            "argon2id_64mb": argon2_stats,
            "hkdf_sha256": hkdf_stats,
            "dek_wrap_aes_gcm": wrap_stats,
            "dek_unwrap_aes_gcm": unwrap_stats,
        },
        "integrity": {
            "sha256_1mb": sha_stats,
            "merkle_tree": merkle_results,
        },
        "asymmetric_baseline": {
            "x25519_keygen_and_exchange": x25519_stats,
            "post_quantum_note": (
                "X25519 provides 128-bit classical security but 0-bit quantum security (broken by Shor's algorithm). "
                "CyberVault performs ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204) client-side in the browser/Node runtime "
                "via @noble/post-quantum; server-side Python environment benchmarks classical primitives and symmetric/Merkle pipelines."
            ),
        },
    }
