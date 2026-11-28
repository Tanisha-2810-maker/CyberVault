import hashlib
import hmac
import json
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional
from sqlalchemy import select, func
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import settings
from app.models.vault_v2 import SecurityAuditEvent

GENESIS_HASH = "0" * 64

# Keys that must NEVER appear in audit event payloads
FORBIDDEN_AUDIT_KEYS = {
    "password",
    "passphrase",
    "private_key",
    "secret_key",
    "kem_secret_key",
    "dsa_secret_key",
    "dek",
    "raw_dek",
    "kek",
    "access_token",
    "token",
    "plaintext",
}


def sanitize_event_data(data: Optional[Dict[str, Any]]) -> str:
    """Strip any forbidden secret fields before serializing canonical JSON."""
    if not data:
        return "{}"
    clean: Dict[str, Any] = {}
    for k, v in data.items():
        if k.lower() in FORBIDDEN_AUDIT_KEYS:
            clean[k] = "[REDACTED]"
        elif isinstance(v, dict):
            clean[k] = json.loads(sanitize_event_data(v))
        else:
            clean[k] = v
    return json.dumps(clean, sort_keys=True, separators=(",", ":"))


def compute_event_hash(
    sequence_number: int,
    user_id: Optional[str],
    event_type: str,
    resource_id: Optional[str],
    event_result: str,
    event_data_json: str,
    previous_hash: str,
    created_at_iso: str,
) -> str:
    canonical = (
        f"{sequence_number}|{user_id or ''}|{event_type}|{resource_id or ''}|"
        f"{event_result}|{event_data_json}|{previous_hash}|{created_at_iso}"
    )
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def sign_event_hash(event_hash: str) -> str:
    """
    Compute HMAC-SHA256 server checkpoint signature over the event hash.
    Note: A server-held HMAC key detects external/DB tampering, though a privileged
    server administrator with SECRET_KEY could recompute the chain unless anchored externally.
    """
    return hmac.new(
        settings.SECRET_KEY.encode("utf-8"),
        event_hash.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


async def record_audit_event(
    db: AsyncSession,
    event_type: str,
    user_id: Optional[str] = None,
    resource_id: Optional[str] = None,
    event_result: str = "success",
    event_data: Optional[Dict[str, Any]] = None,
) -> SecurityAuditEvent:
    """
    Append an immutable, hash-chained audit event to `security_audit_events`.
    """
    last_stmt = select(SecurityAuditEvent).order_by(SecurityAuditEvent.sequence_number.desc()).limit(1)
    last_event = (await db.execute(last_stmt)).scalar_one_or_none()

    next_seq = (last_event.sequence_number + 1) if last_event else 1
    prev_hash = last_event.event_hash if last_event else GENESIS_HASH

    now = datetime.now(timezone.utc).replace(microsecond=0)
    created_at_iso = now.isoformat()
    sanitized_json = sanitize_event_data(event_data)

    ev_hash = compute_event_hash(
        sequence_number=next_seq,
        user_id=user_id,
        event_type=event_type,
        resource_id=resource_id,
        event_result=event_result,
        event_data_json=sanitized_json,
        previous_hash=prev_hash,
        created_at_iso=created_at_iso,
    )
    sig = sign_event_hash(ev_hash)

    event = SecurityAuditEvent(
        sequence_number=next_seq,
        user_id=user_id,
        event_type=event_type,
        resource_id=resource_id,
        event_result=event_result,
        event_data=sanitized_json,
        previous_hash=prev_hash,
        event_hash=ev_hash,
        signature=sig,
        created_at=now,
    )
    db.add(event)
    await db.flush()
    return event


async def verify_audit_chain(db: AsyncSession) -> Dict[str, Any]:
    """
    Verify the entire security audit hash chain for:
    - Sequence continuity (detects deleted events)
    - Previous hash linkage (detects insertions/reordering)
    - Event hash recomputation (detects modified event fields)
    - HMAC-SHA256 checkpoint signature validity (detects forged hashes)
    """
    stmt = select(SecurityAuditEvent).order_by(SecurityAuditEvent.sequence_number.asc())
    events: List[SecurityAuditEvent] = list((await db.execute(stmt)).scalars().all())

    if not events:
        return {
            "valid": True,
            "total_events": 0,
            "broken_at_sequence": None,
            "reason": None,
            "trust_note": "Chain is empty.",
        }

    expected_seq = 1
    expected_prev_hash = GENESIS_HASH

    for ev in events:
        if ev.sequence_number != expected_seq:
            return {
                "valid": False,
                "total_events": len(events),
                "broken_at_sequence": ev.sequence_number,
                "reason": f"Sequence gap detected: expected {expected_seq}, found {ev.sequence_number} (possible deleted event)",
            }

        if ev.previous_hash != expected_prev_hash:
            return {
                "valid": False,
                "total_events": len(events),
                "broken_at_sequence": ev.sequence_number,
                "reason": "Previous hash mismatch (chain linkage broken)",
            }

        ts = ev.created_at
        if ts.tzinfo is None:
            ts = ts.replace(tzinfo=timezone.utc)
        created_at_iso = ts.replace(microsecond=0).isoformat()

        recomputed_hash = compute_event_hash(
            sequence_number=ev.sequence_number,
            user_id=ev.user_id,
            event_type=ev.event_type,
            resource_id=ev.resource_id,
            event_result=ev.event_result,
            event_data_json=ev.event_data,
            previous_hash=ev.previous_hash,
            created_at_iso=created_at_iso,
        )

        if recomputed_hash != ev.event_hash:
            return {
                "valid": False,
                "total_events": len(events),
                "broken_at_sequence": ev.sequence_number,
                "reason": "Event hash mismatch (audit record payload was tampered with)",
            }

        expected_sig = sign_event_hash(ev.event_hash)
        if not hmac.compare_digest(expected_sig, ev.signature):
            return {
                "valid": False,
                "total_events": len(events),
                "broken_at_sequence": ev.sequence_number,
                "reason": "HMAC checkpoint signature verification failed",
            }

        expected_seq += 1
        expected_prev_hash = ev.event_hash

    return {
        "valid": True,
        "total_events": len(events),
        "broken_at_sequence": None,
        "reason": None,
        "head_hash": expected_prev_hash,
        "trust_note": (
            "All sequence numbers, SHA-256 hash links, and HMAC-SHA256 signatures verified. "
            "Note: A server-maintained HMAC chain detects database tampering but does not prevent "
            "a privileged administrator with SECRET_KEY from rewriting the entire chain without external anchoring."
        ),
    }


async def list_audit_events(
    db: AsyncSession,
    user_id: Optional[str] = None,
    limit: int = 100,
) -> List[SecurityAuditEvent]:
    stmt = select(SecurityAuditEvent).order_by(SecurityAuditEvent.sequence_number.desc()).limit(limit)
    if user_id:
        stmt = (
            select(SecurityAuditEvent)
            .where(SecurityAuditEvent.user_id == user_id)
            .order_by(SecurityAuditEvent.sequence_number.desc())
            .limit(limit)
        )
    return list((await db.execute(stmt)).scalars().all())
