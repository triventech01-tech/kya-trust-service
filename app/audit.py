"""PII-free audit log + idempotency store (in-memory for demo).

Production: replace the dict with Redis / DynamoDB with a TTL.
"""

from __future__ import annotations

import logging
from typing import Any

logger = logging.getLogger(__name__)
_idempotency: dict[str, Any] = {}


def audit(event: str, **fields: Any) -> None:
    # Callers must pass hashes, never raw ids, tokens, or PII.
    logger.info("audit event=%s %s", event, " ".join(f"{k}={v}" for k, v in fields.items()))


def idempotent(key: str | None, result: Any) -> Any | None:
    if not key:
        return None
    return _idempotency.get(key)


def store_idempotent(key: str | None, result: Any) -> None:
    if key:
        _idempotency[key] = result
