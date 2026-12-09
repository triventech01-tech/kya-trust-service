"""KYA trust decision, in code, outside the model.

Fail-closed: timeout or error -> deny. No PII in logs.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import time
from dataclasses import dataclass

from .models import TrustCheckRequest, TrustCheckResponse, TrustDecision

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class TrustSettings:
    timeout_s: float = 0.15
    high_value_cents: int = 50_000


def hash_id(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()[:12]


class TrustChecker:
    def __init__(self, settings: TrustSettings | None = None) -> None:
        self.settings = settings or TrustSettings()

    async def check(self, req: TrustCheckRequest) -> TrustCheckResponse:
        started = time.monotonic()
        try:
            result = await asyncio.wait_for(self._decide(req), timeout=self.settings.timeout_s)
        except (TimeoutError, Exception):
            result = TrustCheckResponse(
                decision=TrustDecision.DENY,
                reason_code="TRUST_UNAVAILABLE",
                latency_ms=int((time.monotonic() - started) * 1000),
            )
        logger.info(
            "trust decision session=%s hook=%s decision=%s reason=%s latency_ms=%d",
            hash_id(req.session_id),
            req.hook,
            result.decision.value,
            result.reason_code,
            result.latency_ms,
        )
        return result

    async def _decide(self, req: TrustCheckRequest) -> TrustCheckResponse:
        await asyncio.sleep(0)  # yield once; a real KYA call goes here
        if not req.agent_id or not req.device_id:
            return TrustCheckResponse(
                decision=TrustDecision.DENY, reason_code="MISSING_AGENT_OR_DEVICE", latency_ms=0
            )
        if not req.credential_verified:
            return TrustCheckResponse(
                decision=TrustDecision.DENY, reason_code="NO_VERIFIED_CREDENTIAL", latency_ms=0
            )
        if req.credential_expires_in_s <= 0:
            return TrustCheckResponse(
                decision=TrustDecision.DENY, reason_code="EXPIRED_CREDENTIAL", latency_ms=0
            )
        if req.hook == "checkout" and req.cart_total_cents >= self.settings.high_value_cents:
            return TrustCheckResponse(
                decision=TrustDecision.STEP_UP, reason_code="HIGH_VALUE_CART", latency_ms=0
            )
        return TrustCheckResponse(
            decision=TrustDecision.ALLOW, reason_code="VERIFIED", latency_ms=0
        )
