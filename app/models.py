from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class TrustDecision(str, Enum):
    ALLOW = "allow"
    STEP_UP = "step_up"
    DENY = "deny"


class TrustCheckRequest(BaseModel):
    session_id: str
    agent_id: str
    device_id: str
    consumer_id: str
    credential_verified: bool
    credential_expires_in_s: int = 0
    cart_total_cents: int = Field(default=0, ge=0)
    hook: Literal["add_to_cart", "checkout"] = "checkout"


class TrustCheckResponse(BaseModel):
    decision: TrustDecision
    reason_code: str
    latency_ms: int


class TokenExchangeRequest(BaseModel):
    grant_type: str
    subject_token: str
    subject_token_type: str = "urn:ietf:params:oauth:token-type:access_token"
    audience: str
    scope: str = ""
    actor_token: str = ""
    actor_token_type: str = ""


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "Bearer"
    expires_in: int = 300
    issued_token_type: str = "urn:ietf:params:oauth:token-type:access_token"
