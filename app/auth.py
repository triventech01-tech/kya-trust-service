"""JWT issuance / verification for the demo IdP.

Production note: replace the HS256 demo secret with RS256 + JWKS rotation
from your enterprise IdP. The interface stays the same: verify a subject
token, issue a downstream token. No token is ever logged.
"""

from __future__ import annotations

import os
import time

import jwt

SECRET = os.environ.get("TRUST_SIGNING_SECRET", "dev-only-secret-change-me-in-production-123456")
ALGORITHM = "HS256"
ISSUER = "kya-trust-service"


def issue_token(
    *, subject: str, audience: str, scope: str, actor: str, expires_in: int = 300
) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "sub": subject,
        "aud": audience,
        "scope": scope,
        "act": {"sub": actor},
        "iat": now,
        "exp": now + expires_in,
    }
    return jwt.encode(claims, SECRET, algorithm=ALGORITHM)


def issue_subject_token(*, subject: str, scope: str = "profile orders:read") -> str:
    """Helper for tests / local demo only: mint a user token to exchange."""
    now = int(time.time())
    return jwt.encode(
        {
            "iss": ISSUER,
            "sub": subject,
            "aud": "kya-trust-service",
            "scope": scope,
            "iat": now,
            "exp": now + 3600,
        },
        SECRET,
        algorithm=ALGORITHM,
    )


def verify_token(token: str, *, audience: str | None = None) -> dict:
    options = {"verify_aud": audience is not None}
    return jwt.decode(
        token, SECRET, algorithms=[ALGORITHM], audience=audience, issuer=ISSUER, options=options
    )


def jwks() -> dict:
    # HS256 demo has no public JWKS; production RS256 keys are published here.
    return {"keys": []}
