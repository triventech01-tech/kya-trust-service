"""RFC 8693 OAuth 2.0 token exchange.

Why no token passthrough: forwarding the user's token downstream lets any
downstream service act as the user, with the user's full scope. Exchange
instead mints a new, audience-scoped token, with the agent in `act`, so the
audit log can tell "user did X" from "agent did X for the user".
"""

from __future__ import annotations

from fastapi import HTTPException

from .auth import issue_token, verify_token

GRANT_TYPE = "urn:ietf:params:oauth:grant-type:token-exchange"
ALLOWED_SUBJECT_TYPES = {
    "urn:ietf:params:oauth:token-type:access_token",
    "urn:ietf:params:oauth:token-type:jwt",
}


def exchange(
    *,
    grant_type: str,
    subject_token: str,
    subject_token_type: str,
    audience: str,
    scope: str,
    actor: str,
) -> dict:
    if grant_type != GRANT_TYPE:
        raise HTTPException(status_code=400, detail="unsupported_grant_type")
    if subject_token_type not in ALLOWED_SUBJECT_TYPES:
        raise HTTPException(status_code=400, detail="unsupported_subject_token_type")
    if not audience:
        raise HTTPException(status_code=400, detail="audience_required")
    if not actor:
        raise HTTPException(status_code=400, detail="actor_required")

    try:
        claims = verify_token(subject_token)
    except Exception:
        raise HTTPException(status_code=400, detail="invalid_subject_token") from None

    subject = str(claims.get("sub", ""))
    if not subject:
        raise HTTPException(status_code=400, detail="invalid_subject_token")

    # Narrow scope: downstream gets at most what was asked, never the full
    # subject scope. In production, intersect with the subject's scope.
    narrowed = " ".join(sorted(set(scope.split()))) if scope else "checkout:read"

    downstream = issue_token(subject=subject, audience=audience, scope=narrowed, actor=actor)
    return {
        "access_token": downstream,
        "token_type": "Bearer",
        "expires_in": 300,
        "issued_token_type": "urn:ietf:params:oauth:token-type:access_token",
    }
