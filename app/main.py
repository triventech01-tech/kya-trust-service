from __future__ import annotations

import os

from fastapi import FastAPI, Form, Header, HTTPException, Request
from fastapi.responses import JSONResponse

from .audit import audit, idempotent, store_idempotent
from .auth import jwks
from .models import TokenResponse, TrustCheckRequest, TrustCheckResponse
from .tokens import exchange
from .trust import TrustChecker, TrustSettings, hash_id

app = FastAPI(title="kya-trust-service", version="0.1.0")

checker = TrustChecker(
    TrustSettings(
        timeout_s=float(os.environ.get("TRUST_TIMEOUT_S", "0.15")),
        high_value_cents=int(os.environ.get("TRUST_HIGH_VALUE_CENTS", "50000")),
    )
)


@app.get("/health")
async def health() -> dict:
    return {"status": "ok"}


@app.get("/.well-known/jwks.json")
async def get_jwks() -> dict:
    return jwks()


@app.post("/v1/trust/check", response_model=TrustCheckResponse)
async def trust_check(
    req: TrustCheckRequest,
    idempotency_key: str | None = Header(default=None, alias="Idempotency-Key"),
):
    cached = idempotent(idempotency_key, None)
    if cached is not None:
        return cached
    result = await checker.check(req)
    audit(
        "trust_check",
        session=hash_id(req.session_id),
        hook=req.hook,
        decision=result.decision.value,
        reason=result.reason_code,
    )
    store_idempotent(idempotency_key, result)
    return result


@app.post("/oauth/token", response_model=TokenResponse)
async def token_exchange(
    request: Request,
    grant_type: str = Form(...),
    subject_token: str = Form(...),
    subject_token_type: str = Form(default="urn:ietf:params:oauth:token-type:access_token"),
    audience: str = Form(...),
    scope: str = Form(default=""),
    actor_token: str = Form(default=""),
):
    # Actor identity comes from the gateway in production (mTLS / signed
    # claim). For this demo, the actor is passed as a plain id in actor_token
    # only when it looks like an agent id, never as a user token.
    actor = actor_token.strip()
    if actor.startswith("eyJ"):
        raise HTTPException(status_code=400, detail="actor_must_not_be_a_token")
    return exchange(
        grant_type=grant_type,
        subject_token=subject_token,
        subject_token_type=subject_token_type,
        audience=audience,
        scope=scope,
        actor=actor or "unknown-agent",
    )


@app.exception_handler(HTTPException)
async def http_error_handler(request: Request, exc: HTTPException) -> JSONResponse:
    return JSONResponse(
        status_code=exc.status_code,
        content={"error": exc.detail, "error_code": exc.detail},
    )
