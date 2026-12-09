# kya-trust-service

Know Your Agent (KYA) trust service for agentic commerce, built for the
Python Developer role (GFT / banking client, Claude Commerce Agents).

This is my own service, written from scratch. It is **not** a copy of
another repo. It is the backend the `commerce-agents` fork calls.

## What it does

- `POST /v1/trust/check` — in-path trust check for cart / checkout hooks.
  Identity is bound at session start (agent + device + verified consumer).
  Decision: `allow` / `step_up` / `deny`. Fail-closed on timeout / error.
  PII-free audit logging: only a hash of the session id is logged.
- `POST /oauth/token` — RFC 8693 token exchange. Exchanges a subject token
  for a short-lived, audience-scoped downstream token with an `act` claim.
  The user's token is **never** passed downstream.
- `GET /health`, `GET /.well-known/jwks.json` — health and key discovery.
- Idempotent operations: send `Idempotency-Key` on trust checks; a replay
  returns the same decision without re-running the check.

## Run

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env   # set TRUST_SIGNING_SECRET to a long random value
uvicorn app.main:app --reload --port 8000
```

## Test

```bash
python -m pytest -q
python -m ruff check app tests
```

## API examples

Trust check:

```bash
curl -X POST localhost:8000/v1/trust/check \
  -H "Content-Type: application/json" \
  -H "Idempotency-Key: chk-001" \
  -d '{"session_id":"sess_01","agent_id":"agent_01","device_id":"device_01","consumer_id":"user_01","credential_verified":true,"credential_expires_in_s":3600,"cart_total_cents":1200,"hook":"checkout"}'
# {"decision":"allow","reason_code":"VERIFIED","latency_ms":0}
```

Token exchange (RFC 8693):

```bash
curl -X POST localhost:8000/oauth/token \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&subject_token=<USER_JWT>&subject_token_type=urn:ietf:params:oauth:token-type:access_token&audience=checkout-api&scope=checkout:read"
# {"access_token":"<DOWNSTREAM_JWT>","token_type":"Bearer","expires_in":300,"issued_token_type":"urn:ietf:params:oauth:token-type:access_token"}
```

Decode the downstream token: `sub` is still the consumer, `act` names the
agent, `aud` is `checkout-api`, `scope` is narrowed. The subject token is
not in the response.

## JD mapping

| JD requirement | Where |
|---|---|
| Typed async Python, FastAPI, pytest, ruff | `app/`, `tests/`, `pyproject.toml` |
| OAuth 2.0, JWT, JWKS, token exchange RFC 8693 | `app/tokens.py`, `app/auth.py` |
| Fail-open vs fail-closed, latency budget | `app/trust.py` — 150 ms timeout, fail-closed |
| Service-to-service auth, structured errors | `app/main.py` — typed errors, no token in logs |
| PII-free logging, audit logging, idempotency | `app/audit.py`, `app/main.py` |
| Enforcement in code, outside the model | trust check runs before any tool result is returned |
