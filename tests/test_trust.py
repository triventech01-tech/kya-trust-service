from fastapi.testclient import TestClient

from app.auth import issue_subject_token, verify_token
from app.main import app

client = TestClient(app)


def _check(**kw):
    body = {
        "session_id": "sess_01",
        "agent_id": "agent_01",
        "device_id": "device_01",
        "consumer_id": "user_01",
        "credential_verified": True,
        "credential_expires_in_s": 3600,
        "cart_total_cents": 1200,
        "hook": "checkout",
    }
    body.update(kw)
    return client.post("/v1/trust/check", json=body)


def test_health():
    assert client.get("/health").json() == {"status": "ok"}


def test_verified_agent_allowed():
    assert _check().json()["decision"] == "allow"


def test_no_credential_denied():
    r = _check(credential_verified=False)
    assert r.json()["decision"] == "deny"
    assert r.json()["reason_code"] == "NO_VERIFIED_CREDENTIAL"


def test_high_value_checkout_steps_up():
    r = _check(cart_total_cents=75000)
    assert r.json()["decision"] == "step_up"


def test_idempotent_replay_returns_same_decision():
    r1 = client.post(
        "/v1/trust/check",
        json={
            "session_id": "sess_02",
            "agent_id": "agent_01",
            "device_id": "device_01",
            "consumer_id": "user_01",
            "credential_verified": True,
            "credential_expires_in_s": 3600,
            "cart_total_cents": 1200,
            "hook": "checkout",
        },
        headers={"Idempotency-Key": "chk-001"},
    )
    r2 = client.post(
        "/v1/trust/check",
        json={
            "session_id": "sess_02",
            "agent_id": "agent_01",
            "device_id": "device_01",
            "consumer_id": "user_01",
            "credential_verified": True,
            "credential_expires_in_s": 3600,
            "cart_total_cents": 1200,
            "hook": "checkout",
        },
        headers={"Idempotency-Key": "chk-001"},
    )
    assert r1.json() == r2.json()


def test_token_exchange_issues_audience_scoped_token_with_act():
    subject = issue_subject_token(subject="user_01", scope="profile orders:read checkout:read")
    r = client.post(
        "/oauth/token",
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": subject,
            "subject_token_type": "urn:ietf:params:oauth:token-type:access_token",
            "audience": "checkout-api",
            "scope": "checkout:read",
            "actor_token": "agent_01",
        },
    )
    assert r.status_code == 200, r.text
    downstream = r.json()["access_token"]
    assert downstream != subject  # no token passthrough
    claims = verify_token(downstream, audience="checkout-api")
    assert claims["sub"] == "user_01"
    assert claims["aud"] == "checkout-api"
    assert claims["act"] == {"sub": "agent_01"}
    assert claims["scope"] == "checkout:read"


def test_token_exchange_rejects_bad_subject_token():
    r = client.post(
        "/oauth/token",
        data={
            "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
            "subject_token": "not-a-token",
            "audience": "checkout-api",
            "actor_token": "agent_01",
        },
    )
    assert r.status_code == 400
