"""MPP-evm port tests (Card 46 follow-up Item 3, 2026-12-07).

Ports search-mcp's MPP evm charge coverage (test_payment_batch.py +
test_x402_evm_legs.py §7.8) to agent-trust-mcp: challenge header only
when MPP is effective-enabled, credential round-trip settling through
the mocked CDP facilitator with a Payment-Receipt, cross-envelope
replay collision (x402 <-> MPP), binding/nonce/terms/expiry rejects,
fail-closed behavior when the Base leg is invalid, and byte-stable
x402 behavior with MPP_ENABLED unset. No network, no real payments:
the facilitator is monkeypatched and records the exact body it would
receive.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import re
import secrets
import time
from decimal import Decimal

import pytest
from fastapi.testclient import TestClient

import trust.x402 as x402_mod
from trust import billing as billing_mod
from trust import trust as trust_mod
from trust.rest_app import create_app

BASE_PAY_TO = "0x000000000000000000000000000000000000dEaD"
PAYER = "0x1111111111111111111111111111111111111111"
SOL_PAY_TO = "So1anaPayToTest1111111111111111111111111111"
FEE_PAYER = "FeePayerTestSo1ana111111111111111111111111"

ISSUE_BODY = {
    "agent_name": "shopper-bot",
    "owner": "Scott",
    "spending_cap_usd": 100.0,
    "scopes": ["shopping"],
}

# tool -> atomic amount (price * 10^6) from the single price map
ATOMIC = {
    "issue_agent_credential": "50000",
    "capture_consent": "20000",
    "get_consent_record": "10000",
}


@pytest.fixture(autouse=True)
def _isolated_state(monkeypatch, tmp_path):
    """Isolated signing key + DBs, no fee-payer discovery, clean replay."""
    monkeypatch.setenv("TRUST_SIGNING_KEY", secrets.token_hex(32))
    monkeypatch.setenv("TRUST_DB_PATH", str(tmp_path / "trust.db"))
    monkeypatch.setenv("BILLING_DB_PATH", str(tmp_path / "billing.db"))
    monkeypatch.delenv("MPP_ENABLED", raising=False)
    trust_mod.reset_signing_key()

    async def _stub_resolve():
        return None

    monkeypatch.setattr(x402_mod, "resolve_solana_fee_payer", _stub_resolve)
    monkeypatch.setattr(x402_mod, "_solana_fee_payer_cache", None)
    x402_mod._reset_replay_cache()
    with x402_mod._mpp_challenges_lock:
        x402_mod._mpp_challenges_memory.clear()
    yield
    trust_mod.reset_signing_key()


@pytest.fixture()
def client():
    with TestClient(create_app(rate_limit="1000/minute")) as test_client:
        yield test_client


def _enable(monkeypatch, networks="base,solana,arbitrum,polygon", **over):
    env = {
        "X402_ENABLED": "true",
        "X402_PAY_TO": BASE_PAY_TO,
        "X402_FACILITATOR_URL": "https://x402.test/facilitator",
        "X402_NETWORKS": networks,
        "X402_PAY_TO_SOLANA": SOL_PAY_TO,
        "X402_SOLANA_FEE_PAYER": FEE_PAYER,
        "FREE_TIER_ENABLED": "false",
    }
    env.update(over)
    for key, value in env.items():
        monkeypatch.setenv(key, value)


def _enable_mpp(monkeypatch, **over):
    _enable(monkeypatch, MPP_ENABLED="true", **over)


def _capturing_facilitator(monkeypatch, valid=True):
    """Fake facilitator recording the exact bodies that would be POSTed."""
    calls = {"verify": [], "settle": []}

    async def fake_verify(payment_payload, requirements):
        calls["verify"].append(x402_mod._facilitator_body(payment_payload, requirements))
        return {
            "isValid": valid,
            "invalidReason": None if valid else "facilitator says no",
            "payer": PAYER,
        }

    async def fake_settle(payment_payload, requirements):
        calls["settle"].append(x402_mod._facilitator_body(payment_payload, requirements))
        return {"success": True, "transaction": "0xTxHash1", "payer": PAYER}

    monkeypatch.setattr(x402_mod, "facilitator_verify", fake_verify)
    monkeypatch.setattr(x402_mod, "facilitator_settle", fake_settle)
    return calls


def _auth(tool="issue_agent_credential", **over):
    now = int(time.time())
    auth = {
        "from": PAYER,
        "to": BASE_PAY_TO,
        "value": ATOMIC[tool],
        "validAfter": "0",
        "validBefore": str(now + 240),
        "nonce": "0x" + secrets.token_hex(32),
    }
    auth.update(over)
    return auth


def _v1_payload(signature=None, **auth_over):
    return {
        "x402Version": 1,
        "scheme": "exact",
        "network": "base",
        "payload": {
            "signature": signature or ("0x" + secrets.token_hex(32)),
            "authorization": _auth(**auth_over),
        },
    }


def _v2_payload(tool="issue_agent_credential"):
    return {
        "x402Version": 2,
        "accepted": {
            "scheme": "exact",
            "network": "eip155:8453",
            "amount": ATOMIC[tool],
            "asset": x402_mod.USDC_BASE_ADDRESS,
            "payTo": BASE_PAY_TO,
            "maxTimeoutSeconds": 300,
            "extra": {"name": "USD Coin", "version": "2"},
        },
        "payload": {
            "signature": "0x" + secrets.token_hex(32),
            "authorization": _auth(tool),
        },
    }


def _b64(payload) -> str:
    return base64.b64encode(json.dumps(payload).encode()).decode()


def _parse_payment_challenge(header_value: str) -> dict:
    return dict(re.findall(r'(\w+)="([^"]*)"', header_value))


def _mpp_challenge_from(resp) -> dict:
    for value in resp.headers.get_list("www-authenticate"):
        if value.startswith("Payment "):
            return _parse_payment_challenge(value)
    raise AssertionError("no MPP Payment challenge in WWW-Authenticate headers")


def _mpp_nonce(challenge: dict) -> str:
    return "0x" + x402_mod._keccak256((challenge["id"] + challenge["realm"]).encode()).hex()


def _mpp_credential(challenge: dict, amount="50000", **payload_over) -> str:
    expires_at = x402_mod._parse_rfc3339(challenge["expires"])
    payload = {
        "type": "authorization",
        "from": PAYER,
        "to": BASE_PAY_TO,
        "value": amount,
        "validAfter": "0",
        "validBefore": str(int(expires_at)),
        "nonce": _mpp_nonce(challenge),
        "signature": "0x" + secrets.token_hex(65),
    }
    payload.update(payload_over)
    credential = {
        "challenge": {
            "id": challenge["id"],
            "realm": challenge["realm"],
            "method": challenge["method"],
            "intent": challenge["intent"],
            "request": challenge["request"],
            "expires": challenge["expires"],
        },
        "payload": payload,
    }
    token = base64.urlsafe_b64encode(json.dumps(credential).encode()).decode().rstrip("=")
    return f"Payment {token}"


def _paid_issue_challenge(client) -> dict:
    resp = client.post("/paid/credential/issue", json=ISSUE_BODY)
    assert resp.status_code == 402
    return _mpp_challenge_from(resp)


# --------------------------------------------------------------- keccak


def test_keccak256_vectors():
    assert (
        x402_mod._keccak256(b"").hex()
        == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    )
    assert (
        x402_mod._keccak256(b"abc").hex()
        == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
    )
    # Keccak-256 is NOT FIPS SHA3-256 (different padding, different digest).
    assert x402_mod._keccak256(b"") != hashlib.sha3_256(b"").digest()


# --------------------------------------------------------------- flag off: x402 unchanged


def test_mpp_off_by_default_no_header_x402_unchanged(monkeypatch, client):
    _enable(monkeypatch)  # MPP_ENABLED unset
    assert x402_mod.mpp_enabled_flag() is False
    assert x402_mod.mpp_effective_enabled() is False
    resp = client.post("/paid/credential/issue", json=ISSUE_BODY)
    assert resp.status_code == 402
    # Exactly one WWW-Authenticate value: the x402 scheme, no Payment.
    assert resp.headers.get_list("www-authenticate") == ["x402"]
    body = resp.json()
    assert [e["network"] for e in body["accepts"]] == [
        "eip155:8453",
        x402_mod.SOLANA_CAIP2,
        "eip155:42161",
        "eip155:137",
    ]
    assert "payment-required" in resp.headers


def test_mpp_credential_ignored_when_disabled(monkeypatch, client):
    _enable(monkeypatch)  # MPP_ENABLED unset
    calls = _capturing_facilitator(monkeypatch)
    fake_challenge = {
        "id": "x",
        "realm": "testserver",
        "method": "evm",
        "intent": "charge",
        "request": "e30",
        "expires": x402_mod._rfc3339(time.time() + 300),
    }
    # A Payment credential while MPP is off counts as no credential.
    resp = client.post(
        "/paid/credential/issue",
        json=ISSUE_BODY,
        headers={"Authorization": _mpp_credential(fake_challenge)},
    )
    assert resp.status_code == 402
    assert resp.json()["error"] == "payment_required"
    assert "reason" not in resp.json()
    assert calls["verify"] == []


def test_bearer_authorization_is_not_a_payment_credential(monkeypatch, client):
    _enable_mpp(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    resp = client.post(
        "/paid/credential/issue",
        json=ISSUE_BODY,
        headers={"Authorization": "Bearer abc123"},
    )
    assert resp.status_code == 402
    assert resp.json()["error"] == "payment_required"
    assert calls["verify"] == []


# --------------------------------------------------------------- challenge issuance


def test_mpp_challenge_present_when_enabled(monkeypatch, client):
    _enable_mpp(monkeypatch)
    resp = client.post("/paid/credential/issue", json=ISSUE_BODY)
    assert resp.status_code == 402
    values = resp.headers.get_list("www-authenticate")
    assert len(values) == 2
    assert values[0] == "x402"

    challenge = _mpp_challenge_from(resp)
    assert challenge["method"] == "evm"
    assert challenge["intent"] == "charge"
    assert challenge["realm"] == "testserver"
    assert x402_mod._parse_rfc3339(challenge["expires"]) > time.time()
    request = json.loads(
        base64.urlsafe_b64decode(challenge["request"] + "=" * (-len(challenge["request"]) % 4))
    )
    assert request["amount"] == "50000"
    assert request["currency"] == x402_mod.USDC_BASE_ADDRESS
    assert request["recipient"] == BASE_PAY_TO
    details = request["methodDetails"]
    assert details["chainId"] == 8453
    assert details["permit2Address"] == x402_mod.PERMIT2_ADDRESS
    assert details["credentialTypes"] == ["authorization"]
    assert details["decimals"] == 6


def test_mpp_challenge_base_bound_with_four_networks(monkeypatch, client):
    """MPP stays Base-bound when Solana/Arbitrum/Polygon legs are live."""
    _enable_mpp(monkeypatch)
    resp = client.post("/paid/credential/issue", json=ISSUE_BODY)
    assert resp.status_code == 402
    assert len(resp.json()["accepts"]) == 4
    mpp_values = [v for v in resp.headers.get_list("www-authenticate") if v.startswith("Payment ")]
    assert len(mpp_values) == 1
    params = _parse_payment_challenge(mpp_values[0])
    raw = params["request"]
    request = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
    assert request["methodDetails"]["chainId"] == 8453
    assert request["currency"].lower() == x402_mod.USDC_BASE_ADDRESS.lower()
    assert request["recipient"] == BASE_PAY_TO


def test_mpp_free_tier_exhausted_carries_challenge(monkeypatch, client):
    _enable_mpp(monkeypatch, FREE_TIER_ENABLED="true", FREE_MONTHLY_CREDITS="5")
    _capturing_facilitator(monkeypatch)
    assert client.post("/credential/issue", json=ISSUE_BODY).status_code == 200
    resp = client.post("/credential/issue", json=ISSUE_BODY)
    assert resp.status_code == 402
    assert resp.json()["error"] == "free_tier_exhausted"
    # The MPP challenge rides alongside every 402 flavor when enabled.
    challenge = _mpp_challenge_from(resp)
    assert challenge["method"] == "evm"


# --------------------------------------------------------------- credential round-trips


def test_mpp_credential_round_trip(monkeypatch, client):
    _enable_mpp(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    challenge = _paid_issue_challenge(client)
    resp = client.post(
        "/paid/credential/issue",
        json=ISSUE_BODY,
        headers={"Authorization": _mpp_credential(challenge)},
    )
    assert resp.status_code == 200, resp.text
    assert "credential_id" in resp.json()

    # Settled through the facilitator as a v2 payload carrying Bazaar
    # metadata (MPP settlements refresh the catalog like v2 ones).
    verify_body = calls["verify"][0]
    assert verify_body["x402Version"] == 2
    assert "bazaar" in verify_body["paymentPayload"]["extensions"]
    auth = verify_body["paymentPayload"]["payload"]["authorization"]
    assert auth["value"] == "50000"
    assert auth["validAfter"] == "0"
    assert len(calls["settle"]) == 1

    receipt_raw = resp.headers["payment-receipt"]
    receipt = json.loads(base64.urlsafe_b64decode(receipt_raw + "=" * (-len(receipt_raw) % 4)))
    assert receipt["method"] == "evm"
    assert receipt["challengeId"] == challenge["id"]
    assert receipt["reference"] == "0xTxHash1"
    assert receipt["status"] == "success"
    assert receipt["chainId"] == 8453
    assert "payment-response" not in resp.headers

    # Usage rollup recorded the MPP call as x402 at list price (5 credits).
    stats = billing_mod.get_usage_stats(1)
    assert stats["totals"]["x402"] == {"calls": 1, "credits": 5.0}

    # The challenge is single-use: replaying the credential is rejected
    # (binding consumed; the replay claim would also collide).
    resp = client.post(
        "/paid/credential/issue",
        json=ISSUE_BODY,
        headers={"Authorization": _mpp_credential(challenge)},
    )
    assert resp.status_code == 402


def test_mpp_paid_get_consent_round_trip(monkeypatch, client):
    """The paid GET consent route accepts MPP credentials too."""
    _enable_mpp(monkeypatch)
    _capturing_facilitator(monkeypatch)
    cred = client.post(
        "/credential/issue",
        json=ISSUE_BODY,
        headers={"PAYMENT-SIGNATURE": _b64(_v2_payload())},
    ).json()
    captured = client.post(
        "/consent/capture",
        json={
            "credential": cred,
            "merchant": "Acme Store",
            "amount_usd": 25.0,
            "description": "headphones",
            "scope": "shopping",
        },
        headers={"PAYMENT-SIGNATURE": _b64(_v2_payload(tool="capture_consent"))},
    )
    assert captured.status_code == 200, captured.text
    consent_id = captured.json()["consent_id"]

    resp = client.get(f"/paid/consent/{consent_id}")
    assert resp.status_code == 402
    challenge = _mpp_challenge_from(resp)
    resp = client.get(
        f"/paid/consent/{consent_id}",
        headers={"Authorization": _mpp_credential(challenge, amount="10000")},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["merchant"] == "Acme Store"
    assert "payment-receipt" in resp.headers


def test_mpp_mcp_tools_call_round_trip(monkeypatch, client):
    _enable_mpp(monkeypatch)
    _capturing_facilitator(monkeypatch)
    envelope = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "issue_agent_credential", "arguments": ISSUE_BODY},
    }
    resp = client.post("/mcp", json=envelope)
    assert resp.status_code == 402
    challenge = _mpp_challenge_from(resp)
    resp = client.post("/mcp", json=envelope, headers={"Authorization": _mpp_credential(challenge)})
    assert resp.status_code == 200, resp.text
    assert "credential_id" in resp.text
    assert "payment-receipt" in resp.headers


def test_mpp_facilitator_rejection_carries_fresh_challenge(monkeypatch, client):
    _enable_mpp(monkeypatch)
    _capturing_facilitator(monkeypatch, valid=False)
    challenge = _paid_issue_challenge(client)
    resp = client.post(
        "/paid/credential/issue",
        json=ISSUE_BODY,
        headers={"Authorization": _mpp_credential(challenge)},
    )
    assert resp.status_code == 402
    assert resp.json()["error"] == "payment_invalid"
    assert resp.json()["reason"] == "facilitator says no"
    # The spent binding is consumed; the rejection 402 carries a fresh one.
    assert billing_mod.get_mpp_challenge(challenge["id"]) is None
    fresh = _mpp_challenge_from(resp)
    assert fresh["id"] != challenge["id"]


def test_mpp_wrong_method_probe_and_credentialed_405(monkeypatch, client):
    _enable_mpp(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    resp = client.get("/credential/issue")
    assert resp.status_code == 402
    _mpp_challenge_from(resp)  # unpaid probe carries the MPP challenge

    challenge = _paid_issue_challenge(client)
    credential = _mpp_credential(challenge)
    resp = client.get("/credential/issue", headers={"Authorization": credential})
    assert resp.status_code == 405
    # Never settle into a 405: no facilitator call, challenge unconsumed.
    assert calls["verify"] == [] and calls["settle"] == []
    assert billing_mod.get_mpp_challenge(challenge["id"]) is not None
    # The same credential still pays on the right method.
    resp = client.post(
        "/paid/credential/issue", json=ISSUE_BODY, headers={"Authorization": credential}
    )
    assert resp.status_code == 200, resp.text


# --------------------------------------------------------------- cross-envelope replay


def test_cross_envelope_replay_mpp_then_x402(monkeypatch, client):
    _enable_mpp(monkeypatch)
    _capturing_facilitator(monkeypatch)
    challenge = _paid_issue_challenge(client)
    signature = "0x" + secrets.token_hex(65)
    resp = client.post(
        "/paid/credential/issue",
        json=ISSUE_BODY,
        headers={"Authorization": _mpp_credential(challenge, signature=signature)},
    )
    assert resp.status_code == 200, resp.text

    # The same authorization (signer + MPP-bound nonce) via X-Payment:
    # the (signer, nonce) replay pair collides even with a fresh window.
    resp = client.post(
        "/paid/credential/issue",
        json=ISSUE_BODY,
        headers={"X-Payment": _b64(_v1_payload(signature=signature, nonce=_mpp_nonce(challenge)))},
    )
    assert resp.status_code == 402
    assert resp.json()["error"] == "duplicate_payment"


def test_cross_envelope_replay_x402_then_mpp(monkeypatch, client):
    _enable_mpp(monkeypatch)
    _capturing_facilitator(monkeypatch)
    challenge = _paid_issue_challenge(client)
    signature = "0x" + secrets.token_hex(65)
    resp = client.post(
        "/paid/credential/issue",
        json=ISSUE_BODY,
        headers={"X-Payment": _b64(_v1_payload(signature=signature, nonce=_mpp_nonce(challenge)))},
    )
    assert resp.status_code == 200, resp.text

    # The same authorization via an MPP credential: the shared replay
    # claim (signature + signer/nonce pair) rejects the second use.
    resp = client.post(
        "/paid/credential/issue",
        json=ISSUE_BODY,
        headers={"Authorization": _mpp_credential(challenge, signature=signature)},
    )
    assert resp.status_code == 402
    assert resp.json()["error"] == "duplicate_payment"


# --------------------------------------------------------------- rejects


def test_mpp_rejects_wrong_nonce_and_tampered_echo(monkeypatch, client):
    _enable_mpp(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    challenge = _paid_issue_challenge(client)

    resp = client.post(
        "/paid/credential/issue",
        json=ISSUE_BODY,
        headers={"Authorization": _mpp_credential(challenge, nonce="0x" + secrets.token_hex(32))},
    )
    assert resp.status_code == 402
    assert resp.json()["reason"] == "MPP nonce mismatch"

    tampered = dict(challenge, realm="evil.example")
    resp = client.post(
        "/paid/credential/issue",
        json=ISSUE_BODY,
        headers={"Authorization": _mpp_credential(tampered)},
    )
    assert resp.status_code == 402
    assert resp.json()["reason"] in ("MPP challenge echo mismatch", "unknown MPP challenge")
    assert calls["verify"] == []


def test_mpp_terms_parity_rejects(monkeypatch, client):
    _enable_mpp(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    challenge = _paid_issue_challenge(client)

    resp = client.post(
        "/paid/credential/issue",
        json=ISSUE_BODY,
        headers={
            "Authorization": _mpp_credential(
                challenge, to="0xEvil000000000000000000000000000000000001"
            )
        },
    )
    assert resp.status_code == 402
    assert resp.json()["reason"] == "authorization recipient mismatch"

    resp = client.post(
        "/paid/credential/issue",
        json=ISSUE_BODY,
        headers={"Authorization": _mpp_credential(challenge, amount="49999")},
    )
    assert resp.status_code == 402
    assert resp.json()["reason"] == "authorization value mismatch"

    expires_at = x402_mod._parse_rfc3339(challenge["expires"])
    resp = client.post(
        "/paid/credential/issue",
        json=ISSUE_BODY,
        headers={
            "Authorization": _mpp_credential(challenge, validBefore=str(int(expires_at) + 3600))
        },
    )
    assert resp.status_code == 402
    assert resp.json()["reason"] == "authorization validity exceeds challenge expiry"

    resp = client.post(
        "/paid/credential/issue",
        json=ISSUE_BODY,
        headers={"Authorization": _mpp_credential(challenge, type="permit2")},
    )
    assert resp.status_code == 402
    assert resp.json()["reason"] == "unsupported MPP credential type"

    unknown = dict(challenge, id="no-such-challenge")
    resp = client.post(
        "/paid/credential/issue",
        json=ISSUE_BODY,
        headers={"Authorization": _mpp_credential(unknown)},
    )
    assert resp.status_code == 402
    assert resp.json()["reason"] == "unknown MPP challenge"
    assert calls["verify"] == []


def test_mpp_expired_challenge_rejected(monkeypatch, client):
    _enable_mpp(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    challenge = _paid_issue_challenge(client)
    # Force-expire the stored binding.
    record = billing_mod.get_mpp_challenge(challenge["id"])
    assert record is not None
    record["expires_at"] = time.time() - 10
    record["expires"] = x402_mod._rfc3339(record["expires_at"])
    billing_mod.consume_mpp_challenge(challenge["id"])
    billing_mod.store_mpp_challenge(record)
    challenge = dict(challenge, expires=record["expires"])

    resp = client.post(
        "/paid/credential/issue",
        json=ISSUE_BODY,
        headers={"Authorization": _mpp_credential(challenge)},
    )
    assert resp.status_code == 402
    assert resp.json()["reason"] in ("unknown MPP challenge", "MPP challenge expired")
    assert calls["verify"] == []


def test_verify_mpp_credential_expired_branch(monkeypatch):
    """The expiry MUST fires on the verify clock, not just store pruning."""
    monkeypatch.setenv("X402_PAY_TO", BASE_PAY_TO)
    requirements = x402_mod.build_payment_requirements(
        Decimal("0.05"),
        "https://trust.test/paid/credential/issue",
        "issue_agent_credential: mint a signed agent credential",
        "issue_agent_credential",
    )
    issued_at = time.time()
    header = x402_mod.mpp_challenge_header(requirements, now=issued_at)
    challenge = _parse_payment_challenge(header)
    credential = x402_mod.decode_mpp_credential(_mpp_credential(challenge))
    payload, reason = x402_mod.verify_mpp_credential(
        credential, requirements, now=issued_at + x402_mod.MPP_CHALLENGE_TTL_SECONDS + 1
    )
    assert payload is None
    assert reason == "MPP challenge expired"
    # Inside the window the same credential verifies.
    payload, reason = x402_mod.verify_mpp_credential(credential, requirements, now=issued_at + 10)
    assert reason is None
    assert payload["x402Version"] == 2
    assert payload["payload"]["authorization"]["value"] == "50000"


def test_decode_mpp_credential_rejects_garbage():
    with pytest.raises(ValueError, match="not a Payment credential"):
        x402_mod.decode_mpp_credential("Bearer abc123")
    with pytest.raises(ValueError, match="not valid base64url"):
        x402_mod.decode_mpp_credential("Payment !!!not-base64!!!")
    token = base64.urlsafe_b64encode(json.dumps({"payload": {}}).encode()).decode().rstrip("=")
    with pytest.raises(ValueError, match="missing challenge"):
        x402_mod.decode_mpp_credential(f"Payment {token}")


# --------------------------------------------------------------- fail-closed


def test_mpp_fail_closed_without_valid_base_leg(monkeypatch, caplog):
    monkeypatch.setenv("MPP_ENABLED", "true")
    monkeypatch.delenv("X402_ENABLED", raising=False)
    with caplog.at_level(logging.ERROR, logger="trust.x402"):
        assert x402_mod.mpp_effective_enabled() is False
    assert "MPP DISABLED (fail closed)" in caplog.text

    # x402 effective-enabled on Solana alone: MPP (a Base-leg feature) off.
    _enable_mpp(monkeypatch, networks="solana")
    assert x402_mod.x402_effective_enabled() is True
    assert x402_mod.mpp_effective_enabled() is False

    # Base leg invalid (bad payTo), Solana leg valid: still fail-closed.
    _enable_mpp(monkeypatch, networks="base,solana", X402_PAY_TO="0xZZZ")
    assert x402_mod.x402_effective_enabled() is True
    assert x402_mod.valid_networks() == ["solana"]
    assert x402_mod.mpp_effective_enabled() is False


def test_mpp_fail_closed_no_header_when_base_invalid(monkeypatch, client):
    _enable_mpp(monkeypatch, networks="base,solana", X402_PAY_TO="0xZZZ")
    resp = client.post("/paid/credential/issue", json=ISSUE_BODY)
    assert resp.status_code == 402
    # Solana-only challenge, and no MPP Payment value rides along.
    assert [e["network"] for e in resp.json()["accepts"]] == [x402_mod.SOLANA_CAIP2]
    assert resp.headers.get_list("www-authenticate") == ["x402"]


# --------------------------------------------------------------- store + manifest


def test_mpp_challenge_store_round_trip(monkeypatch):
    monkeypatch.setenv("X402_PAY_TO", BASE_PAY_TO)
    requirements = x402_mod.build_payment_requirements(
        Decimal("0.05"),
        "https://trust.test/paid/credential/issue",
        "desc",
        "issue_agent_credential",
    )
    challenge = _parse_payment_challenge(x402_mod.mpp_challenge_header(requirements))
    record = billing_mod.get_mpp_challenge(challenge["id"])
    assert record is not None
    assert record["realm"] == "trust.test"
    assert record["method"] == "evm"
    assert record["intent"] == "charge"
    assert record["amount"] == "50000"
    assert record["recipient"] == BASE_PAY_TO
    assert record["currency"] == x402_mod.USDC_BASE_ADDRESS
    assert record["chain_id"] == 8453
    billing_mod.consume_mpp_challenge(challenge["id"])
    assert billing_mod.get_mpp_challenge(challenge["id"]) is None


def test_mpp_challenge_store_memory_fallback(monkeypatch):
    """Billing DB down: bindings fall back to the in-memory store."""
    monkeypatch.setenv("X402_PAY_TO", BASE_PAY_TO)

    def _boom(*args, **kwargs):
        raise RuntimeError("db down")

    monkeypatch.setattr(billing_mod, "store_mpp_challenge", _boom)
    monkeypatch.setattr(billing_mod, "get_mpp_challenge", _boom)
    monkeypatch.setattr(billing_mod, "consume_mpp_challenge", _boom)
    requirements = x402_mod.build_payment_requirements(
        Decimal("0.05"),
        "https://trust.test/paid/credential/issue",
        "desc",
        "issue_agent_credential",
    )
    challenge = _parse_payment_challenge(x402_mod.mpp_challenge_header(requirements))
    credential = x402_mod.decode_mpp_credential(_mpp_credential(challenge))
    payload, reason = x402_mod.verify_mpp_credential(credential, requirements)
    assert reason is None
    assert payload["payload"]["authorization"]["value"] == "50000"
    x402_mod._consume_mpp_challenge(challenge["id"])
    payload, reason = x402_mod.verify_mpp_credential(credential, requirements)
    assert payload is None
    assert reason == "unknown MPP challenge"


def test_mpp_manifest_block(monkeypatch, client):
    _enable(monkeypatch)  # MPP off
    body = client.get("/.well-known/x402.json").json()
    assert body["payment_headers"] == ["PAYMENT-SIGNATURE", "X-Payment"]
    assert body["mpp"] == {
        "enabled": False,
        "methods": ["evm"],
        "intents": ["charge"],
        "credential_types": ["authorization"],
        "challenge_header": "WWW-Authenticate: Payment",
        "credential_header": "Authorization: Payment",
    }
    monkeypatch.setenv("MPP_ENABLED", "true")
    body = client.get("/.well-known/x402.json").json()
    assert body["mpp"]["enabled"] is True
