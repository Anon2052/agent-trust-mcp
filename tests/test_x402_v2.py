"""x402 v2 four-network port tests (2026-12-07).

Covers: 4-accepts challenge shape, Bazaar HTTP-form metadata on
REST + MCP + aliases (incl. the GET consent route), v1 + v2 payload
acceptance paths with a mocked facilitator, Solana sanity, the EVM
remaining-lifetime rule, chain-scoped replay keys, free-tier
exhaustion 402, unknown /paid paths never challenged, alias serving
(settle-then-404 regression), subscriber bypass + cap, per-leg
fail-closed config, EXTENSION-RESPONSES logging, and discovery
manifest completeness. No network, no real payments: the facilitator
is monkeypatched and records the exact body it would receive.
"""

from __future__ import annotations

import base64
import json
import logging
import secrets
import time
from decimal import Decimal

import httpx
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
    "register_agent_addresses": "20000",
    "get_consent_record": "10000",
    "revoke_agent_address": "10000",
    "report_outcome": "10000",
}

EVM_LEGS = {
    "base": ("eip155:8453", x402_mod.USDC_BASE_ADDRESS, 8453),
    "arbitrum": ("eip155:42161", x402_mod.USDC_ARBITRUM_ADDRESS, 42161),
    "polygon": ("eip155:137", x402_mod.USDC_POLYGON_ADDRESS, 137),
}


@pytest.fixture(autouse=True)
def _isolated_state(monkeypatch, tmp_path):
    """Isolated signing key + DBs, no fee-payer discovery, clean replay."""
    monkeypatch.setenv("TRUST_SIGNING_KEY", secrets.token_hex(32))
    monkeypatch.setenv("TRUST_DB_PATH", str(tmp_path / "trust.db"))
    monkeypatch.setenv("BILLING_DB_PATH", str(tmp_path / "billing.db"))
    trust_mod.reset_signing_key()

    async def _stub_resolve():
        return None

    monkeypatch.setattr(x402_mod, "resolve_solana_fee_payer", _stub_resolve)
    monkeypatch.setattr(x402_mod, "_solana_fee_payer_cache", None)
    x402_mod._reset_replay_cache()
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


def _capturing_facilitator(monkeypatch, valid=True, settle_success=True, unreachable=False):
    calls = {"verify": [], "settle": []}

    async def fake_verify(payment_payload, requirements):
        calls["verify"].append(x402_mod._facilitator_body(payment_payload, requirements))
        if unreachable:
            raise x402_mod.FacilitatorUnavailable("down")
        return {
            "isValid": valid,
            "invalidReason": None if valid else "facilitator says no",
            "payer": PAYER,
        }

    async def fake_settle(payment_payload, requirements):
        calls["settle"].append(x402_mod._facilitator_body(payment_payload, requirements))
        if unreachable:
            raise x402_mod.FacilitatorUnavailable("down")
        if settle_success:
            return {"success": True, "transaction": "0xTxHash1", "payer": PAYER}
        return {"success": False, "errorReason": "settle boom", "payer": PAYER}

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


def _v2_evm_payload(leg="base", tool="issue_agent_credential", signature=None, **auth_over):
    caip2, asset, _chain = EVM_LEGS[leg]
    return {
        "x402Version": 2,
        "accepted": {
            "scheme": "exact",
            "network": caip2,
            "amount": ATOMIC[tool],
            "asset": asset,
            "payTo": BASE_PAY_TO,
            "maxTimeoutSeconds": 300,
            "extra": {"name": "USD Coin", "version": "2"},
        },
        "payload": {
            "signature": signature or ("0x" + secrets.token_hex(32)),
            "authorization": _auth(tool, **auth_over),
        },
    }


def _v1_evm_payload(leg="base", tool="issue_agent_credential", signature=None, **auth_over):
    return {
        "x402Version": 1,
        "scheme": "exact",
        "network": leg,
        "payload": {
            "signature": signature or ("0x" + secrets.token_hex(32)),
            "authorization": _auth(tool, **auth_over),
        },
    }


def _solana_payload(version=2, tool="issue_agent_credential", transaction=None):
    tx = transaction
    if tx is None:
        tx = base64.b64encode(b"\x01\x02\x03solana-tx-bytes" + secrets.token_bytes(8)).decode()
    if version == 2:
        return {
            "x402Version": 2,
            "accepted": {
                "scheme": "exact",
                "network": x402_mod.SOLANA_CAIP2,
                "amount": ATOMIC[tool],
                "asset": x402_mod.USDC_SOLANA_MINT,
                "payTo": SOL_PAY_TO,
                "maxTimeoutSeconds": 300,
                "extra": {"feePayer": FEE_PAYER},
            },
            "payload": {"transaction": tx},
        }
    return {
        "x402Version": 1,
        "scheme": "exact",
        "network": "solana",
        "payload": {"transaction": tx},
    }


def _b64(payload) -> str:
    return base64.b64encode(json.dumps(payload).encode()).decode()


def _issue_credential_paid(client, monkeypatch):
    """Issue a credential through the paid v2 Base path."""
    _capturing_facilitator(monkeypatch)
    r = client.post(
        "/credential/issue",
        json=ISSUE_BODY,
        headers={"PAYMENT-SIGNATURE": _b64(_v2_evm_payload())},
    )
    assert r.status_code == 200, r.text
    return r.json()


# --- constants + config ------------------------------------------------------


def test_usdc_base_address_is_canonical():
    assert x402_mod.USDC_BASE_ADDRESS == "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"


def test_leg_config_fail_closed(monkeypatch):
    _enable(monkeypatch, networks="base,solana")
    monkeypatch.delenv("X402_PAY_TO_SOLANA")
    assert x402_mod.valid_networks() == ["base"]
    assert x402_mod.leg_config_problems("solana")
    assert x402_mod.x402_effective_enabled() is True  # Base leg survives

    monkeypatch.setenv("X402_PAY_TO", "not-an-address")
    assert x402_mod.valid_networks() == []
    assert x402_mod.x402_effective_enabled() is False


def test_bad_payto_disables_payments_and_serves(monkeypatch, client):
    _enable(monkeypatch, networks="base", X402_PAY_TO="0xZZZ")
    assert client.get("/health").json()["x402"] == "disabled"
    r = client.post("/credential/issue", json=ISSUE_BODY)
    assert r.status_code == 200, r.text  # fail-closed = disabled, serves free


# --- challenge shape ----------------------------------------------------------


def test_four_accepts_challenge_shape(monkeypatch, client):
    _enable(monkeypatch)
    r = client.post("/paid/credential/issue", json=ISSUE_BODY)
    assert r.status_code == 402
    body = r.json()
    assert body["error"] == "payment_required"
    assert body["x402Version"] == 2
    assert body["resource"]["url"].endswith("/paid/credential/issue")
    assert body["resource"]["mimeType"] == "application/json"
    assert [e["network"] for e in body["accepts"]] == [
        "eip155:8453",
        x402_mod.SOLANA_CAIP2,
        "eip155:42161",
        "eip155:137",
    ]
    accepts = {e["network"]: e for e in body["accepts"]}
    assert accepts["eip155:8453"]["amount"] == "50000"
    assert accepts["eip155:8453"]["asset"] == x402_mod.USDC_BASE_ADDRESS
    assert accepts["eip155:8453"]["payTo"] == BASE_PAY_TO
    assert accepts["eip155:8453"]["extra"] == {"name": "USD Coin", "version": "2"}
    assert accepts[x402_mod.SOLANA_CAIP2]["asset"] == x402_mod.USDC_SOLANA_MINT
    assert accepts[x402_mod.SOLANA_CAIP2]["payTo"] == SOL_PAY_TO
    assert accepts[x402_mod.SOLANA_CAIP2]["extra"] == {"feePayer": FEE_PAYER}
    assert accepts["eip155:42161"]["asset"] == x402_mod.USDC_ARBITRUM_ADDRESS
    assert accepts["eip155:137"]["asset"] == x402_mod.USDC_POLYGON_ADDRESS
    # v1 block carries only v1-capable legs.
    assert [e["network"] for e in body["paymentRequirements"]] == ["base", "solana"]
    assert body["paymentRequirements"][0]["mimeType"] == "application/json"
    # PAYMENT-REQUIRED header decodes to the same v2 terms.
    required = json.loads(base64.b64decode(r.headers["PAYMENT-REQUIRED"]))
    assert required["x402Version"] == 2
    assert [e["network"] for e in required["accepts"]] == [e["network"] for e in body["accepts"]]
    assert "bazaar" in required["extensions"]
    assert r.headers["WWW-Authenticate"] == "x402"
    for name in ("Base", "Solana", "Arbitrum", "Polygon"):
        assert name in body["message"]


def test_single_leg_base_challenge_keeps_v1_dict_shape(monkeypatch, client):
    _enable(monkeypatch, networks="base")
    r = client.post("/paid/credential/issue", json=ISSUE_BODY)
    body = r.json()
    assert [e["network"] for e in body["accepts"]] == ["eip155:8453"]
    assert isinstance(body["paymentRequirements"], dict)
    assert body["paymentRequirements"]["network"] == "base"


# --- Bazaar metadata ----------------------------------------------------------


def _assert_http_bazaar(body, *, method="POST"):
    bazaar = body["extensions"]["bazaar"]
    info_input = bazaar["info"]["input"]
    assert info_input["type"] == "http"  # never type:"mcp" (CDP skips it)
    assert info_input["method"] == method
    schema_input = bazaar["schema"]["properties"]["input"]
    assert schema_input["properties"]["type"]["const"] == "http"
    assert method in schema_input["properties"]["method"]["enum"]
    return bazaar


def test_bazaar_http_form_rest(monkeypatch, client):
    _enable(monkeypatch)
    r = client.post("/paid/credential/issue", json=ISSUE_BODY)
    body = r.json()
    bazaar = _assert_http_bazaar(body)
    info_body = bazaar["info"]["input"]["body"]
    assert info_body["agent_name"] == "example-agent"
    body_schema = bazaar["schema"]["properties"]["input"]["properties"]["body"]
    for field in body_schema["required"]:
        assert field in info_body
    # v1 outputSchema carries the same HTTP form + example body.
    output_schema = body["paymentRequirements"][0]["outputSchema"]
    assert output_schema["input"]["type"] == "http"
    assert output_schema["input"]["method"] == "POST"
    assert output_schema["input"]["bodyFields"] == info_body
    assert output_schema["output"]["properties"]["credential_id"]["type"] == "string"


def test_bazaar_http_form_mcp_envelope(monkeypatch, client):
    _enable(monkeypatch)
    r = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "capture_consent", "arguments": {}},
        },
    )
    assert r.status_code == 402
    body = r.json()
    bazaar = _assert_http_bazaar(body)
    envelope = bazaar["info"]["input"]["body"]
    assert envelope["jsonrpc"] == "2.0"
    assert envelope["method"] == "tools/call"
    assert envelope["params"]["name"] == "capture_consent"
    arguments = envelope["params"]["arguments"]
    assert arguments["merchant"] == "Example Store"
    # The example credential satisfies the declared credential schema.
    cred_schema = x402_mod._BAZAAR_TOOLS["capture_consent"]["input_schema"]["properties"][
        "credential"
    ]
    for field in cred_schema["required"]:
        assert field in arguments["credential"]
    output_schema = body["paymentRequirements"][0]["outputSchema"]
    assert output_schema["input"]["bodyFields"] == envelope


def test_bazaar_per_tool_alias_empty_body_probe(monkeypatch, client):
    _enable(monkeypatch)
    r = client.post("/paid/mcp/report_outcome", json={})
    assert r.status_code == 402
    bazaar = _assert_http_bazaar(r.json())
    envelope = bazaar["info"]["input"]["body"]
    assert envelope["params"]["name"] == "report_outcome"
    assert r.json()["resource"]["url"].endswith("/paid/mcp/report_outcome")


def test_bazaar_get_consent_route(monkeypatch, client):
    _enable(monkeypatch)
    r = client.get("/paid/consent/con_abc123")
    assert r.status_code == 402
    body = r.json()
    bazaar = _assert_http_bazaar(body, method="GET")
    assert bazaar["info"]["input"]["queryParams"] == {}
    output_schema = body["paymentRequirements"][0]["outputSchema"]
    assert output_schema["input"]["method"] == "GET"
    assert output_schema["output"]["properties"]["consent_id"]["type"] == "string"


def test_bazaar_descriptions_are_honest():
    register = x402_mod._BAZAAR_TOOLS["register_agent_addresses"]["description"]
    assert "Solana" in register and "verified" in register
    assert "unverified" in register and "fail-closed" in register
    assert "not truth certification" in register
    for meta in x402_mod._BAZAAR_TOOLS.values():
        text = meta["description"].lower()
        assert "better rate" not in text
        assert "guarantee" not in text or "does not guarantee" in text


# --- payment acceptance paths --------------------------------------------------


def test_v1_base_payment_accepted(monkeypatch, client):
    _enable(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    r = client.post(
        "/credential/issue",
        json=ISSUE_BODY,
        headers={"X-Payment": _b64(_v1_evm_payload())},
    )
    assert r.status_code == 200, r.text
    assert "credential_id" in r.json()
    assert "PAYMENT-RESPONSE" not in r.headers  # v1: no receipt header
    verify_body = calls["verify"][0]
    assert verify_body["x402Version"] == 1
    assert verify_body["paymentRequirements"]["network"] == "base"
    assert len(calls["settle"]) == 1
    # Usage rollup recorded the x402 call at list price (5 credits).
    stats = billing_mod.get_usage_stats(1)
    assert stats["totals"]["x402"] == {"calls": 1, "credits": 5.0}


def test_v2_base_payment_accepted_with_receipt_and_enrichment(monkeypatch, client):
    _enable(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    r = client.post(
        "/credential/issue",
        json=ISSUE_BODY,
        headers={"PAYMENT-SIGNATURE": _b64(_v2_evm_payload())},
    )
    assert r.status_code == 200, r.text
    receipt = json.loads(base64.b64decode(r.headers["PAYMENT-RESPONSE"]))
    assert receipt["success"] is True
    assert receipt["network"] == "eip155:8453"
    assert receipt["transaction"] == "0xTxHash1"
    verify_body = calls["verify"][0]
    assert verify_body["x402Version"] == 2
    assert verify_body["paymentRequirements"]["network"] == "eip155:8453"
    assert verify_body["paymentRequirements"]["amount"] == "50000"
    enriched = verify_body["paymentPayload"]
    assert enriched["resource"]["url"].endswith("/credential/issue")
    assert enriched["accepted"]["network"] == "eip155:8453"
    assert enriched["extensions"]["bazaar"]["info"]["input"]["type"] == "http"


def test_v2_payment_via_x_payment_header(monkeypatch, client):
    _enable(monkeypatch)
    _capturing_facilitator(monkeypatch)
    r = client.post(
        "/credential/issue",
        json=ISSUE_BODY,
        headers={"X-Payment": _b64(_v2_evm_payload())},
    )
    assert r.status_code == 200, r.text


def test_v2_arbitrum_and_polygon_accepted(monkeypatch, client):
    _enable(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    for leg in ("arbitrum", "polygon"):
        r = client.post(
            "/credential/issue",
            json=ISSUE_BODY,
            headers={"PAYMENT-SIGNATURE": _b64(_v2_evm_payload(leg=leg))},
        )
        assert r.status_code == 200, (leg, r.text)
        receipt = json.loads(base64.b64decode(r.headers["PAYMENT-RESPONSE"]))
        assert receipt["network"] == EVM_LEGS[leg][0]
    assert calls["verify"][0]["paymentRequirements"]["asset"] == x402_mod.USDC_ARBITRUM_ADDRESS
    assert calls["verify"][1]["paymentRequirements"]["asset"] == x402_mod.USDC_POLYGON_ADDRESS


def test_v1_payload_on_v2_only_leg_rejected_locally(monkeypatch, client):
    _enable(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    r = client.post(
        "/credential/issue",
        json=ISSUE_BODY,
        headers={"X-Payment": _b64(_v1_evm_payload(leg="arbitrum"))},
    )
    assert r.status_code == 402
    assert r.json()["reason"] == "network requires x402 v2"
    assert calls["verify"] == []  # never forwarded to the facilitator


def test_solana_v2_and_v1_accepted(monkeypatch, client):
    _enable(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    r = client.post(
        "/credential/issue",
        json=ISSUE_BODY,
        headers={"PAYMENT-SIGNATURE": _b64(_solana_payload(version=2))},
    )
    assert r.status_code == 200, r.text
    receipt = json.loads(base64.b64decode(r.headers["PAYMENT-RESPONSE"]))
    assert receipt["network"] == x402_mod.SOLANA_CAIP2
    assert calls["verify"][0]["paymentRequirements"]["extra"] == {"feePayer": FEE_PAYER}

    r = client.post(
        "/credential/issue",
        json=ISSUE_BODY,
        headers={"X-Payment": _b64(_solana_payload(version=1))},
    )
    assert r.status_code == 200, r.text
    assert calls["verify"][1]["x402Version"] == 1
    assert calls["verify"][1]["paymentRequirements"]["network"] == "solana"


def test_solana_sanity_failures_never_reach_facilitator(monkeypatch, client):
    _enable(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    missing = _solana_payload(version=2, transaction="")
    r = client.post(
        "/credential/issue",
        json=ISSUE_BODY,
        headers={"PAYMENT-SIGNATURE": _b64(missing)},
    )
    assert r.status_code == 402
    assert r.json()["reason"] == "missing transaction"

    bad_b64 = _solana_payload(version=2, transaction="!!!not-base64!!!")
    r = client.post(
        "/credential/issue",
        json=ISSUE_BODY,
        headers={"PAYMENT-SIGNATURE": _b64(bad_b64)},
    )
    assert r.status_code == 402
    assert r.json()["reason"] == "invalid transaction encoding"
    assert calls["verify"] == []


def test_v2_accepted_terms_mismatch_rejected(monkeypatch, client):
    _enable(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    payload = _v2_evm_payload()
    payload["accepted"]["amount"] = "1"
    r = client.post(
        "/credential/issue",
        json=ISSUE_BODY,
        headers={"PAYMENT-SIGNATURE": _b64(payload)},
    )
    assert r.status_code == 402
    assert r.json()["reason"] == "accepted amount mismatch"
    assert calls["verify"] == []


def test_payment_signature_requires_v2(monkeypatch, client):
    _enable(monkeypatch)
    _capturing_facilitator(monkeypatch)
    r = client.post(
        "/credential/issue",
        json=ISSUE_BODY,
        headers={"PAYMENT-SIGNATURE": _b64(_v1_evm_payload())},
    )
    assert r.status_code == 402
    assert r.json()["reason"] == "PAYMENT-SIGNATURE requires x402Version 2"


def test_facilitator_rejection_is_payment_invalid(monkeypatch, client):
    _enable(monkeypatch)
    _capturing_facilitator(monkeypatch, valid=False)
    r = client.post(
        "/credential/issue",
        json=ISSUE_BODY,
        headers={"PAYMENT-SIGNATURE": _b64(_v2_evm_payload())},
    )
    assert r.status_code == 402
    assert r.json()["error"] == "payment_invalid"
    assert r.json()["reason"] == "facilitator says no"


def test_facilitator_down_is_503(monkeypatch, client):
    _enable(monkeypatch)
    _capturing_facilitator(monkeypatch, unreachable=True)
    r = client.post(
        "/credential/issue",
        json=ISSUE_BODY,
        headers={"PAYMENT-SIGNATURE": _b64(_v2_evm_payload())},
    )
    assert r.status_code == 503
    assert r.json()["error"] == "payment_verification_unavailable"


def test_settle_failure_still_serves_without_receipt(monkeypatch, client):
    _enable(monkeypatch)
    _capturing_facilitator(monkeypatch, settle_success=False)
    r = client.post(
        "/credential/issue",
        json=ISSUE_BODY,
        headers={"PAYMENT-SIGNATURE": _b64(_v2_evm_payload())},
    )
    assert r.status_code == 200, r.text
    assert "PAYMENT-RESPONSE" not in r.headers


# --- sanity: remaining-lifetime rule -------------------------------------------


def test_remaining_lifetime_rule_not_total_window(monkeypatch):
    monkeypatch.setenv("X402_PAY_TO", BASE_PAY_TO)
    req = x402_mod.build_payment_requirements(
        Decimal("0.05"), "https://x.test/credential/issue", "desc", "issue_agent_credential"
    )
    now = int(time.time())
    # Backdated validAfter (total window 840s > 300s max) passes:
    # only the remaining lifetime (240s) is bounded.
    payload = _v1_evm_payload(validAfter=str(now - 600), validBefore=str(now + 240))
    assert x402_mod.sanity_check_payload(payload, req, now=now) is None
    # Remaining lifetime beyond max + skew fails.
    payload = _v1_evm_payload(validAfter="0", validBefore=str(now + 1000))
    assert (
        x402_mod.sanity_check_payload(payload, req, now=now)
        == "authorization validity window exceeds maximum"
    )
    # Expired fails.
    payload = _v1_evm_payload(validAfter="0", validBefore=str(now - 5))
    assert (
        x402_mod.sanity_check_payload(payload, req, now=now)
        == "authorization outside validity window"
    )


# --- replay ---------------------------------------------------------------------


def test_replay_same_payload_rejected(monkeypatch, client):
    _enable(monkeypatch)
    _capturing_facilitator(monkeypatch)
    header = {"PAYMENT-SIGNATURE": _b64(_v2_evm_payload())}
    assert client.post("/credential/issue", json=ISSUE_BODY, headers=header).status_code == 200
    r = client.post("/credential/issue", json=ISSUE_BODY, headers=header)
    assert r.status_code == 402
    assert r.json()["error"] == "duplicate_payment"


def test_replay_cross_envelope_same_authorization(monkeypatch, client):
    _enable(monkeypatch)
    _capturing_facilitator(monkeypatch)
    signature = "0x" + secrets.token_hex(32)
    nonce = "0x" + secrets.token_hex(32)
    v1 = _v1_evm_payload(signature=signature, nonce=nonce)
    assert (
        client.post(
            "/credential/issue", json=ISSUE_BODY, headers={"X-Payment": _b64(v1)}
        ).status_code
        == 200
    )
    v2 = _v2_evm_payload(signature=signature, nonce=nonce)
    r = client.post("/credential/issue", json=ISSUE_BODY, headers={"PAYMENT-SIGNATURE": _b64(v2)})
    assert r.status_code == 402
    assert r.json()["error"] == "duplicate_payment"


def test_replay_keys_chain_scoped():
    nonce = "0x" + secrets.token_hex(32)
    base_payload = _v2_evm_payload(leg="base", nonce=nonce)
    arb_payload = _v2_evm_payload(leg="arbitrum", nonce=nonce)
    base_keys = x402_mod.replay_keys_for(base_payload, {"network": "base"})
    arb_keys = x402_mod.replay_keys_for(arb_payload, {"network": "arbitrum"})
    assert any(k.startswith("evm3009:8453:") for k in base_keys)
    assert any(k.startswith("evm3009:42161:") for k in arb_keys)
    # Same (signer, nonce) on different chains with different
    # signatures: no false collision.
    assert x402_mod.claim_replay_keys(base_keys) is False
    assert x402_mod.claim_replay_keys(arb_keys) is False
    # Same chain again: duplicate.
    assert x402_mod.claim_replay_keys(base_keys) is True


# --- free tier / aliases / unknown paths -----------------------------------------


def test_free_tier_exhaustion_402_and_paid_alias_never_free(monkeypatch, client):
    _enable(monkeypatch, FREE_TIER_ENABLED="true", FREE_MONTHLY_CREDITS="5")
    _capturing_facilitator(monkeypatch)
    r = client.post("/credential/issue", json=ISSUE_BODY)
    assert r.status_code == 200, r.text  # 5 credits spent
    r = client.post("/credential/issue", json=ISSUE_BODY)
    assert r.status_code == 402
    body = r.json()
    assert body["error"] == "free_tier_exhausted"
    assert body["credits_used"] == 5.0
    assert body["free_limit"] == 5.0
    assert len(body["accepts"]) == 4  # can pay immediately
    # The /paid alias never draws from the bucket: straight to
    # payment_required even though the bucket state is exhausted.
    r = client.post("/paid/credential/issue", json=ISSUE_BODY)
    assert r.status_code == 402
    assert r.json()["error"] == "payment_required"


def test_unknown_paid_paths_never_challenged(monkeypatch, client):
    _enable(monkeypatch)
    for method, path in [
        ("POST", "/paid/nope"),
        ("POST", "/paid/mcp"),
        ("POST", "/paid/mcp/unknown_tool"),
        ("POST", "/paid/mcp/verify_agent_credential"),  # free tool: no alias
        ("POST", "/paid/credential/verify"),  # free route: no alias
        ("GET", "/paid/consent"),  # missing id segment
        ("POST", "/totally/unknown"),
    ]:
        r = client.request(method, path, json={})
        assert r.status_code == 404, (path, r.status_code, r.text[:200])


def test_paid_aliases_serve_paid_requests(monkeypatch, client):
    """Settle-then-404 regression: every alias must serve when paid."""
    _enable(monkeypatch)
    _capturing_facilitator(monkeypatch)

    r = client.post(
        "/paid/credential/issue",
        json=ISSUE_BODY,
        headers={"PAYMENT-SIGNATURE": _b64(_v2_evm_payload())},
    )
    assert r.status_code == 200, r.text
    cred = r.json()

    r = client.post(
        "/paid/consent/capture",
        json={
            "credential": cred,
            "merchant": "Acme Store",
            "amount_usd": 25.0,
            "description": "headphones",
            "scope": "shopping",
        },
        headers={"PAYMENT-SIGNATURE": _b64(_v2_evm_payload(tool="capture_consent"))},
    )
    assert r.status_code == 200, r.text
    consent_id = r.json()["consent_id"]

    r = client.get(
        f"/paid/consent/{consent_id}",
        headers={"PAYMENT-SIGNATURE": _b64(_v2_evm_payload(tool="get_consent_record"))},
    )
    assert r.status_code == 200, r.text
    assert r.json()["merchant"] == "Acme Store"

    r = client.post(
        "/paid/mcp/issue_agent_credential",
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": "issue_agent_credential", "arguments": ISSUE_BODY},
        },
        headers={"PAYMENT-SIGNATURE": _b64(_v2_evm_payload())},
    )
    assert r.status_code == 200, r.text
    assert "credential_id" in r.text


def test_reputation_aliases_and_aggregate_mcp_serve_paid(monkeypatch, client):
    """Every remaining paid alias serves: register/revoke/report + /mcp."""
    _enable(monkeypatch)
    _capturing_facilitator(monkeypatch)
    cred = _issue_credential_paid(client, monkeypatch)
    subject = _issue_credential_paid(client, monkeypatch)

    r = client.post(
        "/paid/reputation/register",
        json={
            "credential": cred,
            "addresses": [{"chain": "solana", "address": "11111111111111111111111111111111"}],
        },
        headers={"PAYMENT-SIGNATURE": _b64(_v2_evm_payload(tool="register_agent_addresses"))},
    )
    assert r.status_code == 200, r.text
    binding = r.json()["bindings"][0]
    assert binding["proof_status"] == "unverified"  # no proof presented

    r = client.post(
        "/paid/reputation/report",
        json={
            "reporter_credential": cred,
            "outcome": "success",
            "subject_credential_id": subject["credential_id"],
            "amount_usd": 25.0,
        },
        headers={"PAYMENT-SIGNATURE": _b64(_v2_evm_payload(tool="report_outcome"))},
    )
    assert r.status_code == 200, r.text
    assert r.json()["event_id"].startswith("evt_")

    r = client.post(
        "/paid/reputation/revoke",
        json={
            "credential": cred,
            "chain": "solana",
            "address": "11111111111111111111111111111111",
        },
        headers={"PAYMENT-SIGNATURE": _b64(_v2_evm_payload(tool="revoke_agent_address"))},
    )
    assert r.status_code == 200, r.text
    assert r.json()["revoked"] is True

    # Aggregate /mcp paid tools/call serves too.
    r = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {"name": "issue_agent_credential", "arguments": ISSUE_BODY},
        },
        headers={"PAYMENT-SIGNATURE": _b64(_v2_evm_payload())},
    )
    assert r.status_code == 200, r.text
    assert "credential_id" in r.text


def test_per_tool_alias_discovery_is_free_and_scoped(monkeypatch, client):
    _enable(monkeypatch)
    r = client.post(
        "/paid/mcp/issue_agent_credential",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
    )
    assert r.status_code == 200, r.text
    assert "issue_agent_credential" in r.text
    assert "capture_consent" not in r.text  # single-tool server


def test_wrong_method_probe_gets_402_credentialed_gets_405(monkeypatch, client):
    _enable(monkeypatch)
    calls = _capturing_facilitator(monkeypatch)
    r = client.get("/credential/issue")
    assert r.status_code == 402
    r = client.get(
        "/credential/issue",
        headers={"PAYMENT-SIGNATURE": _b64(_v2_evm_payload())},
    )
    assert r.status_code == 405
    assert calls["verify"] == [] and calls["settle"] == []  # never settle into a 405


# --- free tools + discovery stay free ---------------------------------------------


def test_free_tools_stay_free_with_x402_on(monkeypatch, client):
    _enable(monkeypatch)  # free tier OFF: $0 tools must still serve
    r = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "verify_agent_credential", "arguments": {"credential": {}}},
        },
    )
    assert r.status_code == 200, r.text
    r = client.post(
        "/reputation/challenge",
        json={"credential": {}, "chain": "solana", "address": "x"},
    )
    assert r.status_code == 422  # handler rejects; not a 402
    assert r.json()["error"] == "trust_error"
    r = client.get("/reputation/cred_missing")
    assert r.status_code == 404
    r = client.post("/credential/verify", json={"credential": {}})
    assert r.status_code == 200
    assert r.json()["valid"] is False


def test_mcp_discovery_stays_free(monkeypatch, client):
    _enable(monkeypatch)
    r = client.post("/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}})
    assert r.status_code == 200, r.text
    assert "issue_agent_credential" in r.text


# --- subscriber bypass + cap --------------------------------------------------------


def test_subscriber_bypass_and_cap(monkeypatch, client):
    _enable(monkeypatch, SUBSCRIBER_MONTHLY_CREDIT_LIMIT="5")
    token = billing_mod.create_subscriber("cus_test1", "a@example.com")
    headers = {"X-Subscriber-Key": token}
    r = client.post("/credential/issue", json=ISSUE_BODY, headers=headers)
    assert r.status_code == 200, r.text  # 5 credits
    r = client.post("/credential/issue", json=ISSUE_BODY, headers=headers)
    assert r.status_code == 429
    body = r.json()
    assert body["error"] == "subscriber_monthly_cap_exceeded"
    assert body["credit_limit"] == 5.0
    assert body["credits_used"] == 5.0
    # Subscriber calls on /paid aliases bypass too (subscription is paid).
    monkeypatch.setenv("SUBSCRIBER_MONTHLY_CREDIT_LIMIT", "1000")
    r = client.post("/paid/credential/issue", json=ISSUE_BODY, headers=headers)
    assert r.status_code == 200, r.text


def test_invalid_subscriber_key_falls_through_to_402(monkeypatch, client):
    _enable(monkeypatch)
    r = client.post("/credential/issue", json=ISSUE_BODY, headers={"X-Subscriber-Key": "bogus"})
    assert r.status_code == 402
    assert r.json()["error"] == "payment_required"


# --- facilitator body enrichment + extension logging ---------------------------------


def test_enrich_v2_payload_fills_only_missing():
    req = {
        "scheme": "exact",
        "network": "base",
        "maxAmountRequired": "50000",
        "resource": "https://x.test/credential/issue",
        "description": "desc",
        "payTo": BASE_PAY_TO,
        "maxTimeoutSeconds": 300,
        "asset": x402_mod.USDC_BASE_ADDRESS,
        "extra": {"name": "USD Coin", "version": "2"},
        "outputSchema": x402_mod._bazaar_output_schema(
            "https://x.test/credential/issue", "issue_agent_credential"
        ),
    }
    payload = {"x402Version": 2, "payload": {"signature": "0x1", "authorization": {}}}
    enriched = x402_mod._enrich_v2_payload(payload, req)
    assert enriched["resource"]["url"] == "https://x.test/credential/issue"
    assert enriched["accepted"]["amount"] == "50000"
    assert enriched["extensions"]["bazaar"]["info"]["input"]["type"] == "http"

    client_resource = {"url": "https://client.example/keep", "mimeType": "application/json"}
    payload2 = {"x402Version": 2, "resource": client_resource, "payload": {}}
    enriched2 = x402_mod._enrich_v2_payload(payload2, req)
    assert enriched2["resource"] == client_resource  # never overwritten


def test_log_extension_responses_surfaces_bazaar_rejection(caplog):
    header_value = base64.b64encode(
        json.dumps({"bazaar": {"status": "rejected", "rejectedReason": "schema mismatch"}}).encode()
    ).decode()
    resp = httpx.Response(200, headers={"EXTENSION-RESPONSES": header_value})
    with caplog.at_level(logging.WARNING, logger="trust.x402"):
        x402_mod._log_extension_responses(resp, "/verify")
    assert "bazaar discovery REJECTED: schema mismatch" in caplog.text

    # Missing/garbage headers never raise.
    x402_mod._log_extension_responses(httpx.Response(200), "/settle")
    x402_mod._log_extension_responses(
        httpx.Response(200, headers={"EXTENSION-RESPONSES": "%%%"}), "/settle"
    )


def test_cdp_jwt_carries_uris_claim():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ed25519

    key = ed25519.Ed25519PrivateKey.generate()
    seed = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    secret_b64 = base64.b64encode(seed).decode()
    token = x402_mod.mint_cdp_jwt(
        "key-id-1", secret_b64, now=1_700_000_000, uris=["POST api.cdp.coinbase.com/x/verify"]
    )
    header_b64, claims_b64, _sig = token.split(".")
    pad = lambda s: s + "=" * (-len(s) % 4)  # noqa: E731
    header = json.loads(base64.urlsafe_b64decode(pad(header_b64)))
    claims = json.loads(base64.urlsafe_b64decode(pad(claims_b64)))
    assert header["alg"] == "EdDSA" and header["kid"] == "key-id-1"
    assert claims["uris"] == ["POST api.cdp.coinbase.com/x/verify"]
    assert claims["iss"] == "coinbase-cloud"


# --- discovery manifest --------------------------------------------------------------


def test_manifest_disabled_is_honest(client):
    r = client.get("/.well-known/x402.json")
    assert r.status_code == 200
    body = r.json()
    assert body["x402_status"] == "implemented_but_disabled"
    assert "business entity" not in json.dumps(body)
    assert body["pay_to"] is None
    for tool in x402_mod.TOOL_PRICE_DEFAULTS:
        assert tool in body["tools"]


def test_manifest_enabled_resources_complete(monkeypatch, client):
    _enable(monkeypatch)
    r = client.get("/.well-known/x402.json")
    assert r.status_code == 200
    body = r.json()
    assert body["x402_status"] == "enabled"
    for name in ("Base", "Solana", "Arbitrum", "Polygon"):
        assert name in body["status_note"]
    assert "business entity" not in json.dumps(body)
    assert body["x402_versions"] == [1, 2]
    assert body["payment_headers"] == ["PAYMENT-SIGNATURE", "X-Payment"]

    networks = {n["network"]: n for n in body["networks"]}
    assert set(networks) == {"base", "solana", "arbitrum", "polygon"}
    assert networks["base"]["caip2"] == "eip155:8453"
    assert networks["solana"]["caip2"] == x402_mod.SOLANA_CAIP2
    assert networks["arbitrum"]["x402_versions"] == [2]
    assert all(n["configured"] for n in networks.values())

    got = {(res["path"], res["method"], res["tool"]) for res in body["resources"]}
    expected = set()
    for path, method in x402_mod.PAID_REST_ROUTES.items():
        tool = x402_mod._rest_route(path.replace("{consent_id}", "con_x"))[0]
        expected.add((path, method, tool))
        expected.add(("/paid" + path, method, tool))
    for tool in x402_mod.PAID_TOOLS:
        expected.add(("/mcp", "POST", tool))
        expected.add((f"/paid/mcp/{tool}", "POST", tool))
    assert got == expected
    # Every resource price comes from the single price map.
    for res in body["resources"]:
        assert res["price_usdc"] == str(x402_mod.tool_price_usdc(res["tool"]))
    assert body["prices_usdc"]["issue_agent_credential"] == "0.05"
    assert body["prices_usdc"]["verify_agent_credential"] == "0"


def test_manifest_bare_path_alias(client):
    assert client.get("/.well-known/x402").status_code == 200
