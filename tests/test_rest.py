"""REST surface tests: health, legal, x402 manifest, trust endpoints."""

from __future__ import annotations

import json
import secrets

import pytest
from fastapi.testclient import TestClient

from trust import trust as trust_mod
from trust.rest_app import create_app


@pytest.fixture()
def client(tmp_path, monkeypatch):
    """App client with an isolated signing key + DBs per test."""
    monkeypatch.setenv("TRUST_SIGNING_KEY", secrets.token_hex(32))
    monkeypatch.setenv("TRUST_DB_PATH", str(tmp_path / "trust.db"))
    monkeypatch.setenv("BILLING_DB_PATH", str(tmp_path / "billing.db"))
    trust_mod.reset_signing_key()
    # Context-manager form runs the app lifespan, which initializes FastMCP's
    # session task group — without it every /mcp request 500s.
    with TestClient(create_app(rate_limit="1000/minute")) as test_client:
        yield test_client
    trust_mod.reset_signing_key()


def _credential(client):
    r = client.post(
        "/credential/issue",
        json={
            "agent_name": "shopper-bot",
            "owner": "Scott",
            "spending_cap_usd": 100.0,
            "scopes": ["shopping"],
        },
    )
    assert r.status_code == 200, r.text
    return r.json()


def test_health_reports_payments_off_by_default(client):
    r = client.get("/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "ok"
    assert body["x402"] == "disabled"
    assert body["stripe"] == "disabled"


def test_legal_endpoints_public(client):
    for path, marker in [
        ("/legal/terms", "Terms of Service"),
        ("/legal/privacy", "Privacy"),
        ("/legal/refunds", "Refund"),
    ]:
        r = client.get(path)
        assert r.status_code == 200, path
        assert marker in r.text


def test_x402_manifest_lists_trust_tools(client):
    r = client.get("/.well-known/x402.json")
    assert r.status_code == 200
    text = json.dumps(r.json())
    for tool in (
        "issue_agent_credential",
        "verify_agent_credential",
        "capture_consent",
        "get_consent_record",
        "agent_spending",
    ):
        assert tool in text, tool


def test_trust_pubkey_published(client):
    r = client.get("/.well-known/trust-pubkey.json")
    assert r.status_code == 200
    body = r.json()
    assert body["alg"] == "Ed25519"
    assert body["issuer"] == "agent-trust-mcp"
    assert len(body["public_key_base64"]) > 20


def test_issue_credential_validates_input(client):
    r = client.post(
        "/credential/issue",
        json={"agent_name": "", "owner": "x", "spending_cap_usd": 10, "scopes": ["s"]},
    )
    assert r.status_code == 422  # pydantic min_length


def test_verify_credential_roundtrip(client):
    cred = _credential(client)
    r = client.post("/credential/verify", json={"credential": cred})
    assert r.status_code == 200
    assert r.json()["valid"] is True


def test_consent_flow_end_to_end(client):
    cred = _credential(client)
    r = client.post(
        "/consent/capture",
        json={
            "credential": cred,
            "merchant": "Acme Store",
            "amount_usd": 25.0,
            "description": "headphones",
            "scope": "shopping",
        },
    )
    assert r.status_code == 200, r.text
    consent_id = r.json()["consent_id"]

    r = client.get(f"/consent/{consent_id}")
    assert r.status_code == 200
    assert r.json()["merchant"] == "Acme Store"

    r = client.get("/consent/con_missing")
    assert r.status_code == 404

    r = client.post("/agent/spending", json={"credential": cred})
    assert r.status_code == 200
    assert r.json()["authorized_usd"] == 25.0
    assert r.json()["remaining_usd"] == 75.0


def test_consent_cap_exceeded_is_422(client):
    cred = _credential(client)
    r = client.post(
        "/consent/capture",
        json={
            "credential": cred,
            "merchant": "Acme",
            "amount_usd": 100.01,
            "description": "too much",
        },
    )
    assert r.status_code == 422
    assert r.json()["error"] == "trust_error"


def test_bare_mcp_does_not_redirect(client):
    """Regression: bare POST /mcp must serve directly, never 307."""
    r = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
        follow_redirects=False,
    )
    assert r.status_code == 200, f"bare /mcp returned {r.status_code}"
    assert r.status_code != 307


def test_mcp_tools_call_issue(client):
    r = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "issue_agent_credential",
                "arguments": {
                    "agent_name": "mcp-bot",
                    "owner": "Scott",
                    "spending_cap_usd": 50,
                    "scopes": ["shopping"],
                },
            },
        },
        follow_redirects=False,
    )
    assert r.status_code == 200, r.text
    assert "credential_id" in r.text


def test_billing_stats_gated_without_admin_key(client):
    r = client.get("/billing/stats")
    assert r.status_code == 401
