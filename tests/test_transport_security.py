"""MCP transport-security + JSON-RPC error-envelope tests (MCPize fix).

Covers the MCPize health-check flags from 2026-12-08, applied to trust
for template consistency with the other IOConnex servers:
1. No session ID — stateless_http is deliberate (session assignment is
   server-optional in the MCP spec); asserted here so it stays a choice,
   not an accident.
2. Origin header not validated — Host/Origin allowlists now enforced on
   the MCP surface (spec DNS-rebinding defense).
3. JSON-RPC error format — payment-middleware 429/503 errors on /mcp
   now use the JSON-RPC 2.0 error envelope; REST paths keep REST shapes.
   (Trust has no dedicated /mcp rate limiter; SlowAPI covers REST only.)
"""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from trust.rest_app import create_app
from trust.x402 import _error_response, subscriber_limit_response

INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-03-26",
        "capabilities": {},
        "clientInfo": {"name": "pytest", "version": "1"},
    },
}
HEADERS = {"Accept": "application/json, text/event-stream"}


@pytest.fixture()
def client(monkeypatch):
    monkeypatch.setenv("X402_ENABLED", "false")
    with TestClient(create_app()) as c:
        yield c


def test_initialize_without_origin_passes(client):
    r = client.post("/mcp", json=INIT, headers=HEADERS)
    assert r.status_code == 200
    assert '"result"' in r.text


def test_stateless_no_session_id_assigned(client):
    r = client.post("/mcp", json=INIT, headers=HEADERS)
    assert r.status_code == 200
    assert "mcp-session-id" not in {k.lower() for k in r.headers}


def test_evil_origin_rejected_403(client):
    r = client.post("/mcp", json=INIT, headers={**HEADERS, "Origin": "https://evil.example.com"})
    assert r.status_code == 403


def test_allowed_origin_passes(client):
    r = client.post("/mcp", json=INIT, headers={**HEADERS, "Origin": "https://ioconnex.dev"})
    assert r.status_code == 200


def test_localhost_inspector_origin_passes(client):
    r = client.post("/mcp", json=INIT, headers={**HEADERS, "Origin": "http://localhost:6274"})
    assert r.status_code == 200


def test_unknown_host_rejected_421(client):
    r = client.post("/mcp", json=INIT, headers={**HEADERS, "Host": "rebind.attacker.example"})
    assert r.status_code == 421


def test_unknown_method_is_jsonrpc_error(client):
    r = client.post(
        "/mcp",
        json={"jsonrpc": "2.0", "id": 99, "method": "no/suchMethod", "params": {}},
        headers=HEADERS,
    )
    assert r.status_code == 200
    assert '"code":-32601' in r.text.replace(" ", "")


def test_error_response_envelopes_on_mcp_only():
    mcp = _error_response("/mcp", 503, {"error": "x_unavailable", "message": "down"})
    assert mcp.status_code == 503
    import json

    body = json.loads(mcp.body)
    assert body["jsonrpc"] == "2.0"
    assert body["id"] is None
    assert body["error"]["code"] == -32603
    assert body["error"]["data"]["error"] == "x_unavailable"

    rest = _error_response("/credential/issue", 503, {"error": "x_unavailable", "message": "down"})
    assert json.loads(rest.body) == {"error": "x_unavailable", "message": "down"}


def test_subscriber_cap_envelope_on_mcp():
    usage = {"credits_used": 5.0, "credit_limit": 5.0, "reset_at": "2027-01-01"}
    import json

    mcp = subscriber_limit_response(usage, "/mcp")
    body = json.loads(mcp.body)
    assert body["error"]["code"] == -32000
    assert body["error"]["data"]["error"] == "subscriber_monthly_cap_exceeded"

    rest = subscriber_limit_response(usage, "/credential/issue")
    assert json.loads(rest.body)["error"] == "subscriber_monthly_cap_exceeded"
