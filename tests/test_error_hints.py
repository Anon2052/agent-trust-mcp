"""Error-hint coverage: every tool error names the problem + a Hint:.

MCPize scores "Error Hints" per tool (2026-12-09 rescan: 0/15 on the
search tools; same error shapes here). These tests pin the fix:
validation failures, unknown tools, and domain errors all return
isError results (or hinted verdict dicts) whose text says what was
wrong, the valid values, and the next step.
"""

from __future__ import annotations

import json

import pytest
from fastapi.testclient import TestClient

from trust.rest_app import create_app

HEADERS = {"Accept": "application/json, text/event-stream"}


@pytest.fixture()
def client(monkeypatch, tmp_path):
    monkeypatch.setenv("X402_ENABLED", "false")
    monkeypatch.setenv("TRUST_DB_PATH", str(tmp_path / "trust.db"))
    with TestClient(create_app()) as c:
        yield c


def _call(client, tool: str, arguments: dict) -> dict:
    r = client.post(
        "/mcp",
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": tool, "arguments": arguments},
        },
        headers=HEADERS,
    )
    assert r.status_code == 200
    return r.json()


def _error_text(body: dict) -> str:
    result = body["result"]
    assert result["isError"] is True
    return result["content"][0]["text"]


def _result_text(body: dict) -> str:
    return body["result"]["content"][0]["text"]


def test_issue_missing_args_error_carries_hint(client):
    text = _error_text(_call(client, "issue_agent_credential", {}))
    assert "agent_name" in text and "required" in text
    assert "Hint:" in text
    assert "pydantic.dev" not in text


def test_issue_cap_range_error_carries_hint(client):
    text = _error_text(
        _call(
            client,
            "issue_agent_credential",
            {
                "agent_name": "a",
                "owner": "Acme",
                "spending_cap_usd": -5,
                "scopes": ["shopping"],
            },
        )
    )
    assert "spending_cap_usd" in text
    assert "Hint:" in text


def test_issue_empty_scopes_error_carries_hint(client):
    text = _error_text(
        _call(
            client,
            "issue_agent_credential",
            {
                "agent_name": "a",
                "owner": "Acme",
                "spending_cap_usd": 100,
                "scopes": [],
            },
        )
    )
    assert "scopes" in text
    assert "Hint:" in text


def test_verify_empty_credential_verdict_carries_hint(client):
    body = _call(client, "verify_agent_credential", {"credential": {}})
    assert body["result"]["isError"] is False  # verdict-shaped, not an error result
    text = _result_text(body)
    assert '"valid":false' in text.replace(" ", "")
    assert '"hint"' in text
    assert "missing claims" in text


def test_capture_bad_credential_error_carries_hint(client):
    text = _error_text(
        _call(
            client,
            "capture_consent",
            {
                "credential": {},
                "merchant": "Shop",
                "amount_usd": 10,
                "description": "thing",
            },
        )
    )
    assert "invalid credential" in text
    assert "Hint:" in text
    assert "Error calling tool" not in text


def test_consent_record_unknown_carries_hint(client):
    body = _call(client, "get_consent_record", {"consent_id": "con_nope"})
    text = _result_text(body)
    assert '"found":false' in text.replace(" ", "")
    assert '"hint"' in text


def test_challenge_bad_chain_error_lists_values(client):
    text = _error_text(
        _call(
            client,
            "request_address_challenge",
            {"credential": {}, "chain": "bitcoin", "address": "abc"},
        )
    )
    assert "chain" in text
    assert "Hint:" in text
    assert "solana" in text


def test_report_bad_outcome_error_lists_values(client):
    text = _error_text(
        _call(
            client,
            "report_outcome",
            {
                "reporter_credential": {},
                "outcome": "meh",
                "subject_credential_id": "cred_x",
            },
        )
    )
    assert "outcome" in text
    assert "Hint:" in text
    assert "dispute" in text


def test_reputation_no_subject_error_carries_hint(client):
    text = _error_text(_call(client, "get_agent_reputation", {}))
    assert "identify the subject" in text
    assert "Hint:" in text


def test_reputation_bad_formula_error_lists_values(client):
    text = _error_text(
        _call(
            client,
            "get_agent_reputation",
            {"credential_id": "cred_x", "formula": "rep-v9"},
        )
    )
    assert "formula" in text
    assert "Hint:" in text
    assert "rep-v2" in text


def test_reputation_unknown_identity_carries_hint(client):
    body = _call(client, "get_agent_reputation", {"credential_id": "cred_unknown"})
    text = _result_text(body)
    assert '"found":false' in text.replace(" ", "")
    assert '"hint"' in text


def test_unknown_tool_error_lists_available_tools(client):
    text = _error_text(_call(client, "no_such_tool_xyz", {}))
    assert "Unknown tool" in text
    assert "issue_agent_credential" in text
    assert "get_agent_reputation_history" in text
    assert "Hint:" in text


def test_tool_schemas_declare_bounds_enums_and_examples(client):
    r = client.post(
        "/mcp", json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"}, headers=HEADERS
    )
    tools = {t["name"]: t for t in r.json()["result"]["tools"]}
    issue = tools["issue_agent_credential"]["inputSchema"]["properties"]
    assert issue["spending_cap_usd"]["exclusiveMinimum"] == 0
    assert issue["spending_cap_usd"]["maximum"] == 1_000_000
    assert issue["ttl_days"]["minimum"] == 1 and issue["ttl_days"]["maximum"] == 365
    outcome = tools["report_outcome"]["inputSchema"]["properties"]["outcome"]
    assert outcome["enum"] == ["success", "failure", "dispute"]
    chain = tools["request_address_challenge"]["inputSchema"]["properties"]["chain"]
    assert chain["enum"] == ["base", "solana"]
    for tool in tools.values():
        for prop in tool["inputSchema"]["properties"].values():
            assert prop.get("examples"), f"{tool['name']} property lacks examples"


def test_tool_descriptions_document_errors(client):
    r = client.post(
        "/mcp", json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"}, headers=HEADERS
    )
    tools = {t["name"]: t for t in r.json()["result"]["tools"]}
    for tool in tools.values():
        assert "Errors:" in tool["description"], tool["name"]
        assert "Example:" in tool["description"], tool["name"]


# --- Transport-level JSON-RPC errors (SDK rejects below FastMCP) ------------
# Live probes 2026-12-09: these shapes returned bare -32601/-32602 errors
# or raw validation dumps with no hint. The envelope middleware now adds
# Hint: + example while preserving HTTP status, JSON-RPC id, and code.


def _post(client, payload, path: str = "/mcp"):
    return client.post(path, json=payload, headers=HEADERS)


def _assert_transport_hint(r, status: int, code: int, req_id) -> dict:
    assert r.status_code == status
    body = r.json()
    assert body["jsonrpc"] == "2.0"
    assert body["id"] == req_id
    error = body["error"]
    assert error["code"] == code
    assert "Hint:" in error["message"]
    assert "pydantic.dev" not in error["message"]
    assert "Validation error" not in error["message"]
    assert error["data"]["hint"] in error["message"]
    assert "example" in error["data"]
    return body


@pytest.mark.parametrize("arguments", [[], "junk", 42])
def test_transport_args_not_object_hinted_with_example(client, arguments):
    r = _post(
        client,
        {
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "verify_agent_credential", "arguments": arguments},
        },
    )
    body = _assert_transport_hint(r, 200, -32602, 7)
    assert "'arguments' must be a JSON object" in body["error"]["message"]
    assert "Example:" in body["error"]["message"]
    assert "verify_agent_credential takes" in body["error"]["message"]
    assert "credential" in body["error"]["data"]["example"]


@pytest.mark.parametrize("params", [{"arguments": {}}, {"name": None}, {"name": 42}])
def test_transport_name_missing_or_invalid_lists_tools(client, params):
    r = _post(client, {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": params})
    body = _assert_transport_hint(r, 200, -32602, 7)
    assert "issue_agent_credential" in body["error"]["message"]
    assert "get_agent_reputation_history" in body["error"]["message"]
    assert body["error"]["data"]["example"]["method"] == "tools/call"


@pytest.mark.parametrize(
    "payload",
    [
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call"},
        {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": None},
    ],
)
def test_transport_params_missing_or_null_shows_shape(client, payload):
    r = _post(client, payload)
    body = _assert_transport_hint(r, 200, -32602, 7)
    assert '"name"' in body["error"]["message"]
    assert '"arguments"' in body["error"]["message"]
    assert body["error"]["data"]["example"]["name"] == "issue_agent_credential"


def test_transport_params_array_envelope_hinted(client):
    r = _post(client, {"jsonrpc": "2.0", "id": 7, "method": "tools/call", "params": []})
    body = _assert_transport_hint(r, 400, -32602, None)
    assert body["error"]["message"].startswith(
        "Invalid request: the body must be a single JSON-RPC 2.0 request object"
    )
    assert "'params' must be a JSON object" in body["error"]["message"]


def test_transport_batch_body_envelope_hinted(client):
    r = _post(
        client,
        [
            {"jsonrpc": "2.0", "id": 10, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 11, "method": "foo/bar"},
        ],
    )
    body = _assert_transport_hint(r, 400, -32602, None)
    assert "batch arrays are not accepted" in body["error"]["message"]


@pytest.mark.parametrize("raw", [b'"hello"', b"42", b"null"])
def test_transport_non_object_body_envelope_hinted(client, raw):
    r = client.post("/mcp", content=raw, headers={**HEADERS, "Content-Type": "application/json"})
    body = _assert_transport_hint(r, 400, -32602, None)
    assert body["error"]["data"]["example"]["method"] == "tools/list"


def test_transport_initialize_no_params_hinted(client):
    r = _post(client, {"jsonrpc": "2.0", "id": 1, "method": "initialize"})
    body = _assert_transport_hint(r, 200, -32602, 1)
    assert "protocolVersion" in body["error"]["message"]
    assert "clientInfo" in body["error"]["message"]
    assert body["error"]["data"]["example"]["capabilities"] == {}


def test_transport_unknown_method_lists_supported(client):
    r = _post(client, {"jsonrpc": "2.0", "id": 9, "method": "bogus/method"})
    body = _assert_transport_hint(r, 200, -32601, 9)
    assert body["error"]["message"].startswith("Method not found")
    assert "tools/call" in body["error"]["message"]
    assert "initialize" in body["error"]["message"]


def test_transport_per_tool_mount_args_array_hinted(client):
    r = _post(
        client,
        {
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "issue_agent_credential", "arguments": []},
        },
        path="/paid/mcp/issue_agent_credential",
    )
    body = _assert_transport_hint(r, 200, -32602, 4)
    assert "Example:" in body["error"]["message"]


def test_transport_parse_error_left_untouched(client):
    r = client.post(
        "/mcp",
        content=b"this is not json{{{",
        headers={**HEADERS, "Content-Type": "application/json"},
    )
    assert r.status_code == 400
    body = r.json()
    assert body["error"]["code"] == -32700
    assert body["error"]["message"].startswith("Parse error")
    assert "Hint:" not in body["error"]["message"]


def test_transport_verify_verdict_passes_through_unchanged(client):
    # Success-shaped by design: valid:false verdicts carry their own
    # additive hint key and must not be rewritten as transport errors.
    body = _call(client, "verify_agent_credential", {"credential": {}})
    assert "error" not in body
    assert body["id"] == 1
    assert body["result"]["isError"] is False
    verdict = json.loads(_result_text(body))
    assert verdict["valid"] is False
    assert set(verdict) == {"valid", "error", "hint"}
    assert "missing claims" in verdict["error"]


def test_transport_success_response_passes_through_unchanged(client):
    r = _post(client, {"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
    assert r.status_code == 200
    body = r.json()
    assert "error" not in body
    assert body["id"] == 2
    assert len(body["result"]["tools"]) == 11
