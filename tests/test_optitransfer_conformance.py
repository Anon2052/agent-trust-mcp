"""Optitransfer conformance fixes (2026-12-17).

1. Discovery manifest resources carry absolute ``url`` values beside
   ``path`` (x402-conformance P10 matches paid URLs against the
   manifest; path-only entries read as zero routes listed).
2. Every response carries Strict-Transport-Security
   ``max-age=31536000`` (no includeSubDomains), including the
   discovery manifest and error responses.
"""

from __future__ import annotations

import secrets

import pytest
from fastapi.testclient import TestClient

from trust import trust as trust_mod
from trust.rest_app import create_app


@pytest.fixture(autouse=True)
def _isolated_state(monkeypatch, tmp_path):
    monkeypatch.setenv("TRUST_SIGNING_KEY", secrets.token_hex(32))
    monkeypatch.setenv("TRUST_DB_PATH", str(tmp_path / "trust.db"))
    monkeypatch.setenv("BILLING_DB_PATH", str(tmp_path / "billing.db"))
    monkeypatch.delenv("PUBLIC_ORIGIN", raising=False)
    trust_mod.reset_signing_key()
    yield
    trust_mod.reset_signing_key()


@pytest.fixture()
def client():
    with TestClient(create_app()) as test_client:
        yield test_client


def test_manifest_resources_have_absolute_urls(client):
    r = client.get("/.well-known/x402")
    assert r.status_code == 200
    resources = r.json()["resources"]
    assert resources
    for res in resources:
        # Existing fields are preserved for current consumers.
        assert res["path"].startswith("/")
        assert res["method"] in ("GET", "POST")
        assert res["tool"]
        assert res["price_usdc"]
        # Absolute URL on the canonical origin, beside the path.
        assert res["url"] == f"https://trust.ioconnex.dev{res['path']}"


def test_manifest_lists_paid_routes_by_absolute_url(client):
    r = client.get("/.well-known/x402")
    urls = {res["url"] for res in r.json()["resources"]}
    assert "https://trust.ioconnex.dev/paid/credential/issue" in urls
    assert "https://trust.ioconnex.dev/paid/consent/capture" in urls
    assert "https://trust.ioconnex.dev/paid/mcp/issue_agent_credential" in urls


def test_hsts_header_on_manifest_and_errors(client):
    for path in ("/.well-known/x402", "/health", "/no-such-route"):
        r = client.get(path)
        assert r.headers.get("strict-transport-security") == "max-age=31536000", path
