"""Reputation tests (card 46): bindings, outcome events, rep-v1 scoring, REST."""

from __future__ import annotations

import base64
import json
import secrets

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from fastapi.testclient import TestClient

from trust import reputation as rep
from trust import trust
from trust.rest_app import create_app
from trust.trust import TrustError

BASE_ADDR = "0x" + "ab" * 20
BASE_ADDR_2 = "0x" + "cd" * 20
SOL_ADDR = "11111111111111111111111111111111"  # decodes to 32 zero bytes
SOL_ADDR_2 = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"  # USDC mint address


@pytest.fixture(autouse=True)
def _isolated_key_and_db(tmp_path, monkeypatch):
    """Fresh random signing key + throwaway DB per test (never hardcoded)."""
    monkeypatch.setenv("TRUST_SIGNING_KEY", secrets.token_hex(32))
    monkeypatch.setenv("TRUST_DB_PATH", str(tmp_path / "trust.db"))
    trust.reset_signing_key()
    yield
    trust.reset_signing_key()


def _issue(name="shopper-bot", owner="Scott"):
    return trust.issue_agent_credential(name, owner, 100.0, ["shopping"], ttl_days=30)


def _verify_signature(signed: dict) -> None:
    """Assert the service signature over a record/payload verifies."""
    payload = {k: v for k, v in signed.items() if k != "signature"}
    pub = Ed25519PublicKey.from_public_bytes(
        base64.b64decode(trust.public_key_dict()["public_key_base64"])
    )
    pub.verify(
        base64.b64decode(signed["signature"]),
        json.dumps(payload, sort_keys=True, separators=(",", ":")).encode(),
    )


# ---------------------------------------------------------------------------
# Registration / bindings


def test_register_binds_base_and_solana_under_one_identity():
    cred = _issue()
    out = rep.register_agent_addresses(
        cred,
        [
            {"chain": "base", "address": BASE_ADDR},
            {"chain": "solana", "address": SOL_ADDR},
        ],
    )
    assert out["credential_id"] == cred["credential_id"]
    assert len(out["bindings"]) == 2
    for binding in out["bindings"]:
        assert binding["credential_id"] == cred["credential_id"]
        _verify_signature(binding)
    assert rep.resolve_address("base", BASE_ADDR) == cred["credential_id"]
    assert rep.resolve_address("solana", SOL_ADDR) == cred["credential_id"]


def test_register_is_idempotent_per_address():
    cred = _issue()
    first = rep.register_agent_addresses(cred, [{"chain": "base", "address": BASE_ADDR}])
    second = rep.register_agent_addresses(cred, [{"chain": "base", "address": BASE_ADDR}])
    assert first["bindings"][0]["binding_id"] == second["bindings"][0]["binding_id"]


def test_evm_addresses_are_case_insensitive():
    cred = _issue()
    mixed = "0x" + "Ab" * 20
    rep.register_agent_addresses(cred, [{"chain": "base", "address": mixed}])
    assert rep.resolve_address("base", BASE_ADDR) == cred["credential_id"]
    assert rep.resolve_address("base", mixed) == cred["credential_id"]


def test_address_bound_to_another_identity_is_rejected():
    rep.register_agent_addresses(_issue("agent-a"), [{"chain": "base", "address": BASE_ADDR}])
    with pytest.raises(TrustError, match="already bound to another identity"):
        rep.register_agent_addresses(_issue("agent-b"), [{"chain": "base", "address": BASE_ADDR}])


@pytest.mark.parametrize(
    "chain,address",
    [
        ("base", "0x123"),  # too short
        ("base", "0x" + "zz" * 20),  # non-hex
        ("base", BASE_ADDR + "ff"),  # too long
        ("solana", "0OIl"),  # non-base58 chars
        ("solana", "abc"),  # too short
        ("solana", "1" * 45),  # too long
        ("ethereum", BASE_ADDR),  # unsupported chain
    ],
)
def test_invalid_addresses_and_chains_rejected(chain, address):
    with pytest.raises(TrustError):
        rep.register_agent_addresses(_issue(), [{"chain": chain, "address": address}])


def test_register_rejects_bad_credential():
    cred = _issue()
    cred["owner"] = "Mallory"  # tamper after signing
    with pytest.raises(TrustError, match="invalid credential"):
        rep.register_agent_addresses(cred, [{"chain": "base", "address": BASE_ADDR}])


def test_register_rejects_empty_and_oversized_lists():
    cred = _issue()
    with pytest.raises(TrustError):
        rep.register_agent_addresses(cred, [])
    with pytest.raises(TrustError):
        rep.register_agent_addresses(cred, [{"chain": "base", "address": BASE_ADDR}] * 11)


# ---------------------------------------------------------------------------
# Outcome events


def _registered_subject():
    cred = _issue("subject-bot")
    rep.register_agent_addresses(
        cred,
        [
            {"chain": "base", "address": BASE_ADDR},
            {"chain": "solana", "address": SOL_ADDR},
        ],
    )
    return cred


def test_report_by_credential_id():
    subject = _registered_subject()
    reporter = _issue("merchant-bot")
    out = rep.report_outcome(
        reporter,
        "success",
        subject_credential_id=subject["credential_id"],
        amount_usd=25.5,
        reference="con_123",
    )
    assert out["event_id"].startswith("evt_")
    _verify_signature(out["receipt"])
    assert out["receipt"]["reporter_credential_id"] == reporter["credential_id"]


def test_report_by_bound_address_resolves_subject():
    subject = _registered_subject()
    out = rep.report_outcome(
        _issue("merchant-bot"),
        "failure",
        subject_chain="solana",
        subject_address=SOL_ADDR,
    )
    assert out["receipt"]["subject_credential_id"] == subject["credential_id"]


def test_report_on_unbound_address_rejected():
    with pytest.raises(TrustError, match="no identity is bound"):
        rep.report_outcome(
            _issue("merchant-bot"),
            "success",
            subject_chain="base",
            subject_address=BASE_ADDR_2,
        )


def test_self_report_rejected():
    subject = _registered_subject()
    with pytest.raises(TrustError, match="self-reports"):
        rep.report_outcome(subject, "success", subject_credential_id=subject["credential_id"])


def test_report_requires_exactly_one_subject_form():
    reporter = _issue("merchant-bot")
    with pytest.raises(TrustError):
        rep.report_outcome(reporter, "success")
    with pytest.raises(TrustError):
        rep.report_outcome(
            reporter,
            "success",
            subject_credential_id="cred_x",
            subject_chain="base",
            subject_address=BASE_ADDR,
        )


def test_report_rejects_bad_outcome_and_bad_reporter():
    subject = _registered_subject()
    with pytest.raises(TrustError, match="outcome"):
        rep.report_outcome(
            _issue("merchant-bot"),
            "great",
            subject_credential_id=subject["credential_id"],
        )
    forged = _issue("forged-bot")
    forged["scopes"] = ["admin"]  # tamper after signing
    with pytest.raises(TrustError, match="invalid reporter credential"):
        rep.report_outcome(forged, "success", subject_credential_id=subject["credential_id"])


def test_duplicate_reference_rejected_but_others_allowed():
    subject = _registered_subject()
    reporter = _issue("merchant-bot")
    args = {"subject_credential_id": subject["credential_id"], "reference": "tx-1"}
    rep.report_outcome(reporter, "success", **args)
    with pytest.raises(TrustError, match="duplicate report"):
        rep.report_outcome(reporter, "failure", **args)
    # A different reporter may report the same reference...
    rep.report_outcome(_issue("other-merchant"), "success", **args)
    # ...and unreferred reports are never duplicates.
    rep.report_outcome(reporter, "success", subject_credential_id=subject["credential_id"])
    rep.report_outcome(reporter, "success", subject_credential_id=subject["credential_id"])


# ---------------------------------------------------------------------------
# Scoring (rep-v1)


def test_unknown_identity_returns_none():
    assert rep.get_agent_reputation(credential_id="cred_nope") is None
    assert rep.get_agent_reputation(chain="base", address=BASE_ADDR) is None


def test_registered_without_events_scores_prior():
    subject = _registered_subject()
    result = rep.get_agent_reputation(credential_id=subject["credential_id"])
    assert result["score"] == 50.0
    assert result["grade"] == "D"
    assert result["confidence"] == "insufficient_data"
    assert result["formula"] == "rep-v1"
    assert result["breakdown"]["total_events"] == 0
    assert result["breakdown"]["first_event_at"] is None
    assert len(result["addresses"]) == 2
    _verify_signature(result)


def test_score_math_successes():
    subject = _registered_subject()
    for i in range(10):
        rep.report_outcome(
            _issue(f"merchant-{i}"),
            "success",
            subject_credential_id=subject["credential_id"],
            amount_usd=10.0,
        )
    result = rep.get_agent_reputation(credential_id=subject["credential_id"])
    # (10 + 5) / (10 + 10) = 0.75
    assert result["score"] == 75.0
    assert result["grade"] == "B"
    assert result["confidence"] == "established"
    breakdown = result["breakdown"]
    assert breakdown["successes"] == 10
    assert breakdown["distinct_reporters"] == 10
    assert breakdown["reported_volume_usd"] == 100.0
    assert breakdown["first_event_at"] is not None
    assert breakdown["last_event_at"] is not None


def test_score_math_failures_and_disputes():
    subject = _registered_subject()
    sid = subject["credential_id"]
    for i in range(5):
        rep.report_outcome(_issue(f"ok-{i}"), "success", subject_credential_id=sid)
    for i in range(5):
        rep.report_outcome(_issue(f"bad-{i}"), "failure", subject_credential_id=sid)
    for i in range(2):
        rep.report_outcome(_issue(f"mad-{i}"), "dispute", subject_credential_id=sid)
    result = rep.get_agent_reputation(credential_id=sid)
    # effective_total = 5 + 5 + 1.5*2 = 13; (5 + 5) / (13 + 10) = 43.478...
    assert result["score"] == 43.5
    assert result["breakdown"]["disputes"] == 2
    # Deterministic: recomputation yields the identical score.
    again = rep.get_agent_reputation(credential_id=sid)
    assert again["score"] == result["score"]
    assert again["breakdown"] == result["breakdown"]


def test_events_without_registration_still_score():
    ghost = _issue("ghost-bot")  # credential exists, never registered
    rep.report_outcome(
        _issue("merchant-bot"),
        "success",
        subject_credential_id=ghost["credential_id"],
    )
    result = rep.get_agent_reputation(credential_id=ghost["credential_id"])
    assert result is not None
    assert result["agent_name"] is None
    assert result["addresses"] == []
    assert result["breakdown"]["total_events"] == 1


def test_lookup_by_address_matches_lookup_by_id():
    subject = _registered_subject()
    rep.report_outcome(
        _issue("merchant-bot"),
        "success",
        subject_credential_id=subject["credential_id"],
    )
    by_id = rep.get_agent_reputation(credential_id=subject["credential_id"])
    by_addr = rep.get_agent_reputation(chain="base", address=BASE_ADDR)
    assert by_addr["credential_id"] == by_id["credential_id"]
    assert by_addr["score"] == by_id["score"]


# ---------------------------------------------------------------------------
# REST surface


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("TRUST_SIGNING_KEY", secrets.token_hex(32))
    monkeypatch.setenv("TRUST_DB_PATH", str(tmp_path / "trust.db"))
    monkeypatch.setenv("BILLING_DB_PATH", str(tmp_path / "billing.db"))
    trust.reset_signing_key()
    with TestClient(create_app(rate_limit="1000/minute")) as test_client:
        yield test_client
    trust.reset_signing_key()


def _rest_credential(client, name):
    r = client.post(
        "/credential/issue",
        json={
            "agent_name": name,
            "owner": "Scott",
            "spending_cap_usd": 100.0,
            "scopes": ["shopping"],
        },
    )
    assert r.status_code == 200, r.text
    return r.json()


def test_rest_reputation_roundtrip(client):
    subject = _rest_credential(client, "subject-bot")
    reporter = _rest_credential(client, "merchant-bot")

    r = client.post(
        "/reputation/register",
        json={
            "credential": subject,
            "addresses": [{"chain": "base", "address": BASE_ADDR}],
        },
    )
    assert r.status_code == 200, r.text
    assert len(r.json()["bindings"]) == 1

    r = client.post(
        "/reputation/report",
        json={
            "reporter_credential": reporter,
            "outcome": "success",
            "subject_credential_id": subject["credential_id"],
            "amount_usd": 12.0,
        },
    )
    assert r.status_code == 200, r.text

    r = client.get(f"/reputation/{subject['credential_id']}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["breakdown"]["successes"] == 1
    assert body["signature"]

    r = client.get(f"/reputation/by-address/base/{BASE_ADDR}")
    assert r.status_code == 200, r.text
    assert r.json()["credential_id"] == subject["credential_id"]


def test_rest_reputation_unknown_identity_404(client):
    assert client.get("/reputation/cred_nope").status_code == 404
    assert client.get(f"/reputation/by-address/base/{BASE_ADDR}").status_code == 404


def test_rest_reputation_bad_credential_422(client):
    cred = _rest_credential(client, "tampered-bot")
    cred["owner"] = "Mallory"
    r = client.post(
        "/reputation/register",
        json={"credential": cred, "addresses": [{"chain": "base", "address": BASE_ADDR}]},
    )
    assert r.status_code == 422, r.text


def test_manifest_lists_reputation_tools_and_prices(client):
    r = client.get("/.well-known/x402.json")
    assert r.status_code == 200
    tools = r.json()["tools"]
    assert tools["register_agent_addresses"]["price_usdc"] == "0.02"
    assert tools["register_agent_addresses"]["rest_path"] == "/reputation/register"
    assert tools["report_outcome"]["price_usdc"] == "0.01"
    assert tools["get_agent_reputation"]["price_usdc"] == "0"
    assert r.json()["x402_status"] == "implemented_but_disabled"
