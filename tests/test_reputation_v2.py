"""Reputation v2 tests (card 46 session 2): challenge-sign, rep-v2
weighting, revocation, history. The v1 test file is intentionally NOT
modified — v1 stability is proven by that file passing unchanged."""

from __future__ import annotations

import base64
import json
import secrets
import sqlite3

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from trust import reputation as rep
from trust import trust
from trust.rest_app import create_app
from trust.trust import TrustError

BASE_ADDR = "0x" + "ab" * 20
BASE_ADDR_2 = "0x" + "cd" * 20

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _b58encode(raw: bytes) -> str:
    num = int.from_bytes(raw, "big") if raw else 0
    out = ""
    while num > 0:
        num, rem = divmod(num, 58)
        out = _B58[rem] + out
    pad = len(raw) - len(raw.lstrip(b"\x00"))
    return "1" * pad + out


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


def _sol_wallet():
    """A fresh Solana wallet: (private_key, address). The address IS the
    base58 public key, so the service can verify signatures against it."""
    key = Ed25519PrivateKey.generate()
    address = _b58encode(key.public_key().public_bytes_raw())
    return key, address


def _sol_proof(cred, address, key, message_override=None):
    """Request a challenge and sign it: the happy-path proof dict."""
    challenge = rep.request_address_challenge(cred, "solana", address)
    message = message_override if message_override is not None else challenge["message"]
    sig = key.sign(message.encode("utf-8"))
    return {
        "challenge_id": challenge["challenge_id"],
        "signature": base64.b64encode(sig).decode("ascii"),
    }, challenge


def _registered_subject():
    cred = _issue("subject-bot")
    rep.register_agent_addresses(cred, [{"chain": "base", "address": BASE_ADDR}])
    return cred


# ---------------------------------------------------------------------------
# Challenge-sign (Solana, fully verified)


def test_solana_challenge_sign_binds_verified():
    cred = _issue()
    key, address = _sol_wallet()
    proof, _ = _sol_proof(cred, address, key)
    out = rep.register_agent_addresses(
        cred, [{"chain": "solana", "address": address, "proof": proof}]
    )
    assert out["bindings"][0]["proof_status"] == "verified"
    result = rep.get_agent_reputation(credential_id=cred["credential_id"])
    assert result["addresses"][0]["proof_status"] == "verified"
    assert rep.resolve_address("solana", address) == cred["credential_id"]


def test_solana_signature_accepted_as_base58_too():
    cred = _issue()
    key, address = _sol_wallet()
    challenge = rep.request_address_challenge(cred, "solana", address)
    sig_b58 = _b58encode(key.sign(challenge["message"].encode("utf-8")))
    out = rep.register_agent_addresses(
        cred,
        [
            {
                "chain": "solana",
                "address": address,
                "proof": {"challenge_id": challenge["challenge_id"], "signature": sig_b58},
            }
        ],
    )
    assert out["bindings"][0]["proof_status"] == "verified"


def test_solana_wrong_key_signature_rejected():
    cred = _issue()
    _key_a, address_a = _sol_wallet()
    key_b, _address_b = _sol_wallet()
    challenge = rep.request_address_challenge(cred, "solana", address_a)
    bad_sig = base64.b64encode(key_b.sign(challenge["message"].encode("utf-8"))).decode()
    with pytest.raises(TrustError, match="verification failed"):
        rep.register_agent_addresses(
            cred,
            [
                {
                    "chain": "solana",
                    "address": address_a,
                    "proof": {"challenge_id": challenge["challenge_id"], "signature": bad_sig},
                }
            ],
        )
    # The failed attempt consumed the challenge: it cannot be retried,
    # even with the correct signature (fail closed, single-use).
    key_a_sig = base64.b64encode(_key_a.sign(challenge["message"].encode("utf-8"))).decode()
    with pytest.raises(TrustError, match="already been used"):
        rep.register_agent_addresses(
            cred,
            [
                {
                    "chain": "solana",
                    "address": address_a,
                    "proof": {"challenge_id": challenge["challenge_id"], "signature": key_a_sig},
                }
            ],
        )
    assert rep.resolve_address("solana", address_a) is None


def test_challenge_cannot_be_replayed_for_another_address():
    cred = _issue()
    key, address = _sol_wallet()
    proof, _ = _sol_proof(cred, address, key)
    rep.register_agent_addresses(cred, [{"chain": "solana", "address": address, "proof": proof}])
    _key2, address2 = _sol_wallet()
    with pytest.raises(TrustError, match="already been used"):
        rep.register_agent_addresses(
            cred, [{"chain": "solana", "address": address2, "proof": proof}]
        )
    assert rep.resolve_address("solana", address2) is None


def test_challenge_bound_to_identity_and_expiry(tmp_path):
    cred_a = _issue("agent-a")
    cred_b = _issue("agent-b")
    key, address = _sol_wallet()
    proof, _ = _sol_proof(cred_a, address, key)
    # Another identity cannot spend agent-a's challenge.
    with pytest.raises(TrustError, match="does not match"):
        rep.register_agent_addresses(
            cred_b, [{"chain": "solana", "address": address, "proof": proof}]
        )
    # An expired challenge is rejected (expiry forced via the stored row).
    proof2, challenge2 = _sol_proof(cred_a, address, key)
    db = tmp_path / "trust.db"
    with sqlite3.connect(db) as conn:
        conn.execute(
            "UPDATE rep_challenges SET expires_at_epoch = 1 WHERE challenge_id = ?",
            (challenge2["challenge_id"],),
        )
        conn.commit()
    with pytest.raises(TrustError, match="expired"):
        rep.register_agent_addresses(
            cred_a, [{"chain": "solana", "address": address, "proof": proof2}]
        )


def test_verified_proof_upgrades_unverified_binding():
    cred = _issue()
    key, address = _sol_wallet()
    first = rep.register_agent_addresses(cred, [{"chain": "solana", "address": address}])
    assert first["bindings"][0]["proof_status"] == "unverified"
    proof, _ = _sol_proof(cred, address, key)
    second = rep.register_agent_addresses(
        cred, [{"chain": "solana", "address": address, "proof": proof}]
    )
    assert second["bindings"][0]["binding_id"] == first["bindings"][0]["binding_id"]
    assert second["bindings"][0]["proof_status"] == "verified"


def test_binding_without_proof_stays_unverified():
    cred = _issue()
    out = rep.register_agent_addresses(cred, [{"chain": "base", "address": BASE_ADDR}])
    assert out["bindings"][0]["proof_status"] == "unverified"


# ---------------------------------------------------------------------------
# EVM gap: fail closed, never silently verified


def test_evm_challenge_issued_but_proof_rejected():
    cred = _issue()
    challenge = rep.request_address_challenge(cred, "base", BASE_ADDR)
    assert challenge["challenge_id"].startswith("chl_")
    assert challenge["message"]
    with pytest.raises(TrustError, match="not yet supported"):
        rep.register_agent_addresses(
            cred,
            [
                {
                    "chain": "base",
                    "address": BASE_ADDR,
                    "proof": {
                        "challenge_id": challenge["challenge_id"],
                        "signature": "0x" + "00" * 65,
                    },
                }
            ],
        )
    assert rep.resolve_address("base", BASE_ADDR) is None


def test_evm_verify_always_raises():
    with pytest.raises(TrustError, match="not yet supported"):
        rep.verify_evm_signature(BASE_ADDR, "message", "0x" + "00" * 65)


@pytest.mark.skip(
    reason="EVM challenge-sign verification pending a vetted secp256k1/Keccak "
    "dependency (session 2 decision: no new dependency). When that lands, "
    "this test must verify a real personal_sign signature against a Base "
    "address instead of being skipped."
)
def test_evm_challenge_sign_verifies_when_supported():
    assert rep.verify_evm_signature(BASE_ADDR, "message", "0x" + "00" * 65) is True


# ---------------------------------------------------------------------------
# rep-v2 weighting (opt-in; v1 default unchanged)


def _established_reporter():
    """A reporter with 10 success reports about it: v1 75.0, established."""
    reporter = _issue("established-reporter")
    for i in range(10):
        rep.report_outcome(
            _issue(f"fan-{i}"), "success", subject_credential_id=reporter["credential_id"]
        )
    assert rep.get_agent_reputation(credential_id=reporter["credential_id"])["score"] == 75.0
    return reporter


def test_v1_default_unchanged_and_v2_opt_in():
    subject = _registered_subject()
    for i in range(10):
        rep.report_outcome(
            _issue(f"merchant-{i}"), "success", subject_credential_id=subject["credential_id"]
        )
    default = rep.get_agent_reputation(credential_id=subject["credential_id"])
    assert default["formula"] == "rep-v1"
    assert default["score"] == 75.0
    explicit_v1 = rep.get_agent_reputation(credential_id=subject["credential_id"], formula="rep-v1")
    assert explicit_v1["score"] == 75.0
    assert explicit_v1["breakdown"] == default["breakdown"]


def test_new_reporter_barely_moves_v2_score():
    subject = _registered_subject()
    rep.report_outcome(
        _issue("stranger"), "success", subject_credential_id=subject["credential_id"]
    )
    v1 = rep.get_agent_reputation(credential_id=subject["credential_id"])
    v2 = rep.get_agent_reputation(credential_id=subject["credential_id"], formula="rep-v2")
    assert v1["score"] == 54.5  # one unweighted success
    # New reporter weight 0.25 * (0.5 + 0.5*50/100) = 0.1875:
    # 100 * (0.1875 + 5) / (0.1875 + 10) = 50.9 — does not mint trust.
    assert v2["score"] == 50.9
    assert v2["formula"] == "rep-v2"
    assert v2["breakdown"]["weighted_successes"] == 0.188  # rounded to 3dp


def test_established_reporter_moves_v2_more_than_new_reporter():
    subject_new = _registered_subject()
    rep.report_outcome(
        _issue("stranger"), "success", subject_credential_id=subject_new["credential_id"]
    )
    subject_est = _issue("subject-est")
    rep.report_outcome(
        _established_reporter(),
        "success",
        subject_credential_id=subject_est["credential_id"],
    )
    v2_new = rep.get_agent_reputation(credential_id=subject_new["credential_id"], formula="rep-v2")[
        "score"
    ]
    v2_est = rep.get_agent_reputation(credential_id=subject_est["credential_id"], formula="rep-v2")[
        "score"
    ]
    # Established reporter (v1 75.0): weight 1.0 * 0.875 = 0.875 ->
    # 100 * 5.875 / 10.875 = 54.0, clearly above the stranger's 50.9.
    assert v2_est == 54.0
    assert v2_est > v2_new


def test_consent_linked_reference_boosts_v2_weight():
    subject_a = _issue("subject-a")
    consent = trust.capture_consent(subject_a, "merchant-x", 10.0, "widget")
    subject_b = _issue("subject-b")
    reporter = _issue("reporter-bot")
    rep.report_outcome(
        reporter,
        "success",
        subject_credential_id=subject_a["credential_id"],
        reference=consent["consent_id"],
    )
    rep.report_outcome(
        reporter,
        "success",
        subject_credential_id=subject_b["credential_id"],
        reference="tx-unlinked",
    )
    v2_a = rep.get_agent_reputation(credential_id=subject_a["credential_id"], formula="rep-v2")
    v2_b = rep.get_agent_reputation(credential_id=subject_b["credential_id"], formula="rep-v2")
    # Same reporter, same outcome: the consent-linked report weighs 1.5x
    # (0.1875 -> 0.28125), so subject A scores 51.4 vs B's 50.9.
    assert v2_a["breakdown"]["consent_linked_events"] == 1
    assert v2_b["breakdown"]["consent_linked_events"] == 0
    assert v2_a["score"] == 51.4
    assert v2_a["score"] > v2_b["score"]


def test_consent_for_another_identity_is_not_linked():
    subject_a = _issue("subject-a")
    consent = trust.capture_consent(subject_a, "merchant-x", 10.0, "widget")
    subject_b = _issue("subject-b")
    rep.report_outcome(
        _issue("reporter-bot"),
        "success",
        subject_credential_id=subject_b["credential_id"],
        reference=consent["consent_id"],  # issued for A, reported about B
    )
    v2_b = rep.get_agent_reputation(credential_id=subject_b["credential_id"], formula="rep-v2")
    assert v2_b["breakdown"]["consent_linked_events"] == 0
    assert v2_b["score"] == 50.9


def test_invalid_formula_rejected():
    subject = _registered_subject()
    with pytest.raises(TrustError, match="formula"):
        rep.get_agent_reputation(credential_id=subject["credential_id"], formula="rep-v9")


# ---------------------------------------------------------------------------
# Revocation / rotation


def test_revoke_hides_binding_keeps_events_and_frees_address():
    subject = _registered_subject()
    rep.report_outcome(
        _issue("merchant-bot"), "success", subject_credential_id=subject["credential_id"]
    )
    out = rep.revoke_address_binding(subject, "base", BASE_ADDR)
    assert out["revoked"] is True
    assert out["receipt"]["binding_id"]
    assert out["receipt"]["signature"]
    # Binding gone from queries; address no longer resolves.
    result = rep.get_agent_reputation(credential_id=subject["credential_id"])
    assert result["addresses"] == []
    assert rep.resolve_address("base", BASE_ADDR) is None
    assert rep.get_agent_reputation(chain="base", address=BASE_ADDR) is None
    # ...but the event (and therefore the score) stands: history is not
    # rewritten by revocation.
    assert result["breakdown"]["successes"] == 1
    assert result["score"] == 54.5
    # A different identity may now bind the freed address.
    other = _issue("other-bot")
    rep.register_agent_addresses(other, [{"chain": "base", "address": BASE_ADDR}])
    assert rep.resolve_address("base", BASE_ADDR) == other["credential_id"]


def test_revoke_permissions():
    subject = _registered_subject()
    other = _issue("other-bot")
    with pytest.raises(TrustError, match="another identity"):
        rep.revoke_address_binding(other, "base", BASE_ADDR)
    with pytest.raises(TrustError, match="no active binding"):
        rep.revoke_address_binding(other, "base", BASE_ADDR_2)
    # Revoking twice fails the second time: the binding is already gone.
    rep.revoke_address_binding(subject, "base", BASE_ADDR)
    with pytest.raises(TrustError, match="no active binding"):
        rep.revoke_address_binding(subject, "base", BASE_ADDR)


def test_rotation_revoke_then_challenge_sign_rebind():
    cred = _issue()
    key, address = _sol_wallet()
    rep.register_agent_addresses(cred, [{"chain": "solana", "address": address}])
    rep.revoke_address_binding(cred, "solana", address)
    assert rep.resolve_address("solana", address) is None
    proof, _ = _sol_proof(cred, address, key)
    out = rep.register_agent_addresses(
        cred, [{"chain": "solana", "address": address, "proof": proof}]
    )
    assert out["bindings"][0]["proof_status"] == "verified"
    assert rep.resolve_address("solana", address) == cred["credential_id"]


# ---------------------------------------------------------------------------
# History


def test_history_replays_scores_in_order():
    subject = _registered_subject()
    sid = subject["credential_id"]
    rep.report_outcome(_issue("m1"), "success", subject_credential_id=sid)
    rep.report_outcome(_issue("m2"), "success", subject_credential_id=sid)
    rep.report_outcome(_issue("m3"), "failure", subject_credential_id=sid)
    history = rep.get_agent_reputation_history(credential_id=sid)
    assert history["formula"] == "rep-v1"
    assert history["current_score"] == 53.8
    assert history["current_grade"] == "D"
    assert [p["score"] for p in history["points"]] == [54.5, 58.3, 53.8]
    assert [p["outcome"] for p in history["points"]] == ["success", "success", "failure"]
    assert history["points"][-1]["cumulative_events"] == 3
    assert history["points"][-1]["cumulative_failures"] == 1
    assert history["signature"]


def test_history_v2_uses_current_weights():
    subject = _registered_subject()
    rep.report_outcome(
        _issue("stranger"), "success", subject_credential_id=subject["credential_id"]
    )
    history = rep.get_agent_reputation_history(
        credential_id=subject["credential_id"], formula="rep-v2"
    )
    assert history["formula"] == "rep-v2"
    assert history["points"][0]["score"] == 50.9
    assert history["points"][0]["weighted_successes"] == 0.188


def test_history_unknown_and_bindings_only():
    assert rep.get_agent_reputation_history(credential_id="cred_nope") is None
    subject = _registered_subject()
    history = rep.get_agent_reputation_history(credential_id=subject["credential_id"])
    assert history["points"] == []
    assert history["current_score"] == 50.0


# ---------------------------------------------------------------------------
# v1 database migration (bindings table predates revoked_at)


def test_v1_database_migrates_to_revoked_at(tmp_path):
    """A DB created by v1 (bindings table WITHOUT revoked_at) must keep
    working under v2: the migration adds the column, legacy rows read as
    unverified, and revoke/rebind work on them."""
    cred = _issue("legacy-bot")
    db = tmp_path / "trust.db"
    with sqlite3.connect(db) as conn:
        conn.execute(
            "CREATE TABLE rep_address_bindings ("
            "binding_id TEXT PRIMARY KEY, credential_id TEXT NOT NULL, "
            "agent_name TEXT NOT NULL, owner TEXT NOT NULL, chain TEXT NOT NULL, "
            "address TEXT NOT NULL, address_norm TEXT NOT NULL, "
            "bound_at TEXT NOT NULL, record_json TEXT NOT NULL, "
            "signature TEXT NOT NULL, UNIQUE (chain, address_norm), "
            "UNIQUE (credential_id, chain, address_norm))"
        )
        legacy_record = {
            "binding_id": "bind_legacy",
            "credential_id": cred["credential_id"],
            "agent_name": "legacy-bot",
            "owner": "Scott",
            "chain": "base",
            "address": BASE_ADDR,
            "bound_at": "2026-10-21T00:00:00Z",
            "issuer": "agent-trust-mcp",
        }
        conn.execute(
            "INSERT INTO rep_address_bindings (binding_id, credential_id, "
            "agent_name, owner, chain, address, address_norm, bound_at, "
            "record_json, signature) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                "bind_legacy",
                cred["credential_id"],
                "legacy-bot",
                "Scott",
                "base",
                BASE_ADDR,
                BASE_ADDR.lower(),
                "2026-10-21T00:00:00Z",
                json.dumps(legacy_record, sort_keys=True),
                "dummy-signature-legacy-row",
            ),
        )
        conn.commit()
    # v2 code migrates + reads the legacy row (proof_status defaults).
    bindings = rep._bindings_for(cred["credential_id"])
    assert len(bindings) == 1
    assert bindings[0]["binding_id"] == "bind_legacy"
    assert bindings[0]["proof_status"] == "unverified"
    assert rep.resolve_address("base", BASE_ADDR) == cred["credential_id"]
    rep.revoke_address_binding(cred, "base", BASE_ADDR)
    assert rep.resolve_address("base", BASE_ADDR) is None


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


def test_rest_challenge_revoke_history_roundtrip(client):
    subject = _rest_credential(client, "subject-bot")
    reporter = _rest_credential(client, "merchant-bot")

    r = client.post(
        "/reputation/register",
        json={"credential": subject, "addresses": [{"chain": "base", "address": BASE_ADDR}]},
    )
    assert r.status_code == 200, r.text

    r = client.post(
        "/reputation/report",
        json={
            "reporter_credential": reporter,
            "outcome": "success",
            "subject_credential_id": subject["credential_id"],
        },
    )
    assert r.status_code == 200, r.text

    # formula param: v1 default, v2 opt-in, invalid -> 422.
    r = client.get(f"/reputation/{subject['credential_id']}?formula=rep-v2")
    assert r.status_code == 200, r.text
    assert r.json()["formula"] == "rep-v2"
    assert client.get(f"/reputation/{subject['credential_id']}?formula=rep-v9").status_code == 422

    r = client.get(f"/reputation/{subject['credential_id']}/history")
    assert r.status_code == 200, r.text
    assert len(r.json()["points"]) == 1
    assert r.json()["points"][0]["score"] == 54.5

    # Challenge issuance is free + public shape; revoke is owner-only.
    r = client.post(
        "/reputation/challenge",
        json={"credential": subject, "chain": "base", "address": BASE_ADDR_2},
    )
    assert r.status_code == 200, r.text
    assert r.json()["challenge_id"].startswith("chl_")

    r = client.post(
        "/reputation/revoke",
        json={"credential": reporter, "chain": "base", "address": BASE_ADDR},
    )
    assert r.status_code == 422, r.text  # not the owner
    r = client.post(
        "/reputation/revoke",
        json={"credential": subject, "chain": "base", "address": BASE_ADDR},
    )
    assert r.status_code == 200, r.text
    assert r.json()["revoked"] is True
    assert client.get(f"/reputation/by-address/base/{BASE_ADDR}").status_code == 404
    assert client.get(f"/reputation/{subject['credential_id']}/history").status_code == 200

    # History for an unknown identity is 404, like the attestation.
    assert client.get("/reputation/cred_nope/history").status_code == 404


def test_manifest_lists_v2_tools_and_prices(client):
    r = client.get("/.well-known/x402.json")
    assert r.status_code == 200
    tools = r.json()["tools"]
    assert tools["request_address_challenge"]["price_usdc"] == "0"
    assert tools["request_address_challenge"]["rest_path"] == "/reputation/challenge"
    assert tools["revoke_agent_address"]["price_usdc"] == "0.01"
    assert tools["revoke_agent_address"]["rest_path"] == "/reputation/revoke"
    assert tools["get_agent_reputation_history"]["price_usdc"] == "0"
    # Existing prices unchanged.
    assert tools["register_agent_addresses"]["price_usdc"] == "0.02"
    assert tools["report_outcome"]["price_usdc"] == "0.01"
    assert tools["get_agent_reputation"]["price_usdc"] == "0"
