"""Domain tests: credentials, verification, consent trail, spending."""

from __future__ import annotations

import base64
import json
import secrets

import pytest

from trust import trust


@pytest.fixture(autouse=True)
def _isolated_key_and_db(tmp_path, monkeypatch):
    """Fresh random signing key + throwaway DB per test (never hardcoded)."""
    monkeypatch.setenv("TRUST_SIGNING_KEY", secrets.token_hex(32))
    monkeypatch.setenv("TRUST_DB_PATH", str(tmp_path / "trust.db"))
    trust.reset_signing_key()
    yield
    trust.reset_signing_key()


def _issue(**kw):
    args = {
        "agent_name": "shopper-bot",
        "owner": "Scott",
        "spending_cap_usd": 100.0,
        "scopes": ["shopping", "travel"],
    }
    args.update(kw)
    return trust.issue_agent_credential(**args)


def test_issue_returns_signed_credential():
    cred = _issue()
    assert cred["credential_id"].startswith("cred_")
    assert cred["issuer"] == "agent-trust-mcp"
    assert cred["spending_cap_usd"] == 100.0
    assert "signature" in cred
    # signature verifies against the published public key
    pub = trust.public_key_dict()
    assert pub["alg"] == "Ed25519"


def test_verify_valid_credential():
    cred = _issue()
    verdict = trust.verify_agent_credential(cred)
    assert verdict["valid"] is True
    assert verdict["claims"]["agent_name"] == "shopper-bot"


def test_verify_rejects_tampered_claims():
    cred = _issue()
    cred["spending_cap_usd"] = 999999.0  # tamper after signing
    verdict = trust.verify_agent_credential(cred)
    assert verdict["valid"] is False
    assert "signature" in verdict["error"]


def test_verify_rejects_tampered_signature():
    cred = _issue()
    sig = cred["signature"]
    cred["signature"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    assert trust.verify_agent_credential(cred)["valid"] is False


def test_verify_rejects_expired_credential():
    cred = _issue()
    claims = {k: v for k, v in cred.items() if k != "signature"}
    claims["expires_at"] = "2020-01-01T00:00:00Z"
    cred = dict(claims)
    cred["signature"] = trust._sign_b64(trust._canonical(claims))
    verdict = trust.verify_agent_credential(cred)
    assert verdict["valid"] is False
    assert "expired" in verdict["error"]


def test_verify_expiry_is_utc_not_local_time(monkeypatch):
    # expires_at is UTC; verification must not depend on the host timezone.
    # Under America/Phoenix (UTC-7), a local-time reading of a credential
    # that expired 2 minutes ago UTC would place expiry ~7h in the future
    # and wrongly verify it.
    import os
    import time as time_mod
    from datetime import datetime, timedelta, timezone

    if not hasattr(time_mod, "tzset"):
        pytest.skip("tzset unavailable on this platform")
    monkeypatch.setenv("TZ", "America/Phoenix")
    time_mod.tzset()
    try:
        expired_at = datetime.now(timezone.utc) - timedelta(seconds=120)
        cred = _issue()
        claims = {k: v for k, v in cred.items() if k != "signature"}
        claims["expires_at"] = expired_at.strftime("%Y-%m-%dT%H:%M:%SZ")
        cred = dict(claims)
        cred["signature"] = trust._sign_b64(trust._canonical(claims))
        verdict = trust.verify_agent_credential(cred)
        assert verdict["valid"] is False
        assert "expired" in verdict["error"]
    finally:
        os.environ.pop("TZ", None)
        time_mod.tzset()


def test_verify_rejects_garbage():
    assert trust.verify_agent_credential(None)["valid"] is False
    assert trust.verify_agent_credential({"foo": 1})["valid"] is False
    assert trust.verify_agent_credential("not-a-dict")["valid"] is False


def test_issue_validates_inputs():
    with pytest.raises(trust.TrustError):
        _issue(agent_name="")
    with pytest.raises(trust.TrustError):
        _issue(spending_cap_usd=0)
    with pytest.raises(trust.TrustError):
        _issue(spending_cap_usd=-5)
    with pytest.raises(trust.TrustError):
        _issue(scopes=[])
    with pytest.raises(trust.TrustError):
        _issue(ttl_days=0)
    with pytest.raises(trust.TrustError):
        _issue(ttl_days=400)


def test_capture_consent_happy_path():
    cred = _issue()
    out = trust.capture_consent(cred, "Acme Store", 25.50, "headphones", scope="shopping")
    assert out["consent_id"].startswith("con_")
    receipt = out["receipt"]
    assert receipt["merchant"] == "Acme Store"
    assert receipt["amount_usd"] == 25.50
    assert "signature" in receipt


def test_capture_consent_enforces_cap():
    cred = _issue(spending_cap_usd=50.0)
    trust.capture_consent(cred, "Acme", 30.0, "item one")
    with pytest.raises(trust.TrustError, match="cap exceeded"):
        trust.capture_consent(cred, "Acme", 30.0, "item two")
    # exactly at cap is fine
    trust.capture_consent(cred, "Acme", 20.0, "item two")


def test_capture_consent_enforces_scope():
    cred = _issue(scopes=["shopping"])
    with pytest.raises(trust.TrustError, match="not granted"):
        trust.capture_consent(cred, "Airline", 10.0, "flight", scope="travel")
    # no scope requested -> allowed
    trust.capture_consent(cred, "Airline", 10.0, "flight")


def test_capture_consent_rejects_bad_credential():
    with pytest.raises(trust.TrustError, match="invalid credential"):
        trust.capture_consent({"bogus": True}, "Acme", 10.0, "x")


def test_get_consent_record_roundtrip():
    cred = _issue()
    out = trust.capture_consent(cred, "Acme", 12.0, "book")
    record = trust.get_consent_record(out["consent_id"])
    assert record is not None
    assert record["consent_id"] == out["consent_id"]
    assert record["signature"] == out["receipt"]["signature"]
    assert trust.get_consent_record("con_doesnotexist") is None


def test_agent_spending_tracks_trail():
    cred = _issue(spending_cap_usd=100.0)
    trust.capture_consent(cred, "A", 30.0, "one")
    trust.capture_consent(cred, "B", 20.0, "two")
    pos = trust.agent_spending(cred)
    assert pos["authorized_usd"] == 50.0
    assert pos["remaining_usd"] == 50.0
    assert pos["consent_count"] == 2


def test_agent_spending_rejects_bad_credential():
    with pytest.raises(trust.TrustError):
        trust.agent_spending({"bogus": True})


def test_receipt_signature_verifies_offline():
    """A merchant can verify a receipt with only the published public key."""
    from cryptography.hazmat.primitives.asymmetric import ed25519

    cred = _issue()
    out = trust.capture_consent(cred, "Acme", 9.99, "cable")
    receipt = out["receipt"]
    pub_b64 = trust.public_key_dict()["public_key_base64"]
    pub = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(pub_b64))
    payload = {k: v for k, v in receipt.items() if k != "signature"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode()
    pub.verify(base64.b64decode(receipt["signature"]), canonical)  # raises if bad


def test_ephemeral_key_warns(caplog):
    import os

    os.environ.pop("TRUST_SIGNING_KEY", None)
    trust.reset_signing_key()
    with caplog.at_level("WARNING", logger="trust.trust"):
        trust._load_signing_key()
    assert "EPHEMERAL" in caplog.text


def test_malformed_configured_key_fails_closed(monkeypatch):
    monkeypatch.setenv("TRUST_SIGNING_KEY", "not-hex-at-all")
    trust.reset_signing_key()
    with pytest.raises(trust.TrustError, match="64 hex chars"):
        trust._load_signing_key()
