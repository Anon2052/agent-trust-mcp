"""Legal docs are served verbatim at /legal/* (also importable directly)."""

from __future__ import annotations

from trust.legal_docs import PRIVACY_POLICY, REFUND_POLICY, TERMS_OF_SERVICE


def test_terms_mentions_operator_and_services():
    assert "IOConnex LLC" in TERMS_OF_SERVICE
    assert "agent identity" in TERMS_OF_SERVICE
    assert "consent" in TERMS_OF_SERVICE


def test_refund_policy_states_x402_and_stripe_terms():
    assert "x402" in REFUND_POLICY.lower() or "per-call" in REFUND_POLICY.lower()
    assert "Stripe" in REFUND_POLICY


def test_privacy_policy_nonempty():
    assert len(PRIVACY_POLICY) > 500
