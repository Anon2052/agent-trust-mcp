"""FastMCP server: agent identity credentials + consent trail + reputation.

"Know Your Agent" for agentic commerce: issue signed agent credentials
(identity, spending cap, permission scopes), verify them for free, and
capture signed per-transaction consent records for chargeback defense and
false-decline prevention. The reputation tools (card 46) bind an identity's
Base/Solana addresses, record counterparty outcome reports, and serve a
signed, deterministic reputation score.
"""

from __future__ import annotations

from fastmcp import FastMCP

from . import reputation as _rep
from . import trust as _trust

mcp = FastMCP(
    "agent-trust-mcp",
    instructions=(
        "Agent identity, consent-trail, fraud-shield, and reputation tools "
        "for agentic commerce. "
        "issue_agent_credential: mint a signed credential for an agent "
        "(agent_name, owner, spending_cap_usd, scopes, ttl_days). "
        "verify_agent_credential: free signature + expiry check of a credential. "
        "capture_consent: authorize one purchase against a credential — checks "
        "signature, expiry, scope, and spending cap, then stores a signed "
        "consent record; returns consent_id + receipt. "
        "get_consent_record: fetch a stored consent record by consent_id "
        "(chargeback-defense lookup). "
        "agent_spending: cap vs authorized vs remaining for a credential. "
        "register_agent_addresses: bind an identity's Base/Solana addresses "
        "to its credential (present the credential; returns signed bindings; "
        "an entry may carry a challenge-sign proof for a verified binding). "
        "request_address_challenge: free single-use signing challenge proving "
        "wallet ownership of an address (Solana verified; EVM not yet "
        "supported — see register_agent_addresses). "
        "revoke_agent_address: revoke one of the caller's own bindings "
        "(past outcome events are kept). "
        "report_outcome: as a counterparty, report a transaction outcome "
        "(success/failure/dispute) about another identity — by credential_id "
        "or by bound chain address; self-reports are rejected. "
        "get_agent_reputation: free signed reputation attestation (score, "
        "grade, full event breakdown) by credential_id or bound address; "
        "formula defaults to rep-v1, pass rep-v2 for reporter-weighted "
        "scoring. "
        "get_agent_reputation_history: free score-over-time replay for an "
        "identity. "
        "Credentials are self-contained Ed25519-signed JSON; the service public "
        "key is published at /.well-known/trust-pubkey.json."
    ),
)


@mcp.tool(name="issue_agent_credential")
def issue_agent_credential(
    agent_name: str,
    owner: str,
    spending_cap_usd: float,
    scopes: list,
    ttl_days: int = 30,
) -> dict:
    """Issue a signed agent credential (identity + spending cap + scopes).

    Args:
        agent_name: Human-readable agent name (1-100 chars).
        owner: Accountable human/org (1-200 chars).
        spending_cap_usd: Max total authorized spend, USD (> 0, <= 1000000).
        scopes: Non-empty list of permission scopes (e.g. ["shopping", "travel"]).
        ttl_days: Credential lifetime in days (1-365, default 30).
    """
    return _trust.issue_agent_credential(
        agent_name, owner, spending_cap_usd, scopes, ttl_days=ttl_days
    )


@mcp.tool(name="verify_agent_credential")
def verify_agent_credential(credential: dict) -> dict:
    """Verify an agent credential's signature and expiry. Free.

    Args:
        credential: The credential object as issued (claims + signature).

    Returns {"valid": True, "claims": {...}} or {"valid": False, "error": ...}.
    """
    return _trust.verify_agent_credential(credential)


@mcp.tool(name="capture_consent")
def capture_consent(
    credential: dict,
    merchant: str,
    amount_usd: float,
    description: str,
    scope: str | None = None,
) -> dict:
    """Capture a signed per-transaction consent record against a credential.

    Checks signature, expiry, scope grant, and spending cap, then stores a
    service-signed receipt — the machine-readable authorization for
    chargeback defense.

    Args:
        credential: The agent credential object.
        merchant: Merchant name (1-200 chars).
        amount_usd: Purchase amount in USD (positive).
        description: What is being purchased (1-500 chars).
        scope: Optional scope this purchase falls under; must be granted
            by the credential when given.
    """
    return _trust.capture_consent(credential, merchant, amount_usd, description, scope=scope)


@mcp.tool(name="get_consent_record")
def get_consent_record(consent_id: str) -> dict:
    """Fetch a stored consent record by ID. Chargeback-defense lookup.

    Args:
        consent_id: The consent_id returned by capture_consent.
    """
    record = _trust.get_consent_record(consent_id)
    if record is None:
        return {"found": False, "consent_id": consent_id}
    return {"found": True, "record": record}


@mcp.tool(name="agent_spending")
def agent_spending(credential: dict) -> dict:
    """Spending position for a credential: cap vs authorized vs remaining. Free.

    Args:
        credential: The agent credential object.
    """
    return _trust.agent_spending(credential)


@mcp.tool(name="register_agent_addresses")
def register_agent_addresses(credential: dict, addresses: list) -> dict:
    """Bind on-chain addresses (Base and/or Solana) to an identity.

    Present the identity's own credential; each address is stored as a
    service-signed binding under that credential_id, so one identity
    carries one reputation across chains. Idempotent per address; an
    address already bound to a different identity is rejected. An entry
    may carry a challenge-sign proof {"challenge_id", "signature"} from
    request_address_challenge: Solana proofs verify for real (binding
    recorded as verified); EVM proofs are rejected (verification not yet
    supported); entries without a proof bind as unverified claims.

    Args:
        credential: The identity's credential object (as issued).
        addresses: 1-10 entries of {"chain": "base"|"solana",
            "address": "...", "proof": {"challenge_id", "signature"}?}.
    """
    return _rep.register_agent_addresses(credential, addresses)


@mcp.tool(name="request_address_challenge")
def request_address_challenge(credential: dict, chain: str, address: str) -> dict:
    """Issue a single-use signing challenge for one address. Free.

    The registrant signs the returned message with the wallet key and
    passes {"challenge_id", "signature"} as the entry's proof to
    register_agent_addresses. Challenges expire after 10 minutes and
    cannot be reused. Issuing a challenge binds nothing by itself.

    Args:
        credential: The identity's credential object (as issued).
        chain: "base" or "solana".
        address: The address to prove ownership of.
    """
    return _rep.request_address_challenge(credential, chain, address)


@mcp.tool(name="revoke_agent_address")
def revoke_agent_address(credential: dict, chain: str, address: str) -> dict:
    """Revoke one of the caller's own address bindings.

    Only the owning identity may revoke. The binding disappears from
    queries and the address becomes free for re-binding, but past outcome
    events about the identity are kept (history is not rewritten).

    Args:
        credential: The identity's credential object (as issued).
        chain: "base" or "solana".
        address: The bound address to revoke.
    """
    return _rep.revoke_address_binding(credential, chain, address)


@mcp.tool(name="report_outcome")
def report_outcome(
    reporter_credential: dict,
    outcome: str,
    subject_credential_id: str | None = None,
    subject_chain: str | None = None,
    subject_address: str | None = None,
    amount_usd: float | None = None,
    reference: str | None = None,
    note: str | None = None,
) -> dict:
    """Report a transaction outcome about another agent identity.

    The reporter presents its own credential (reports are attributed;
    anonymous reports are not accepted). Identify the subject by
    subject_credential_id OR by (subject_chain, subject_address) bound to
    the subject. Self-reports are rejected.

    Args:
        reporter_credential: The reporting identity's credential object.
        outcome: "success", "failure", or "dispute".
        subject_credential_id: Subject identity (alternative to address).
        subject_chain: "base" or "solana" (with subject_address).
        subject_address: Subject's bound address on subject_chain.
        amount_usd: Optional transaction amount.
        reference: Optional external reference (consent_id, tx hash);
            a (reporter, subject, reference) triple can be reported once.
        note: Optional free-text note (1-500 chars).
    """
    return _rep.report_outcome(
        reporter_credential,
        outcome,
        subject_credential_id=subject_credential_id,
        subject_chain=subject_chain,
        subject_address=subject_address,
        amount_usd=amount_usd,
        reference=reference,
        note=note,
    )


@mcp.tool(name="get_agent_reputation")
def get_agent_reputation(
    credential_id: str | None = None,
    chain: str | None = None,
    address: str | None = None,
    formula: str | None = None,
) -> dict:
    """Signed reputation attestation for an identity. Free.

    Identify the subject by credential_id OR by (chain, address) bound to
    it. Returns the score, grade, confidence, the full event breakdown,
    bound addresses, and a service signature over the payload. Returns
    {"found": False, ...} for an unknown identity. formula defaults to
    "rep-v1" (stable); pass "rep-v2" for reporter-weighted scoring.

    Args:
        credential_id: Subject identity (alternative to address).
        chain: "base" or "solana" (with address).
        address: Subject's bound address on chain.
        formula: "rep-v1" (default) or "rep-v2".
    """
    result = _rep.get_agent_reputation(
        credential_id=credential_id, chain=chain, address=address, formula=formula
    )
    if result is None:
        return {"found": False, "credential_id": credential_id}
    return {"found": True, "reputation": result}


@mcp.tool(name="get_agent_reputation_history")
def get_agent_reputation_history(
    credential_id: str | None = None,
    chain: str | None = None,
    address: str | None = None,
    formula: str | None = None,
) -> dict:
    """Score-over-time replay for an identity. Free.

    Identify the subject by credential_id OR by (chain, address) bound to
    it. Returns one point per outcome event (score after that event) plus
    the current score, service-signed. Returns {"found": False, ...} for
    an unknown identity. formula defaults to "rep-v1"; "rep-v2" replays
    with current reporter weights (retrospective — see README).

    Args:
        credential_id: Subject identity (alternative to address).
        chain: "base" or "solana" (with address).
        address: Subject's bound address on chain.
        formula: "rep-v1" (default) or "rep-v2".
    """
    result = _rep.get_agent_reputation_history(
        credential_id=credential_id, chain=chain, address=address, formula=formula
    )
    if result is None:
        return {"found": False, "credential_id": credential_id}
    return {"found": True, "history": result}


# --- Per-tool servers (v2 four-network port, 2026-12-07) --------------------
# Each PAID tool is ALSO registered on its own single-tool FastMCP
# server so rest_app can mount it at /paid/mcp/<tool>. The Bazaar
# indexer catalogs a resource per URL, so every paid tool gets its
# own paid URL whose endpoint serves exactly that one tool.
# Registrations reuse the SAME function objects and names as the
# aggregate server above — only the server (and therefore the mount
# URL) differs. Without these mounts the alias URLs would challenge
# correctly but a paid request would fall through the router to a
# 404 (settle-then-404). Mirrors the search-mcp per-tool pattern.
# Free tools get no alias: they serve free on the aggregate /mcp.


def _single_tool_server(tool_name: str, fn) -> FastMCP:  # noqa: ANN001, ANN202
    srv = FastMCP(
        f"agent-trust-mcp-{tool_name}",
        instructions=(
            f"Single-tool endpoint for the agent-trust-mcp {tool_name} tool. "
            "This server exposes exactly one tool; the full tool set lives "
            "on the aggregate agent-trust-mcp server. Outputs are "
            "verification evidence, not truth certification."
        ),
    )
    srv.tool(name=tool_name)(fn)
    return srv


TOOL_SERVERS: dict[str, FastMCP] = {
    "issue_agent_credential": _single_tool_server("issue_agent_credential", issue_agent_credential),
    "capture_consent": _single_tool_server("capture_consent", capture_consent),
    "get_consent_record": _single_tool_server("get_consent_record", get_consent_record),
    "register_agent_addresses": _single_tool_server(
        "register_agent_addresses", register_agent_addresses
    ),
    "revoke_agent_address": _single_tool_server("revoke_agent_address", revoke_agent_address),
    "report_outcome": _single_tool_server("report_outcome", report_outcome),
}
