"""FastMCP server: agent identity credentials + consent trail.

"Know Your Agent" for agentic commerce: issue signed agent credentials
(identity, spending cap, permission scopes), verify them for free, and
capture signed per-transaction consent records for chargeback defense and
false-decline prevention.
"""

from __future__ import annotations

from fastmcp import FastMCP

from . import trust as _trust

mcp = FastMCP(
    "agent-trust-mcp",
    instructions=(
        "Agent identity, consent-trail, and fraud-shield tools for agentic commerce. "
        "issue_agent_credential: mint a signed credential for an agent "
        "(agent_name, owner, spending_cap_usd, scopes, ttl_days). "
        "verify_agent_credential: free signature + expiry check of a credential. "
        "capture_consent: authorize one purchase against a credential — checks "
        "signature, expiry, scope, and spending cap, then stores a signed "
        "consent record; returns consent_id + receipt. "
        "get_consent_record: fetch a stored consent record by consent_id "
        "(chargeback-defense lookup). "
        "agent_spending: cap vs authorized vs remaining for a credential. "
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
