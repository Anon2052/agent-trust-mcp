"""FastMCP server: agent identity credentials + consent trail + reputation.

"Know Your Agent" for agentic commerce: issue signed agent credentials
(identity, spending cap, permission scopes), verify them for free, and
capture signed per-transaction consent records for chargeback defense and
false-decline prevention. The reputation tools (card 46) bind an identity's
Base/Solana addresses, record counterparty outcome reports, and serve a
signed, deterministic reputation score.
"""

from __future__ import annotations

from typing import Annotated, Literal

from fastmcp import FastMCP
from fastmcp.exceptions import ToolError
from pydantic import Field

from . import SERVER_VERSION
from . import reputation as _rep
from . import trust as _trust
from .errors import ErrorHintsMiddleware
from .trust import TrustError

ALL_TOOLS = (
    "issue_agent_credential",
    "verify_agent_credential",
    "capture_consent",
    "get_consent_record",
    "agent_spending",
    "register_agent_addresses",
    "request_address_challenge",
    "revoke_agent_address",
    "report_outcome",
    "get_agent_reputation",
    "get_agent_reputation_history",
)

Credential = Annotated[
    dict,
    Field(
        examples=[
            {
                "credential_id": "cred_...",
                "agent_name": "shopper-1",
                "owner": "Acme Inc",
                "spending_cap_usd": 500,
                "scopes": ["shopping"],
                "issued_at": "2026-12-09T00:00:00Z",
                "expires_at": "2027-01-08T00:00:00Z",
                "issuer": "agent-trust-mcp",
                "signature": "<base64>",
            }
        ]
    ),
]
Chain = Annotated[Literal["base", "solana"], Field(examples=["solana"])]
Formula = Annotated[Literal["rep-v1", "rep-v2"], Field(examples=["rep-v1"])]
OptionalChain = Annotated[Literal["base", "solana"] | None, Field(examples=["solana"])]
OptionalFormula = Annotated[Literal["rep-v1", "rep-v2"] | None, Field(examples=["rep-v1"])]

mcp = FastMCP(
    "agent-trust-mcp",
    version=SERVER_VERSION,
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
        "key is published at /.well-known/trust-pubkey.json. "
        "Tool errors return isError results whose text names the problem "
        "and carries a Hint: with the valid call shape and an example."
    ),
    middleware=[ErrorHintsMiddleware(ALL_TOOLS)],
)


@mcp.tool(name="issue_agent_credential")
def issue_agent_credential(
    agent_name: Annotated[str, Field(min_length=1, max_length=100, examples=["shopper-1"])],
    owner: Annotated[str, Field(min_length=1, max_length=200, examples=["Acme Inc"])],
    spending_cap_usd: Annotated[float, Field(gt=0, le=1_000_000, examples=[500])],
    scopes: Annotated[
        list[Annotated[str, Field(min_length=1, max_length=64)]],
        Field(min_length=1, max_length=50, examples=[["shopping", "travel"]]),
    ],
    ttl_days: Annotated[int, Field(ge=1, le=365, examples=[30])] = 30,
) -> dict:
    """Issue a signed agent credential (identity + spending cap + scopes).

    Returns the credential object (claims + Ed25519 signature); pass
    it back unmodified to the other tools. Outputs are verification
    evidence, not truth certification.

    Example: {"agent_name": "shopper-1", "owner": "Acme Inc",
    "spending_cap_usd": 500, "scopes": ["shopping"], "ttl_days": 30}

    Errors: an out-of-range name/owner/cap/scopes/ttl value returns
    an isError result naming the argument and its valid range. Every
    error text carries a Hint: with the valid call shape.

    Args:
        agent_name: Human-readable agent name (1-100 chars).
        owner: Accountable human/org (1-200 chars).
        spending_cap_usd: Max total authorized spend, USD (> 0, <= 1000000).
        scopes: Non-empty list of permission scopes (1-50 entries,
            each 1-64 chars; e.g. ["shopping", "travel"]).
        ttl_days: Credential lifetime in days (1-365, default 30).
    """
    try:
        return _trust.issue_agent_credential(
            agent_name, owner, spending_cap_usd, scopes, ttl_days=ttl_days
        )
    except TrustError as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool(name="verify_agent_credential")
def verify_agent_credential(credential: Credential) -> dict:
    """Verify an agent credential's signature and expiry. Free.

    Never raises on bad input: returns {"valid": True, "claims":
    {...}} or {"valid": False, "error": ..., "hint": ...} where the
    hint says how to fix the credential.

    Example: {"credential": {"credential_id": "cred_...", ...,
    "signature": "<base64>"}}

    Errors: a non-object credential, missing claims, an unknown
    issuer, a missing/invalid signature, or an expired credential
    returns valid=false with an error and a Hint: naming the fix
    (e.g. issue a fresh credential when expired).

    Args:
        credential: The credential object as issued (claims +
            signature), passed back unmodified.
    """
    return _trust.verify_agent_credential(credential)


@mcp.tool(name="capture_consent")
def capture_consent(
    credential: Credential,
    merchant: Annotated[str, Field(min_length=1, max_length=200, examples=["Example Store"])],
    amount_usd: Annotated[float, Field(gt=0, examples=[49.99])],
    description: Annotated[str, Field(min_length=1, max_length=500, examples=["2x running shoes"])],
    scope: Annotated[str | None, Field(min_length=1, max_length=64, examples=["shopping"])] = None,
) -> dict:
    """Capture a signed per-transaction consent record against a credential.

    Checks signature, expiry, scope grant, and spending cap, then stores a
    service-signed receipt — the machine-readable authorization for
    chargeback defense.

    Example: {"credential": {...}, "merchant": "Example Store",
    "amount_usd": 49.99, "description": "2x running shoes",
    "scope": "shopping"}

    Errors: an invalid/expired credential, a scope the credential
    does not grant, an amount over the remaining spending cap, or an
    out-of-range merchant/amount/description returns an isError
    result naming the failure. Every error text carries a Hint:
    with the valid values and the next step (e.g. check
    agent_spending, or issue a higher-cap credential).

    Args:
        credential: The agent credential object as issued.
        merchant: Merchant name (1-200 chars).
        amount_usd: Purchase amount in USD (positive).
        description: What is being purchased (1-500 chars).
        scope: Optional scope this purchase falls under; must be granted
            by the credential when given.
    """
    try:
        return _trust.capture_consent(credential, merchant, amount_usd, description, scope=scope)
    except TrustError as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool(name="get_consent_record")
def get_consent_record(
    consent_id: Annotated[
        str, Field(min_length=1, max_length=128, examples=["con_0123456789abcdef"])
    ],
) -> dict:
    """Fetch a stored consent record by ID. Chargeback-defense lookup.

    Example: {"consent_id": "con_0123456789abcdef"}

    Errors: an unknown consent_id returns {"found": False, ...}
    with a Hint: to check the ID from the capture_consent receipt.

    Args:
        consent_id: The consent_id returned by capture_consent.
    """
    record = _trust.get_consent_record(consent_id)
    if record is None:
        return {
            "found": False,
            "consent_id": consent_id,
            "hint": "no consent record has this ID; use the consent_id "
            "from the capture_consent receipt, exactly as returned",
        }
    return {"found": True, "record": record}


@mcp.tool(name="agent_spending")
def agent_spending(credential: Credential) -> dict:
    """Spending position for a credential: cap vs authorized vs remaining. Free.

    Example: {"credential": {"credential_id": "cred_...", ...,
    "signature": "<base64>"}}

    Errors: an invalid or expired credential returns an isError
    result naming the failure, with a Hint: (e.g. issue a fresh
    credential when expired).

    Args:
        credential: The agent credential object as issued.
    """
    try:
        return _trust.agent_spending(credential)
    except TrustError as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool(name="register_agent_addresses")
def register_agent_addresses(
    credential: Credential,
    addresses: Annotated[
        list[dict],
        Field(
            min_length=1,
            max_length=10,
            examples=[[{"chain": "solana", "address": "7xKz...base58..."}]],
        ),
    ],
) -> dict:
    """Bind on-chain addresses (Base and/or Solana) to an identity.

    Present the identity's own credential; each address is stored as a
    service-signed binding under that credential_id, so one identity
    carries one reputation across chains. Idempotent per address; an
    address already bound to a different identity is rejected. An entry
    may carry a challenge-sign proof {"challenge_id", "signature"} from
    request_address_challenge: Solana proofs verify for real (binding
    recorded as verified); EVM proofs are rejected (verification not yet
    supported); entries without a proof bind as unverified claims.

    Example: {"credential": {...}, "addresses": [{"chain": "solana",
    "address": "7xKz...base58..."}]}

    Errors: an invalid credential, a malformed address for its
    chain, an address already bound to another identity, or an
    invalid/expired/reused proof returns an isError result naming
    the failure. Every error text carries a Hint: with the valid
    format and the next step (e.g. request a fresh challenge).

    Args:
        credential: The identity's credential object (as issued).
        addresses: 1-10 entries of {"chain": "base"|"solana",
            "address": "...", "proof": {"challenge_id", "signature"}?}.
    """
    try:
        return _rep.register_agent_addresses(credential, addresses)
    except TrustError as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool(name="request_address_challenge")
def request_address_challenge(
    credential: Credential,
    chain: Chain,
    address: Annotated[
        str,
        Field(min_length=1, max_length=128, examples=["7xKz...base58..."]),
    ],
) -> dict:
    """Issue a single-use signing challenge for one address. Free.

    The registrant signs the returned message with the wallet key and
    passes {"challenge_id", "signature"} as the entry's proof to
    register_agent_addresses. Challenges expire after 10 minutes and
    cannot be reused. Issuing a challenge binds nothing by itself.

    Example: {"credential": {...}, "chain": "solana",
    "address": "7xKz...base58..."}

    Errors: an invalid credential, an unknown chain, a malformed
    address, or an address bound to another identity returns an
    isError result naming the failure, with a Hint: and the valid
    values.

    Args:
        credential: The identity's credential object (as issued).
        chain: "base" or "solana".
        address: The address to prove ownership of.
    """
    try:
        return _rep.request_address_challenge(credential, chain, address)
    except TrustError as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool(name="revoke_agent_address")
def revoke_agent_address(
    credential: Credential,
    chain: Chain,
    address: Annotated[
        str,
        Field(min_length=1, max_length=128, examples=["7xKz...base58..."]),
    ],
) -> dict:
    """Revoke one of the caller's own address bindings.

    Only the owning identity may revoke. The binding disappears from
    queries and the address becomes free for re-binding, but past outcome
    events about the identity are kept (history is not rewritten).

    Example: {"credential": {...}, "chain": "solana",
    "address": "7xKz...base58..."}

    Errors: an invalid credential, no active binding for the
    address, or a binding owned by another identity returns an
    isError result naming the failure, with a Hint: and the next
    step.

    Args:
        credential: The identity's credential object (as issued).
        chain: "base" or "solana".
        address: The bound address to revoke.
    """
    try:
        return _rep.revoke_address_binding(credential, chain, address)
    except TrustError as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool(name="report_outcome")
def report_outcome(
    reporter_credential: Credential,
    outcome: Annotated[Literal["success", "failure", "dispute"], Field(examples=["success"])],
    subject_credential_id: Annotated[
        str | None, Field(min_length=1, max_length=128, examples=["cred_..."])
    ] = None,
    subject_chain: OptionalChain = None,
    subject_address: Annotated[
        str | None,
        Field(min_length=1, max_length=128, examples=["7xKz...base58..."]),
    ] = None,
    amount_usd: Annotated[float | None, Field(ge=0, le=1_000_000_000, examples=[49.99])] = None,
    reference: Annotated[
        str | None, Field(min_length=1, max_length=200, examples=["con_..."])
    ] = None,
    note: Annotated[
        str | None, Field(min_length=1, max_length=500, examples=["Delivered on time"])
    ] = None,
) -> dict:
    """Report a transaction outcome about another agent identity.

    The reporter presents its own credential (reports are attributed;
    anonymous reports are not accepted). Identify the subject by
    subject_credential_id OR by (subject_chain, subject_address) bound to
    the subject. Self-reports are rejected.

    Example: {"reporter_credential": {...}, "outcome": "success",
    "subject_credential_id": "cred_...", "amount_usd": 49.99}

    Errors: an invalid reporter credential, an unknown outcome,
    identifying the subject both ways or neither way, a subject
    address bound to no identity, a self-report, or a duplicate
    (reporter, subject, reference) report returns an isError result
    naming the failure, with a Hint: and the valid call shape.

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
    try:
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
    except TrustError as exc:
        raise ToolError(str(exc)) from exc


@mcp.tool(name="get_agent_reputation")
def get_agent_reputation(
    credential_id: Annotated[
        str | None, Field(min_length=1, max_length=128, examples=["cred_..."])
    ] = None,
    chain: OptionalChain = None,
    address: Annotated[
        str | None,
        Field(min_length=1, max_length=128, examples=["7xKz...base58..."]),
    ] = None,
    formula: OptionalFormula = None,
) -> dict:
    """Signed reputation attestation for an identity. Free.

    Identify the subject by credential_id OR by (chain, address) bound to
    it. Returns the score, grade, confidence, the full event breakdown,
    bound addresses, and a service signature over the payload. Returns
    {"found": False, ...} for an unknown identity. formula defaults to
    "rep-v1" (stable); pass "rep-v2" for reporter-weighted scoring.

    Example: {"credential_id": "cred_..."}

    Errors: identifying the subject both ways or neither way, an
    unknown formula value, or chain without address (or vice versa)
    returns an isError result naming the failure, with a Hint: and
    the valid call shape. An unknown identity returns found=false
    with a Hint: to check the ID or use a bound address.

    Args:
        credential_id: Subject identity (alternative to address).
        chain: "base" or "solana" (with address).
        address: Subject's bound address on chain.
        formula: "rep-v1" (default) or "rep-v2".
    """
    try:
        result = _rep.get_agent_reputation(
            credential_id=credential_id, chain=chain, address=address, formula=formula
        )
    except TrustError as exc:
        raise ToolError(str(exc)) from exc
    if result is None:
        return {
            "found": False,
            "credential_id": credential_id,
            "hint": "no identity matches; check the credential_id, or "
            "identify the subject by a bound (chain, address)",
        }
    return {"found": True, "reputation": result}


@mcp.tool(name="get_agent_reputation_history")
def get_agent_reputation_history(
    credential_id: Annotated[
        str | None, Field(min_length=1, max_length=128, examples=["cred_..."])
    ] = None,
    chain: OptionalChain = None,
    address: Annotated[
        str | None,
        Field(min_length=1, max_length=128, examples=["7xKz...base58..."]),
    ] = None,
    formula: OptionalFormula = None,
) -> dict:
    """Score-over-time replay for an identity. Free.

    Identify the subject by credential_id OR by (chain, address) bound to
    it. Returns one point per outcome event (score after that event) plus
    the current score, service-signed. Returns {"found": False, ...} for
    an unknown identity. formula defaults to "rep-v1"; "rep-v2" replays
    with current reporter weights (retrospective — see README).

    Example: {"chain": "solana", "address": "7xKz...base58..."}

    Errors: identifying the subject both ways or neither way, an
    unknown formula value, or chain without address (or vice versa)
    returns an isError result naming the failure, with a Hint: and
    the valid call shape. An unknown identity returns found=false
    with a Hint: to check the ID or use a bound address.

    Args:
        credential_id: Subject identity (alternative to address).
        chain: "base" or "solana" (with address).
        address: Subject's bound address on chain.
        formula: "rep-v1" (default) or "rep-v2".
    """
    try:
        result = _rep.get_agent_reputation_history(
            credential_id=credential_id, chain=chain, address=address, formula=formula
        )
    except TrustError as exc:
        raise ToolError(str(exc)) from exc
    if result is None:
        return {
            "found": False,
            "credential_id": credential_id,
            "hint": "no identity matches; check the credential_id, or "
            "identify the subject by a bound (chain, address)",
        }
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
        version=SERVER_VERSION,
        instructions=(
            f"Single-tool endpoint for the agent-trust-mcp {tool_name} tool. "
            "This server exposes exactly one tool; the full tool set lives "
            "on the aggregate agent-trust-mcp server. Outputs are "
            "verification evidence, not truth certification. "
            "Tool errors return isError results whose text names the "
            "problem and carries a Hint: with the valid call shape."
        ),
        middleware=[ErrorHintsMiddleware((tool_name,))],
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
