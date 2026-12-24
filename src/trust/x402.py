"""x402 metering middleware: four-network USDC, v1+v2, facilitator-verified.

Ported 2026-12-07 from the proven
search-mcp :20261206a payment core to Card 46's tools, prices, and
billing integration points. Per-call micropayments in the x402
``"exact"`` scheme across four network legs named by ``X402_NETWORKS``:

* Base (``base``, eip155:8453) — v1 + v2
* Solana mainnet (``solana``, solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp) — v1 + v2
* Arbitrum (``arbitrum``, eip155:42161) — v2-only (CDP lists no v1 kinds)
* Polygon (``polygon``, eip155:137) — v2-only

Testnet legs (Arbitrum Sepolia, Polygon Amoy, Solana devnet via
``X402_SOLANA_NETWORK``) are carried for pre-mainnet proofs and are
never named in a production ``X402_NETWORKS``.

Challenges are emitted as true x402 v2 (PAYMENT-REQUIRED header,
``x402Version`` 2, ``resource`` object, ``accepts[]`` with CAIP-2
networks, ``extensions.bazaar``) with the v1 ``paymentRequirements``
block retained alongside for v1 clients. Payments are accepted via
PAYMENT-SIGNATURE (v2) or X-Payment (v1 or v2), each carrying a
base64-encoded signed payment. When ``MPP_ENABLED`` is set, MPP evm
charge credentials (``Authorization: Payment``, ``"authorization"``
type) are accepted too and settle through the same facilitator. The
server builds payment requirements server-side from env, runs local
sanity checks, verifies with an x402 facilitator (``POST /verify``),
serves, then settles (``POST /settle``).

Payments are OFF by default: ``x402_effective_enabled()`` requires
``X402_ENABLED=true`` AND at least one fully-configured network leg
(see ``leg_config_problems``). A leg with incomplete config is dropped
with an ERROR log and the remaining legs keep working; no valid leg
means x402 stays disabled (fail closed). Network failure talking to
the facilitator -> 503, never a free serve.

IMPORTANT: the default ``X402_FACILITATOR_URL``
(``https://x402.org/facilitator``) is **Base Sepolia testnet only —
NOT mainnet**. For real USDC, set
``X402_FACILITATOR_URL=https://api.cdp.coinbase.com/platform/v2/x402``
with ``CDP_API_KEY_ID``/``CDP_API_KEY_SECRET`` (or
``X402_FACILITATOR_API_KEY`` for API-key providers).

Stripe subscriber keys (see ``billing.py``) bypass per-call charges
when valid, subject to the monthly fair-use credit cap (429).

Free tier: when x402 is on, anonymous callers (no subscriber key, no
payment header) on canonical routes draw from a monthly free credit
bucket keyed by client IP (``FREE_MONTHLY_CREDITS``, default 50;
kill switch ``FREE_TIER_ENABLED``). Same credit math as subscribers
(``price_to_credits`` on the single per-tool price map). Exhaustion
-> HTTP 402 ``free_tier_exhausted`` — 429 stays exclusive to the
subscriber cap. Always-paid ``/paid/*`` aliases never draw from the
free bucket, so directory checkers see a 402 price. Free tools
(price $0) always serve free. Abuse backstop is the existing
60/min per-IP rate limit; IP rotation is an accepted limitation.

Every served call on a metered path is rolled into the ``usage_daily``
analytics aggregates (see ``billing.record_usage_rollup``): date,
tool, plan_type (free|subscriber|x402) — no PII, no IPs.

Card 46 sells verification evidence, never truth certification: the
Bazaar discovery copy below states exactly what each tool attests
(Solana challenge-sign proofs verified; EVM bindings without a
verified proof are unverified claims, EVM proofs rejected
fail-closed) and never claims more.
"""

from __future__ import annotations

import base64
import binascii
import copy
import ipaddress
import json
import logging
import os
import re
import secrets
import threading
import time
import urllib.parse
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation

import httpx
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ed25519
from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from . import billing

log = logging.getLogger("trust.x402")

# Circle's canonical USDC contract on Base (6 decimals).
USDC_BASE_ADDRESS = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
USDC_DECIMALS = 6
NETWORK = "base"
SCHEME = "exact"
X402_VERSION = 1
# x402 v2: challenges are emitted in the true v2 shape of the
# x402-foundation/x402 SDK (PaymentRequired: x402Version 2, resource
# object, accepts[] array) and v2 payments are accepted via the
# PAYMENT-SIGNATURE header. v1 payments keep working unchanged.
X402_V2_VERSION = 2
SUPPORTED_X402_VERSIONS = (X402_VERSION, X402_V2_VERSION)
MAX_TIMEOUT_SECONDS = 300
# Stock x402 exact clients do not set validAfter=now — v2 clients use
# 0 and v1 clients backdate ~600s — so the authorization sanity bound
# applies to the REMAINING lifetime (validBefore - now), never the
# total window. The skew allowance covers client clock drift +
# transit; the replay-claim TTL must always cover the longest
# remaining lifetime we accept.
CLOCK_SKEW_ALLOWANCE_SECONDS = 120
REPLAY_CLAIM_TTL_SECONDS = MAX_TIMEOUT_SECONDS + 180
# CAIP-2 network ids used by v2 PaymentRequirements.accepted entries.
NETWORK_CAIP2 = "eip155:8453"
BASE_CHAIN_ID = 8453
# MPP (Machine Payments Protocol, evm charge intent) constants. The
# Permit2 address is the canonical deployment the MPP evm spec requires in
# methodDetails even though this server only accepts the "authorization"
# credential type (USDC implements EIP-3009).
PERMIT2_ADDRESS = "0x000000000022D473030F116dDEE9F6B43aC78BA3"
MPP_METHOD = "evm"
MPP_INTENT = "charge"
MPP_CHALLENGE_TTL_SECONDS = MAX_TIMEOUT_SECONDS
MPP_CREDENTIAL_TYPES = ("authorization",)

# Solana leg (opt-in via X402_NETWORKS). SOLANA_NETWORK is the x402 v1
# plain network name; the CAIP-2 form is a v2 identifier. v1 exact-SVM
# networks are "solana" (mainnet) and "solana-devnet" (devnet),
# resolved against CDP /supported (Card 45 session 3, Dec 1, 2026).
# The knob defaults to mainnet; a devnet deployment sets
# X402_SOLANA_NETWORK=solana-devnet AND names it in X402_NETWORKS.
# Any other value fails the leg closed in leg_config_problems().
SOLANA_MAINNET = "solana"
SOLANA_DEVNET = "solana-devnet"
SOLANA_NETWORKS = (SOLANA_MAINNET, SOLANA_DEVNET)
SOLANA_NETWORK = (
    os.environ.get("X402_SOLANA_NETWORK", SOLANA_MAINNET).strip().lower() or SOLANA_MAINNET
)
# CAIP-2 forms of the Solana network ids, as carried by v2 payloads'
# ``accepted.network`` (genesis-hash suffixes). SOLANA_CAIP2 tracks the
# knobbed network so a devnet deployment issues/accepts devnet terms.
SOLANA_CAIP2_MAINNET = "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp"
SOLANA_CAIP2_DEVNET = "solana:EtWTRABZaYq6iMfeYKouRu166VU2xqa1"
SOLANA_CAIP2 = SOLANA_CAIP2_DEVNET if SOLANA_NETWORK == SOLANA_DEVNET else SOLANA_CAIP2_MAINNET
# Circle's canonical USDC SPL mint on Solana mainnet (6 decimals).
USDC_SOLANA_MINT = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
# Circle's USDC SPL mint on Solana devnet (6 decimals).
USDC_SOLANA_DEVNET_MINT = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU"
# Arbitrum + Polygon legs. Both settle the same EIP-3009 exact scheme
# as Base through the shared CDP facilitator; CDP offers no v1 kinds
# for these chains, so they are v2-only legs (v1 payloads asserting
# them are rejected locally, never forwarded). Assets are Circle
# native USDC (bridged USDC.e excluded by the asset pin); EIP-712
# domains verified on-chain Dec 5, 2026: name "USD Coin", version "2"
# on both chains — identical extra to Base.
ARBITRUM_NETWORK = "arbitrum"
POLYGON_NETWORK = "polygon"
ARBITRUM_CAIP2 = "eip155:42161"
POLYGON_CAIP2 = "eip155:137"
ARBITRUM_CHAIN_ID = 42161
POLYGON_CHAIN_ID = 137
USDC_ARBITRUM_ADDRESS = "0xaf88d065e77c8cC2239327C5EDb3A432268e5831"
USDC_POLYGON_ADDRESS = "0x3c499c542cEF5E3811e1192ce70d8cC03d5c3359"
# Testnet legs (test-env only; never named in a production
# X402_NETWORKS). CDP lists no testnet kinds for these chains, so the
# pre-mainnet proof runs against a testnet facilitator.
ARBITRUM_SEPOLIA_NETWORK = "arbitrum-sepolia"
POLYGON_AMOY_NETWORK = "polygon-amoy"
ARBITRUM_SEPOLIA_CAIP2 = "eip155:421614"
POLYGON_AMOY_CAIP2 = "eip155:80002"
ARBITRUM_SEPOLIA_CHAIN_ID = 421614
POLYGON_AMOY_CHAIN_ID = 80002
USDC_ARBITRUM_SEPOLIA_ADDRESS = "0x75faf114eafb1BDbe2F0316DF893fd58CE46AA4d"
USDC_POLYGON_AMOY_ADDRESS = "0x41E94Eb019C0762f9Bfcf9Fb1E58725BfB0e7582"
TESTNET_NETWORKS = (ARBITRUM_SEPOLIA_NETWORK, POLYGON_AMOY_NETWORK)

# Static per-EVM-leg table: chain id, CAIP-2 id, native USDC asset,
# v1 capability (whether the facilitator settles v1 envelopes on the
# leg), and the human name used in challenge copy. Base keeps its
# dedicated constants above; this table is the single source the
# generic EVM paths (sanity gate, replay scoping, CAIP-2 labeling,
# challenge split) read for every EVM leg.
EVM_LEGS: dict[str, dict] = {
    NETWORK: {
        "chain_id": BASE_CHAIN_ID,
        "caip2": NETWORK_CAIP2,
        "asset": USDC_BASE_ADDRESS,
        "v1_capable": True,
        "display": "Base",
    },
    ARBITRUM_NETWORK: {
        "chain_id": ARBITRUM_CHAIN_ID,
        "caip2": ARBITRUM_CAIP2,
        "asset": USDC_ARBITRUM_ADDRESS,
        "v1_capable": False,
        "display": "Arbitrum",
    },
    POLYGON_NETWORK: {
        "chain_id": POLYGON_CHAIN_ID,
        "caip2": POLYGON_CAIP2,
        "asset": USDC_POLYGON_ADDRESS,
        "v1_capable": False,
        "display": "Polygon",
    },
    ARBITRUM_SEPOLIA_NETWORK: {
        "chain_id": ARBITRUM_SEPOLIA_CHAIN_ID,
        "caip2": ARBITRUM_SEPOLIA_CAIP2,
        "asset": USDC_ARBITRUM_SEPOLIA_ADDRESS,
        "v1_capable": False,
        "display": "Arbitrum Sepolia",
    },
    POLYGON_AMOY_NETWORK: {
        "chain_id": POLYGON_AMOY_CHAIN_ID,
        "caip2": POLYGON_AMOY_CAIP2,
        "asset": USDC_POLYGON_AMOY_ADDRESS,
        "v1_capable": False,
        "display": "Polygon Amoy",
        # Amoy testnet USDC's EIP-712 domain name is "USDC", not
        # "USD Coin" (verified on-chain Dec 5, 2026: name() = "USDC",
        # DOMAIN_SEPARATOR reconstructs with version "2").
        "domain_name": "USDC",
    },
}
EVM_NETWORKS = tuple(EVM_LEGS)

KNOWN_NETWORKS = (NETWORK, SOLANA_NETWORK, ARBITRUM_NETWORK, POLYGON_NETWORK, *TESTNET_NETWORKS)

# Default facilitator: Base Sepolia testnet only. Documented loudly
# wherever referenced — it cannot verify mainnet authorizations.
DEFAULT_FACILITATOR_URL = "https://x402.org/facilitator"
CDP_FACILITATOR_URL = "https://api.cdp.coinbase.com/platform/v2/x402"

FACILITATOR_TIMEOUT_SECONDS = 15.0

# Paths that never require payment (health checks, docs, legal pages).
# Prefix matching covers subpaths, e.g. "/legal" covers /legal/terms,
# and "/.well-known" covers the x402 discovery manifest
# (/.well-known/x402.json), which must stay reachable for directory
# scans even when x402 is enabled. Billing routes are exempt
# separately in the middleware: Stripe's webhooks cannot attach a
# payment header, and requiring per-call payment for checkout would
# be circular for new subscribers.
EXEMPT_PREFIXES = (
    "/health",
    "/docs",
    "/redoc",
    "/openapi.json",
    "/favicon.ico",
    "/legal",
    "/.well-known",
)

# Always-paid route prefix: requests under this prefix NEVER draw
# from the monthly free-credit bucket — without a valid payment they
# fall through to the 402 challenge. Directory checkers and router
# dispatch must see a 402 to price a route, and the free tier answers
# them 200 instead. Normal routes keep the free tier unchanged; only
# /paid/* aliases skip it. Unknown paths under /paid/ are never
# challenged (no route serves them; a payer would settle into a 404).
PAID_ROUTE_PREFIX = "/paid/"

# Per-tool price defaults in USDC — the single price map every charge,
# credit conversion, challenge, and manifest price derives from.
# Overridable per tool via X402_PRICE_<NAME>_USDC. The $0 tools are
# the adoption lever: merchants must verify credentials and reputation
# cheaply, so verification queries stay free.
TOOL_PRICE_DEFAULTS = {
    "issue_agent_credential": Decimal("0.05"),
    "verify_agent_credential": Decimal("0"),
    "capture_consent": Decimal("0.02"),
    "get_consent_record": Decimal("0.01"),
    "agent_spending": Decimal("0"),
    "register_agent_addresses": Decimal("0.02"),
    "request_address_challenge": Decimal("0"),
    "revoke_agent_address": Decimal("0.01"),
    "report_outcome": Decimal("0.01"),
    "get_agent_reputation": Decimal("0"),
    "get_agent_reputation_history": Decimal("0"),
}

# Template-parity alias (search-mcp names its price map this).
PER_TOOL_DEFAULTS_USDC = TOOL_PRICE_DEFAULTS

#: The six paid tools (price > 0). Each gets a per-tool paid MCP URL
#: at /paid/mcp/<tool> (rest_app mounts a single-tool MCP app there;
#: see mcp_server.TOOL_SERVERS) and Bazaar discovery metadata.
PAID_TOOLS = frozenset(tool for tool, price in TOOL_PRICE_DEFAULTS.items() if price > 0)
PER_TOOL_MCP_TOOLS = PAID_TOOLS

TOOL_DESCRIPTIONS = {
    "issue_agent_credential": "issue_agent_credential: mint a signed agent credential",
    "verify_agent_credential": "verify_agent_credential: free credential signature check",
    "capture_consent": "capture_consent: signed per-transaction consent record",
    "get_consent_record": "get_consent_record: fetch a stored consent record",
    "agent_spending": "agent_spending: credential spending position (free)",
    "register_agent_addresses": "register_agent_addresses: bind Base/Solana addresses",
    "request_address_challenge": "request_address_challenge: ownership challenge (free)",
    "revoke_agent_address": "revoke_agent_address: revoke an own address binding",
    "report_outcome": "report_outcome: counterparty transaction-outcome report",
    "get_agent_reputation": "get_agent_reputation: signed reputation attestation (free)",
    "get_agent_reputation_history": "get_agent_reputation_history: score-over-time replay (free)",
}

DEFAULT_PRICE_USDC = Decimal("0.015")

# Canonical REST path -> tool name (exact, non-parameterized routes).
REST_TOOL_MAP = {
    "/credential/issue": "issue_agent_credential",
    "/credential/verify": "verify_agent_credential",
    "/consent/capture": "capture_consent",
    "/agent/spending": "agent_spending",
    "/reputation/register": "register_agent_addresses",
    "/reputation/challenge": "request_address_challenge",
    "/reputation/revoke": "revoke_agent_address",
    "/reputation/report": "report_outcome",
}

# Canonical paid REST paths and the HTTP method each serves. The
# parameterized consent lookup is the one paid GET route.
PAID_REST_ROUTES = {
    "/credential/issue": "POST",
    "/consent/capture": "POST",
    "/consent/{consent_id}": "GET",
    "/reputation/register": "POST",
    "/reputation/revoke": "POST",
    "/reputation/report": "POST",
}

# Always-paid REST aliases: same handlers as the canonical paths,
# never free-tiered. Parameterized consent alias included.
REST_ALIAS_MAP = {
    "/paid/credential/issue": "issue_agent_credential",
    "/paid/consent/capture": "capture_consent",
    "/paid/reputation/register": "register_agent_addresses",
    "/paid/reputation/revoke": "revoke_agent_address",
    "/paid/reputation/report": "report_outcome",
}

# Template-parity REST price map: every servable priced REST path
# (canonical + aliases + per-tool MCP URLs) -> tool name.
REST_PRICE_MAP = {
    **REST_TOOL_MAP,
    **REST_ALIAS_MAP,
    **{f"/paid/mcp/{tool}": tool for tool in sorted(PAID_TOOLS)},
}

_CONSENT_PATH_RE = re.compile(r"^/consent/[^/]+$")
_PAID_CONSENT_PATH_RE = re.compile(r"^/paid/consent/[^/]+$")
_REP_HISTORY_RE = re.compile(r"^/reputation/[^/]+/history$")
_REP_BY_ADDRESS_HISTORY_RE = re.compile(r"^/reputation/by-address/[^/]+/[^/]+/history$")
_REP_BY_ADDRESS_RE = re.compile(r"^/reputation/by-address/[^/]+/[^/]+$")
_REP_BY_ID_RE = re.compile(r"^/reputation/[^/]+$")

_PER_TOOL_PATH_RE = re.compile(r"^/paid/mcp/([a-z0-9_]+)/?$")


def _per_tool_name(path: str) -> str | None:
    """Tool name for a per-tool MCP URL (``/paid/mcp/<tool>``), else None.

    The optional trailing slash matters: the Mount serves both forms,
    so both must price by the path tool — otherwise the slash form
    falls through to the generic fallback price and a correctly-paid
    request bounces as underpriced.
    """
    match = _PER_TOOL_PATH_RE.match(path)
    if match and match.group(1) in PER_TOOL_MCP_TOOLS:
        return match.group(1)
    return None


def _rest_route(path: str) -> tuple[str, str, bool] | None:
    """Resolve a REST path to ``(tool, expected_method, is_paid_alias)``.

    None = no REST route serves this path (the router will 404; the
    middleware must never challenge it — settle-then-404). Exact
    routes are POST; parameterized reputation reads are GET and free;
    the consent lookup is GET and paid.
    """
    tool = REST_TOOL_MAP.get(path)
    if tool is not None:
        return tool, "POST", False
    tool = REST_ALIAS_MAP.get(path)
    if tool is not None:
        return tool, "POST", True
    if _CONSENT_PATH_RE.match(path):
        return "get_consent_record", "GET", False
    if _PAID_CONSENT_PATH_RE.match(path):
        return "get_consent_record", "GET", True
    if _REP_BY_ADDRESS_HISTORY_RE.match(path) or _REP_HISTORY_RE.match(path):
        return "get_agent_reputation_history", "GET", False
    if _REP_BY_ADDRESS_RE.match(path) or _REP_BY_ID_RE.match(path):
        return "get_agent_reputation", "GET", False
    return None


def _rest_tool_for(request) -> str | None:  # noqa: ANN001, ANN202
    """Tool name for a REST request, or None (compat wrapper)."""
    route = _rest_route(request.url.path)
    if route is None:
        return None
    tool, expected_method, _alias = route
    if tool in ("get_consent_record", "get_agent_reputation", "get_agent_reputation_history"):
        return tool if request.method == expected_method else None
    return tool


# JSON-RPC methods that stay free (discovery must work for directory
# scans). Card 46's original set (initialize/tools/list/ping) plus
# the template's prompts/resources list methods, which FastMCP also
# serves for discovery.
EXEMPT_JSONRPC_METHODS = {
    "initialize",
    "tools/list",
    "prompts/list",
    "resources/list",
    "resources/templates/list",
    "ping",
}
JSONRPC_DISCOVERY_METHODS = EXEMPT_JSONRPC_METHODS


# --------------------------------------------------------------------------
# Configuration


def _env_flag(name: str, default: str = "false") -> bool:
    return os.environ.get(name, default).strip().lower() in ("1", "true", "yes", "on")


def x402_enabled_flag() -> bool:
    return _env_flag("X402_ENABLED")


def x402_enabled() -> bool:
    """Raw X402_ENABLED flag (not the effective state). Compat name."""
    return x402_enabled_flag()


def x402_pay_to() -> str:
    return os.environ.get("X402_PAY_TO", "").strip()


def x402_pay_to_solana() -> str:
    return os.environ.get("X402_PAY_TO_SOLANA", "").strip()


def x402_pay_to_evm(network: str) -> str:
    """Pay-to for an EVM leg: per-chain override, else shared X402_PAY_TO.

    EVM addresses are chain-agnostic, so one payTo receives native
    USDC on every EVM leg; X402_PAY_TO_<CHAIN> exists only for future
    treasury separation and is unset at launch.
    """
    override = os.environ.get(f"X402_PAY_TO_{network.upper().replace('-', '_')}", "").strip()
    return override or x402_pay_to()


def facilitator_url() -> str:
    return os.environ.get("X402_FACILITATOR_URL", DEFAULT_FACILITATOR_URL).strip()


def x402_facilitator_url() -> str:
    """Compat name for facilitator_url()."""
    return facilitator_url()


def solana_facilitator_url() -> str:
    """Facilitator for the Solana leg: dedicated override, else the shared one."""
    return os.environ.get("X402_FACILITATOR_URL_SOLANA", "").strip() or facilitator_url()


def x402_asset_solana() -> str:
    default = USDC_SOLANA_DEVNET_MINT if SOLANA_NETWORK == SOLANA_DEVNET else USDC_SOLANA_MINT
    return os.environ.get("X402_ASSET_SOLANA", default).strip() or default


def requested_networks() -> list[str]:
    """Networks named by X402_NETWORKS. Unset = ["base"] (v1 behavior)."""
    raw = os.environ.get("X402_NETWORKS", "").strip()
    if not raw:
        return [NETWORK]
    names = [part.strip().lower() for part in raw.split(",") if part.strip()]
    return names or [NETWORK]


# Cached facilitator Solana fee payer, filled lazily by
# resolve_solana_fee_payer() from GET {facilitator}/supported.
_solana_fee_payer_cache: str | None = None


def solana_fee_payer() -> str | None:
    """The facilitator's Solana fee-payer key: X402_SOLANA_FEE_PAYER env
    override, else the /supported-discovered value. None = unresolved."""
    override = os.environ.get("X402_SOLANA_FEE_PAYER", "").strip()
    if override:
        return override
    return _solana_fee_payer_cache


def x402_effective_enabled() -> bool:
    """True only when x402 is fully and VALIDLY configured. Fail closed."""
    if not x402_enabled_flag():
        return False
    problems = x402_config_problems()
    if problems:
        for problem in problems:
            log.error(
                "x402 misconfigured: %s — x402 metering DISABLED (fail closed).",
                problem,
            )
        return False
    return True


def mpp_enabled_flag() -> bool:
    """The operator's MPP switch: MPP_ENABLED (default off)."""
    return _env_flag("MPP_ENABLED")


def mpp_effective_enabled() -> bool:
    """True only when MPP-evm acceptance is validly configured.

    MPP settles the same EIP-3009 USDC-on-Base authorization as the x402
    Base leg, so it requires x402 effective-enabled AND a valid Base leg.
    Fail closed: flag on but Base leg invalid = MPP off, ERROR logged.
    """
    if not mpp_enabled_flag():
        return False
    if not x402_effective_enabled():
        log.error("MPP_ENABLED set but x402 not effective-enabled — MPP DISABLED (fail closed).")
        return False
    if NETWORK not in valid_networks():
        log.error("MPP_ENABLED set but the Base leg is invalid — MPP DISABLED (fail closed).")
        return False
    return True


_PAY_TO_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
_BASE58_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,44}$")


def _https_url_problem(label: str, url: str) -> str | None:
    if not url:
        return f"{label} is empty"
    try:
        parts = urllib.parse.urlparse(url)
    except ValueError:
        parts = None
    if parts is None or parts.scheme != "https" or not parts.hostname:
        return (
            f"{label}={url!r} must be an https URL "
            "(http would leak facilitator credentials in cleartext)"
        )
    return None


def leg_config_problems(network: str) -> list[str]:
    """Config problems for ONE network leg. Empty list = leg is servable."""
    problems: list[str] = []
    if network in EVM_LEGS:
        pay_to = x402_pay_to_evm(network)
        if not pay_to:
            problems.append("X402_PAY_TO is empty")
        elif not _PAY_TO_RE.match(pay_to):
            problems.append(f"X402_PAY_TO={pay_to!r} is not a valid 0x Ethereum address")
        problem = _https_url_problem("X402_FACILITATOR_URL", facilitator_url())
        if problem:
            problems.append(problem)
    elif network == SOLANA_NETWORK:
        if SOLANA_NETWORK not in SOLANA_NETWORKS:
            problems.append(
                f"X402_SOLANA_NETWORK={SOLANA_NETWORK!r} must be "
                f"{SOLANA_MAINNET!r} or {SOLANA_DEVNET!r}"
            )
        pay_to = x402_pay_to_solana()
        if not pay_to:
            problems.append("X402_PAY_TO_SOLANA is empty")
        elif not _BASE58_RE.match(pay_to):
            problems.append(f"X402_PAY_TO_SOLANA={pay_to!r} is not a valid base58 Solana address")
        override = os.environ.get("X402_FACILITATOR_URL_SOLANA", "").strip()
        if override:
            problem = _https_url_problem("X402_FACILITATOR_URL_SOLANA", override)
            if problem:
                problems.append(problem)
    else:
        problems.append(f"unknown x402 network {network!r} in X402_NETWORKS")
    return problems


def valid_networks() -> list[str]:
    """Requested networks whose leg config is complete.

    Per-leg fail-closed: a leg with incomplete config is dropped with
    an ERROR log; the remaining legs keep working.
    """
    valid: list[str] = []
    for name in requested_networks():
        problems = leg_config_problems(name)
        if problems:
            for problem in problems:
                log.error("x402 %s leg dropped: %s", name, problem)
        else:
            valid.append(name)
    return valid


def x402_config_problems() -> list[str]:
    """Fail-closed config validation. Empty list = safe to enable.

    A typo'd payTo would otherwise verify-and-settle real USDC to a
    dead address (service delivered, revenue burned, no error ever
    raised), and an http:// facilitator URL would send facilitator
    credentials in cleartext. Validation is per-leg: one bad leg
    disables x402 entirely only when NO valid leg remains (in which
    case every leg's problems are surfaced so the operator sees
    exactly what to fix).
    """
    problems: list[str] = []
    if not x402_enabled_flag():
        return problems  # disabled by flag: nothing to validate
    if not valid_networks():
        for name in requested_networks():
            problems.extend(leg_config_problems(name))
        if not problems:
            problems.append("no x402 network legs configured")
    return problems


def network_configs() -> dict[str, dict]:
    """Per-network config table for every currently servable leg."""
    configs: dict[str, dict] = {}
    for name in valid_networks():
        if name in EVM_LEGS:
            leg = EVM_LEGS[name]
            configs[name] = {
                "network_id": name,
                "asset": leg["asset"],
                "pay_to": x402_pay_to_evm(name),
                "decimals": USDC_DECIMALS,
                "extra": {"name": leg.get("domain_name", "USD Coin"), "version": "2"},
                "chain_id": leg["chain_id"],
                "v1_capable": leg["v1_capable"],
            }
        elif name == SOLANA_NETWORK:
            fee_payer = solana_fee_payer()
            if not fee_payer:
                # Without a fee payer the client cannot build the
                # transaction — the leg is unservable, drop it loudly.
                log.error(
                    "x402 solana leg dropped: fee payer unresolved (set "
                    "X402_SOLANA_FEE_PAYER or make the facilitator "
                    "/supported endpoint reachable)"
                )
                continue
            configs[name] = {
                "network_id": SOLANA_NETWORK,
                "asset": x402_asset_solana(),
                "pay_to": x402_pay_to_solana(),
                "decimals": USDC_DECIMALS,
                "extra": {"feePayer": fee_payer},
                "chain_id": None,
                "v1_capable": True,
            }
    return configs


# --------------------------------------------------------------------------
# Pricing (single source of truth: TOOL_PRICE_DEFAULTS + env overrides)


def _parse_price(raw: str | None, name: str, default: Decimal) -> Decimal:
    if raw is None or raw.strip() == "":
        return default
    try:
        value = Decimal(raw.strip())
    except InvalidOperation:
        log.warning("Invalid %s=%r; falling back to %s", name, raw, default)
        return default
    if value < 0:
        log.warning("Negative %s=%r; falling back to %s", name, raw, default)
        return default
    return value


def _tool_env_name(tool: str) -> str:
    cleaned = "".join(c if c.isalnum() else "_" for c in tool.upper())
    return f"X402_PRICE_{cleaned}_USDC"


def _price_env_name(tool_name: str) -> str:
    """Template-parity name for _tool_env_name."""
    return _tool_env_name(tool_name)


def tool_price_usdc(tool: str) -> Decimal:
    """Resolved USDC price for a tool: env override -> baked-in default.

    Card 46 deviation from the template's never-zero rule: $0 is a
    legitimate first-class price here (five free tools), so an
    explicit 0 override is honored; invalid/negative values fall
    back to the tool's default, never to a surprise charge.
    """
    default = TOOL_PRICE_DEFAULTS.get(tool, DEFAULT_PRICE_USDC)
    return _parse_price(os.environ.get(_tool_env_name(tool)), _tool_env_name(tool), default)


def price_for_tool_usdc(tool_name: str) -> Decimal:
    """Template-parity name for tool_price_usdc."""
    return tool_price_usdc(tool_name)


def default_price_usdc() -> Decimal:
    return _parse_price(os.environ.get("X402_PRICE_USDC"), "X402_PRICE_USDC", DEFAULT_PRICE_USDC)


def usdc_to_atomic(price: Decimal) -> int:
    """USDC decimal -> atomic units (6 decimals). Exact for Decimal input."""
    return int((price * (10**USDC_DECIMALS)).to_integral_value())


# Fair-use credit unit: 1 credit = $0.01 of x402 list price. Credit
# cost per call = round(price_usd / 0.01, 1): $0.05 -> 5.0, $0.01 -> 1.0.
CREDIT_USD = Decimal("0.01")


def price_to_credits(price: Decimal) -> float:
    """x402 list price -> fair-use credit cost for one call.

    Single source of truth: the price comes from ``tool_price_usdc``
    (the same per-tool price map the x402 middleware charges from) —
    this function only converts it. Env price overrides flow through
    automatically. Billing never prices a call itself.
    """
    return float(round(price / CREDIT_USD, 1))


def _base_config() -> dict:
    """The Base leg's config, built from env whether or not it is servable."""
    return {
        "network_id": NETWORK,
        "asset": USDC_BASE_ADDRESS,
        "pay_to": x402_pay_to(),
        "decimals": USDC_DECIMALS,
        "extra": {"name": "USD Coin", "version": "2"},
        "chain_id": BASE_CHAIN_ID,
        "v1_capable": True,
    }


def _chain_id_for(network: str) -> int | None:
    """EVM chain id for an internal network name (None for Solana)."""
    leg = EVM_LEGS.get(network)
    return leg["chain_id"] if leg else None


def _v1_capable(network: str) -> bool:
    """Whether the facilitator settles v1 envelopes on this leg.

    Base and Solana settle v1+v2 via CDP; Arbitrum/Polygon (and their
    testnets) are v2-only — CDP lists no v1 kinds for those chains.
    Unknown networks fail closed as not v1-capable.
    """
    if network == SOLANA_NETWORK:
        return True
    leg = EVM_LEGS.get(network)
    return bool(leg and leg["v1_capable"])


# ---------------------------------------------------------------------------
# Bazaar discovery metadata (x402 v1 outputSchema + v2 extensions.bazaar).
# ---------------------------------------------------------------------------
# Two cataloging surfaces fed by the single set of tables below:
#
# * x402 v1: the facilitator's bazaar extractor reads discovery
#   metadata from ``outputSchema`` INSIDE each paymentRequirements
#   object — ``input`` must carry ``type: "http"`` and the HTTP
#   ``method``; for body endpoints the example request body rides in
#   ``bodyFields``.
# * x402 v2: the same metadata as a top-level ``extensions.bazaar``
#   block on the 402 body, in the facilitator-facing form the SDK's
#   ``declare_discovery_extension`` produces after resource-server
#   enrichment (``info.input`` carries the real method and validates
#   against the sibling JSON Schema).
#
# MCP resources are declared in the HTTP input form — NEVER
# type:"mcp", which CDP's validator skips ("bazaar.info.input.method:
# Skipped: input type is not http") so the resource never catalogs.
# The declared body is the JSON-RPC tools/call envelope the route
# actually accepts.
#
# Honesty contract: descriptions state verification evidence, not
# truth certification. Solana challenge-sign proofs are verified;
# EVM proofs are rejected (fail-closed) and EVM bindings without a
# verified proof are unverified claims. No description claims better
# rates, guaranteed outcomes, or certified trustworthiness.

_BAZAAR_SCHEMA_URL = "https://json-schema.org/draft/2020-12/schema"

_CREDENTIAL_SCHEMA = {
    "type": "object",
    "properties": {
        "credential_id": {"type": "string"},
        "agent_name": {"type": "string"},
        "owner": {"type": "string"},
        "spending_cap_usd": {"type": "number"},
        "scopes": {"type": "array", "items": {"type": "string"}},
        "issued_at": {"type": "string"},
        "expires_at": {"type": "string"},
        "issuer": {"type": "string"},
        "signature": {"type": "string"},
    },
    "required": [
        "credential_id",
        "agent_name",
        "owner",
        "spending_cap_usd",
        "scopes",
        "issued_at",
        "expires_at",
        "issuer",
        "signature",
    ],
}

_CREDENTIAL_EXAMPLE = {
    "credential_id": "cred_example0000000000000000",
    "agent_name": "example-agent",
    "owner": "Example Owner",
    "spending_cap_usd": 100.0,
    "scopes": ["shopping"],
    "issued_at": "2026-01-01T00:00:00Z",
    "expires_at": "2026-01-31T00:00:00Z",
    "issuer": "agent-trust-mcp",
    "signature": "example-signature",
}

_CONSENT_RECORD_SCHEMA = {
    "type": "object",
    "properties": {
        "consent_id": {"type": "string"},
        "credential_id": {"type": "string"},
        "agent_name": {"type": "string"},
        "owner": {"type": "string"},
        "merchant": {"type": "string"},
        "amount_usd": {"type": "number"},
        "description": {"type": "string"},
        "scope": {"type": ["string", "null"]},
        "captured_at": {"type": "string"},
        "issuer": {"type": "string"},
        "signature": {"type": "string"},
    },
    "required": ["consent_id", "credential_id", "merchant", "amount_usd", "signature"],
}

_CONSENT_RECORD_EXAMPLE = {
    "consent_id": "con_example0000000000000000",
    "credential_id": "cred_example0000000000000000",
    "agent_name": "example-agent",
    "owner": "Example Owner",
    "merchant": "Example Store",
    "amount_usd": 25.0,
    "description": "Example purchase",
    "scope": "shopping",
    "captured_at": "2026-01-01T00:00:00Z",
    "issuer": "agent-trust-mcp",
    "signature": "example-signature",
}

_BINDING_SCHEMA = {
    "type": "object",
    "properties": {
        "binding_id": {"type": "string"},
        "credential_id": {"type": "string"},
        "agent_name": {"type": "string"},
        "owner": {"type": "string"},
        "chain": {"type": "string"},
        "address": {"type": "string"},
        "proof_status": {"type": "string", "enum": ["verified", "unverified"]},
        "bound_at": {"type": "string"},
        "issuer": {"type": "string"},
        "signature": {"type": "string"},
    },
    "required": ["binding_id", "credential_id", "chain", "address", "proof_status", "signature"],
}

_BINDING_EXAMPLE = {
    "binding_id": "bind_example0000000000000000",
    "credential_id": "cred_example0000000000000000",
    "agent_name": "example-agent",
    "owner": "Example Owner",
    "chain": "solana",
    "address": "11111111111111111111111111111111",
    "proof_status": "unverified",
    "bound_at": "2026-01-01T00:00:00Z",
    "issuer": "agent-trust-mcp",
    "signature": "example-signature",
}

_RECEIPT_SCHEMA = {
    "type": "object",
    "properties": {"signature": {"type": "string"}},
    "required": ["signature"],
}

#: Per-tool discovery metadata for the MCP surface (the six paid
#: tools). ``input_schema`` mirrors the FastMCP argument schema of
#: each tool in mcp_server.py; ``output_schema`` / ``output_example``
#: describe the tool's return value.
_BAZAAR_TOOLS: dict[str, dict] = {
    "issue_agent_credential": {
        "description": (
            "Issue a signed agent credential (identity, spending cap, "
            "permission scopes) as verification evidence a merchant can "
            "check offline against the published public key. The "
            "credential attests what the issuer signed; it is not a "
            "certification of the agent's trustworthiness."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "agent_name": {"type": "string"},
                "owner": {"type": "string"},
                "spending_cap_usd": {"type": "number"},
                "scopes": {"type": "array", "items": {"type": "string"}},
                "ttl_days": {"type": "integer", "default": 30, "minimum": 1, "maximum": 365},
            },
            "required": ["agent_name", "owner", "spending_cap_usd", "scopes"],
        },
        "example_args": {
            "agent_name": "example-agent",
            "owner": "Example Owner",
            "spending_cap_usd": 100.0,
            "scopes": ["shopping"],
            "ttl_days": 30,
        },
        "output_schema": _CREDENTIAL_SCHEMA,
        "output_example": _CREDENTIAL_EXAMPLE,
    },
    "capture_consent": {
        "description": (
            "Capture a signed per-transaction consent record against a "
            "credential (signature, expiry, scope, and spending-cap "
            "checks) and return a signed receipt — authorization "
            "evidence for chargeback defense. The receipt evidences "
            "the authorization captured; it does not guarantee "
            "payment, delivery, or any transaction outcome."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "credential": _CREDENTIAL_SCHEMA,
                "merchant": {"type": "string"},
                "amount_usd": {"type": "number"},
                "description": {"type": "string"},
                "scope": {"type": "string"},
            },
            "required": ["credential", "merchant", "amount_usd", "description"],
        },
        "example_args": {
            "credential": _CREDENTIAL_EXAMPLE,
            "merchant": "Example Store",
            "amount_usd": 25.0,
            "description": "Example purchase",
            "scope": "shopping",
        },
        "output_schema": {
            "type": "object",
            "properties": {
                "consent_id": {"type": "string"},
                "receipt": _CONSENT_RECORD_SCHEMA,
            },
            "required": ["consent_id", "receipt"],
        },
        "output_example": {
            "consent_id": "con_example0000000000000000",
            "receipt": _CONSENT_RECORD_EXAMPLE,
        },
    },
    "get_consent_record": {
        "description": (
            "Fetch a stored signed consent record by consent_id for "
            "chargeback-defense lookup. The record is verification "
            "evidence of the authorization captured; it does not "
            "certify the underlying transaction outcome."
        ),
        "input_schema": {
            "type": "object",
            "properties": {"consent_id": {"type": "string"}},
            "required": ["consent_id"],
        },
        "example_args": {"consent_id": "con_example0000000000000000"},
        "output_schema": {
            "type": "object",
            "properties": {
                "found": {"type": "boolean"},
                "record": _CONSENT_RECORD_SCHEMA,
            },
            "required": ["found"],
        },
        "output_example": {"found": True, "record": _CONSENT_RECORD_EXAMPLE},
    },
    "register_agent_addresses": {
        "description": (
            "Bind Base/Solana addresses to an identity's credential as "
            "signed binding records, so one identity carries one "
            "reputation across chains. Solana challenge-sign proofs "
            "are verified; EVM proofs are not yet supported and are "
            "rejected (fail-closed), so an EVM binding recorded "
            "without a verified proof is an unverified claim "
            "(proof_status=unverified). Bindings are verification "
            "evidence, not truth certification."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "credential": _CREDENTIAL_SCHEMA,
                "addresses": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 10,
                    "items": {
                        "type": "object",
                        "properties": {
                            "chain": {"type": "string", "enum": ["base", "solana"]},
                            "address": {"type": "string"},
                            "proof": {
                                "type": "object",
                                "properties": {
                                    "challenge_id": {"type": "string"},
                                    "signature": {"type": "string"},
                                },
                                "required": ["challenge_id", "signature"],
                            },
                        },
                        "required": ["chain", "address"],
                    },
                },
            },
            "required": ["credential", "addresses"],
        },
        "example_args": {
            "credential": _CREDENTIAL_EXAMPLE,
            "addresses": [{"chain": "solana", "address": "11111111111111111111111111111111"}],
        },
        "output_schema": {
            "type": "object",
            "properties": {
                "credential_id": {"type": "string"},
                "agent_name": {"type": "string"},
                "bindings": {"type": "array", "items": _BINDING_SCHEMA},
            },
            "required": ["credential_id", "agent_name", "bindings"],
        },
        "output_example": {
            "credential_id": "cred_example0000000000000000",
            "agent_name": "example-agent",
            "bindings": [_BINDING_EXAMPLE],
        },
    },
    "revoke_agent_address": {
        "description": (
            "Revoke one of the caller's own address bindings and "
            "return a signed revocation receipt. The binding "
            "disappears from queries and the address becomes free "
            "for re-binding, but past outcome events are kept — "
            "revocation does not rewrite history."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "credential": _CREDENTIAL_SCHEMA,
                "chain": {"type": "string", "enum": ["base", "solana"]},
                "address": {"type": "string"},
            },
            "required": ["credential", "chain", "address"],
        },
        "example_args": {
            "credential": _CREDENTIAL_EXAMPLE,
            "chain": "solana",
            "address": "11111111111111111111111111111111",
        },
        "output_schema": {
            "type": "object",
            "properties": {
                "revoked": {"type": "boolean"},
                "receipt": _RECEIPT_SCHEMA,
            },
            "required": ["revoked", "receipt"],
        },
        "output_example": {
            "revoked": True,
            "receipt": {
                "binding_id": "bind_example0000000000000000",
                "credential_id": "cred_example0000000000000000",
                "chain": "solana",
                "address": "11111111111111111111111111111111",
                "revoked_at": "2026-01-01T00:00:00Z",
                "issuer": "agent-trust-mcp",
                "signature": "example-signature",
            },
        },
    },
    "report_outcome": {
        "description": (
            "Report a counterparty transaction outcome (success, "
            "failure, or dispute) about another identity, by "
            "credential_id or by bound chain address. Reports are "
            "attributed to the reporter's credential and self-reports "
            "are rejected. Outcome reports are evidence inputs to "
            "the reputation score, not certified truth."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "reporter_credential": _CREDENTIAL_SCHEMA,
                "outcome": {"type": "string", "enum": ["success", "failure", "dispute"]},
                "subject_credential_id": {"type": "string"},
                "subject_chain": {"type": "string", "enum": ["base", "solana"]},
                "subject_address": {"type": "string"},
                "amount_usd": {"type": "number"},
                "reference": {"type": "string"},
                "note": {"type": "string"},
            },
            "required": ["reporter_credential", "outcome"],
        },
        "example_args": {
            "reporter_credential": _CREDENTIAL_EXAMPLE,
            "outcome": "success",
            "subject_credential_id": "cred_subject00000000000000000",
            "amount_usd": 25.0,
            "reference": "con_example0000000000000000",
        },
        "output_schema": {
            "type": "object",
            "properties": {
                "event_id": {"type": "string"},
                "receipt": _RECEIPT_SCHEMA,
            },
            "required": ["event_id", "receipt"],
        },
        "output_example": {
            "event_id": "evt_example0000000000000000",
            "receipt": {
                "event_id": "evt_example0000000000000000",
                "subject_credential_id": "cred_subject00000000000000000",
                "reporter_credential_id": "cred_example0000000000000000",
                "outcome": "success",
                "amount_usd": 25.0,
                "reference": "con_example0000000000000000",
                "note": None,
                "reported_at": "2026-01-01T00:00:00Z",
                "issuer": "agent-trust-mcp",
                "signature": "example-signature",
            },
        },
    },
}

#: Per-route discovery metadata for the REST surface. Body examples
#: and body schemas mirror the pydantic request models in
#: rest_app.py; output shapes mirror the route handlers' returns.
#: The consent lookup is a GET route: its input is the consent_id
#: path parameter (substituted into the resource URL), declared in
#: the HTTP form with method GET and no body.
_BAZAAR_ROUTES: dict[str, dict] = {
    "/credential/issue": {
        "tool": "issue_agent_credential",
        "method": "POST",
        "body_type": "json",
        "body_example": {
            "agent_name": "example-agent",
            "owner": "Example Owner",
            "spending_cap_usd": 100.0,
            "scopes": ["shopping"],
            "ttl_days": 30,
        },
        "body_schema": {
            "type": "object",
            "properties": {
                "agent_name": {"type": "string", "minLength": 1, "maxLength": 100},
                "owner": {"type": "string", "minLength": 1, "maxLength": 200},
                "spending_cap_usd": {"type": "number", "exclusiveMinimum": 0},
                "scopes": {
                    "type": "array",
                    "items": {"type": "string"},
                    "minItems": 1,
                    "maxItems": 50,
                },
                "ttl_days": {"type": "integer", "minimum": 1, "maximum": 365},
            },
            "required": ["agent_name", "owner", "spending_cap_usd", "scopes"],
        },
        "output_schema": _CREDENTIAL_SCHEMA,
        "output_example": _CREDENTIAL_EXAMPLE,
    },
    "/consent/capture": {
        "tool": "capture_consent",
        "method": "POST",
        "body_type": "json",
        "body_example": {
            "credential": _CREDENTIAL_EXAMPLE,
            "merchant": "Example Store",
            "amount_usd": 25.0,
            "description": "Example purchase",
            "scope": "shopping",
        },
        "body_schema": {
            "type": "object",
            "properties": {
                "credential": _CREDENTIAL_SCHEMA,
                "merchant": {"type": "string", "minLength": 1, "maxLength": 200},
                "amount_usd": {"type": "number", "exclusiveMinimum": 0},
                "description": {"type": "string", "minLength": 1, "maxLength": 500},
                "scope": {"type": "string", "minLength": 1, "maxLength": 64},
            },
            "required": ["credential", "merchant", "amount_usd", "description"],
        },
        "output_schema": {
            "type": "object",
            "properties": {
                "consent_id": {"type": "string"},
                "receipt": _CONSENT_RECORD_SCHEMA,
            },
            "required": ["consent_id", "receipt"],
        },
        "output_example": {
            "consent_id": "con_example0000000000000000",
            "receipt": _CONSENT_RECORD_EXAMPLE,
        },
    },
    "/consent/{consent_id}": {
        "tool": "get_consent_record",
        "method": "GET",
        "body_type": "json",
        "body_example": {},
        "body_schema": {"type": "object", "properties": {}},
        "output_schema": _CONSENT_RECORD_SCHEMA,
        "output_example": _CONSENT_RECORD_EXAMPLE,
    },
    "/reputation/register": {
        "tool": "register_agent_addresses",
        "method": "POST",
        "body_type": "json",
        "body_example": {
            "credential": _CREDENTIAL_EXAMPLE,
            "addresses": [{"chain": "solana", "address": "11111111111111111111111111111111"}],
        },
        "body_schema": {
            "type": "object",
            "properties": {
                "credential": _CREDENTIAL_SCHEMA,
                "addresses": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": 10,
                    "items": {
                        "type": "object",
                        "properties": {
                            "chain": {"type": "string", "minLength": 1, "maxLength": 32},
                            "address": {"type": "string", "minLength": 1, "maxLength": 128},
                            "proof": {
                                "type": "object",
                                "properties": {
                                    "challenge_id": {"type": "string"},
                                    "signature": {"type": "string"},
                                },
                                "required": ["challenge_id", "signature"],
                            },
                        },
                        "required": ["chain", "address"],
                    },
                },
            },
            "required": ["credential", "addresses"],
        },
        "output_schema": {
            "type": "object",
            "properties": {
                "credential_id": {"type": "string"},
                "agent_name": {"type": "string"},
                "bindings": {"type": "array", "items": _BINDING_SCHEMA},
            },
            "required": ["credential_id", "agent_name", "bindings"],
        },
        "output_example": {
            "credential_id": "cred_example0000000000000000",
            "agent_name": "example-agent",
            "bindings": [_BINDING_EXAMPLE],
        },
    },
    "/reputation/revoke": {
        "tool": "revoke_agent_address",
        "method": "POST",
        "body_type": "json",
        "body_example": {
            "credential": _CREDENTIAL_EXAMPLE,
            "chain": "solana",
            "address": "11111111111111111111111111111111",
        },
        "body_schema": {
            "type": "object",
            "properties": {
                "credential": _CREDENTIAL_SCHEMA,
                "chain": {"type": "string", "minLength": 1, "maxLength": 32},
                "address": {"type": "string", "minLength": 1, "maxLength": 128},
            },
            "required": ["credential", "chain", "address"],
        },
        "output_schema": {
            "type": "object",
            "properties": {
                "revoked": {"type": "boolean"},
                "receipt": _RECEIPT_SCHEMA,
            },
            "required": ["revoked", "receipt"],
        },
        "output_example": {
            "revoked": True,
            "receipt": {
                "binding_id": "bind_example0000000000000000",
                "credential_id": "cred_example0000000000000000",
                "chain": "solana",
                "address": "11111111111111111111111111111111",
                "revoked_at": "2026-01-01T00:00:00Z",
                "issuer": "agent-trust-mcp",
                "signature": "example-signature",
            },
        },
    },
    "/reputation/report": {
        "tool": "report_outcome",
        "method": "POST",
        "body_type": "json",
        "body_example": {
            "reporter_credential": _CREDENTIAL_EXAMPLE,
            "outcome": "success",
            "subject_credential_id": "cred_subject00000000000000000",
            "amount_usd": 25.0,
            "reference": "con_example0000000000000000",
        },
        "body_schema": {
            "type": "object",
            "properties": {
                "reporter_credential": _CREDENTIAL_SCHEMA,
                "outcome": {"type": "string", "minLength": 1, "maxLength": 16},
                "subject_credential_id": {"type": "string"},
                "subject_chain": {"type": "string"},
                "subject_address": {"type": "string"},
                "amount_usd": {"type": "number", "minimum": 0},
                "reference": {"type": "string"},
                "note": {"type": "string"},
            },
            "required": ["reporter_credential", "outcome"],
        },
        "output_schema": {
            "type": "object",
            "properties": {
                "event_id": {"type": "string"},
                "receipt": _RECEIPT_SCHEMA,
            },
            "required": ["event_id", "receipt"],
        },
        "output_example": {
            "event_id": "evt_example0000000000000000",
            "receipt": {
                "event_id": "evt_example0000000000000000",
                "subject_credential_id": "cred_subject00000000000000000",
                "reporter_credential_id": "cred_example0000000000000000",
                "outcome": "success",
                "amount_usd": 25.0,
                "reference": "con_example0000000000000000",
                "note": None,
                "reported_at": "2026-01-01T00:00:00Z",
                "issuer": "agent-trust-mcp",
                "signature": "example-signature",
            },
        },
    },
}


def _bazaar_target(resource: str, tool_name: str | None) -> tuple[str, dict, str] | None:
    """Resolve a requirements resource to its bazaar metadata table entry.

    Returns ``(kind, meta, tool_name)`` — kind ``"rest"`` (meta from
    ``_BAZAAR_ROUTES``) or ``"mcp"`` (meta from ``_BAZAAR_TOOLS``) — or
    None when the resource is not a catalogable endpoint.
    """
    path = urllib.parse.urlsplit(resource).path or resource
    # Paid aliases carry the same tool as their main route; strip the
    # /paid/ prefix so /paid/* 402s get the same bazaar metadata.
    if path.startswith("/paid/"):
        path = "/" + path[len("/paid/") :]
    route = _BAZAAR_ROUTES.get(path)
    if route is not None:
        return "rest", route, route["tool"]
    if _CONSENT_PATH_RE.match(path):
        # Parameterized consent lookup: the concrete resource URL
        # carries a real consent_id; the route template matches it.
        route = _BAZAAR_ROUTES["/consent/{consent_id}"]
        return "rest", route, route["tool"]
    if path.startswith("/mcp/"):
        # Per-tool paid alias (/paid/mcp/<tool>, /paid/ stripped
        # above): the path segment is authoritative — an empty-body
        # directory probe still resolves the tool, so the challenge
        # carries the same bazaar metadata as the tools/call one.
        segment = path[len("/mcp/") :].split("/", 1)[0]
        if segment in _BAZAAR_TOOLS:
            return "mcp", _BAZAAR_TOOLS[segment], segment
    if path == "/mcp" and tool_name in _BAZAAR_TOOLS:
        return "mcp", _BAZAAR_TOOLS[tool_name], str(tool_name)
    return None


def _bazaar_output_schema(resource: str, tool_name: str | None = None) -> dict | None:
    """x402 v1 ``outputSchema`` for one resource (None = not catalogable).

    For MCP tools/call resources the endpoint is HTTP, so the input
    is the http form whose ``bodyFields`` carry the JSON-RPC envelope
    example — exactly what the v1 bazaar extractor turns into a
    catalog entry. The GET consent route carries no body: its input
    is the http GET form (the consent_id rides in the resource URL).
    """
    target = _bazaar_target(resource, tool_name)
    if target is None:
        return None
    kind, meta, name = target
    if kind == "rest" and meta.get("method") == "GET":
        return {
            "input": {
                "type": "http",
                "method": "GET",
                "discoverable": True,
                "queryParams": {},
            },
            "output": copy.deepcopy(meta["output_schema"]),
        }
    if kind == "rest":
        body: dict = copy.deepcopy(meta["body_example"])
    else:
        body = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": copy.deepcopy(meta["example_args"])},
        }
    return {
        "input": {
            "type": "http",
            "method": "POST",
            "discoverable": True,
            "bodyType": meta.get("body_type", "json"),
            "bodyFields": body,
        },
        "output": copy.deepcopy(meta["output_schema"]),
    }


def _bazaar_extension(resource: str, tool_name: str | None = None) -> dict | None:
    """x402 v2 ``extensions.bazaar`` block for one resource (None = skip).

    Mirrors the x402 SDK's ``declare_discovery_extension`` output in
    its served (post-enrichment) state: ``info.input`` carries the
    real HTTP method / tool name and validates against the sibling
    ``schema``.
    """
    target = _bazaar_target(resource, tool_name)
    if target is None:
        return None
    kind, meta, name = target
    if kind == "rest" and meta.get("method") == "GET":
        info_input: dict = {"type": "http", "method": "GET", "queryParams": {}}
        input_schema_block: dict = {
            "type": "object",
            "properties": {
                "type": {"type": "string", "const": "http"},
                "method": {"type": "string", "enum": ["GET"]},
                "queryParams": {"type": "object"},
            },
            "required": ["type", "method"],
            "additionalProperties": False,
        }
        output_example_schema: dict = {"type": "object"}
    elif kind == "rest":
        info_input = {
            "type": "http",
            "method": "POST",
            "bodyType": meta["body_type"],
            "body": copy.deepcopy(meta["body_example"]),
        }
        input_schema_block = {
            "type": "object",
            "properties": {
                "type": {"type": "string", "const": "http"},
                "method": {"type": "string", "enum": ["POST", "PUT", "PATCH"]},
                "bodyType": {"type": "string", "enum": ["json", "form-data", "text"]},
                "body": copy.deepcopy(meta["body_schema"]),
            },
            "required": ["type", "method", "bodyType", "body"],
            "additionalProperties": False,
        }
        output_example_schema = {"type": "object"}
    else:
        # Per-tool MCP resources are declared in the HTTP input form
        # — the same shape as the REST routes that DO catalog. The
        # earlier type:"mcp" declaration left CDP's validator no HTTP
        # method to check ("bazaar.info.input.method: Skipped: input
        # type is not http") and no /paid/mcp resource ever cataloged
        # despite settled payments. The declared body is the JSON-RPC
        # tools/call envelope the route actually accepts — identical
        # to the v1 outputSchema bodyFields.
        info_input = {
            "type": "http",
            "method": "POST",
            "bodyType": meta.get("body_type", "json"),
            "body": {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": name,
                    "arguments": copy.deepcopy(meta["example_args"]),
                },
            },
        }
        input_schema_block = {
            "type": "object",
            "properties": {
                "type": {"type": "string", "const": "http"},
                "method": {"type": "string", "enum": ["POST", "PUT", "PATCH"]},
                "bodyType": {"type": "string", "enum": ["json", "form-data", "text"]},
                "body": {
                    "type": "object",
                    "properties": {
                        "jsonrpc": {"type": "string", "const": "2.0"},
                        "id": {"type": "integer"},
                        "method": {"type": "string", "const": "tools/call"},
                        "params": {
                            "type": "object",
                            "properties": {
                                "name": {"type": "string", "const": name},
                                "arguments": copy.deepcopy(meta["input_schema"]),
                            },
                            "required": ["name", "arguments"],
                        },
                    },
                    "required": ["jsonrpc", "method", "params"],
                },
            },
            "required": ["type", "method", "bodyType", "body"],
            "additionalProperties": False,
        }
        output_example_schema = {}
    return {
        "info": {
            "input": info_input,
            "output": {"type": "json", "example": copy.deepcopy(meta["output_example"])},
        },
        "schema": {
            "$schema": _BAZAAR_SCHEMA_URL,
            "type": "object",
            "properties": {
                "input": input_schema_block,
                "output": {
                    "type": "object",
                    "properties": {
                        "type": {"type": "string"},
                        "example": output_example_schema,
                    },
                    "required": ["type"],
                },
            },
            "required": ["input"],
        },
    }


def _bazaar_extension_for_requirements(requirements: dict) -> dict | None:
    """``extensions.bazaar`` for a challenge built from these requirements.

    The tool name for /mcp challenges is recovered from the tools/call
    envelope the requirements builder embedded in ``outputSchema`` —
    the requirements dict is the single carrier, so every challenge
    variant (payment_required / payment_invalid /
    free_tier_exhausted) is covered without threading new parameters
    through the response helpers.
    """
    tool_name: str | None = None
    output_schema = requirements.get("outputSchema")
    if isinstance(output_schema, dict):
        body = (output_schema.get("input") or {}).get("bodyFields")
        if isinstance(body, dict):
            params = body.get("params")
            if isinstance(params, dict) and isinstance(params.get("name"), str):
                tool_name = params["name"]
    return _bazaar_extension(requirements.get("resource", ""), tool_name)


# --------------------------------------------------------------------------
# paymentRequirements (built server-side from env, never client-asserted)


def _requirements_for_config(
    config: dict,
    price_usdc: Decimal,
    resource: str,
    description: str,
    tool_name: str | None = None,
) -> dict:
    requirements = {
        "scheme": SCHEME,
        "network": config["network_id"],
        "maxAmountRequired": str(usdc_to_atomic(price_usdc)),
        "resource": resource,
        "description": description,
        "payTo": config["pay_to"],
        "maxTimeoutSeconds": MAX_TIMEOUT_SECONDS,
        "asset": config["asset"],
        # CDP facilitator schema-validates v1 requirements: mimeType
        # is REQUIRED (400 without it); extra carries the USDC
        # EIP-712 domain on EVM legs / the fee payer on Solana.
        "mimeType": "application/json",
        "extra": dict(config["extra"]),
    }
    # Bazaar discovery metadata (additive; see the bazaar block above).
    output_schema = _bazaar_output_schema(resource, tool_name)
    if output_schema is not None:
        requirements["outputSchema"] = output_schema
    return requirements


def build_payment_requirements(
    price_usdc: Decimal,
    resource: str,
    description: str,
    tool_name: str | None = None,
) -> dict:
    """Server-side payment requirements for the x402 v1 exact scheme (Base leg)."""
    return _requirements_for_config(_base_config(), price_usdc, resource, description, tool_name)


def build_requirements_list(
    price_usdc: Decimal,
    resource: str,
    description: str,
    tool_name: str | None = None,
) -> list[dict]:
    """One requirements entry per servable network leg."""
    return [
        _requirements_for_config(config, price_usdc, resource, description, tool_name)
        for config in network_configs().values()
    ]


# --------------------------------------------------------------------------
# Payment header decoding (X-Payment v1/v2, PAYMENT-SIGNATURE v2)


def decode_x_payment(raw: str) -> dict:
    """Decode the X-Payment header: base64 -> JSON payment payload (v1 or v2)."""
    try:
        padded = raw.strip() + "=" * (-len(raw.strip()) % 4)
        data = base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"X-Payment is not valid base64: {exc}") from exc
    try:
        payload = json.loads(data)
    except json.JSONDecodeError as exc:
        raise ValueError(f"X-Payment is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("X-Payment payload must be a JSON object")
    return payload


def decode_payment_signature(raw: str) -> dict:
    """Decode the x402 v2 PAYMENT-SIGNATURE header: base64 -> JSON payload.

    The x402-foundation SDK encodes with standard base64; the
    URL-safe alphabet and missing padding are tolerated, same as
    X-Payment.
    """
    try:
        padded = raw.strip() + "=" * (-len(raw.strip()) % 4)
        data = base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"PAYMENT-SIGNATURE is not valid base64: {exc}") from exc
    try:
        payload = json.loads(data)
    except json.JSONDecodeError as exc:
        raise ValueError(f"PAYMENT-SIGNATURE is not valid JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("PAYMENT-SIGNATURE payload must be a JSON object")
    return payload


# ---------------------------------------------------------------------------
# Envelope normalization (x402 v1 + v2).
#
# v1 payloads carry ``scheme``/``network`` at the top level; v2
# payloads (foundation SDK PaymentPayload) carry them inside
# ``accepted`` (the PaymentRequirements the client selected). These
# helpers read either placement so the sanity checks, network
# selection, and replay keys treat both envelopes uniformly. Internal
# network names stay "base"/"solana"/...; CAIP-2 ids from v2 payloads
# map back to them.
# ---------------------------------------------------------------------------


def _payload_accepted(payload: dict) -> dict | None:
    accepted = payload.get("accepted")
    return accepted if isinstance(accepted, dict) else None


def _payload_scheme(payload: dict) -> str | None:
    scheme = payload.get("scheme")
    if isinstance(scheme, str) and scheme:
        return scheme
    accepted = _payload_accepted(payload)
    if accepted is not None:
        scheme = accepted.get("scheme")
        if isinstance(scheme, str) and scheme:
            return scheme
    return None


def _payload_network_raw(payload: dict) -> str | None:
    network = payload.get("network")
    if isinstance(network, str) and network:
        return network
    accepted = _payload_accepted(payload)
    if accepted is not None:
        network = accepted.get("network")
        if isinstance(network, str) and network:
            return network
    return None


def _internal_network(raw_network: str | None) -> str | None:
    """Map a payload network id (plain or CAIP-2) to the internal name."""
    if raw_network == SOLANA_NETWORK or raw_network == SOLANA_CAIP2:
        return SOLANA_NETWORK
    for name, leg in EVM_LEGS.items():
        if raw_network == name or raw_network == leg["caip2"]:
            return name
    return None


def _payload_version(payload: dict) -> int | None:
    version = payload.get("x402Version")
    return version if isinstance(version, int) else None


def _v2_accepted_terms_problem(payload: dict, requirements: dict) -> str | None:
    """Validate a v2 payload's ``accepted`` terms against our requirements.

    A v2 client asserts the terms it accepted; they must match the
    terms we issued (scheme, network leg, amount, payTo, asset) or
    the payment is for different terms than this resource's price.
    Returns a problem string or None.
    """
    accepted = _payload_accepted(payload)
    if accepted is None:
        return "missing accepted terms"
    if accepted.get("scheme") != SCHEME:
        return "unsupported scheme"
    if _internal_network(accepted.get("network")) != requirements["network"]:
        return "unsupported network"
    try:
        amount = int(str(accepted.get("amount", "")))
    except (TypeError, ValueError):
        return "invalid accepted amount"
    if amount != int(requirements["maxAmountRequired"]):
        return "accepted amount mismatch"
    if str(accepted.get("payTo", "")).lower() != requirements["payTo"].lower():
        return "accepted payTo mismatch"
    if str(accepted.get("asset", "")).lower() != requirements["asset"].lower():
        return "accepted asset mismatch"
    return None


def sanity_check_payload(payload: dict, requirements: dict, now: float | None = None) -> str | None:
    """Local sanity checks before calling the facilitator (EVM legs).

    Accepts x402 v1 and v2 envelopes. Returns an error string when
    the payload is rejected, else None. The validity bound applies
    to the authorization's REMAINING lifetime (validBefore - now)
    with a clock-skew allowance — never the total window, which
    stock clients legitimately stretch (v2 validAfter=0, v1
    backdated ~600s).
    """
    now = int(now if now is not None else time.time())
    version = _payload_version(payload)
    if version not in SUPPORTED_X402_VERSIONS:
        return "unsupported x402Version"
    if not _v1_capable(requirements["network"]) and version != X402_V2_VERSION:
        # v2-only leg (Arbitrum/Polygon): CDP settles no v1 kinds
        # there, so reject locally — never forward a v1 payload to
        # the facilitator for a leg it cannot settle.
        return "network requires x402 v2"
    if version == X402_V2_VERSION:
        problem = _v2_accepted_terms_problem(payload, requirements)
        if problem:
            return problem
    if _payload_scheme(payload) != SCHEME:
        return "unsupported scheme"
    if _internal_network(_payload_network_raw(payload)) != requirements["network"]:
        return "unsupported network"
    inner = payload.get("payload")
    if not isinstance(inner, dict):
        return "missing payload"
    auth = inner.get("authorization")
    if not isinstance(auth, dict):
        return "missing authorization"
    if str(auth.get("to", "")).lower() != requirements["payTo"].lower():
        return "authorization recipient mismatch"
    try:
        value = int(str(auth.get("value", "0")))
    except (TypeError, ValueError):
        return "invalid authorization value"
    if value < int(requirements["maxAmountRequired"]):
        return "authorization value below required amount"
    try:
        valid_after = int(str(auth.get("validAfter", "0")))
        valid_before = int(str(auth.get("validBefore", "0")))
    except (TypeError, ValueError):
        return "invalid authorization validity window"
    if not (valid_after <= now < valid_before):
        return "authorization outside validity window"
    # Bound the authorization's REMAINING lifetime so the
    # replay-claim TTL always covers it. Without a bound a payer
    # could submit an authorization valid for days while the claim
    # evicts after REPLAY_CLAIM_TTL_SECONDS, enabling
    # pay-once/replay-for-free (the facilitator only rejects the
    # spent nonce at /settle, which happens AFTER the response is
    # served).
    remaining = valid_before - now
    if remaining > MAX_TIMEOUT_SECONDS + CLOCK_SKEW_ALLOWANCE_SECONDS:
        return "authorization validity window exceeds maximum"
    signature = inner.get("signature")
    if not isinstance(signature, str) or not signature.startswith("0x"):
        return "missing signature"
    # The asset is not client-asserted in v1: we set it in the
    # requirements and the facilitator validates the signature
    # against the USDC contract. In v2 the accepted-terms check
    # above pins the asset the client asserted.
    return None


def sanity_check_solana_payload(payload: dict, requirements: dict) -> str | None:
    """Local sanity checks for a Solana x402 payload.

    Deliberately light: the payload carries a partially-signed
    transaction, not EIP-3009 fields, and deserializing it locally
    would need a Solana codec (new dependency — deferred hardening
    follow-up). Recipient and amount validation is the
    facilitator's job here, same trust anchor as on Base; what we
    check locally is shape only.
    """
    version = _payload_version(payload)
    if version not in SUPPORTED_X402_VERSIONS:
        return "unsupported x402Version"
    if version == X402_V2_VERSION:
        problem = _v2_accepted_terms_problem(payload, requirements)
        if problem:
            return problem
    if _payload_scheme(payload) != SCHEME:
        return "unsupported scheme"
    if _internal_network(_payload_network_raw(payload)) != requirements["network"]:
        return "unsupported network"
    inner = payload.get("payload")
    if not isinstance(inner, dict):
        return "missing payload"
    transaction = inner.get("transaction")
    if not isinstance(transaction, str) or not transaction.strip():
        return "missing transaction"
    try:
        # Standard base64 per spec; tolerate the URL-safe alphabet too.
        raw = base64.b64decode(transaction.strip(), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        return "invalid transaction encoding"
    if not raw:
        return "invalid transaction encoding"
    return None


def sanity_check_for_network(payload: dict, requirements: dict) -> str | None:
    """Dispatch the local sanity checks on the requirements' network."""
    if requirements["network"] == SOLANA_NETWORK:
        return sanity_check_solana_payload(payload, requirements)
    return sanity_check_payload(payload, requirements)


def sanity_check_failure(payment: dict, requirements: dict) -> str | None:
    """Compat name for sanity_check_for_network (pre-port API)."""
    return sanity_check_for_network(payment, requirements)


def replay_keys_for(payload: dict, requirements: dict) -> list[str]:
    """Anti-replay claim keys for a payment, across ALL envelopes.

    EVM payments claim BOTH the signature AND the (signer, EIP-3009
    nonce) pair. The pair key is what makes replay
    cross-envelope-proof: the same authorization presented via
    X-Payment (v1), PAYMENT-SIGNATURE (v2), or an MPP credential
    carries the same signature and the same nonce, so either key
    collides on the second presentation. The MPP evm spec names
    (signer, nonce) as its replay token for the authorization
    credential type; claiming it for every EVM envelope keeps one
    rule for all three. The pair key is chain-scoped: EIP-3009
    nonces are per-contract, so the same (signer, nonce) pair is
    legitimately reusable across EVM legs and must not
    false-collide. Same-chain cross-envelope collision (v1/v2/MPP
    on Base) is preserved. Solana claims the base64 transaction
    string itself, with a "solana:" prefix keeping the shared claim
    table collision-free.
    """
    inner = payload["payload"]
    if requirements["network"] == SOLANA_NETWORK:
        return ["solana:" + inner["transaction"]]
    keys = [inner["signature"]]
    auth = inner.get("authorization") or {}
    signer = auth.get("from")
    nonce = auth.get("nonce")
    if isinstance(signer, str) and signer and isinstance(nonce, str) and nonce:
        keys.append(
            f"evm3009:{_chain_id_for(requirements['network'])}:{signer.lower()}:{nonce.lower()}"
        )
    return keys


def replay_key_for(payload: dict, requirements: dict) -> str:
    """The primary anti-replay claim key (first of replay_keys_for)."""
    return replay_keys_for(payload, requirements)[0]


def claim_replay_keys(keys: list[str]) -> bool:
    """Claim every replay key; True when any was already claimed (replay).

    Claims are sequential and each is atomic; a duplicate verdict on
    any key rejects the payment even if an earlier key in the list
    was newly claimed by this call (the authorization is spent
    either way — the facilitator would reject its nonce at settle).
    """
    duplicate = False
    for key in keys:
        if seen_replay(key):
            duplicate = True
    return duplicate


# ---------------------------------------------------------------------------
# Anti-replay: persistent claims (billing DB) with in-memory fallback.
# ---------------------------------------------------------------------------

_seen_signatures: dict[str, float] = {}
_seen_lock = threading.Lock()


def seen_replay(signature: str, ttl_seconds: int = REPLAY_CLAIM_TTL_SECONDS) -> bool:
    """True if this signature was already used (replay). Records new ones.

    Claims persist in the billing SQLite DB
    (``billing.claim_x402_signature``) — they survive restarts and
    are shared across workers. The claim is atomic, so concurrent
    duplicates across the facilitator-verify gap collapse to a
    single serve. Falls back to the in-memory dict when the DB is
    unreachable (availability first; still correct within this
    process).
    """
    try:
        return billing.claim_x402_signature(signature, time.time() + ttl_seconds)
    except Exception:  # noqa: BLE001 — DB failure must not break payments
        log.warning("x402 replay-cache DB unavailable; using in-memory fallback")
    now = time.time()
    with _seen_lock:
        for sig, expires in list(_seen_signatures.items()):
            if expires <= now:
                del _seen_signatures[sig]
        if signature in _seen_signatures:
            return True
        _seen_signatures[signature] = now + ttl_seconds
        return False


def check_replay(signature: str) -> bool:
    """Compat name for seen_replay (pre-port API)."""
    return seen_replay(signature)


def _reset_replay_cache() -> None:  # for tests
    with _seen_lock:
        _seen_signatures.clear()


# ---------------------------------------------------------------------------
# CDP JWT minting (Coinbase CDP mainnet facilitator auth).
# ---------------------------------------------------------------------------


def _b64url_nopad(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url(data: bytes) -> str:
    """Template-parity name for _b64url_nopad."""
    return _b64url_nopad(data)


def _load_ed25519_key(secret: str) -> ed25519.Ed25519PrivateKey:
    """Load an Ed25519 private key from PEM, base64, or hex.

    Accepts a PEM-encoded PKCS#8 private-key block, or the raw key
    material (32-byte seed or 64-byte private key) encoded as base64
    (standard or urlsafe) or hex. Superset of the template loader
    (which accepts only 64-char hex); kept from the pre-port module.
    """
    s = secret.strip()
    if "BEGIN" in s:
        key = serialization.load_pem_private_key(s.encode("utf-8"), password=None)
        if not isinstance(key, ed25519.Ed25519PrivateKey):
            raise ValueError("PEM key is not an Ed25519 private key")
        return key
    raw: bytes | None = None
    decoders = (
        lambda v: base64.b64decode(v + "=" * (-len(v) % 4), validate=True),
        lambda v: base64.urlsafe_b64decode(v + "=" * (-len(v) % 4)),
    )
    for decoder in decoders:
        try:
            candidate = decoder(s)
        except (ValueError, binascii.Error):
            continue
        if len(candidate) in (32, 64):
            raw = candidate
            break
    if raw is None:
        try:
            candidate = bytes.fromhex(s)
        except ValueError:
            candidate = b""
        if len(candidate) in (32, 64):
            raw = candidate
    if raw is None:
        raise ValueError(
            "CDP secret must be a PEM block or base64/hex Ed25519 key material "
            "(32-byte seed or 64-byte private key)"
        )
    return ed25519.Ed25519PrivateKey.from_private_bytes(raw[:32])


def _load_ed25519_private_key(key_secret: str) -> ed25519.Ed25519PrivateKey:
    """Template-parity name for _load_ed25519_key."""
    return _load_ed25519_key(key_secret)


def mint_cdp_jwt(
    key_id: str, key_secret: str, now: int | None = None, uris: list[str] | None = None
) -> str:
    """Mint a CDP EdDSA JWT for facilitator auth.

    Claim set verified live against the CDP facilitator: CDP
    requires the ``uris`` claim scoping the token to the exact
    endpoints (``POST <host><path>/verify`` etc.) — without it the
    API returns 401.
    """
    private_key = _load_ed25519_key(key_secret)
    ts = now if now is not None else int(time.time())
    header = {
        "alg": "EdDSA",
        "typ": "JWT",
        "kid": key_id,
        "nonce": secrets.token_hex(16),
    }
    claims = {
        "sub": key_id,
        "iss": "coinbase-cloud",
        "nbf": ts - 30,
        "exp": ts + 120,
    }
    if uris:
        claims["uris"] = list(uris)
    signing_input = (
        _b64url_nopad(json.dumps(header, separators=(",", ":")).encode())
        + "."
        + _b64url_nopad(json.dumps(claims, separators=(",", ":")).encode())
    ).encode("ascii")
    signature = private_key.sign(signing_input)
    return signing_input.decode("ascii") + "." + _b64url_nopad(signature)


# ---------------------------------------------------------------------------
# Facilitator client (x402 v1 + v2 HTTP API).
# ---------------------------------------------------------------------------


class FacilitatorUnavailable(Exception):
    """The facilitator could not be reached or answered badly. Fail closed."""


def _cdp_uris(include_supported: bool = False, base_url: str | None = None) -> list[str]:
    """Endpoint URIs the CDP JWT is scoped to (CDP requires the uris claim).

    CDP scopes each token to exact endpoints: a token minted for
    verify/settle gets 401 on GET /supported, so fee-payer
    discovery mints its token with include_supported=True.
    """
    stripped = (base_url or facilitator_url()).split("://", 1)[-1].rstrip("/")
    uris = [f"POST {stripped}/verify", f"POST {stripped}/settle"]
    if include_supported:
        uris.append(f"GET {stripped}/supported")
    return uris


def _facilitator_auth_headers(include_supported: bool = False) -> dict[str, str]:
    """Auth headers for the facilitator, env-driven and pluggable."""
    api_key = os.environ.get("X402_FACILITATOR_API_KEY", "").strip()
    if api_key:
        return {"X-API-Key": api_key}
    key_id = os.environ.get("CDP_API_KEY_ID", "").strip()
    key_secret = os.environ.get("CDP_API_KEY_SECRET", "").strip()
    if key_id and key_secret:
        uris = _cdp_uris(
            include_supported=include_supported,
            base_url=solana_facilitator_url() if include_supported else None,
        )
        return {"Authorization": f"Bearer {mint_cdp_jwt(key_id, key_secret, uris=uris)}"}
    # No auth configured (works for https://x402.org/facilitator testnet).
    return {}


def _facilitator_headers() -> dict:
    """Compat name for _facilitator_auth_headers (pre-port API)."""
    return _facilitator_auth_headers()


def _facilitator_url_for(requirements: dict) -> str:
    """Per-network facilitator routing: the Solana leg uses
    X402_FACILITATOR_URL_SOLANA when set, else the shared facilitator."""
    if requirements.get("network") == SOLANA_NETWORK:
        return solana_facilitator_url()
    return facilitator_url()


def _network_caip2(network: str) -> str:
    """CAIP-2 form of an internal network name, for v2 accepts entries."""
    if network == SOLANA_NETWORK:
        return SOLANA_CAIP2
    leg = EVM_LEGS.get(network)
    if leg is not None:
        return leg["caip2"]
    return NETWORK_CAIP2


def v2_accepts_entry(requirements: dict) -> dict:
    """One x402 v2 PaymentRequirements entry (foundation SDK shape).

    v2 renames the v1 fields: ``amount`` (not maxAmountRequired),
    CAIP-2 ``network``, ``asset`` = contract/mint address, plus
    maxTimeoutSeconds and the v1 ``extra`` passthrough (name/version
    on EVM, feePayer on Solana).
    """
    return {
        "scheme": requirements["scheme"],
        "network": _network_caip2(requirements["network"]),
        "amount": requirements["maxAmountRequired"],
        "asset": requirements["asset"],
        "payTo": requirements["payTo"],
        "maxTimeoutSeconds": requirements.get("maxTimeoutSeconds", MAX_TIMEOUT_SECONDS),
        "extra": requirements.get("extra") or {},
    }


def _https_url(url: str) -> str:
    """Canonicalize a resource URL to https (v2 resource identity)."""
    if url.startswith("http://"):
        return "https://" + url[len("http://") :]
    return url


def _resource_info(requirements: dict) -> dict:
    """The v2 ResourceInfo object for these requirements."""
    return {
        "url": _https_url(str(requirements.get("resource") or "")),
        "description": requirements.get("description") or "",
        "mimeType": "application/json",
    }


def _enrich_v2_payload(payment_payload: dict, requirements: dict) -> dict:
    """Return a v2 payload with resource/accepted/extensions.bazaar filled.

    The CDP Bazaar cataloger reads discovery metadata from the v2
    payload's ``extensions.bazaar`` + ``resource`` at settlement;
    clients that omit them (or omit ``accepted``) still settle, but
    their settlements would not refresh the catalog. Fill ONLY what
    the client omitted — client values are never overwritten.
    """
    enriched = dict(payment_payload)
    if not isinstance(enriched.get("resource"), dict):
        enriched["resource"] = _resource_info(requirements)
    if not isinstance(enriched.get("accepted"), dict):
        enriched["accepted"] = v2_accepts_entry(requirements)
    extensions = enriched.get("extensions")
    extensions = dict(extensions) if isinstance(extensions, dict) else {}
    if "bazaar" not in extensions:
        extension = _bazaar_extension_for_requirements(requirements)
        if extension is not None:
            extensions["bazaar"] = extension
    if extensions:
        enriched["extensions"] = extensions
    return enriched


def _log_extension_responses(resp: httpx.Response, operation: str) -> None:
    """Surface the CDP facilitator's EXTENSION-RESPONSES header.

    CDP reports Bazaar discovery outcomes ONLY in this header
    (base64 JSON; the ``bazaar`` key carries status success /
    processing / rejected plus ``rejectedReason``) — never in the
    JSON body. Logging it turns every verify/settle into a
    cataloging diagnostic. Never raises: diagnostics must never
    break a payment.
    """
    try:
        raw = resp.headers.get("extension-responses")
        if not raw:
            return
        try:
            decoded = json.loads(base64.b64decode(raw))
        except Exception:  # noqa: BLE001 — diagnostics must never break payments
            log.warning("x402 %s: unparseable EXTENSION-RESPONSES header", operation)
            return
        bazaar = decoded.get("bazaar") if isinstance(decoded, dict) else None
        if isinstance(bazaar, dict):
            # WARNING on purpose, not INFO: production runs plain
            # ``uvicorn trust.rest_app:app`` with no log config, so
            # app INFO never reaches the log stream. Discovery
            # verdicts are the canary's evidence — they must be
            # visible in Render logs.
            if bazaar.get("status") == "rejected":
                log.warning(
                    "x402 %s: bazaar discovery REJECTED: %s",
                    operation,
                    bazaar.get("rejectedReason"),
                )
            else:
                log.warning("x402 %s: bazaar discovery status=%s", operation, bazaar.get("status"))
    except Exception:  # noqa: BLE001 — belt and braces: never raise into payments
        log.warning("x402 %s: EXTENSION-RESPONSES logging failed", operation, exc_info=True)


def _facilitator_body(payment_payload: dict, requirements: dict) -> dict:
    """Shape the facilitator /verify + /settle request body by envelope.

    v1 payloads forward unchanged (v1 requirements, v1 envelope).
    v2 payloads forward as true v2: x402Version 2, v2-shaped
    requirements, and the payload enriched with
    resource/accepted/extensions.bazaar so the settlement carries
    the metadata the Bazaar cataloger reads.
    """
    if _payload_version(payment_payload) == X402_V2_VERSION:
        return {
            "x402Version": X402_V2_VERSION,
            "paymentPayload": _enrich_v2_payload(payment_payload, requirements),
            "paymentRequirements": v2_accepts_entry(requirements),
        }
    return {
        "x402Version": X402_VERSION,
        "paymentPayload": payment_payload,
        "paymentRequirements": requirements,
    }


async def resolve_solana_fee_payer() -> str | None:
    """Best-effort feePayer discovery from GET {facilitator}/supported.

    Cached on success. Any failure returns None (the Solana leg then
    drops with an ERROR log) — discovery must never crash a request.
    """
    global _solana_fee_payer_cache
    known = solana_fee_payer()
    if known:
        return known
    url = solana_facilitator_url().rstrip("/") + "/supported"
    try:
        async with httpx.AsyncClient(timeout=FACILITATOR_TIMEOUT_SECONDS) as client:
            resp = await client.get(url, headers=_facilitator_auth_headers(include_supported=True))
        data = resp.json()
    except Exception:
        log.warning("x402 solana fee payer discovery failed: %s unreachable", url)
        return None
    kinds = data.get("kinds") if isinstance(data, dict) else None
    if isinstance(kinds, list):
        for kind in kinds:
            if not isinstance(kind, dict):
                continue
            if kind.get("scheme") != SCHEME:
                continue
            network = str(kind.get("network", ""))
            if not network.startswith(SOLANA_NETWORK):
                continue
            extra = kind.get("extra") or {}
            fee_payer = extra.get("feePayer")
            if isinstance(fee_payer, str) and fee_payer:
                _solana_fee_payer_cache = fee_payer
                return fee_payer
    log.warning("x402 facilitator /supported lists no Solana fee payer")
    return None


async def facilitator_verify(payment_payload: dict, requirements: dict) -> dict:
    """POST {facilitator}/verify. Raises FacilitatorUnavailable on failure.

    Returns the facilitator's raw response dict (``isValid``,
    ``invalidReason``, ``payer``).
    """
    body = _facilitator_body(payment_payload, requirements)
    try:
        async with httpx.AsyncClient(timeout=FACILITATOR_TIMEOUT_SECONDS) as client:
            resp = await client.post(
                _facilitator_url_for(requirements).rstrip("/") + "/verify",
                json=body,
                headers=_facilitator_auth_headers(),
            )
    except httpx.HTTPError as exc:
        raise FacilitatorUnavailable(f"facilitator /verify unreachable: {exc}") from exc
    _log_extension_responses(resp, "/verify")
    try:
        data = resp.json()
    except ValueError as exc:
        raise FacilitatorUnavailable(f"facilitator /verify bad response: {exc}") from exc
    if not isinstance(data, dict) or "isValid" not in data:
        raise FacilitatorUnavailable("facilitator /verify malformed response")
    return data


async def facilitator_settle(payment_payload: dict, requirements: dict) -> dict:
    """POST {facilitator}/settle. Raises FacilitatorUnavailable on failure.

    Returns the facilitator's raw response dict (``success``,
    ``transaction``, ``payer``, ``errorReason``).
    """
    body = _facilitator_body(payment_payload, requirements)
    try:
        async with httpx.AsyncClient(timeout=FACILITATOR_TIMEOUT_SECONDS) as client:
            resp = await client.post(
                _facilitator_url_for(requirements).rstrip("/") + "/settle",
                json=body,
                headers=_facilitator_auth_headers(),
            )
    except httpx.HTTPError as exc:
        raise FacilitatorUnavailable(f"facilitator /settle unreachable: {exc}") from exc
    _log_extension_responses(resp, "/settle")
    try:
        data = resp.json()
    except ValueError as exc:
        raise FacilitatorUnavailable(f"facilitator /settle bad response: {exc}") from exc
    if not isinstance(data, dict):
        raise FacilitatorUnavailable("facilitator /settle malformed response")
    return data


def _settle_tx_hash(result: dict) -> str | None:
    for key in ("transaction", "txHash", "transactionHash", "hash"):
        value = result.get(key)
        if isinstance(value, str) and value:
            return value
    return None


def payment_response_header(settle_result: dict, requirements: dict) -> str:
    """The x402 v2 PAYMENT-RESPONSE header value for a settled payment.

    Standard base64 of the foundation SDK SettleResponse shape
    {success, transaction, network (CAIP-2), payer?}.
    """
    body: dict = {
        "success": True,
        "transaction": _settle_tx_hash(settle_result) or "",
        "network": _network_caip2(requirements["network"]),
    }
    payer = settle_result.get("payer")
    if isinstance(payer, str) and payer:
        body["payer"] = payer
    return base64.b64encode(json.dumps(body).encode()).decode()


# ---------------------------------------------------------------------------
# MPP (Machine Payments Protocol) — evm charge intent, authorization type.
#
# Specs: draft-httpauth-payment-01 (core) + draft-evm-charge-00 (evm
# method). The challenge rides in a ``WWW-Authenticate: Payment`` header
# alongside the canonical x402 402 body; the credential returns in
# ``Authorization: Payment <base64url JSON>``. Only the "authorization"
# credential type is accepted: it carries the same EIP-3009 USDC-on-Base
# authorization the x402 path settles, so verification and settlement reuse
# the CDP facilitator (the same trust anchor as x402) — signature
# recovery, balance, submission, and Transfer-log checks are the
# facilitator's, exactly as on the x402 path. "permit2"/"transaction"/
# "hash" credentials would need settlement infrastructure this server
# deliberately does not run, so they are not advertised or accepted.
#
# Challenge binding is stateful (the core spec allows implementation-
# defined mechanisms, including server-side storage): every issued
# challenge is stored with its full parameter set, and a credential must
# echo it exactly. No HMAC secret is needed, so MPP adds no new secret
# env. Challenges live MPP_CHALLENGE_TTL_SECONDS (300s, matching the
# replay-claim TTL) and are consumed on first successful verification.
# ---------------------------------------------------------------------------

_KECCAK_RC = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)
# Rotation offsets r[x][y], lane index x + 5*y.
_KECCAK_RHO = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)
_MASK64 = (1 << 64) - 1


def _keccak_f1600(state: list[int]) -> None:
    """One Keccak-f[1600] permutation (24 rounds), in place."""

    def rot(value: int, shift: int) -> int:
        if shift == 0:
            return value
        return ((value << shift) | (value >> (64 - shift))) & _MASK64

    for rc in _KECCAK_RC:
        # Theta
        c = [
            state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20]
            for x in range(5)
        ]
        d = [c[(x - 1) % 5] ^ rot(c[(x + 1) % 5], 1) for x in range(5)]
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] ^= d[x]
        # Rho + Pi
        b = [0] * 25
        for x in range(5):
            for y in range(5):
                b[y + 5 * ((2 * x + 3 * y) % 5)] = rot(state[x + 5 * y], _KECCAK_RHO[x][y])
        # Chi
        for x in range(5):
            for y in range(5):
                state[x + 5 * y] = b[x + 5 * y] ^ (
                    (~b[((x + 1) % 5) + 5 * y] & _MASK64) & b[((x + 2) % 5) + 5 * y]
                )
        # Iota
        state[0] ^= rc


def _keccak256(data: bytes) -> bytes:
    """Keccak-256 (original Keccak padding, NOT FIPS SHA3-256).

    Hand-rolled because no Keccak implementation is available in the
    pinned dependency set (hashlib.sha3_256 is FIPS SHA-3, a different
    padding and different digests) and the MPP evm spec binds the EIP-3009
    nonce to keccak256(challenge.id || challenge.realm). The MPP spec
    requires this check, so it cannot be skipped; ~40 lines with test
    vectors beats a new dependency for one hash.
    """
    rate = 136  # 1088-bit rate for Keccak-256
    state = [0] * 25
    # Multi-rate padding pad10*1 with the Keccak 0x01 domain suffix.
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for lane in range(rate // 8):
            state[lane] ^= int.from_bytes(block[lane * 8 : lane * 8 + 8], "little")
        _keccak_f1600(state)
    digest = bytearray()
    while len(digest) < 32:
        for lane in range(rate // 8):
            digest += state[lane].to_bytes(8, "little")
            if len(digest) >= 32:
                break
        if len(digest) < 32:
            _keccak_f1600(state)
    return bytes(digest[:32])


def _jcs_dumps(obj: dict) -> str:
    """JSON Canonicalization Scheme (RFC 8785) for our request objects.

    Our MPP request values are strings, small integers, and nested
    dicts/lists with ASCII keys, for which sorted-keys compact JSON is
    byte-identical to full JCS (key order by UTF-16 code units equals
    ASCII order; no floats, no non-ASCII). Keep values in that class.
    """
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _rfc3339(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_rfc3339(value: str) -> float | None:
    try:
        parsed = datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None
    return parsed.timestamp()


def _auth_param(value: str) -> str:
    """Quote an HTTP auth-param value (quoted-string, RFC 9110)."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


# In-memory fallback for MPP challenge bindings when the billing DB is
# unreachable (mirrors the replay-cache fallback: availability first,
# still correct within this process).
_mpp_challenges_memory: dict[str, dict] = {}
_mpp_challenges_lock = threading.Lock()


def _store_mpp_challenge(record: dict) -> None:
    try:
        billing.store_mpp_challenge(record)
        return
    except Exception:  # noqa: BLE001 — DB failure must not break payments
        log.warning("MPP challenge-store DB unavailable; using in-memory fallback")
    now = time.time()
    with _mpp_challenges_lock:
        for cid, existing in list(_mpp_challenges_memory.items()):
            if existing["expires_at"] <= now:
                del _mpp_challenges_memory[cid]
        _mpp_challenges_memory[record["id"]] = record


def _get_mpp_challenge(challenge_id: str) -> dict | None:
    try:
        return billing.get_mpp_challenge(challenge_id)
    except Exception:  # noqa: BLE001 — DB failure must not break payments
        log.warning("MPP challenge-store DB unavailable; using in-memory fallback")
    with _mpp_challenges_lock:
        return _mpp_challenges_memory.get(challenge_id)


def _consume_mpp_challenge(challenge_id: str) -> None:
    try:
        billing.consume_mpp_challenge(challenge_id)
        return
    except Exception:  # noqa: BLE001 — DB failure must not break payments
        log.warning("MPP challenge-store DB unavailable; using in-memory fallback")
    with _mpp_challenges_lock:
        _mpp_challenges_memory.pop(challenge_id, None)


def mpp_request_object(requirements: dict) -> dict:
    """The MPP evm charge ``request`` object for these requirements."""
    return {
        "amount": requirements["maxAmountRequired"],
        "currency": requirements["asset"],
        "recipient": requirements["payTo"],
        "description": requirements.get("description") or "",
        "methodDetails": {
            "chainId": BASE_CHAIN_ID,
            "permit2Address": PERMIT2_ADDRESS,
            "credentialTypes": list(MPP_CREDENTIAL_TYPES),
            "decimals": USDC_DECIMALS,
        },
    }


def mpp_challenge_header(requirements: dict, now: float | None = None) -> str:
    """Build (and store the binding for) a WWW-Authenticate: Payment value."""
    now = now if now is not None else time.time()
    resource = _resource_info(requirements)
    realm = urllib.parse.urlparse(resource["url"]).hostname or resource["url"]
    request_b64 = _b64url(_jcs_dumps(mpp_request_object(requirements)).encode())
    expires_at = now + MPP_CHALLENGE_TTL_SECONDS
    expires = _rfc3339(expires_at)
    challenge_id = secrets.token_urlsafe(32)
    _store_mpp_challenge(
        {
            "id": challenge_id,
            "realm": realm,
            "method": MPP_METHOD,
            "intent": MPP_INTENT,
            "request_b64": request_b64,
            "expires": expires,
            "expires_at": expires_at,
            "resource": resource["url"],
            "amount": requirements["maxAmountRequired"],
            "recipient": requirements["payTo"],
            "currency": requirements["asset"],
            "chain_id": BASE_CHAIN_ID,
        }
    )
    description = requirements.get("description") or ""
    return (
        f"Payment id={_auth_param(challenge_id)}, realm={_auth_param(realm)}, "
        f"method={_auth_param(MPP_METHOD)}, intent={_auth_param(MPP_INTENT)}, "
        f"expires={_auth_param(expires)}, description={_auth_param(description)}, "
        f"request={_auth_param(request_b64)}"
    )


def _is_payment_authorization(raw: str) -> bool:
    """True when an Authorization header carries the MPP Payment scheme."""
    parts = raw.strip().split(None, 1)
    return len(parts) == 2 and parts[0].lower() == "payment"


def decode_mpp_credential(raw: str) -> dict:
    """Decode an ``Authorization: Payment ...`` credential.

    Raises ValueError on any malformation. Returns the credential dict
    with ``challenge`` and ``payload`` objects (shape-checked here; the
    binding/terms checks live in verify_mpp_credential).
    """
    parts = raw.strip().split(None, 1)
    if len(parts) != 2 or parts[0].lower() != "payment":
        raise ValueError("Authorization is not a Payment credential")
    token = parts[1].strip()
    try:
        padded = token + "=" * (-len(token) % 4)
        data = base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError) as exc:
        raise ValueError(f"MPP credential is not valid base64url: {exc}") from exc
    try:
        credential = json.loads(data)
    except json.JSONDecodeError as exc:
        raise ValueError(f"MPP credential is not valid JSON: {exc}") from exc
    if not isinstance(credential, dict):
        raise ValueError("MPP credential must be a JSON object")
    if not isinstance(credential.get("challenge"), dict):
        raise ValueError("MPP credential missing challenge")
    if not isinstance(credential.get("payload"), dict):
        raise ValueError("MPP credential missing payload")
    return credential


def verify_mpp_credential(
    credential: dict, requirements: dict, now: float | None = None
) -> tuple[dict | None, str | None]:
    """Verify an MPP credential against its stored challenge + our terms.

    Returns (payload, None) on success — payload is the x402 v2-shaped
    payment payload the facilitator path consumes — or (None, reason).
    Implements the MPP evm spec's server-side MUSTs that are local:
    challenge binding + echo match, expiry, terms match (recipient,
    exact amount, currency, chainId), authorization nonce bound to
    keccak256(challenge.id || challenge.realm), validity window. The
    remaining MUSTs (signature recovery, balance, submission, receipt,
    Transfer log) are delegated to the facilitator, the same trust
    anchor as the x402 path. The challenge is NOT consumed here; the
    caller consumes it when the replay claim lands.
    """
    now = now if now is not None else time.time()
    challenge = credential["challenge"]
    challenge_id = challenge.get("id")
    if not isinstance(challenge_id, str) or not challenge_id:
        return None, "MPP challenge id missing"
    record = _get_mpp_challenge(challenge_id)
    if record is None:
        return None, "unknown MPP challenge"
    # Binding: the echoed challenge must match what we issued, exactly.
    if (
        challenge.get("realm") != record["realm"]
        or challenge.get("method") != record["method"]
        or challenge.get("intent") != record["intent"]
        or challenge.get("request") != record["request_b64"]
        or challenge.get("expires") != record["expires"]
    ):
        return None, "MPP challenge echo mismatch"
    if now >= float(record["expires_at"]):
        return None, "MPP challenge expired"
    # Terms: the stored challenge must still describe THIS request's price
    # (a challenge minted for a cheaper resource must not pay for this one).
    if (
        str(record["amount"]) != str(requirements["maxAmountRequired"])
        or str(record["recipient"]).lower() != requirements["payTo"].lower()
        or str(record["currency"]).lower() != requirements["asset"].lower()
        or int(record["chain_id"]) != BASE_CHAIN_ID
    ):
        return None, "MPP challenge terms mismatch"
    payload = credential["payload"]
    if payload.get("type") != "authorization":
        return None, "unsupported MPP credential type"
    if str(payload.get("to", "")).lower() != str(record["recipient"]).lower():
        return None, "authorization recipient mismatch"
    try:
        value = int(str(payload.get("value", "")))
        valid_after = int(str(payload.get("validAfter", "")))
        valid_before = int(str(payload.get("validBefore", "")))
    except (TypeError, ValueError):
        return None, "invalid authorization fields"
    # MPP charge is exact-amount: value MUST equal the requested amount.
    if value != int(str(record["amount"])):
        return None, "authorization value mismatch"
    if not (valid_after <= now < valid_before):
        return None, "authorization outside validity window"
    # The authorization must die with the challenge. This also bounds the
    # replay-claim coverage: expires <= issued+300 <= claim_time+300, so
    # the 300s claim TTL always outlives the authorization (M-1), even
    # though MPP clients set validAfter to "0".
    if valid_before > float(record["expires_at"]):
        return None, "authorization validity exceeds challenge expiry"
    nonce = payload.get("nonce")
    expected_nonce = "0x" + _keccak256((challenge_id + record["realm"]).encode()).hex()
    if not isinstance(nonce, str) or nonce.lower() != expected_nonce:
        return None, "MPP nonce mismatch"
    signature = payload.get("signature")
    if not isinstance(signature, str) or not signature.startswith("0x") or len(signature) != 132:
        return None, "missing signature"
    try:
        bytes.fromhex(signature[2:])
    except ValueError:
        return None, "missing signature"
    signer = payload.get("from")
    if not isinstance(signer, str) or not signer:
        return None, "missing authorization signer"
    internal: dict = {
        "x402Version": X402_V2_VERSION,
        "resource": _resource_info(requirements),
        "accepted": v2_accepts_entry(requirements),
        "payload": {
            "signature": signature,
            "authorization": {
                "from": signer,
                "to": payload["to"],
                "value": str(value),
                "validAfter": str(valid_after),
                "validBefore": str(valid_before),
                "nonce": nonce,
            },
        },
    }
    extension = _bazaar_extension_for_requirements(requirements)
    if extension is not None:
        internal["extensions"] = {"bazaar": extension}
    return internal, None


def mpp_receipt_header(challenge_id: str, tx_hash: str, now: float | None = None) -> str:
    """The MPP Payment-Receipt header value for a settled MPP payment."""
    receipt = {
        "method": MPP_METHOD,
        "challengeId": challenge_id,
        "reference": tx_hash,
        "status": "success",
        "timestamp": _rfc3339(now if now is not None else time.time()),
        "chainId": BASE_CHAIN_ID,
    }
    return _b64url(json.dumps(receipt).encode())


# ---------------------------------------------------------------------------
# Canonical 402 challenge body.
# ---------------------------------------------------------------------------
# A true x402 v2 PaymentRequired (x402Version 2, resource object,
# accepts[] array of v2 entries) with the v1 ``paymentRequirements``
# retained alongside for v1 clients. The v2 ``accepts`` entries are
# derived from the v1 requirements so the two can never drift apart.

CHALLENGE_MESSAGE = (
    "This endpoint requires an x402 USDC micropayment on Base. "
    "Send a PAYMENT-SIGNATURE header (x402 v2) or an X-Payment header "
    "(x402 v1) with a base64-encoded signed EIP-3009 authorization "
    "('exact' scheme)."
)

CHALLENGE_MESSAGE_SOLANA = (
    "This endpoint requires an x402 USDC micropayment on Solana. "
    "Send a PAYMENT-SIGNATURE header (x402 v2) or an X-Payment header "
    "(x402 v1) with a base64-encoded 'exact' scheme payment: a "
    "partially-signed transaction with ComputeBudget SetComputeUnitLimit "
    "+ SetComputeUnitPrice instructions followed by a TransferChecked "
    "instruction (3-6 instructions total)."
)

CHALLENGE_MESSAGE_MULTI = (
    "This endpoint requires an x402 USDC micropayment (Base or Solana). "
    "Send a PAYMENT-SIGNATURE header (x402 v2) or an X-Payment header "
    "(x402 v1) with a base64-encoded 'exact' scheme payment for one of "
    "the accepted networks."
)

UPGRADE_HINT = (
    "Resend this request with a signed PAYMENT-SIGNATURE (x402 v2) or "
    "X-Payment (x402 v1) header to pay per call via x402, or subscribe "
    "for $9/mo (includes $10 of API calls) and send the subscriber "
    "key as X-Subscriber-Key."
)


def _network_display(network: str) -> str:
    """Human network name for challenge copy."""
    if network == SOLANA_NETWORK:
        return "Solana"
    leg = EVM_LEGS.get(network)
    return leg["display"] if leg else network


def _challenge_message(entries: list[dict]) -> str:
    """Default challenge copy for these requirements entries.

    Single-leg Base/Solana challenges keep their historical copy;
    multi-leg copy names the accepted networks dynamically.
    """
    if len(entries) == 1:
        network = entries[0].get("network")
        if network == SOLANA_NETWORK:
            return CHALLENGE_MESSAGE_SOLANA
        if network == NETWORK:
            return CHALLENGE_MESSAGE
        return (
            f"This endpoint requires an x402 USDC micropayment on "
            f"{_network_display(str(network))}. Send a PAYMENT-SIGNATURE "
            "header (x402 v2) with a base64-encoded signed EIP-3009 "
            "authorization ('exact' scheme)."
        )
    names = [_network_display(str(entry.get("network"))) for entry in entries]
    joined = " or ".join(names) if len(names) == 2 else ", ".join(names[:-1]) + f" or {names[-1]}"
    return (
        f"This endpoint requires an x402 USDC micropayment ({joined}). "
        "Send a PAYMENT-SIGNATURE header (x402 v2) or an X-Payment header "
        "(x402 v1) with a base64-encoded 'exact' scheme payment for one of "
        "the accepted networks."
    )


FACILITATOR_DOWN_MESSAGE = "Payment verification is temporarily unavailable; try again."


def challenge_content(
    error: str,
    requirements: dict | list[dict],
    reason: str | None = None,
    message: str | None = None,
) -> dict:
    """Build the canonical 402 body for an x402 payment rejection.

    The body is a true x402 v2 PaymentRequired (x402-foundation/x402
    SDK shape): ``x402Version`` 2, a ``resource`` object, and
    ``accepts`` as an ARRAY of v2 PaymentRequirements entries. The
    v1 ``paymentRequirements`` block is retained alongside so v1
    clients keep working unchanged. ``error`` is one of
    ``payment_required`` / ``payment_invalid`` /
    ``duplicate_payment`` (or a repo-specific 402 code like
    ``free_tier_exhausted``); ``reason`` carries the detail when
    known; ``message`` overrides the default challenge text.
    ``upgrade_hint`` (Card 46 continuity field) points at the
    subscriber alternative.

    ``requirements`` is a single requirements dict or a list of
    per-network dicts; ``accepts`` carries one v2 entry per network.
    """
    if isinstance(requirements, list):
        entries = requirements
        multi = len(entries) > 1
    else:
        entries = [requirements]
        multi = False
    default_message = _challenge_message(entries)
    # The v1 block lists only legs the facilitator settles in v1
    # (Base/Solana); v2-only legs (Arbitrum/Polygon) must never be
    # offered to v1 clients, who would build payments CDP cannot
    # settle.
    v1_entries = [entry for entry in entries if _v1_capable(str(entry.get("network")))]
    content: dict = {
        "error": error,
        "message": message or default_message,
        "upgrade_hint": UPGRADE_HINT,
        "x402Version": X402_V2_VERSION,
        "resource": _resource_info(entries[0]),
        "accepts": [v2_accepts_entry(entry) for entry in entries],
        # v1 clients need this to build a valid payment.
        "paymentRequirements": v1_entries if multi else (v1_entries[0] if v1_entries else []),
    }
    # Bazaar discovery metadata (additive; one block describes the
    # resource — identical across network legs).
    extension = _bazaar_extension_for_requirements(entries[0])
    if extension is not None:
        content["extensions"] = {"bazaar": extension}
    if reason:
        content["reason"] = reason
    return content


def challenge_headers(content: dict, requirements: dict | list[dict]) -> dict[str, str]:
    """Headers for a 402 challenge response.

    PAYMENT-REQUIRED carries the base64-encoded v2 PaymentRequired
    (the foundation SDK's encodePaymentRequiredHeader: standard
    base64) — the header strict v2 checkers decode.
    WWW-Authenticate: x402 names the scheme for generic HTTP clients.
    The MPP Payment challenge is appended separately by
    _challenge_response (a second WWW-Authenticate value) when MPP is
    effective-enabled.
    """
    required = {
        "x402Version": X402_V2_VERSION,
        "resource": content["resource"],
        "accepts": content["accepts"],
    }
    if "extensions" in content:
        required["extensions"] = content["extensions"]
    if content.get("reason"):
        required["error"] = content["reason"]
    return {
        "PAYMENT-REQUIRED": base64.b64encode(json.dumps(required).encode()).decode(),
        "WWW-Authenticate": "x402",
    }


def _base_requirements(requirements: dict | list[dict]) -> dict | None:
    """The Base-leg requirements from a dict-or-list, for the MPP challenge."""
    entries = requirements if isinstance(requirements, list) else [requirements]
    for entry in entries:
        if entry.get("network") == NETWORK:
            return entry
    return None


def _challenge_response(content: dict, requirements: dict | list[dict]) -> JSONResponse:
    """A 402 JSONResponse with v2 headers (+ MPP challenge when enabled)."""
    response = JSONResponse(
        status_code=402,
        content=content,
        headers=challenge_headers(content, requirements),
    )
    if mpp_effective_enabled():
        base = _base_requirements(requirements)
        if base is not None:
            # Second WWW-Authenticate value: the MPP Payment challenge,
            # alongside (never replacing) the x402 challenge.
            response.headers.append("www-authenticate", mpp_challenge_header(base))
    return response


def _is_mcp_path(path: str) -> bool:
    return (
        path == "/mcp"
        or path.startswith("/mcp/")
        or path == "/paid/mcp"
        or path.startswith("/paid/mcp/")
    )


def _error_response(path: str, status_code: int, content: dict) -> JSONResponse:
    """REST error shape on REST paths; JSON-RPC envelope on /mcp.

    The 402 payment challenges deliberately keep the x402 wire shape on
    every path (the x402 protocol and the CDP Bazaar catalog depend on
    it); only the non-payment 429/503 errors are enveloped for MCP.
    """
    if _is_mcp_path(path):
        code = -32000 if status_code == 429 else -32603
        data = {k: v for k, v in content.items() if k != "message"}
        error: dict = {"code": code, "message": content.get("message", "Error")}
        if data:
            error["data"] = data
        return JSONResponse(
            status_code=status_code,
            content={"jsonrpc": "2.0", "id": None, "error": error},
        )
    return JSONResponse(status_code=status_code, content=content)


def payment_required_response(
    requirements: dict | list[dict], reason: str | None = None
) -> JSONResponse:
    return _challenge_response(
        challenge_content("payment_required", requirements, reason), requirements
    )


def payment_invalid_response(requirements: dict | list[dict], reason: str) -> JSONResponse:
    return _challenge_response(
        challenge_content("payment_invalid", requirements, reason), requirements
    )


def free_tier_exhausted_response(usage: dict, requirements: dict | list[dict]) -> JSONResponse:
    """HTTP 402 when the monthly free credit bucket is exhausted.

    Deliberately 402, NOT 429: 429 stays exclusive to the subscriber
    fair-use cap (``subscriber_monthly_cap_exceeded``). The body
    carries the same canonical x402 payment challenge so the caller
    can pay per call immediately, plus the free-tier usage fields.
    ``usage`` is ``billing.record_free_tier_usage``'s return
    (``reset_at`` key).
    """
    content = challenge_content(
        "free_tier_exhausted",
        requirements,
        message=(
            f"Free tier exhausted: {usage['credits_used']} of {usage['free_limit']} "
            f"free credits used this month (resets {usage['reset_at']}). "
            "Pay per call with x402 or subscribe for $9/mo ($10 of calls included)."
        ),
    )
    content.update(
        {
            "credits_used": usage["credits_used"],
            "free_limit": usage["free_limit"],
            "resets_at": usage["reset_at"],
        }
    )
    return _challenge_response(content, requirements)


def subscriber_limit_response(usage: dict, path: str = "") -> JSONResponse:
    """HTTP 429 for a subscriber key that exceeded its monthly fair-use cap.

    Never silently serves: the body carries the credit cap, the
    current credit usage, the reset date (first of next month, UTC),
    and the x402 per-call fallback so the subscriber can keep
    working right now. ``usage`` is
    ``billing.record_subscriber_usage``'s return (``reset_at`` key).
    """
    return _error_response(
        path,
        429,
        {
            "error": "subscriber_monthly_cap_exceeded",
            "message": (
                f"Monthly fair-use credit cap reached: {usage['credits_used']} of "
                f"{usage['credit_limit']} credits used. Your allowance resets "
                f"on {usage['reset_at']}. You can keep using this endpoint "
                "right now by paying per call with x402 — resend the request "
                "without X-Subscriber-Key and include a signed PAYMENT-SIGNATURE "
                "(x402 v2) or X-Payment (x402 v1) header."
            ),
            "credits_used": usage["credits_used"],
            "credit_limit": usage["credit_limit"],
            "resets_at": usage["reset_at"],
        },
    )


# --------------------------------------------------------------------------
# Client IP (free-tier bucket key), proxy-aware
# --------------------------------------------------------------------------

_CLOUDFLARE_NETWORKS = tuple(
    ipaddress.ip_network(cidr)
    for cidr in (
        # IPv4
        "173.245.48.0/20",
        "103.21.244.0/22",
        "103.22.200.0/22",
        "103.31.4.0/22",
        "141.101.64.0/18",
        "108.162.192.0/18",
        "190.93.240.0/20",
        "188.114.96.0/20",
        "197.234.240.0/22",
        "198.41.128.0/17",
        "162.158.0.0/15",
        "104.16.0.0/13",
        "104.24.0.0/14",
        "172.64.0.0/13",
        "131.0.72.0/22",
        # IPv6
        "2400:cb00::/32",
        "2606:4700::/32",
        "2803:f800::/32",
        "2405:b500::/32",
        "2405:8100::/32",
        "2a06:98c0::/29",
        "2c0f:f248::/32",
    )
)


def _peer_is_cloudflare(peer: str) -> bool:
    """True when the direct TCP peer is a Cloudflare edge IP."""
    try:
        addr = ipaddress.ip_address(peer)
    except ValueError:
        return False
    return any(addr in net for net in _CLOUDFLARE_NETWORKS)


def client_ip(request: Request) -> str:
    """Client IP for the monthly free credit bucket, proxy-aware.

    Render terminates TLS at its proxy and appends the original
    client address to ``X-Forwarded-For``; the first entry is
    trusted ONLY when the direct TCP peer is a non-global address
    (i.e. we really are behind the proxy). A client connecting
    directly always has a global peer address, so a spoofed XFF from
    a direct connection is ignored — the bucket cannot be reset at
    will by rotating the header. An unparseable peer (the
    TestClient's ``"testclient"``) means a test harness, where XFF
    is trusted as before.

    When the domain is proxied through Cloudflare, the direct TCP
    peer is a Cloudflare edge IP and ``CF-Connecting-IP`` carries
    the real client address — trusted ONLY for verifiably Cloudflare
    peers, so spoofing from any other peer is impossible. The bucket
    stores only the SHA-256 of this value, never the raw IP.
    """
    peer = request.client.host if request.client else ""
    if _peer_is_cloudflare(peer):
        cf_ip = request.headers.get("cf-connecting-ip", "").strip()
        if cf_ip:
            try:
                ipaddress.ip_address(cf_ip)
                return cf_ip
            except ValueError:
                pass  # garbage header: fall through to existing logic
    xff = request.headers.get("x-forwarded-for", "")
    try:
        behind_proxy = not ipaddress.ip_address(peer).is_global
    except ValueError:
        behind_proxy = True  # test harness (e.g. TestClient): no real peer
    if behind_proxy and xff:
        first = xff.split(",")[0].strip()
        if first:
            try:
                ipaddress.ip_address(first)
                return first
            except ValueError:
                pass  # garbage XFF value: fall through to the peer
    return peer or "unknown"


# --------------------------------------------------------------------------
# Price resolution + request classification
# --------------------------------------------------------------------------


def _is_mcp_path(path: str) -> bool:
    return path == "/mcp" or path.startswith("/mcp/")


async def _jsonrpc_method(request: Request) -> str | None:
    """JSON-RPC method of a POST body, or None (unparseable/non-object)."""
    try:
        data = json.loads(await request.body())
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict):
        return None
    method = data.get("method")
    return method if isinstance(method, str) else None


def _is_discovery_method(method: str | None) -> bool:
    return method in EXEMPT_JSONRPC_METHODS or (
        isinstance(method, str) and method.startswith("notifications/")
    )


async def _mcp_tool_name(request: Request) -> str | None:
    """Tool name for an MCP tools/call POST (best-effort; None otherwise)."""
    try:
        data = json.loads(await request.body())
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(data, dict) or data.get("method") != "tools/call":
        return None
    params = data.get("params")
    if not isinstance(params, dict):
        return None
    name = params.get("name")
    return name if isinstance(name, str) else None


def _classified(
    kind: str,
    price: Decimal | None,
    tool: str | None,
    *,
    description: str = "",
    bazaar_tool: str | None = None,
    method_mismatch: bool = False,
) -> dict:
    return {
        "kind": kind,
        "price": price,
        "description": description,
        "tool": tool,
        "bazaar_tool": bazaar_tool,
        "method_mismatch": method_mismatch,
        # Compat fields for the pre-port _classify_request shape.
        "priced": kind == "paid",
    }


async def _classify_request(request: Request) -> dict:
    """Classify a request for metering + usage analytics.

    Kinds:
    * ``discovery`` — JSON-RPC discovery (free; counted free/0)
    * ``free`` — a known $0 tool/route (serves free; counted free/0)
    * ``paid`` — a priced call (subscriber / x402 / free-tier flow)
    * ``unknown`` — no route serves this path (pass through to the
      router's 404; NEVER challenged, so no payer can settle into a
      404 — this covers unknown ``/paid/*`` paths)

    The price always comes from the single per-tool price map
    (``tool_price_usdc``). Unparseable MCP bodies fall back to the
    default price, never a 500 (the MCP layer itself serves the
    error response).
    """
    path = request.url.path

    path_tool = _per_tool_name(path)
    if path_tool is not None:
        # Per-tool URL: the path fixes the tool and its price,
        # whatever the body carries (empty-body probes included).
        # Discovery methods still resolve free so initialize /
        # tools/list work pre-payment, as on /mcp — the single-tool
        # mount behind this URL is a real MCP endpoint, and a client
        # must be able to handshake before it can pay.
        if request.method == "POST" and _is_discovery_method(await _jsonrpc_method(request)):
            return _classified("discovery", None, "mcp_discovery")
        price = tool_price_usdc(path_tool)
        kind = "paid" if price > 0 else "free"
        return _classified(
            kind,
            price,
            path_tool,
            description=TOOL_DESCRIPTIONS[path_tool],
            bazaar_tool=path_tool if kind == "paid" else None,
            method_mismatch=request.method not in ("POST", "GET", "DELETE"),
        )

    if _is_mcp_path(path):
        if request.method != "POST":
            return _classified("discovery", None, "mcp_discovery")
        try:
            body = json.loads(await request.body())
        except (ValueError, UnicodeDecodeError):
            body = None
        if not isinstance(body, dict):
            price = default_price_usdc()
            return _classified("paid", price, "mcp_request", description="mcp request")
        method = body.get("method")
        if _is_discovery_method(method if isinstance(method, str) else None):
            return _classified("discovery", None, "mcp_discovery")
        if method == "tools/call":
            params = body.get("params")
            tool = params.get("name") if isinstance(params, dict) else None
            if isinstance(tool, str) and tool in TOOL_PRICE_DEFAULTS:
                price = tool_price_usdc(tool)
                kind = "paid" if price > 0 else "free"
                return _classified(
                    kind,
                    price,
                    tool,
                    description=TOOL_DESCRIPTIONS[tool],
                    bazaar_tool=tool if kind == "paid" else None,
                )
            price = default_price_usdc()
            return _classified(
                "paid", price, "mcp_tools/call", description=f"mcp tools/call {tool!r}"
            )
        price = default_price_usdc()
        label = f"mcp:{method}" if isinstance(method, str) else "mcp_request"
        return _classified("paid", price, label, description=f"mcp {method}")

    route = _rest_route(path)
    if route is not None:
        tool, expected_method, _is_alias = route
        price = tool_price_usdc(tool)
        kind = "paid" if price > 0 else "free"
        return _classified(
            kind,
            price,
            tool,
            description=TOOL_DESCRIPTIONS[tool],
            bazaar_tool=tool if kind == "paid" else None,
            method_mismatch=request.method != expected_method,
        )

    # Unknown path (including unknown /paid/*): unservable, never
    # challenged, never counted — the router answers 404.
    return _classified("unknown", None, None)


async def _resolve_price(request: Request) -> Decimal | None:
    """Resolve the price for this request. None = no charge applies.

    Discovery and unknown paths resolve to None; free tools resolve
    to Decimal(0); paid calls resolve to their list price.
    """
    classified = await _classify_request(request)
    if classified["kind"] in ("discovery", "unknown"):
        return None
    return classified["price"]


def _safe_record(tool: str, plan_type: str, credits: float) -> None:
    """Roll one served call into usage analytics. Never breaks serving.

    Analytics is best-effort observability: a DB hiccup is logged
    and the request still serves.
    """
    try:
        billing.record_usage_rollup(tool, plan_type, credits)
    except Exception:  # noqa: BLE001
        log.warning("usage analytics record failed", exc_info=True)


# --------------------------------------------------------------------------
# Middleware
# --------------------------------------------------------------------------


class X402PaymentMiddleware(BaseHTTPMiddleware):
    """Metering: subscriber key -> x402/MPP per-call -> monthly free bucket.

    Order per request (all at this one hook point, REST + MCP alike):
      1. valid ``X-Subscriber-Key`` -> subscriber path (monthly
         credit cap, 429 ``subscriber_monthly_cap_exceeded``);
      2. payment credential (PAYMENT-SIGNATURE v2, X-Payment v1/v2,
         or — when MPP is effective-enabled — ``Authorization:
         Payment`` MPP evm charge) -> facilitator verify/settle flow
         (exempt from every cap; first present credential wins, with
         the MPP branch taking precedence when presented, mirroring
         search-mcp);
      3. else -> monthly free credit bucket keyed by client IP (402
         ``free_tier_exhausted`` when spent; ``FREE_TIER_ENABLED=
         false`` skips straight to the x402 402 challenge);
         ``/paid/*`` aliases never draw from the bucket;
      4. free tools ($0), exempt/discovery paths serve free;
         ``/billing/*`` is never metered and never counted;
         unknown paths (including unknown ``/paid/*``) pass through
         unchallenged to the router's 404.

    Every served call on a metered path is rolled into
    ``usage_daily`` (free/subscriber/x402), best-effort — analytics
    never breaks serving. MPP-paid calls roll up as ``x402`` (same
    facilitator settlement, same list price).
    """

    async def dispatch(self, request: Request, call_next):  # noqa: ANN001, ANN202
        path = request.url.path
        if any(path == p or path.startswith(p + "/") for p in EXEMPT_PREFIXES):
            return await call_next(request)
        if path == "/billing" or path.startswith("/billing/"):
            # Billing/admin flow has its own enablement logic: never
            # x402-gated, never free-tiered, never counted.
            return await call_next(request)
        if request.method == "GET" and (_is_mcp_path(path) or _per_tool_name(path) is not None):
            # MCP discovery/info GETs stay free; counted as free/0.
            _safe_record("mcp_discovery", "free", 0.0)
            return await call_next(request)
        if not x402_effective_enabled():
            # Payments off: everything serves; metered paths counted
            # as free/0, unknown paths uncounted.
            classified = await _classify_request(request)
            if classified["kind"] != "unknown":
                _safe_record(classified["tool"], "free", 0.0)
            return await call_next(request)

        # Stripe subscriber bypass: valid key -> no per-call charge,
        # but the monthly fair-use CREDIT cap still applies (see
        # billing.record_subscriber_usage). The cost of this call is
        # derived from the same per-tool price map the x402 flow
        # charges from — no duplicated price table. Invalid/expired
        # key falls through to the normal x402 flow (not an error).
        # x402 per-call payers are never capped.
        sub_key = request.headers.get("x-subscriber-key", "").strip()
        if sub_key and billing.valid_subscriber_key(sub_key):
            classified = await _classify_request(request)
            price = classified["price"]
            cost = price_to_credits(price) if classified["kind"] == "paid" and price else 0.0
            usage = billing.record_subscriber_usage(sub_key, cost)
            if not usage["allowed"]:
                return subscriber_limit_response(usage, path)
            response = await call_next(request)
            if classified["kind"] != "unknown":
                _safe_record(classified["tool"], "subscriber", cost)
            return response

        classified = await _classify_request(request)
        if classified["kind"] == "unknown":
            # No route serves this path (unknown /paid/* included):
            # never challenged, so no payer can settle into a 404.
            return await call_next(request)
        if classified["kind"] == "discovery":
            response = await call_next(request)
            _safe_record(classified["tool"], "free", 0.0)
            return response
        if classified["kind"] == "free":
            # $0 tool/route: always free, even with the free tier
            # killed — free verification is the adoption lever.
            response = await call_next(request)
            _safe_record(classified["tool"], "free", 0.0)
            return response

        price: Decimal = classified["price"]
        description: str = classified["description"]
        tool: str = classified["tool"]

        # Solana fee payer discovery is lazy: resolve it before
        # building the challenge so the Solana leg can be offered.
        if SOLANA_NETWORK in requested_networks() and not solana_fee_payer():
            await resolve_solana_fee_payer()

        requirements_list = build_requirements_list(
            price,
            resource=str(request.url),
            description=description,
            tool_name=classified["bazaar_tool"],
        )
        if not requirements_list:
            # x402 is enabled but no leg is servable right now (e.g.
            # the Solana fee payer could not be resolved): fail
            # closed rather than serve a paid endpoint for free.
            log.error("x402 enabled but no servable network legs — failing closed")
            return _error_response(
                path,
                503,
                {
                    "error": "payment_verification_unavailable",
                    "message": FACILITATOR_DOWN_MESSAGE,
                },
            )
        requirements_by_network = {entry["network"]: entry for entry in requirements_list}

        # Credential resolution: X-Payment (v1/v2) -> PAYMENT-SIGNATURE
        # (v2) -> Authorization: Payment (MPP, only when effective-enabled;
        # a Payment credential while MPP is off counts as NO credential,
        # fail-closed). A non-Payment Authorization (e.g. Bearer) is not a
        # payment credential and is ignored.
        raw_x_payment = request.headers.get("x-payment")
        raw_payment_signature = request.headers.get("payment-signature")
        raw_authorization = request.headers.get("authorization", "")
        mpp_on = mpp_effective_enabled()
        raw_mpp = (
            raw_authorization if (mpp_on and _is_payment_authorization(raw_authorization)) else None
        )
        has_credential = bool(raw_x_payment or raw_payment_signature or raw_mpp)

        if classified["method_mismatch"]:
            # Wrong-method handling: an unpaid probe of a paid path
            # gets the 402 challenge (directory checkers read GETs);
            # a credentialed wrong-method request falls through to
            # the router's 405 without verifying or settling (never
            # settle into a 405).
            if not has_credential:
                return payment_required_response(requirements_list)
            return await call_next(request)

        if not has_credential:
            # Free tier: anonymous callers draw from the monthly
            # per-IP credit bucket before the 402 challenge. Denied/
            # exhausted calls never consume credits; the deduction
            # happens here, before serving, exactly like the
            # subscriber cap. Always-paid aliases never draw from
            # the bucket.
            if billing.free_tier_enabled() and not path.startswith(PAID_ROUTE_PREFIX):
                cost = price_to_credits(price)
                usage = billing.record_free_tier_usage(client_ip(request), cost)
                if not usage["allowed"]:
                    return free_tier_exhausted_response(usage, requirements_list)
                response = await call_next(request)
                _safe_record(tool, "free", cost)
                return response
            return payment_required_response(requirements_list)

        mpp_challenge_id: str | None = None
        if raw_mpp:
            try:
                credential = decode_mpp_credential(raw_mpp)
            except ValueError as exc:
                return payment_required_response(requirements_list, reason=str(exc))
            requirements = requirements_by_network.get(NETWORK)
            if requirements is None:
                return payment_invalid_response(requirements_list, "unsupported network")
            payload, reason = verify_mpp_credential(credential, requirements)
            if reason or payload is None:
                return payment_required_response(requirements_list, reason=reason)
            mpp_challenge_id = credential["challenge"]["id"]
        else:
            try:
                if raw_x_payment:
                    payload = decode_x_payment(raw_x_payment)
                else:
                    payload = decode_payment_signature(raw_payment_signature or "")
                    if _payload_version(payload) != X402_V2_VERSION:
                        return payment_required_response(
                            requirements_list,
                            reason="PAYMENT-SIGNATURE requires x402Version 2",
                        )
            except ValueError as exc:
                return payment_required_response(requirements_list, reason=str(exc))

            # Select the requirements for the network the client
            # actually paid on; an unknown network is rejected outright.
            # v2 payloads assert the network inside ``accepted``
            # (CAIP-2); _internal_network maps both placements to the
            # internal name.
            raw_network = _payload_network_raw(payload)
            network = _internal_network(raw_network)
            requirements = requirements_by_network.get(network) if network else None
            if requirements is None and raw_network is None:
                # No network asserted: fall back to the Base requirements
                # so the EVM sanity checks report the mismatch.
                requirements = requirements_by_network.get(NETWORK)
            if requirements is None:
                return payment_invalid_response(requirements_list, "unsupported network")

            reason = sanity_check_for_network(payload, requirements)
            if reason:
                return payment_required_response(requirements_list, reason=reason)

        if claim_replay_keys(replay_keys_for(payload, requirements)):
            return _challenge_response(
                challenge_content("duplicate_payment", requirements_list, "payment already used"),
                requirements_list,
            )
        if mpp_challenge_id is not None:
            # The challenge is spent with the replay claim: a facilitator
            # rejection from here needs a fresh challenge (the 402 below
            # carries one), never a reuse of this binding.
            _consume_mpp_challenge(mpp_challenge_id)

        try:
            verification = await facilitator_verify(payload, requirements)
        except FacilitatorUnavailable as exc:
            # Fail closed: never serve paid content without verification.
            log.error("x402 facilitator unavailable: %s", exc)
            return _error_response(
                path,
                503,
                {
                    "error": "payment_verification_unavailable",
                    "message": FACILITATOR_DOWN_MESSAGE,
                },
            )
        if not verification.get("isValid"):
            return payment_invalid_response(
                requirements,
                str(verification.get("invalidReason") or "facilitator rejected payment"),
            )

        response = await call_next(request)

        # Settle after serving. A settle failure is logged loudly
        # (money may be lost) but must NOT fail the already-served
        # request.
        try:
            settled = await facilitator_settle(payload, requirements)
            tx_hash = _settle_tx_hash(settled)
            if settled.get("success") and tx_hash:
                log.info(
                    "x402 settled: tx=%s payer=%s amount_atomic=%s",
                    tx_hash,
                    verification.get("payer"),
                    requirements["maxAmountRequired"],
                )
                # Receipts ride only on a successful settle: MPP payments
                # get Payment-Receipt, x402 v2 payments PAYMENT-RESPONSE.
                # v1 behavior is unchanged (no receipt header).
                if mpp_challenge_id is not None:
                    response.headers["Payment-Receipt"] = mpp_receipt_header(
                        mpp_challenge_id, tx_hash
                    )
                elif _payload_version(payload) == X402_V2_VERSION:
                    response.headers["PAYMENT-RESPONSE"] = payment_response_header(
                        settled, requirements
                    )
            else:
                log.error(
                    "x402 settle FAILED (payment served but may not be collected): %s",
                    settled.get("errorReason") or settled,
                )
        except Exception:  # noqa: BLE001
            log.exception("x402 settle FAILED (payment served but may not be collected)")
        # x402 payers are recorded at list price: the credits that
        # WOULD have been charged.
        _safe_record(tool, "x402", price_to_credits(price))
        return response


# ---------------------------------------------------------------------------
# x402 discovery manifest (served at /.well-known/x402.json).
# ---------------------------------------------------------------------------

# Honest status strings for the discovery manifest. NEVER advertise
# live or accepting payments unless x402_effective_enabled() is True.
DISCOVERY_STATUS_ENABLED = "enabled"
DISCOVERY_STATUS_DISABLED = "implemented_but_disabled"
DISCOVERY_NOTE_DISABLED = (
    "x402 payments are implemented but DISABLED in production; "
    "no payments are accepted at this time."
)


def _discovery_note_enabled() -> str:
    """Live status note naming the actually-configured networks."""
    servable = valid_networks()
    names = [_network_display(name) for name in servable] or ["Base"]
    joined = " or ".join(names) if len(names) == 2 else ", ".join(names[:-1]) + f" or {names[-1]}"
    return (
        f"x402 payments are LIVE: per-call USDC micropayments are accepted "
        f"on {joined} (x402 v2 via PAYMENT-SIGNATURE; v1 via X-Payment on "
        "v1-capable legs)."
    )


# Canonical public origin for absolute discovery URLs. x402-conformance
# P10 (and x402scan-style discovery clients) match the paid URL against
# the manifest's resource URLs, so path-only entries read as "0 routes
# listed". Env-overridable for staging hosts; defaults to production.
DISCOVERY_ORIGIN_DEFAULT = "https://trust.ioconnex.dev"


def discovery_origin() -> str:
    return os.environ.get("PUBLIC_ORIGIN", DISCOVERY_ORIGIN_DEFAULT).rstrip("/")


def _manifest_resource(path: str, method: str, tool: str) -> dict:
    return {
        "type": "http",
        "path": path,
        "url": f"{discovery_origin()}{path}",
        "method": method,
        "tool": tool,
        "price_usdc": str(tool_price_usdc(tool)),
    }


def _manifest_resources() -> list[dict]:
    """Every paid resource: canonical routes, /paid aliases, MCP tools.

    Prices come from the single price map (``tool_price_usdc``) —
    there is deliberately NO duplicated price table here. Each entry
    carries both the ``path`` (existing consumers) and the absolute
    ``url`` on the canonical origin (discovery clients that match
    paid URLs, e.g. x402-conformance P10).
    """
    resources: list[dict] = []
    for path, method in PAID_REST_ROUTES.items():
        tool = _rest_route(path.replace("{consent_id}", "con_example"))[0]
        resources.append(_manifest_resource(path, method, tool))
    for alias, tool in REST_ALIAS_MAP.items():
        resources.append(_manifest_resource(alias, "POST", tool))
    resources.append(_manifest_resource("/paid/consent/{consent_id}", "GET", "get_consent_record"))
    for tool in sorted(PAID_TOOLS):
        resources.append(_manifest_resource("/mcp", "POST", tool))
    for tool in sorted(PAID_TOOLS):
        resources.append(_manifest_resource(f"/paid/mcp/{tool}", "POST", tool))
    return resources


def discovery_manifest() -> dict:
    """Build the public x402 discovery manifest.

    Derived entirely from this module's constants — the single
    source of truth for prices (``tool_price_usdc`` over
    ``TOOL_PRICE_DEFAULTS``) and asset/network identifiers. Nothing
    is hardcoded here. ``pay_to`` is null unless X402_PAY_TO is set —
    we never invent an address.

    ``networks`` lists one entry per network named by X402_NETWORKS
    with that leg's CAIP-2 id, asset, and payTo (null when unset,
    same honesty rule). ``resources`` lists every paid path
    including aliases. ``tools`` lists all eleven tools (paid and
    free) with prices from the same map.
    """
    enabled = x402_effective_enabled()
    note = _discovery_note_enabled() if enabled else DISCOVERY_NOTE_DISABLED
    configured = set(valid_networks())
    networks: list[dict] = []
    for name in requested_networks():
        if name in EVM_LEGS:
            networks.append(
                {
                    "network": name,
                    "caip2": EVM_LEGS[name]["caip2"],
                    "asset": "USDC",
                    "asset_contract": EVM_LEGS[name]["asset"],
                    "asset_decimals": USDC_DECIMALS,
                    "pay_to": x402_pay_to_evm(name) or None,
                    "x402_versions": [1, 2] if EVM_LEGS[name]["v1_capable"] else [2],
                    "configured": name in configured,
                }
            )
        elif name == SOLANA_NETWORK:
            networks.append(
                {
                    "network": SOLANA_NETWORK,
                    "caip2": SOLANA_CAIP2,
                    "asset": "USDC",
                    "asset_contract": x402_asset_solana(),
                    "asset_decimals": USDC_DECIMALS,
                    "pay_to": x402_pay_to_solana() or None,
                    "x402_versions": [1, 2],
                    "configured": name in configured,
                }
            )
    tools: dict[str, dict] = {}
    for tool in TOOL_PRICE_DEFAULTS:
        rest_path = next((p for p, t in REST_TOOL_MAP.items() if t == tool), None)
        if tool == "get_consent_record":
            rest_path = "/consent/{consent_id}"
        elif tool == "get_agent_reputation":
            rest_path = "/reputation/{credential_id}"
        elif tool == "get_agent_reputation_history":
            rest_path = "/reputation/{credential_id}/history"
        tools[tool] = {
            "price_usdc": str(tool_price_usdc(tool)),
            "rest_path": rest_path,
            "description": TOOL_DESCRIPTIONS.get(tool, tool),
        }
    return {
        "x402_status": (DISCOVERY_STATUS_ENABLED if enabled else DISCOVERY_STATUS_DISABLED),
        "status_note": note,
        "note": note,
        "service": "agent-trust-mcp",
        "protocol": "x402",
        "version": X402_V2_VERSION,
        # Challenges are emitted as true x402 v2 (PAYMENT-REQUIRED
        # header); v1 payments via X-Payment remain accepted.
        "x402_versions": list(SUPPORTED_X402_VERSIONS),
        "payment_headers": ["PAYMENT-SIGNATURE", "X-Payment"],
        "mpp": {
            "enabled": mpp_effective_enabled(),
            "methods": [MPP_METHOD],
            "intents": [MPP_INTENT],
            "credential_types": list(MPP_CREDENTIAL_TYPES),
            "challenge_header": "WWW-Authenticate: Payment",
            "credential_header": "Authorization: Payment",
        },
        "scheme": SCHEME,
        "network": NETWORK,
        "asset": "USDC",
        "asset_contract": USDC_BASE_ADDRESS,
        "asset_address": USDC_BASE_ADDRESS,
        "asset_decimals": USDC_DECIMALS,
        "pay_to": x402_pay_to() or None,
        "networks": networks,
        "prices_usdc": {tool: str(tool_price_usdc(tool)) for tool in TOOL_PRICE_DEFAULTS},
        "tools": tools,
        "resources": _manifest_resources(),
        "default_price_usdc": str(default_price_usdc()),
        "facilitator_default": DEFAULT_FACILITATOR_URL,
        "facilitator_note": (
            "Default facilitator serves Base Sepolia testnet only; "
            "mainnet needs the CDP facilitator URL + keys."
        ),
        "free_endpoints": [
            "/health",
            "/.well-known/x402",
            "/.well-known/x402.json",
            "/.well-known/trust-pubkey.json",
            "/legal/terms",
            "/legal/privacy",
            "/legal/refunds",
            "/credential/verify",
            "/agent/spending",
            "/reputation/challenge",
            "/reputation/{credential_id}",
            "/reputation/{credential_id}/history",
        ],
        "legal": {
            "terms": "/legal/terms",
            "privacy": "/legal/privacy",
            "refunds": "/legal/refunds",
        },
        "documentation": "/docs",
    }


def build_discovery_manifest() -> dict:
    """Compat name for discovery_manifest (pre-port API)."""
    return discovery_manifest()


# --------------------------------------------------------------------------
# Startup
# --------------------------------------------------------------------------


def warn_if_payments_live() -> None:
    """Startup warnings: loud when real money is on, errors when misconfigured."""
    if x402_enabled_flag() and not x402_effective_enabled():
        log.error(
            "X402_ENABLED=true but the network-leg config is incomplete — "
            "x402 metering DISABLED (fail closed). Set X402_PAY_TO / "
            "X402_FACILITATOR_URL (and per-leg vars) or flip the flag off."
        )
    if x402_effective_enabled():
        servable = valid_networks()
        if NETWORK in servable:
            if facilitator_url() == DEFAULT_FACILITATOR_URL:
                log.warning(
                    "X402 payments LIVE against %s — Base Sepolia TESTNET ONLY. "
                    "Mainnet needs X402_FACILITATOR_URL=%s + CDP keys.",
                    DEFAULT_FACILITATOR_URL,
                    CDP_FACILITATOR_URL,
                )
            else:
                log.warning("X402 payments LIVE — real USDC charges on Base.")
        for evm_name in (ARBITRUM_NETWORK, POLYGON_NETWORK, *TESTNET_NETWORKS):
            if evm_name in servable:
                if evm_name in TESTNET_NETWORKS:
                    log.warning(
                        "X402 %s leg LIVE on TESTNET — test USDC only, no real charges.",
                        _network_display(evm_name),
                    )
                else:
                    log.warning(
                        "X402 payments LIVE — real USDC charges on %s.",
                        _network_display(evm_name),
                    )
        if SOLANA_NETWORK in servable:
            if solana_facilitator_url() == DEFAULT_FACILITATOR_URL:
                log.warning(
                    "X402 Solana leg LIVE against %s — that default facilitator is "
                    "Base Sepolia only; Solana needs the CDP facilitator + keys.",
                    DEFAULT_FACILITATOR_URL,
                )
            elif SOLANA_NETWORK == SOLANA_DEVNET:
                log.warning("X402 Solana leg LIVE on DEVNET — test USDC only, no real charges.")
            else:
                log.warning("X402 payments LIVE — real USDC charges on Solana.")
    if mpp_enabled_flag() and not mpp_effective_enabled():
        log.error(
            "MPP_ENABLED=true but the x402 Base leg is not valid — MPP-evm "
            "acceptance DISABLED (fail closed)."
        )
    if mpp_effective_enabled():
        log.warning(
            "MPP-evm acceptance LIVE — Authorization: Payment credentials "
            "accepted for Base USDC charges alongside x402."
        )
    if billing.stripe_flag_on() and not billing.stripe_effective_enabled():
        log.error(
            "STRIPE_ENABLED=true but STRIPE_SECRET_KEY / STRIPE_WEBHOOK_SECRET / "
            "STRIPE_PRICE_ID incomplete — Stripe DISABLED (fail closed)."
        )
    elif billing.stripe_effective_enabled():
        log.warning("Stripe billing LIVE — checkout and webhook endpoints active.")


# Backwards compatibility for the old stub API (kept for tests/imports).
def verify_payment_stub(payment: dict, price: Decimal, pay_to: str) -> bool:  # noqa: ANN001, ANN202
    """Deprecated stub — replaced by facilitator-backed verification."""
    log.warning("verify_payment_stub is deprecated; use facilitator_verify instead")
    return False


def warn_if_stub_enabled() -> None:  # noqa: ANN202
    """Deprecated — replaced by warn_if_payments_live."""
    warn_if_payments_live()


__all__ = [
    "X402PaymentMiddleware",
    "warn_if_payments_live",
    "x402_effective_enabled",
    "x402_enabled",
    "x402_enabled_flag",
    "x402_pay_to",
    "x402_pay_to_solana",
    "x402_pay_to_evm",
    "x402_facilitator_url",
    "facilitator_url",
    "solana_facilitator_url",
    "requested_networks",
    "valid_networks",
    "leg_config_problems",
    "x402_config_problems",
    "network_configs",
    "tool_price_usdc",
    "price_for_tool_usdc",
    "default_price_usdc",
    "usdc_to_atomic",
    "build_payment_requirements",
    "build_requirements_list",
    "decode_x_payment",
    "decode_payment_signature",
    "mpp_enabled_flag",
    "mpp_effective_enabled",
    "mpp_request_object",
    "mpp_challenge_header",
    "decode_mpp_credential",
    "verify_mpp_credential",
    "mpp_receipt_header",
    "sanity_check_payload",
    "sanity_check_solana_payload",
    "sanity_check_for_network",
    "sanity_check_failure",
    "replay_keys_for",
    "claim_replay_keys",
    "seen_replay",
    "check_replay",
    "mint_cdp_jwt",
    "facilitator_verify",
    "facilitator_settle",
    "resolve_solana_fee_payer",
    "FacilitatorUnavailable",
    "challenge_content",
    "challenge_headers",
    "payment_required_response",
    "payment_invalid_response",
    "subscriber_limit_response",
    "free_tier_exhausted_response",
    "client_ip",
    "price_to_credits",
    "discovery_manifest",
    "build_discovery_manifest",
    "USDC_BASE_ADDRESS",
    "PERMIT2_ADDRESS",
    "MPP_METHOD",
    "MPP_INTENT",
    "MPP_CHALLENGE_TTL_SECONDS",
    "MPP_CREDENTIAL_TYPES",
    "TOOL_PRICE_DEFAULTS",
    "PAID_TOOLS",
]
