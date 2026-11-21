"""Combined ASGI app: REST API + FastMCP (streamable HTTP) + /health.

Run with:  uvicorn trust.rest_app:app --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

import logging
import os

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from slowapi.util import get_remote_address
from starlette.responses import Response
from starlette.routing import Route

from . import __version__
from . import reputation as _rep
from . import trust as _trust
from . import x402 as x402_mod
from .billing import router as billing_router
from .billing import stripe_effective_enabled
from .legal_docs import PRIVACY_POLICY, REFUND_POLICY, TERMS_OF_SERVICE
from .mcp_server import mcp
from .trust import TrustError
from .x402 import X402PaymentMiddleware, warn_if_payments_live, x402_effective_enabled

log = logging.getLogger("trust")

DEFAULT_RATE_LIMIT = os.environ.get("RATE_LIMIT", "60/minute")


class IssueCredentialRequest(BaseModel):
    agent_name: str = Field(min_length=1, max_length=100)
    owner: str = Field(min_length=1, max_length=200)
    spending_cap_usd: float = Field(gt=0, le=1_000_000)
    scopes: list[str] = Field(min_length=1, max_length=50)
    ttl_days: int = Field(default=30, ge=1, le=365)


class CredentialRequest(BaseModel):
    credential: dict


class CaptureConsentRequest(BaseModel):
    credential: dict
    merchant: str = Field(min_length=1, max_length=200)
    amount_usd: float = Field(gt=0)
    description: str = Field(min_length=1, max_length=500)
    scope: str | None = Field(default=None, min_length=1, max_length=64)


class ChallengeProof(BaseModel):
    challenge_id: str = Field(min_length=1, max_length=128)
    signature: str = Field(min_length=1, max_length=256)


class AddressBinding(BaseModel):
    chain: str = Field(min_length=1, max_length=32)
    address: str = Field(min_length=1, max_length=128)
    proof: ChallengeProof | None = None


class RegisterAddressesRequest(BaseModel):
    credential: dict
    addresses: list[AddressBinding] = Field(min_length=1, max_length=10)


class ChallengeRequest(BaseModel):
    credential: dict
    chain: str = Field(min_length=1, max_length=32)
    address: str = Field(min_length=1, max_length=128)


class RevokeAddressRequest(BaseModel):
    credential: dict
    chain: str = Field(min_length=1, max_length=32)
    address: str = Field(min_length=1, max_length=128)


class ReportOutcomeRequest(BaseModel):
    reporter_credential: dict
    outcome: str = Field(min_length=1, max_length=16)
    subject_credential_id: str | None = Field(default=None, min_length=1, max_length=128)
    subject_chain: str | None = Field(default=None, min_length=1, max_length=32)
    subject_address: str | None = Field(default=None, min_length=1, max_length=128)
    amount_usd: float | None = Field(default=None, ge=0)
    reference: str | None = Field(default=None, min_length=1, max_length=200)
    note: str | None = Field(default=None, min_length=1, max_length=500)


class _BareMcpAsgi:
    """Serve the MCP ASGI app on the bare /mcp path (no trailing slash).

    Starlette's Mount only matches /mcp/*, so the router 307-redirects the
    bare /mcp to /mcp/ — and many MCP clients don't follow redirects. This
    endpoint serves the same ASGI app directly, mirroring the child scope a
    Mount would build (path "/" with root_path extended by "/mcp").
    """

    def __init__(self, mcp_asgi):  # noqa: ANN001, ANN204
        self.mcp_asgi = mcp_asgi
        # SlowAPI's middleware builds a route name from endpoint.__name__;
        # plain instances don't have one, so provide it.
        self.__name__ = "mcp_bare_path"
        self.__module__ = __name__

    async def __call__(self, scope, receive, send):  # noqa: ANN001, ANN202
        bare = dict(scope)
        bare["path"] = "/"
        bare["root_path"] = scope.get("root_path", "") + "/mcp"
        await self.mcp_asgi(bare, receive, send)


def create_app(rate_limit: str | None = None) -> FastAPI:
    # MCP sub-app first: its lifespan must be handed to the parent FastAPI app,
    # otherwise FastMCP's session task group never initializes and every
    # request 500s ("Task group is not initialized"). path="/" serves the MCP
    # endpoint at the mount root, i.e. POST /mcp (the http_app default path
    # would double it to /mcp/mcp).
    mcp_asgi = mcp.http_app(path="/", transport="streamable-http", stateless_http=True)
    app = FastAPI(
        title="agent-trust-mcp",
        version=__version__,
        description=(
            "Agent identity, consent-trail, fraud-shield, and reputation API: "
            "issue_agent_credential (signed agent credentials), "
            "verify_agent_credential (free), capture_consent (signed "
            "per-transaction authorization), get_consent_record, agent_spending, "
            "register_agent_addresses (bind Base/Solana addresses to an "
            "identity, with optional challenge-sign proof), "
            "request_address_challenge (free ownership challenge), "
            "revoke_agent_address, report_outcome (counterparty outcome "
            "reports), get_agent_reputation (free signed reputation "
            "attestation, rep-v1 default / rep-v2 opt-in), "
            "get_agent_reputation_history (free score-over-time)."
        ),
        lifespan=mcp_asgi.lifespan,
    )

    # x402 metering (env-gated, OFF by default) runs outermost.
    warn_if_payments_live()
    app.add_middleware(X402PaymentMiddleware)

    limiter = Limiter(key_func=get_remote_address)

    @app.exception_handler(RateLimitExceeded)
    async def _rate_limit_handler(request, exc):  # noqa: ANN001, ANN202
        return JSONResponse(
            status_code=429,
            content={"error": "rate_limited", "message": "Too many requests, slow down."},
        )

    @app.exception_handler(TrustError)
    async def _trust_error_handler(request, exc):  # noqa: ANN001, ANN202
        return JSONResponse(status_code=422, content={"error": "trust_error", "message": str(exc)})

    app.state.limiter = limiter
    app.add_middleware(SlowAPIMiddleware)

    limit = rate_limit or DEFAULT_RATE_LIMIT

    @app.get("/health")
    async def health():
        return {
            "status": "ok",
            "version": __version__,
            "x402": "enabled" if x402_effective_enabled() else "disabled",
            "stripe": "enabled" if stripe_effective_enabled() else "disabled",
        }

    app.include_router(billing_router)

    # Public legal documents (Stripe onboarding URLs). Filled-in legal text,
    # served verbatim — see legal_docs.py. No rate limiting and no x402 charge
    # (EXEMPT_PREFIXES): these must always be reachable.
    @app.get("/legal/terms", include_in_schema=False)
    async def legal_terms():
        return Response(content=TERMS_OF_SERVICE, media_type="text/markdown; charset=utf-8")

    @app.get("/legal/privacy", include_in_schema=False)
    async def legal_privacy():
        return Response(content=PRIVACY_POLICY, media_type="text/markdown; charset=utf-8")

    @app.get("/legal/refunds", include_in_schema=False)
    async def legal_refunds():
        return Response(content=REFUND_POLICY, media_type="text/markdown; charset=utf-8")

    # --- x402 discovery manifest: public, always free -----------------------
    # No @limiter.limit on this route: discovery must never 429. The
    # "/.well-known" prefix in EXEMPT_PREFIXES keeps the x402 middleware from
    # ever 402-challenging it, even when x402 payments are effectively
    # enabled. Built at request time from build_discovery_manifest() so
    # prices always reflect the live single source of truth (TOOL_PRICE_
    # DEFAULTS + X402_PRICE_*_USDC env overrides).
    @app.get("/.well-known/x402.json", include_in_schema=False)
    async def x402_discovery_manifest():
        return x402_mod.build_discovery_manifest()

    # --- Trust public key: anyone can verify credentials offline ------------
    @app.get("/.well-known/trust-pubkey.json", include_in_schema=False)
    async def trust_pubkey():
        return _trust.public_key_dict()

    @app.post("/credential/issue")
    @limiter.limit(limit)
    async def credential_issue(request: Request, body: IssueCredentialRequest):  # noqa: ANN001, ANN202
        return _trust.issue_agent_credential(
            body.agent_name,
            body.owner,
            body.spending_cap_usd,
            body.scopes,
            ttl_days=body.ttl_days,
        )

    @app.post("/credential/verify")
    @limiter.limit(limit)
    async def credential_verify(request: Request, body: CredentialRequest):  # noqa: ANN001, ANN202
        return _trust.verify_agent_credential(body.credential)

    @app.post("/consent/capture")
    @limiter.limit(limit)
    async def consent_capture(request: Request, body: CaptureConsentRequest):  # noqa: ANN001, ANN202
        return _trust.capture_consent(
            body.credential,
            body.merchant,
            body.amount_usd,
            body.description,
            scope=body.scope,
        )

    @app.get("/consent/{consent_id}")
    @limiter.limit(limit)
    async def consent_get(request: Request, consent_id: str):  # noqa: ANN001, ANN202
        record = _trust.get_consent_record(consent_id)
        if record is None:
            return JSONResponse(status_code=404, content={"error": "not_found"})
        return record

    @app.post("/agent/spending")
    @limiter.limit(limit)
    async def agent_spending(request: Request, body: CredentialRequest):  # noqa: ANN001, ANN202
        return _trust.agent_spending(body.credential)

    # --- Reputation (card 46): bindings, outcome events, signed scores ------
    @app.post("/reputation/challenge")
    @limiter.limit(limit)
    async def reputation_challenge(request: Request, body: ChallengeRequest):  # noqa: ANN001, ANN202
        return _rep.request_address_challenge(body.credential, body.chain, body.address)

    @app.post("/reputation/revoke")
    @limiter.limit(limit)
    async def reputation_revoke(request: Request, body: RevokeAddressRequest):  # noqa: ANN001, ANN202
        return _rep.revoke_address_binding(body.credential, body.chain, body.address)

    @app.post("/reputation/register")
    @limiter.limit(limit)
    async def reputation_register(request: Request, body: RegisterAddressesRequest):  # noqa: ANN001, ANN202
        return _rep.register_agent_addresses(
            body.credential,
            [entry.model_dump() for entry in body.addresses],
        )

    @app.post("/reputation/report")
    @limiter.limit(limit)
    async def reputation_report(request: Request, body: ReportOutcomeRequest):  # noqa: ANN001, ANN202
        return _rep.report_outcome(
            body.reporter_credential,
            body.outcome,
            subject_credential_id=body.subject_credential_id,
            subject_chain=body.subject_chain,
            subject_address=body.subject_address,
            amount_usd=body.amount_usd,
            reference=body.reference,
            note=body.note,
        )

    @app.get("/reputation/by-address/{chain}/{address}/history")
    @limiter.limit(limit)
    async def reputation_by_address_history(
        request: Request, chain: str, address: str, formula: str | None = None
    ):  # noqa: ANN001, ANN202
        result = _rep.get_agent_reputation_history(chain=chain, address=address, formula=formula)
        if result is None:
            return JSONResponse(status_code=404, content={"error": "not_found"})
        return result

    @app.get("/reputation/by-address/{chain}/{address}")
    @limiter.limit(limit)
    async def reputation_by_address(
        request: Request, chain: str, address: str, formula: str | None = None
    ):  # noqa: ANN001, ANN202
        result = _rep.get_agent_reputation(chain=chain, address=address, formula=formula)
        if result is None:
            return JSONResponse(status_code=404, content={"error": "not_found"})
        return result

    @app.get("/reputation/{credential_id}/history")
    @limiter.limit(limit)
    async def reputation_history(request: Request, credential_id: str, formula: str | None = None):  # noqa: ANN001, ANN202
        result = _rep.get_agent_reputation_history(credential_id=credential_id, formula=formula)
        if result is None:
            return JSONResponse(status_code=404, content={"error": "not_found"})
        return result

    @app.get("/reputation/{credential_id}")
    @limiter.limit(limit)
    async def reputation_get(request: Request, credential_id: str, formula: str | None = None):  # noqa: ANN001, ANN202
        result = _rep.get_agent_reputation(credential_id=credential_id, formula=formula)
        if result is None:
            return JSONResponse(status_code=404, content={"error": "not_found"})
        return result

    # MCP over streamable HTTP, mounted at /mcp (stateless: safe to mount).
    app.mount("/mcp", mcp_asgi)

    # Bare /mcp must not 307-redirect: serve the MCP app directly (see
    # _BareMcpAsgi). Appended after the mount; the mount's regex can't match
    # the bare path, so this route handles exactly "/mcp".
    app.router.routes.append(
        Route(
            "/mcp",
            _BareMcpAsgi(mcp_asgi),
            methods=["GET", "POST", "DELETE"],
            include_in_schema=False,
        )
    )

    return app


app = create_app()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(
        "trust.rest_app:app",
        host=os.environ.get("HOST", "0.0.0.0"),
        port=int(os.environ.get("PORT", "8000")),
    )
