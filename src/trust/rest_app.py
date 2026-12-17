"""Combined ASGI app: REST API + FastMCP (streamable HTTP) + /health.

Run with:  uvicorn trust.rest_app:app --host 0.0.0.0 --port 8000
"""

from __future__ import annotations

import json
import logging
import os
from contextlib import AsyncExitStack, asynccontextmanager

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
from .errors import transport_error_hint
from .legal_docs import PRIVACY_POLICY, REFUND_POLICY, TERMS_OF_SERVICE
from .mcp_server import TOOL_SERVERS, mcp
from .trust import TrustError
from .x402 import X402PaymentMiddleware, warn_if_payments_live, x402_effective_enabled

log = logging.getLogger("trust")

DEFAULT_RATE_LIMIT = os.environ.get("RATE_LIMIT", "60/minute")

# --- MCP transport security (MCPize B-grade fix, 2026-12-08) ---------------
# The MCP streamable-HTTP spec requires servers to validate the Origin
# header (DNS-rebinding defense). FastMCP only enforces Host/Origin checks
# when host_origin_protection is enabled with allowlists; without them the
# checks are disabled. Defaults cover every host this service is
# legitimately reached by (canonical CF hostname, the Render hostname
# that stale directory listings still point at, and local dev/test
# hosts). Absent Origin always passes (server-side MCP clients send
# none); a present Origin must match the allowlist. Both lists are
# env-overridable (comma-separated) so a new checker/client origin can
# be admitted without a code change.
_DEFAULT_MCP_ALLOWED_HOSTS = (
    "trust.ioconnex.dev",
    "agent-trust-mcp.onrender.com",
    "localhost:*",
    "127.0.0.1:*",
    "testserver",
)
_DEFAULT_MCP_ALLOWED_ORIGINS = (
    "https://ioconnex.dev",
    "https://trust.ioconnex.dev",
    "http://localhost:*",
    "https://localhost:*",
    "http://127.0.0.1:*",
    "https://127.0.0.1:*",
)


def _env_list(name: str, default: tuple[str, ...]) -> list[str]:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return list(default)
    return [item.strip() for item in raw.split(",") if item.strip()]


def mcp_allowed_hosts() -> list[str]:
    return _env_list("MCP_ALLOWED_HOSTS", _DEFAULT_MCP_ALLOWED_HOSTS)


def mcp_allowed_origins() -> list[str]:
    return _env_list("MCP_ALLOWED_ORIGINS", _DEFAULT_MCP_ALLOWED_ORIGINS)


def jsonrpc_error_response(
    status_code: int, code: int, message: str, data: dict | None = None
) -> JSONResponse:
    """JSON-RPC 2.0 error envelope for errors raised on the /mcp surface.

    Middleware errors (rate limit, payment-layer 429/503) must speak
    JSON-RPC on /mcp or spec-strict clients and conformance checkers
    score them as malformed. REST paths keep their REST error shapes.
    """
    error: dict = {"code": code, "message": message}
    if data:
        error["data"] = data
    return JSONResponse(
        status_code=status_code,
        content={"jsonrpc": "2.0", "id": None, "error": error},
    )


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


# Transport-level rejects that FastMCP/Starlette emit as text/plain on the
# MCP surface (MCPize rescan 2026-12-08: "does not return proper JSON-RPC
# error format" persisted after the middleware-envelope fix because these
# originate inside the MCP sub-app, below our middleware). Map each to a
# JSON-RPC error code; HTTP status and headers (e.g. Allow on 405) are
# preserved, only the body becomes an envelope.
_MCP_PLAINTEXT_ERROR_CODES = {
    400: -32600,  # Invalid Request (e.g. bad Content-Type)
    403: -32600,  # Invalid Request (forbidden Origin)
    404: -32601,  # Method not found (unknown sub-path under the mount)
    405: -32600,  # Invalid Request (GET/HEAD on a POST-only endpoint)
    406: -32600,  # Invalid Request (Accept lacks the MCP media types)
    421: -32600,  # Invalid Request (misdirected Host)
}
_MCP_PLAINTEXT_ERROR_MESSAGES = {
    400: "Invalid request",
    403: "Forbidden",
    404: "Method not found",
    405: "Method not allowed",
    406: "Not acceptable",
    421: "Misdirected request",
}

_MCP_ACCEPT = b"application/json, text/event-stream"


class _McpAcceptMiddleware:
    """Normalize the Accept header on MCP POSTs before transport negotiation.

    The streamable-HTTP transport 406s any POST whose Accept header does
    not include application/json (HIVE402 verification, 2026-12-09:
    generic probes with a missing or non-JSON Accept — health checkers,
    directory verifiers — got 406 on the bare /mcp mount, so they could
    not verify the endpoint at all). This service runs
    json_response=True, so every MCP response is plain JSON regardless;
    widening a deficient Accept to the MCP pair changes nothing a
    spec-compliant client sees and lets generic probes reach initialize /
    tools/list. Requests already carrying both media types pass through
    untouched.
    """

    def __init__(self, app) -> None:  # noqa: ANN001, ANN204
        self._app = app

    async def __call__(self, scope, receive, send) -> None:  # noqa: ANN001, ANN202
        if scope.get("type") == "http" and scope.get("method") == "POST":
            headers = scope.get("headers", [])
            accept = b""
            for name, value in headers:
                if name.lower() == b"accept":
                    accept = value.lower()
                    break
            if b"application/json" not in accept or b"text/event-stream" not in accept:
                scope = dict(scope)
                scope["headers"] = [
                    (name, value) for name, value in headers if name.lower() != b"accept"
                ] + [(b"accept", _MCP_ACCEPT)]
        await self._app(scope, receive, send)


class _McpEnvelopeMiddleware:
    """Make MCP transport errors speak hinted JSON-RPC.

    Two rewrites, both preserving the HTTP status:

    1. Plain-text transport rejects for the statuses above become
       JSON-RPC 2.0 error envelopes (original behavior).
    2. Bare transport-level JSON-RPC errors (-32601 "Method not found",
       -32602 "Invalid request parameters", raw validation dumps) gain
       a Hint: + example built from the request (MCPize Error Hints
       gap, 2026-12-09). The JSON-RPC id and error code are preserved
       exactly; only the error message and data change.

    Everything else passes through byte-identical: success responses
    (including verify verdicts and tool isError results, which are
    already hinted), -32700 parse errors, notifications (202), and
    anything payment-related (HTTP 402 or a payment-required header —
    x402 challenge bytes must never change). JSON bodies are buffered
    only up to a cap; beyond it the response streams untouched.
    """

    _REQUEST_CONTEXT_CAP = 256 * 1024
    _RESPONSE_BUFFER_CAP = 512 * 1024

    def __init__(self, app) -> None:  # noqa: ANN001, ANN204
        self._app = app

    async def __call__(self, scope, receive, send) -> None:  # noqa: ANN001, ANN202
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return
        is_post = scope.get("method") == "POST"
        # Tee the request body for POSTs: chunks are stored up to the
        # cap for hint context and replayed downstream unchanged. Past
        # the cap the context is simply unknown and the generic hint
        # applies; the full body still reaches the app untouched.
        request_chunks: list[bytes] = []
        request_stored = 0
        request_complete = False

        async def _receive():  # noqa: ANN202
            nonlocal request_stored, request_complete
            message = await receive()
            if is_post and message.get("type") == "http.request":
                body = message.get("body", b"")
                if body and request_stored < self._REQUEST_CONTEXT_CAP:
                    keep = body[: self._REQUEST_CONTEXT_CAP - request_stored]
                    request_chunks.append(keep)
                    request_stored += len(keep)
                if not message.get("more_body"):
                    request_complete = True
            return message

        def _request_context() -> object:
            if not request_complete or request_stored >= self._REQUEST_CONTEXT_CAP:
                return None
            try:
                return json.loads(b"".join(request_chunks))
            except (ValueError, UnicodeDecodeError):
                return None

        start: dict = {}
        chunks: list[bytes] = []
        buffered_bytes = 0
        mode = "passthrough"  # passthrough | plaintext | json | flushed

        async def _flush_buffered() -> None:
            await send(start)
            for chunk in chunks:
                await send({"type": "http.response.body", "body": chunk, "more_body": True})

        async def _send(message):  # noqa: ANN001, ANN202
            nonlocal mode, buffered_bytes
            if message["type"] == "http.response.start":
                headers = {
                    k.decode("latin-1").lower(): v.decode("latin-1")
                    for k, v in message.get("headers", [])
                }
                ctype = headers.get("content-type", "")
                status = message["status"]
                if status in _MCP_PLAINTEXT_ERROR_CODES and not ctype.startswith(
                    "application/json"
                ):
                    mode = "plaintext"
                    start.update(message)
                    return
                payment = status == 402 or any("payment-required" in name for name in headers)
                if (
                    is_post
                    and not payment
                    and status != 202
                    and ctype.startswith("application/json")
                    and not message.get("trailers")
                ):
                    mode = "json"
                    start.update(message)
                    return
                await send(message)
                return
            if mode in ("plaintext", "json") and message["type"] == "http.response.body":
                body = message.get("body", b"")
                chunks.append(body)
                buffered_bytes += len(body)
                if mode == "json" and buffered_bytes > self._RESPONSE_BUFFER_CAP:
                    # Too large to inspect safely: stream untouched.
                    await _flush_buffered()
                    mode = "flushed"
                    if not message.get("more_body"):
                        await send({"type": "http.response.body", "body": b""})
                    return
                if message.get("more_body"):
                    return
                if mode == "plaintext":
                    status = start["status"]
                    text = b"".join(chunks).decode("utf-8", "replace").strip()
                    resp = jsonrpc_error_response(
                        status,
                        _MCP_PLAINTEXT_ERROR_CODES[status],
                        text or _MCP_PLAINTEXT_ERROR_MESSAGES[status],
                    )
                    # Preserve non-body headers from the original response
                    # (Allow on 405, etc.); JSONResponse supplies its own
                    # content-type/content-length.
                    for k, v in start.get("headers", []):
                        name = k.decode("latin-1").lower()
                        if name not in ("content-type", "content-length"):
                            resp.headers[name] = v.decode("latin-1")
                    await resp(scope, receive, send)
                    return
                # JSON mode: rewrite only the bare transport-error shapes;
                # anything else goes out byte-identical.
                rewritten = _rewrite_transport_error(b"".join(chunks), _request_context())
                if rewritten is None:
                    await _flush_buffered()
                    await send({"type": "http.response.body", "body": b""})
                    return
                new_start = dict(start)
                new_start["headers"] = [
                    (k, v)
                    for k, v in start.get("headers", [])
                    if k.decode("latin-1").lower() != "content-length"
                ] + [(b"content-length", str(len(rewritten)).encode("latin-1"))]
                await send(new_start)
                await send({"type": "http.response.body", "body": rewritten})
                return
            if mode in ("plaintext", "json") and message["type"] == "http.response.trailers":
                await _flush_buffered()
                await send({"type": "http.response.body", "body": b"", "more_body": True})
                mode = "flushed"
                await send(message)
                return
            await send(message)

        await self._app(scope, _receive, _send)


def _rewrite_transport_error(body: bytes, request: object) -> bytes | None:
    """Return a hinted body for a bare -32601/-32602 error, else None.

    The HTTP status is the caller's to preserve; the JSON-RPC id and
    error code are carried over exactly. Only the error message and
    data are replaced (data becomes {"hint": ..., "example": ...}).
    """
    try:
        payload = json.loads(body)
    except (ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict):
        return None
    error = payload.get("error")
    if not isinstance(error, dict):
        return None
    code = error.get("code")
    message = error.get("message")
    if not isinstance(code, int) or not isinstance(message, str):
        return None
    hinted_error = transport_error_hint(code, message, request)
    if hinted_error is None:
        return None
    new_message, data = hinted_error
    if isinstance(error.get("data"), str) and error["data"]:
        data["method"] = error["data"]
    elif isinstance(error.get("data"), dict):
        # Keep structured context the SDK attached (e.g. the
        # missing resource URI) alongside the hint/example.
        for key, value in error["data"].items():
            data.setdefault(key, value)
    new_error = dict(error)
    new_error["message"] = new_message
    new_error["data"] = data
    new_payload = dict(payload)
    new_payload["error"] = new_error
    return json.dumps(new_payload, separators=(",", ":")).encode("utf-8")


class _BareMcpAsgi:
    """Serve the MCP ASGI app on a bare mount path (no trailing slash).

    Starlette's Mount only matches /mcp/*, so the router 307-redirects the
    bare /mcp to /mcp/ — and many MCP clients don't follow redirects. This
    endpoint serves the same ASGI app directly, mirroring the child scope a
    Mount would build (path "/" with root_path extended by the mount path).
    ``mount_path`` defaults to "/mcp" (the canonical surface); per-tool
    mounts pass their own "/paid/mcp/<tool>" path.
    """

    def __init__(self, mcp_asgi, mount_path: str = "/mcp"):  # noqa: ANN001, ANN204
        self.mcp_asgi = mcp_asgi
        self.mount_path = mount_path
        # SlowAPI's middleware builds a route name from endpoint.__name__;
        # plain instances don't have one, so provide it. Per-tool mounts
        # get unique names derived from their mount path.
        if mount_path == "/mcp":
            self.__name__ = "mcp_bare_path"
        else:
            self.__name__ = "mcp_bare_path_" + mount_path.strip("/").replace("/", "_")
        self.__module__ = __name__

    async def __call__(self, scope, receive, send):  # noqa: ANN001, ANN202
        bare = dict(scope)
        bare["path"] = "/"
        bare["root_path"] = scope.get("root_path", "") + self.mount_path
        await self.mcp_asgi(bare, receive, send)


# --- HSTS (Optitransfer conformance fix, 2026-12-17) -----------------------
# Strict-Transport-Security on every response, including 402 challenges
# from the x402 middleware, so this middleware is added LAST (outermost
# in Starlette's stack). max-age only: no includeSubDomains (subdomains
# of ioconnex.dev are separate services) and no preload.
HSTS_HEADER_VALUE = "max-age=31536000"


class _HstsMiddleware:
    """Pure-ASGI middleware stamping HSTS on every HTTP response."""

    def __init__(self, app):  # noqa: ANN001, ANN204
        self.app = app

    async def __call__(self, scope, receive, send):  # noqa: ANN001, ANN202
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def _send(message):  # noqa: ANN001, ANN202
            if message.get("type") == "http.response.start":
                headers = message.setdefault("headers", [])
                if not any(k.lower() == b"strict-transport-security" for k, _ in headers):
                    headers.append(
                        (b"strict-transport-security", HSTS_HEADER_VALUE.encode("latin-1"))
                    )
            await send(message)

        await self.app(scope, receive, _send)


def create_app(rate_limit: str | None = None) -> FastAPI:
    # MCP sub-app first: its lifespan must be handed to the parent FastAPI app,
    # otherwise FastMCP's session task group never initializes and every
    # request 500s ("Task group is not initialized"). path="/" serves the MCP
    # endpoint at the mount root, i.e. POST /mcp (the http_app default path
    # would double it to /mcp/mcp).
    mcp_asgi = mcp.http_app(
        path="/",
        transport="streamable-http",
        stateless_http=True,
        json_response=True,
        # Stateless by design: session IDs are server-optional in the
        # MCP spec, and per-call x402 payment is stateless. Host/Origin
        # validation is the spec-required DNS-rebinding defense;
        # FastMCP defaults it OFF, so enable it explicitly.
        host_origin_protection=True,
        allowed_hosts=mcp_allowed_hosts(),
        allowed_origins=mcp_allowed_origins(),
    )
    mcp_lifespan = mcp_asgi.lifespan
    mcp_asgi = _McpEnvelopeMiddleware(_McpAcceptMiddleware(mcp_asgi))

    # Per-tool MCP apps (v2 four-network port): one single-tool
    # FastMCP app per paid tool, mounted at /paid/mcp/<tool> below.
    # Each app has its own lifespan; all lifespans are composed into
    # the parent app's.
    tool_asgis: dict[str, object] = {}
    lifespans = [mcp_lifespan]
    for tool_name, tool_srv in TOOL_SERVERS.items():
        tool_asgi = tool_srv.http_app(
            path="/",
            transport="streamable-http",
            stateless_http=True,
            json_response=True,
            host_origin_protection=True,
            allowed_hosts=mcp_allowed_hosts(),
            allowed_origins=mcp_allowed_origins(),
        )
        lifespans.append(tool_asgi.lifespan)
        tool_asgis[tool_name] = _McpEnvelopeMiddleware(_McpAcceptMiddleware(tool_asgi))

    @asynccontextmanager
    async def _combined_lifespan(app):  # noqa: ANN001, ANN202
        async with AsyncExitStack() as stack:
            for sub_lifespan in lifespans:
                await stack.enter_async_context(sub_lifespan(app))
            yield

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
        lifespan=_combined_lifespan,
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
    # HSTS outermost: also covers x402 402s and rate-limit 429s.
    app.add_middleware(_HstsMiddleware)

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
    # enabled. Built at request time from discovery_manifest() so
    # prices always reflect the live single source of truth (TOOL_PRICE_
    # DEFAULTS + X402_PRICE_*_USDC env overrides). Served at both the
    # .json path and the bare path (template parity).
    @app.get("/.well-known/x402", include_in_schema=False)
    @app.get("/.well-known/x402.json", include_in_schema=False)
    async def x402_discovery_manifest():
        return x402_mod.discovery_manifest()

    # --- Trust public key: anyone can verify credentials offline ------------
    @app.get("/.well-known/trust-pubkey.json", include_in_schema=False)
    async def trust_pubkey():
        return _trust.public_key_dict()

    # Always-paid alias: same handler, but the middleware never
    # free-tiers /paid/* — unpaid callers get the 402 challenge.
    @app.post("/paid/credential/issue")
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

    @app.post("/paid/consent/capture")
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

    @app.get("/paid/consent/{consent_id}")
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

    @app.post("/paid/reputation/revoke")
    @app.post("/reputation/revoke")
    @limiter.limit(limit)
    async def reputation_revoke(request: Request, body: RevokeAddressRequest):  # noqa: ANN001, ANN202
        return _rep.revoke_address_binding(body.credential, body.chain, body.address)

    @app.post("/paid/reputation/register")
    @app.post("/reputation/register")
    @limiter.limit(limit)
    async def reputation_register(request: Request, body: RegisterAddressesRequest):  # noqa: ANN001, ANN202
        return _rep.register_agent_addresses(
            body.credential,
            [entry.model_dump() for entry in body.addresses],
        )

    @app.post("/paid/reputation/report")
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

    # Per-tool paid MCP URLs: one single-tool MCP app per paid tool
    # at /paid/mcp/<tool>, so a paid tools/call to a cataloged alias
    # URL actually executes the tool instead of settling into a 404.
    # The middleware prices and challenges these URLs by the path
    # tool (see x402._per_tool_name), and the 402's resource URL is
    # the per-tool URL itself, so the Bazaar indexer credits settled
    # payments against each tool's own resource.
    for tool_name, tool_asgi in tool_asgis.items():
        app.mount(f"/paid/mcp/{tool_name}", tool_asgi)

    # Bare per-tool paths (no trailing slash): a Mount only matches
    # /paid/mcp/<tool>/*, so exact-match Routes serve the bare path
    # directly instead of 307-redirecting (see _BareMcpAsgi).
    for tool_name, tool_asgi in tool_asgis.items():
        app.router.routes.append(
            Route(
                f"/paid/mcp/{tool_name}",
                _BareMcpAsgi(tool_asgi, f"/paid/mcp/{tool_name}"),
                methods=["GET", "POST", "DELETE"],
                include_in_schema=False,
            )
        )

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
