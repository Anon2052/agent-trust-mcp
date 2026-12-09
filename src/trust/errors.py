"""Actionable error hints for MCP tool responses.

MCPize's health check scores "Error Hints" per tool: an error result
should tell the calling agent what was wrong, what a valid call looks
like, and what to do next — not just that the call failed. Three layers
deliver that here:

1. Domain errors (``TrustError``) carry a ``Hint:``
   suffix at the raise site (see ``hinted``), so the guidance is the
   same on the MCP and REST surfaces.
2. Tool functions re-raise domain errors as ``ToolError`` so the text
   reaches the client verbatim instead of behind FastMCP's generic
   "Error calling tool" prefix.
3. ``ErrorHintsMiddleware`` rewrites the errors FastMCP produces
   itself — argument-validation failures and unknown-tool calls — into
   the same shape, and appends the tool's usage hint to any tool error
   that still lacks one.
4. Transport-level JSON-RPC errors from the MCP SDK below FastMCP
   (bare -32601/-32602, raw validation dumps) never reach layer 3;
   ``transport_error_hint`` builds their guidance and
   ``_McpEnvelopeMiddleware`` in ``rest_app.py`` applies it.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from fastmcp.exceptions import NotFoundError, ToolError, ValidationError
from fastmcp.server.middleware import Middleware

if TYPE_CHECKING:
    from fastmcp.server.middleware import CallNext, MiddlewareContext
    from fastmcp.tools.base import ToolResult
    from mcp import types as mt

# One-line "what a valid call looks like" per tool, used in error text.
_CREDENTIAL = (
    "the credential object exactly as returned by issue_agent_credential "
    "(claims plus signature, unmodified)"
)
TOOL_USAGE: dict[str, str] = {
    "issue_agent_credential": (
        'issue_agent_credential takes {"agent_name": "<1-100 chars>", '
        '"owner": "<1-200 chars>", "spending_cap_usd": <number > 0 and '
        '<= 1000000>, "scopes": ["<1-64 chars>", ...] (1-50 entries), '
        '"ttl_days": <integer 1-365, default 30>}. Example: '
        '{"agent_name": "shopper-1", "owner": "Acme Inc", '
        '"spending_cap_usd": 500, "scopes": ["shopping"]}.'
    ),
    "verify_agent_credential": (
        f'verify_agent_credential takes {{"credential": <{_CREDENTIAL}>}}. '
        'It never raises: it returns {"valid": true, ...} or '
        '{"valid": false, "error": ..., "hint": ...}.'
    ),
    "capture_consent": (
        f'capture_consent takes {{"credential": <{_CREDENTIAL}>, '
        '"merchant": "<1-200 chars>", "amount_usd": <positive number>, '
        '"description": "<1-500 chars>", "scope": "<optional; must be '
        'granted by the credential>"}.'
    ),
    "get_consent_record": (
        'get_consent_record takes {"consent_id": "<id returned by capture_consent, e.g. con_...>"}.'
    ),
    "agent_spending": (f'agent_spending takes {{"credential": <{_CREDENTIAL}>}}.'),
    "register_agent_addresses": (
        f'register_agent_addresses takes {{"credential": <{_CREDENTIAL}>, '
        '"addresses": [{"chain": "base"|"solana", "address": "...", '
        '"proof": {"challenge_id": "...", "signature": "..."}?}, ...]} '
        "(1-10 entries)."
    ),
    "request_address_challenge": (
        f'request_address_challenge takes {{"credential": <{_CREDENTIAL}>, '
        '"chain": "base"|"solana", "address": "<address to prove>"}.'
    ),
    "revoke_agent_address": (
        f'revoke_agent_address takes {{"credential": <{_CREDENTIAL}>, '
        '"chain": "base"|"solana", "address": "<your bound address>"}.'
    ),
    "report_outcome": (
        'report_outcome takes {"reporter_credential": <your credential>, '
        '"outcome": "success"|"failure"|"dispute", plus exactly one '
        'subject: "subject_credential_id" OR ("subject_chain" + '
        '"subject_address")}. Self-reports are rejected.'
    ),
    "get_agent_reputation": (
        "get_agent_reputation takes exactly one subject: "
        '{"credential_id": "..."} OR {"chain": "base"|"solana", '
        '"address": "..."}, plus optional "formula": "rep-v1"|"rep-v2".'
    ),
    "get_agent_reputation_history": (
        "get_agent_reputation_history takes exactly one subject: "
        '{"credential_id": "..."} OR {"chain": "base"|"solana", '
        '"address": "..."}, plus optional "formula": "rep-v1"|"rep-v2".'
    ),
}


def hinted(message: str, hint: str) -> str:
    """Append an actionable hint to an error message."""
    sep = " " if message.endswith(".") else ". "
    return f"{message}{sep}Hint: {hint}"


def _describe_validation_error(err: dict) -> str:
    loc = ".".join(str(part) for part in err.get("loc", ())) or "arguments"
    kind = err.get("type", "")
    if kind in ("missing", "missing_argument"):
        return f"argument '{loc}' is required but was not provided"
    if kind == "unexpected_keyword_argument":
        return f"argument '{loc}' is not accepted by this tool"
    detail = err.get("msg", "invalid value")
    got = err.get("input")
    got_text = repr(got)
    if len(got_text) > 60:
        got_text = got_text[:57] + "..."
    return f"argument '{loc}': {detail} (got {got_text})"


def validation_message(tool_name: str, error: ValidationError) -> str:
    """Render a FastMCP argument-validation failure with a usage hint."""
    cause = error.__cause__
    problems: list[str] = []
    errors = getattr(cause, "errors", None)
    if callable(errors):
        problems = [_describe_validation_error(err) for err in errors()]
    if not problems:
        problems = [str(error)]
    usage = TOOL_USAGE.get(tool_name, "")
    text = f"Invalid arguments for tool '{tool_name}': " + "; ".join(problems) + "."
    if usage:
        text = hinted(text, usage)
    return text


def unknown_tool_message(tool_name: str, available: tuple[str, ...]) -> str:
    """Render an unknown-tool call with the list of valid tools."""
    names = ", ".join(available)
    return hinted(
        f"Unknown tool: {tool_name!r}",
        f"this server provides {len(available)} tool(s): {names}. "
        "Call tools/list to see each tool's arguments, then retry with one of those names.",
    )


# --- Transport-level JSON-RPC error hints (layer 4) -------------------------
# The MCP SDK rejects some malformed requests before FastMCP middleware
# runs: tools/call with non-object arguments or a missing/non-string
# name, missing params, initialize without params, unknown methods, and
# envelope-shape failures (batch arrays, non-object bodies). Those come
# back as bare -32601/-32602 errors or raw validation dumps. The helpers
# below turn each into the same "what was wrong + Hint: + Example" shape
# as the tool-level errors; _McpEnvelopeMiddleware (rest_app.py) decides
# when a response qualifies and preserves its status, id, and code.

SUPPORTED_METHODS: tuple[str, ...] = (
    "initialize",
    "ping",
    "tools/list",
    "tools/call",
    "resources/list",
    "resources/read",
    "resources/templates/list",
    "prompts/list",
    "prompts/get",
    "logging/setLevel",
    "notifications/*",
)

_CREDENTIAL_EXAMPLE: dict = {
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

# Minimal example arguments per tool, for transport-error guidance.
TOOL_EXAMPLES: dict[str, dict] = {
    "issue_agent_credential": {
        "agent_name": "shopper-1",
        "owner": "Acme Inc",
        "spending_cap_usd": 500,
        "scopes": ["shopping"],
    },
    "verify_agent_credential": {"credential": _CREDENTIAL_EXAMPLE},
    "capture_consent": {
        "credential": _CREDENTIAL_EXAMPLE,
        "merchant": "Example Store",
        "amount_usd": 49.99,
        "description": "2x running shoes",
    },
    "get_consent_record": {"consent_id": "con_0123456789abcdef"},
    "agent_spending": {"credential": _CREDENTIAL_EXAMPLE},
    "register_agent_addresses": {
        "credential": _CREDENTIAL_EXAMPLE,
        "addresses": [{"chain": "solana", "address": "7xKz...base58..."}],
    },
    "request_address_challenge": {
        "credential": _CREDENTIAL_EXAMPLE,
        "chain": "solana",
        "address": "7xKz...base58...",
    },
    "revoke_agent_address": {
        "credential": _CREDENTIAL_EXAMPLE,
        "chain": "solana",
        "address": "7xKz...base58...",
    },
    "report_outcome": {
        "reporter_credential": _CREDENTIAL_EXAMPLE,
        "outcome": "success",
        "subject_credential_id": "cred_...",
    },
    "get_agent_reputation": {"credential_id": "cred_..."},
    "get_agent_reputation_history": {"credential_id": "cred_..."},
}

_INITIALIZE_EXAMPLE: dict = {
    "protocolVersion": "2025-03-26",
    "capabilities": {},
    "clientInfo": {"name": "example-client", "version": "1.0.0"},
}


def _example_call(tool_name: str) -> dict:
    return {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": tool_name, "arguments": TOOL_EXAMPLES[tool_name]},
    }


def _tools_list_example() -> dict:
    return {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}


def _json_text(value: object) -> str:
    return json.dumps(value, separators=(", ", ": "))


def _is_envelope_dump(message: str) -> bool:
    return "pydantic.dev" in message or message.startswith("Validation error:")


def _tools_call_hint(params: object) -> tuple[str, object]:
    """Hint + example for a bare -32602 on tools/call, by params shape."""
    tools = tuple(TOOL_USAGE)
    if not isinstance(params, dict):
        example = _example_call("issue_agent_credential")["params"]
        hint = (
            "tools/call needs a params object of the form "
            '{"name": "<tool name>", "arguments": {...}}. '
            f"Example params: {_json_text(example)}. "
            "Call tools/list to see each tool's arguments."
        )
        return hint, example
    name = params.get("name")
    if not isinstance(name, str) or not name or name not in TOOL_USAGE:
        example = _example_call("issue_agent_credential")
        names = ", ".join(tools)
        if isinstance(name, str) and name:
            lead = f"params.name {name!r} is not a tool on this server"
        else:
            lead = "params.name must be the string name of a tool on this server"
        hint = (
            f"{lead}; this server provides {len(tools)} tool(s): {names}. "
            f"Example: {_json_text(example)}. "
            "Call tools/list to see each tool's arguments, then retry."
        )
        return hint, example
    usage = TOOL_USAGE[name]
    example = TOOL_EXAMPLES[name]
    parts: list[str] = []
    if "arguments" in params and params["arguments"] is not None:
        if not isinstance(params["arguments"], dict):
            parts.append("'arguments' must be a JSON object.")
    parts.append(usage)
    parts.append(f"Example: {_json_text(example)}.")
    return " ".join(parts), example


def transport_error_hint(code: int, message: str, request: object) -> tuple[str, dict] | None:
    """Build (new_message, data) for a bare transport JSON-RPC error.

    ``request`` is the parsed JSON request body when known (any JSON
    value), else None. Returns None when the error is not one of the
    bare shapes this layer rewrites: only -32601 "Method not found",
    -32602 "Invalid request parameters", and -32602 raw validation
    dumps qualify. Already-hinted messages are left alone.
    """
    if "Hint:" in message:
        return None
    if code == -32601:
        if message.strip() != "Method not found":
            return None
        method = request.get("method") if isinstance(request, dict) else None
        methods = ", ".join(SUPPORTED_METHODS)
        if isinstance(method, str) and method:
            lead = f"method {method!r} is not supported"
        else:
            lead = "that method is not supported"
        example = _tools_list_example()
        hint = f"{lead}; supported methods are: {methods}. Example: {_json_text(example)}."
        return hinted("Method not found", hint), {"hint": hint, "example": example}
    if code != -32602:
        return None
    if _is_envelope_dump(message):
        example = _tools_list_example()
        parts = [
            "send one JSON object per request with "
            '{"jsonrpc": "2.0", "id": <id>, "method": "<method>", '
            '"params": {...}}'
        ]
        if isinstance(request, list):
            parts.append("batch arrays are not accepted; send each request separately")
        else:
            parts.append("batch arrays are not accepted")
        if isinstance(request, dict) and "params" in request:
            if not isinstance(request["params"], dict):
                parts.append("'params' must be a JSON object when present")
        parts.append(f"Example: {_json_text(example)}.")
        hint = "; ".join(parts[:2]) + ". " + " ".join(parts[2:])
        text = hinted(
            "Invalid request: the body must be a single JSON-RPC 2.0 request object",
            hint,
        )
        return text, {"hint": hint, "example": example}
    if message.strip() != "Invalid request parameters":
        return None
    method = request.get("method") if isinstance(request, dict) else None
    if method == "tools/call":
        hint, example = _tools_call_hint(request.get("params"))
    elif method == "initialize":
        example = _INITIALIZE_EXAMPLE
        hint = (
            "initialize needs params with protocolVersion, capabilities, "
            f"and clientInfo. Example params: {_json_text(example)}."
        )
    elif isinstance(method, str) and method:
        example = _tools_list_example()
        hint = (
            f"params for method {method!r} must be a JSON object matching "
            "that method's schema (omit params only when the method takes "
            f"none). Example: {_json_text(example)}."
        )
    else:
        example = _tools_list_example()
        hint = (
            "params must be a JSON object matching the method's schema "
            "(omit params only when the method takes none). "
            f"Example: {_json_text(example)}."
        )
    return hinted("Invalid request parameters", hint), {"hint": hint, "example": example}


class ErrorHintsMiddleware(Middleware):
    """Ensure every tool error result carries actionable guidance."""

    def __init__(self, tool_names: tuple[str, ...]) -> None:
        self._tool_names = tool_names

    async def on_call_tool(
        self,
        context: MiddlewareContext[mt.CallToolRequestParams],
        call_next: CallNext[mt.CallToolRequestParams, ToolResult],
    ) -> ToolResult:
        name = context.message.name
        try:
            return await call_next(context)
        except ValidationError as exc:
            raise ToolError(validation_message(name, exc)) from exc
        except NotFoundError as exc:
            raise ToolError(unknown_tool_message(name, self._tool_names)) from exc
        except ToolError as exc:
            message = str(exc)
            usage = TOOL_USAGE.get(name)
            if usage and "Hint:" not in message:
                raise ToolError(hinted(message, usage)) from exc
            raise
