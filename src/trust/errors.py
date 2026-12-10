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
5. Every tool error result also carries the same guidance as
   machine-readable ``structuredContent`` (an ``error`` object with
   code, message, hint, example, and per-argument problems), and
   validation problems are phrased as plain corrective requirements
   ("'spending_cap_usd' must be a number greater than 0 and at most
   1000000. Valid example: 500") instead of raw validator wording,
   so an agent can fix its call from either the text or the
   structured form. Transport errors for unknown prompts and
   missing resources are hinted too. Success-shaped verdicts
   (``verify_agent_credential`` returning ``valid: false`` with its
   own additive hint key, ``found: false`` lookups) are by design
   and are never rewritten by these layers.
"""

from __future__ import annotations

import json
from typing import TYPE_CHECKING

from fastmcp.exceptions import NotFoundError, ToolError, ValidationError
from fastmcp.server.middleware import Middleware
from fastmcp.tools.base import ToolResult
from mcp import types as mt

if TYPE_CHECKING:
    from fastmcp.server.middleware import CallNext, MiddlewareContext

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


# Plain corrective requirement + a valid example value per argument,
# used to phrase validation problems as fixable instructions instead
# of raw validator wording. Requirements and examples mirror the
# Field bounds/examples in mcp_server.py.
_CREDENTIAL_GUIDANCE = (
    "must be a credential object as issued by issue_agent_credential "
    "(claims plus signature, unmodified)",
    '{"credential_id": "cred_...", "agent_name": "shopper-1", '
    '"owner": "Acme Inc", "spending_cap_usd": 500, "scopes": ["shopping"], '
    '"issued_at": "2026-12-09T00:00:00Z", "expires_at": "2027-01-08T00:00:00Z", '
    '"issuer": "agent-trust-mcp", "signature": "<base64>"}',
)
_CHAIN_GUIDANCE = ('must be "base" or "solana"', '"solana"')
_ADDRESS_GUIDANCE = (
    "must be a non-empty address string of 1-128 characters",
    '"7xKz...base58..."',
)
_FORMULA_GUIDANCE = ('must be "rep-v1" or "rep-v2"', '"rep-v1"')
_CREDENTIAL_ID_GUIDANCE = (
    "must be a non-empty credential ID string of 1-128 characters",
    '"cred_..."',
)
TOOL_PARAM_GUIDANCE: dict[str, dict[str, tuple[str, str]]] = {
    "issue_agent_credential": {
        "agent_name": (
            "must be a non-empty string of 1-100 characters",
            '"shopper-1"',
        ),
        "owner": ("must be a non-empty string of 1-200 characters", '"Acme Inc"'),
        "spending_cap_usd": (
            "must be a number greater than 0 and at most 1000000",
            "500",
        ),
        "scopes": (
            "must be a non-empty array of scope strings (1-50 entries, each 1-64 characters)",
            '["shopping"]',
        ),
        "ttl_days": ("must be an integer between 1 and 365 (default 30)", "30"),
    },
    "verify_agent_credential": {
        "credential": _CREDENTIAL_GUIDANCE,
    },
    "capture_consent": {
        "credential": _CREDENTIAL_GUIDANCE,
        "merchant": ("must be a non-empty string of 1-200 characters", '"Example Store"'),
        "amount_usd": ("must be a positive number", "49.99"),
        "description": (
            "must be a non-empty string of 1-500 characters",
            '"2x running shoes"',
        ),
        "scope": (
            "must be a string of 1-64 characters naming a scope granted "
            "by the credential (optional)",
            '"shopping"',
        ),
    },
    "get_consent_record": {
        "consent_id": (
            "must be a non-empty consent ID string of 1-128 characters, "
            "as returned by capture_consent",
            '"con_0123456789abcdef"',
        ),
    },
    "agent_spending": {
        "credential": _CREDENTIAL_GUIDANCE,
    },
    "register_agent_addresses": {
        "credential": _CREDENTIAL_GUIDANCE,
        "addresses": (
            "must be a non-empty array of address objects (1-10 entries, "
            'each {"chain": "base"|"solana", "address": "..."})',
            '[{"chain": "solana", "address": "7xKz...base58..."}]',
        ),
    },
    "request_address_challenge": {
        "credential": _CREDENTIAL_GUIDANCE,
        "chain": _CHAIN_GUIDANCE,
        "address": _ADDRESS_GUIDANCE,
    },
    "revoke_agent_address": {
        "credential": _CREDENTIAL_GUIDANCE,
        "chain": _CHAIN_GUIDANCE,
        "address": _ADDRESS_GUIDANCE,
    },
    "report_outcome": {
        "reporter_credential": _CREDENTIAL_GUIDANCE,
        "outcome": ('must be one of "success", "failure", or "dispute"', '"success"'),
        "subject_credential_id": _CREDENTIAL_ID_GUIDANCE,
        "subject_chain": _CHAIN_GUIDANCE,
        "subject_address": _ADDRESS_GUIDANCE,
        "amount_usd": ("must be a number between 0 and 1000000000 (optional)", "49.99"),
        "reference": (
            "must be a non-empty string of 1-200 characters (optional)",
            '"con_..."',
        ),
        "note": (
            "must be a non-empty string of 1-500 characters (optional)",
            '"Delivered on time"',
        ),
    },
    "get_agent_reputation": {
        "credential_id": _CREDENTIAL_ID_GUIDANCE,
        "chain": _CHAIN_GUIDANCE,
        "address": _ADDRESS_GUIDANCE,
        "formula": _FORMULA_GUIDANCE,
    },
    "get_agent_reputation_history": {
        "credential_id": _CREDENTIAL_ID_GUIDANCE,
        "chain": _CHAIN_GUIDANCE,
        "address": _ADDRESS_GUIDANCE,
        "formula": _FORMULA_GUIDANCE,
    },
}


def _describe_validation_error(tool_name: str, err: dict) -> tuple[str, dict]:
    """One validation problem as (plain-language text, structured form)."""
    loc = ".".join(str(part) for part in err.get("loc", ())) or "arguments"
    kind = err.get("type", "")
    guidance_by_param = TOOL_PARAM_GUIDANCE.get(tool_name, {})
    # Nested paths (e.g. "scopes.0", "credential.scopes") fall back to
    # the top-level argument's guidance when the full path has none.
    guidance = guidance_by_param.get(loc) or guidance_by_param.get(loc.split(".")[0])
    got = err.get("input")
    got_text = repr(got)
    if len(got_text) > 60:
        got_text = got_text[:57] + "..."
    if kind in ("missing", "missing_argument"):
        text = f"argument '{loc}' is required but was not provided"
        if guidance:
            text += f"; '{loc}' {guidance[0]}. Valid example: {guidance[1]}"
        return text, {"argument": loc, "problem": "required argument was not provided"}
    if kind == "unexpected_keyword_argument":
        valid = ", ".join(guidance_by_param) or "none"
        text = f"argument '{loc}' is not accepted by this tool; valid arguments are: {valid}"
        return text, {"argument": loc, "problem": "argument is not accepted by this tool"}
    if guidance:
        text = f"argument '{loc}' {guidance[0]} (got {got_text}). Valid example: {guidance[1]}"
        return text, {
            "argument": loc,
            "problem": f"'{loc}' {guidance[0]}",
            "received": got_text,
        }
    detail = err.get("msg", "invalid value")
    return f"argument '{loc}': {detail} (got {got_text})", {
        "argument": loc,
        "problem": detail,
        "received": got_text,
    }


def _validation_problems(tool_name: str, error: ValidationError) -> tuple[list[str], list[dict]]:
    cause = error.__cause__
    errors = getattr(cause, "errors", None)
    if callable(errors):
        described = [_describe_validation_error(tool_name, err) for err in errors()]
        if described:
            return [text for text, _ in described], [form for _, form in described]
    return [str(error)], []


def validation_message(tool_name: str, error: ValidationError) -> str:
    """Render a FastMCP argument-validation failure with a usage hint."""
    problems, _ = _validation_problems(tool_name, error)
    usage = TOOL_USAGE.get(tool_name, "")
    text = f"Invalid arguments for tool '{tool_name}': " + "; ".join(problems) + "."
    if usage:
        text = hinted(text, usage)
    return text


def error_result(
    tool_name: str,
    code: str,
    text: str,
    hint: str,
    problems: list[dict] | None = None,
) -> ToolResult:
    """A tool error result: hinted text plus the structured error form.

    The structured form mirrors the text so an agent can act on either:
    ``error.code`` classifies the failure, ``error.hint`` and
    ``error.example`` give the fix, and ``error.problems`` (validation
    failures only) lists each offending argument.
    """
    error: dict = {"code": code, "tool": tool_name, "message": text, "hint": hint}
    example = TOOL_EXAMPLES.get(tool_name)
    if example is not None:
        error["example"] = {"arguments": example}
    if problems:
        error["problems"] = problems
    return ToolResult(
        content=[mt.TextContent(type="text", text=text)],
        structured_content={"error": error},
        is_error=True,
    )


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


# SDK not-found messages that name the missing item but give no fix.
_BARE_NOT_FOUND_PREFIXES = ("Unknown prompt", "Resource not found", "Unknown resource")

# Prompts and resources this server actually serves (prompts/list and
# resources/list are the live source; these constants mirror them for
# error text). Trust registers no prompts and no resources.
PROMPT_NAMES: tuple[str, ...] = ()
RESOURCE_URIS: tuple[str, ...] = ()


def _prompts_get_hint() -> tuple[str, dict]:
    """Hint + example for a prompts/get not-found rejection."""
    if PROMPT_NAMES:
        example: dict = {"name": PROMPT_NAMES[0], "arguments": {}}
        hint = (
            '"params.name" must name one of this server\'s prompts: '
            f"{', '.join(PROMPT_NAMES)}. Call prompts/list to see each "
            f"prompt's arguments, then retry. Example: {_json_text(example)}."
        )
        return hint, example
    example = _tools_list_example()
    hint = (
        "this server provides no prompts — prompts/list returns an "
        "empty list, so no prompts/get name is valid here. Call "
        "prompts/list to confirm, and use tools/list for this "
        f"server's tools. Example: {_json_text(example)}."
    )
    return hint, example


def _resources_read_hint() -> tuple[str, dict]:
    """Hint + example for a resources/read not-found rejection."""
    if RESOURCE_URIS:
        example: dict = {"uri": RESOURCE_URIS[0]}
        hint = (
            '"params.uri" must name a resource this server provides: '
            f"{', '.join(RESOURCE_URIS)}. Call resources/list to see valid "
            f"URIs, then retry with one of them. Example: {_json_text(example)}."
        )
        return hint, example
    example = _tools_list_example()
    hint = (
        "this server provides no resources — resources/list returns an "
        "empty list, so no resources/read URI is valid here. Call "
        "resources/list to confirm, and use tools/list for this "
        f"server's tools. Example: {_json_text(example)}."
    )
    return hint, example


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
    -32602 "Invalid request parameters", -32602 raw validation dumps,
    and bare -32602 not-found notices ("Unknown prompt", "Resource
    not found") qualify. Already-hinted messages are left alone.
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
    if message.strip().startswith(_BARE_NOT_FOUND_PREFIXES):
        method = request.get("method") if isinstance(request, dict) else None
        if method == "prompts/get" or message.strip().startswith("Unknown prompt"):
            hint, example = _prompts_get_hint()
        else:
            hint, example = _resources_read_hint()
        return hinted(message.strip(), hint), {"hint": hint, "example": example}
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
    """Ensure every tool error result carries actionable guidance.

    Errors are returned as error results (text + structured ``error``
    object) rather than raised, so both forms reach the client. The
    text is unchanged in substance from the raised form: what was
    wrong, a ``Hint:`` with the valid call shape, and an example.
    Success-shaped verdicts (``valid: false`` / ``found: false``
    returns) pass through untouched — they are results, not errors.
    """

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
            problems, structured = _validation_problems(name, exc)
            usage = TOOL_USAGE.get(name, "")
            text = f"Invalid arguments for tool '{name}': " + "; ".join(problems) + "."
            if usage:
                text = hinted(text, usage)
            return error_result(name, "invalid_arguments", text, usage, structured)
        except NotFoundError:
            text = unknown_tool_message(name, self._tool_names)
            hint = text.split("Hint: ", 1)[1] if "Hint: " in text else text
            return error_result(name, "unknown_tool", text, hint)
        except ToolError as exc:
            message = str(exc)
            usage = TOOL_USAGE.get(name, "")
            if "Hint:" in message:
                text = message
                hint = message.split("Hint: ", 1)[1]
            elif usage:
                text = hinted(message, usage)
                hint = usage
            else:
                raise
            return error_result(name, "tool_error", text, hint)
