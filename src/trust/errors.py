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
"""

from __future__ import annotations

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
