"""MCP surface: the trust + reputation tools are registered with the right names."""

from __future__ import annotations

import asyncio

from trust.mcp_server import mcp


def test_tools_registered():
    async def _list():
        return await mcp.list_tools()

    tools = asyncio.run(_list())
    names = {t.name for t in tools}
    assert names == {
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
    }
