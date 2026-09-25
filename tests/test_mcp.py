"""MCP surface: the five trust tools are registered with the right names."""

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
    }
