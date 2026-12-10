"""MCP surface: the trust + reputation tools are registered with the right names."""

from __future__ import annotations

import asyncio

from fastmcp import Client

from trust import SERVER_VERSION
from trust.mcp_server import TOOL_SERVERS, mcp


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


def test_server_info_version_pinned():
    # serverInfo.version must report the pinned SERVER_VERSION (the
    # registry line), not FastMCP's framework-derived fallback: live
    # reported 4.1.2 (= fastmcp==4.1.2) before the pin, verified
    # 2026-12-09. Aggregate and per-tool servers alike.
    async def go(server):
        async with Client(server) as client:
            return client.server_info

    info = asyncio.run(go(mcp))
    assert info.name == "agent-trust-mcp"
    assert info.version == SERVER_VERSION == "0.1.1"
    for tool_name, server in TOOL_SERVERS.items():
        tool_info = asyncio.run(go(server))
        assert tool_info.name == f"agent-trust-mcp-{tool_name}"
        assert tool_info.version == SERVER_VERSION
