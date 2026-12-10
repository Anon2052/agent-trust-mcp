"""agent-trust-mcp: agent identity credentials + consent-trail MCP server."""

__version__ = "0.1.1"

#: MCP ``serverInfo.version`` reported on initialize. Pinned explicitly:
#: without it FastMCP falls back to the framework's own version (live
#: reported 4.1.2 = fastmcp==4.1.2, verified 2026-12-09), drifting
#: from the Official MCP Registry listing (0.1.0). Bump together
#: with each registry publish. 0.1.1 (2026-12-09): first pin, for
#: the MCPize checker-cache test; registry re-publish to 0.1.1
#: follows the deploy.
SERVER_VERSION = "0.1.1"
