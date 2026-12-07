"""python -m mcp_server — start the PurpleForge MCP server on stdio.

Any MCP client (Antigravity CLI, Claude Code, Cursor, etc.) can launch it via
`.mcp.json` or its global MCP config. It reads the repo's `.env` (database, repo
root) regardless of cwd and needs no LLM API key: the client is the LLM.
stdout is the MCP channel — all logging goes to stderr.
"""

from __future__ import annotations

from api.app import configure_logging
from mcp_server.server import mcp


def main() -> None:
    configure_logging("INFO")
    mcp.run(transport="stdio")


if __name__ == "__main__":
    main()
