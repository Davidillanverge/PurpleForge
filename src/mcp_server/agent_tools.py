"""Per-run agent-tools MCP server — how an external brain (Claude Code on your
subscription) uses an agent's tools WITHOUT getting a broader lane.

    python -m mcp_server.agent_tools --run-id <uuid> --toolset deploy-operator \
        --spec specs/lab.yml --lab lab [--tenant default]

It exposes exactly the tools ``agents.toolsets.build_toolset`` gives that agent
(the same Tool instances the AgentEngine uses), and executes every call through
``AgentEngine._execute``: argument validation, the human approval gate (fail
closed, decided in the dashboard via the shared approvals table), error results
back to the model, and tool_call / approval / tool_result events appended to the
run that the dashboard is streaming. Launched by the API's Claude brain with
``--strict-mcp-config`` and Claude's own built-in tools disabled.
"""

from __future__ import annotations

import argparse
import asyncio
import os
import uuid
from typing import Any

from mcp import types
from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server

from agents import background
from agents.engine import AgentEngine
from agents.toolsets import build_toolset
from api import integrations
from api.approvals import db_polling_approver
from api.settings import AppSettings
from db.recorder import Recorder
from db.session import create_engine, create_sessionmaker
from db.settings import DatabaseSettings
from llm.provider import ToolCall

SERVER_NAME = "pf"  # External CLI brains see tools as mcp__pf__<tool>


def build_server(
    *,
    run_id: str,
    toolset: str,
    tenant: str,
    lab: str | None,
    spec: str | None,
    app: AppSettings | None = None,
    db: DatabaseSettings | None = None,
) -> Server:
    app = app or AppSettings()
    db = db or DatabaseSettings()
    sessionmaker = create_sessionmaker(create_engine(settings=db))
    # long forge calls become detached jobs: they outlive this server and the brain's MCP timeout
    background.configure(db.database_url)
    # deploy toolsets: the parent API resolved the tenant's UI-configured integrations for us
    overlay = integrations.pop_overlay_from_environ()
    environ = integrations.apply(os.environ, overlay) if overlay else None
    tools = build_toolset(toolset, app.repo_root, lab_name=lab, spec_path=spec, environ=environ)
    for tool in tools:
        if tool.name == "forge_wait":
            # each wait must end well inside the external brain's MCP tool timeout (Copilot CLI ~3 min)
            tool.max_wait = 120  # type: ignore[attr-defined]
    recorder = Recorder(sessionmaker, tenant, run_id, toolset)
    executor = AgentEngine(
        None,  # type: ignore[arg-type]  # no LLM here: the brain is the MCP client
        tools,
        system_prompt="",
        agent_name=toolset,
        approver=db_polling_approver(sessionmaker, tenant, timeout_seconds=app.approval_timeout_seconds),
    )
    tool_defs = [
        types.Tool(name=spec_.name, description=spec_.description, inputSchema=spec_.input_schema)
        for spec_ in (t.spec() for t in tools)
    ]
    server = Server(SERVER_NAME, instructions=f"PurpleForge {toolset} tools for run {run_id}.")

    @server.list_tools()
    async def _list_tools() -> list[types.Tool]:
        return tool_defs

    @server.call_tool(validate_input=False)
    async def _call_tool(name: str, arguments: dict[str, Any] | None) -> types.CallToolResult:
        call = ToolCall(id=f"mcp-{uuid.uuid4().hex[:12]}", name=name, arguments=dict(arguments or {}))
        result = await executor._execute(call, recorder, run_id)  # type: ignore[arg-type]
        return types.CallToolResult(
            content=[types.TextContent(type="text", text=result.content)],
            isError=bool(result.is_error),
        )

    return server


async def _run_stdio(server: Server) -> None:
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


def main(argv: list[str] | None = None) -> None:
    from api.app import configure_logging

    parser = argparse.ArgumentParser(prog="python -m mcp_server.agent_tools")
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--toolset", required=True)
    parser.add_argument("--tenant", default="default")
    parser.add_argument("--lab")
    parser.add_argument("--spec")
    args = parser.parse_args(argv)
    configure_logging("WARNING")  # stdout is the MCP channel; logs go to stderr
    server = build_server(run_id=args.run_id, toolset=args.toolset, tenant=args.tenant, lab=args.lab, spec=args.spec)
    asyncio.run(_run_stdio(server))


if __name__ == "__main__":
    main()
