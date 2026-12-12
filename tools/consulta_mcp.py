"""A minimal MCP client: starts forense-mcp for one case as a separate process over stdio, lists its tools and calls
case_info. It shows that the server works with any MCP client, without a model (use case CU3).

Usage: python tools/consulta_mcp.py CASE_DIR [--window START END]
"""
import asyncio
import json
import shutil
import sys

from fastmcp import Client
from fastmcp.client.transports import StdioTransport


async def main(argv: list[str]) -> None:
    server = shutil.which("forense-mcp") or sys.exit("forense-mcp not found: run this with `uv run`")
    client = Client(StdioTransport(server, ["--case", *argv]))
    async with client:
        tools = await client.list_tools()
        print("herramientas:", ", ".join(t.name for t in tools))
        info = await client.call_tool("case_info", {})
        print(json.dumps(json.loads(info.content[0].text), indent=1, ensure_ascii=False))


asyncio.run(main(sys.argv[1:]))
