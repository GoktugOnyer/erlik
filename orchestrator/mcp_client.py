"""MCP client for calling pentest tools via the Model Context Protocol.

This module provides the orchestrator's interface to the MCP pentest tools
server. Instead of calling tool_executor.execute_tool() directly, the
orchestrator uses this MCP client, which routes calls through the standardized
MCP protocol (JSON-RPC 2.0 over stdio).

Architecture:
    main.py (orchestrator) --> PentestMCPClient --> stdio --> pentest_tools_server.py --> tool_executor.py

This is the client side of the MCP implementation described in the thesis as
"the first system to employ MCP as orchestration layer for penetration testing."
"""
from __future__ import annotations

import sys
import logging
from pathlib import Path

from mcp.client.session import ClientSession
from mcp.client.stdio import stdio_client, StdioServerParameters

logger = logging.getLogger(__name__)

# Path to the MCP server script
MCP_SERVER_PATH = str(Path(__file__).parent.parent / "mcp_servers" / "pentest_tools_server.py")


class PentestMCPClient:
    """Manages connection to the MCP pentest tools server.

    The server runs as a subprocess communicating over stdio (stdin/stdout).
    This is the recommended MCP transport for local tool servers.

    Usage:
        client = PentestMCPClient()
        await client.connect()
        result = await client.run_command("nmap -sV juice-shop -p 3000")
        await client.disconnect()

    Or as context manager within FastAPI lifespan:
        async with client:
            result = await client.run_command(...)
    """

    def __init__(self):
        self._session: ClientSession | None = None
        self._stdio_cm = None  # context manager for stdio connection
        self._streams_cm = None  # context manager for read/write streams
        self._available_tools: dict = {}
        self._connected = False

    async def connect(self):
        """Start the MCP server subprocess and establish connection."""
        if self._connected:
            return

        try:
            server_params = StdioServerParameters(
                command=sys.executable,
                args=[MCP_SERVER_PATH],
            )

            # Start stdio transport
            self._stdio_cm = stdio_client(server_params)
            read_stream, write_stream = await self._stdio_cm.__aenter__()

            # Create and initialize MCP session
            self._session = ClientSession(read_stream, write_stream)
            await self._session.initialize()

            # Cache available tools
            tools_response = await self._session.list_tools()
            self._available_tools = {
                t.name: {
                    "name": t.name,
                    "description": t.description,
                    "inputSchema": t.inputSchema,
                }
                for t in tools_response.tools
            }

            self._connected = True
            logger.info(
                f"MCP client connected. Available tools: {list(self._available_tools.keys())}"
            )

        except Exception as e:
            logger.error(f"Failed to connect MCP client: {e}")
            await self.disconnect()
            raise

    async def disconnect(self):
        """Shut down the MCP server subprocess."""
        if self._stdio_cm:
            try:
                await self._stdio_cm.__aexit__(None, None, None)
            except Exception as e:
                logger.warning(f"Error during MCP disconnect: {e}")
        self._session = None
        self._stdio_cm = None
        self._available_tools = {}
        self._connected = False
        logger.info("MCP client disconnected")

    async def __aenter__(self):
        await self.connect()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb):
        await self.disconnect()

    @property
    def connected(self) -> bool:
        return self._connected

    async def list_tools(self) -> list[dict]:
        """Return available MCP tool definitions (name, description, inputSchema)."""
        if not self._connected:
            await self.connect()
        return list(self._available_tools.values())

    async def call_tool(self, tool_name: str, arguments: dict) -> dict:
        """Call a specific MCP tool by name with typed arguments.

        Args:
            tool_name: MCP tool name (e.g., 'nmap_scan', 'sqlmap_test')
            arguments: Tool-specific arguments matching the inputSchema

        Returns:
            Dict with: success, output, tool, duration_ms, error
        """
        if not self._connected:
            await self.connect()

        try:
            result = await self._session.call_tool(tool_name, arguments)
            text = result.content[0].text if result.content else ""
            return _parse_tool_result(text)
        except Exception as e:
            logger.error(f"MCP tool call failed ({tool_name}): {e}")
            return {
                "success": False,
                "output": "",
                "tool": tool_name,
                "duration_ms": 0,
                "error": f"MCP call failed: {e}",
            }

    async def run_command(self, command: str, no_timeout: bool = False) -> dict:
        """Execute an arbitrary pentest command via the MCP run_command tool.

        This is the primary method used by the agent loop. It maps directly
        to the generic 'run_command' MCP tool which accepts any shell command.

        Args:
            command: Full shell command (e.g., 'nmap -sV juice-shop -p 3000')
            no_timeout: If True, uses the extended timeout variant

        Returns:
            Dict with: success, output, tool, duration_ms, error
        """
        tool_name = "run_command_no_timeout" if no_timeout else "run_command"
        return await self.call_tool(tool_name, {"command": command})

    async def check_container(self) -> bool:
        """Check if the Kali tools container is running via MCP."""
        result = await self.call_tool("container_status", {})
        return "True" in result.get("output", "")


def _parse_tool_result(text: str) -> dict:
    """Parse structured text output from MCP tool back into a result dict.

    The MCP server formats results as:
        tool: nmap
        success: True
        duration_ms: 1234
        error: (optional)

        <tool output>

    This parser reconstructs the dict format expected by the agent loop.
    """
    result = {
        "success": False,
        "output": "",
        "tool": "unknown",
        "duration_ms": 0,
        "error": None,
    }

    lines = text.split("\n")
    output_lines = []
    in_output = False

    for line in lines:
        if in_output:
            output_lines.append(line)
        elif line.startswith("tool: "):
            result["tool"] = line[6:].strip()
        elif line.startswith("success: "):
            result["success"] = line[9:].strip() == "True"
        elif line.startswith("duration_ms: "):
            try:
                result["duration_ms"] = int(line[13:].strip())
            except ValueError:
                pass
        elif line.startswith("error: "):
            err = line[7:].strip()
            result["error"] = err if err and err != "None" else None
        elif line == "":
            in_output = True

    result["output"] = "\n".join(output_lines)
    return result
