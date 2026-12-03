# SPDX-License-Identifier: Apache-2.0
"""The FastMCP server and Context classes under either mcp major.

mcp 2.x renamed ``mcp.server.fastmcp.FastMCP`` to
``mcp.server.mcpserver.MCPServer``; capsule_emit/server.py imports it the same
way. Each call skips the calling test when mcp is not installed.
"""
from __future__ import annotations

import pytest


def fastmcp():
    """Return ``(FastMCP, Context)`` for the installed mcp, or skip."""
    pytest.importorskip("mcp", reason="mcp not installed")
    try:  # mcp >= 2
        from mcp.server.mcpserver import Context
        from mcp.server.mcpserver import MCPServer as FastMCP
    except ImportError:  # mcp < 2
        from mcp.server.fastmcp import Context, FastMCP
    return FastMCP, Context
