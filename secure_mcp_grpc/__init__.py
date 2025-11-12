"""
Secure MCP-gRPC Package

A secure gRPC transport layer for Model Context Protocol (MCP) with enhanced
security features and comprehensive telemetry.

Author: Matthew Stanton & Claude AI
License: Apache 2.0
"""

__version__ = "0.1.0"
__author__ = "Matthew Stanton & Claude AI"
__license__ = "Apache 2.0"

from secure_mcp_grpc.core.types import (
    MCPRequest,
    MCPResponse,
    MCPError,
    AuthResult,
    SecurityContext,
)

__all__ = [
    "MCPRequest",
    "MCPResponse",
    "MCPError",
    "AuthResult",
    "SecurityContext",
    "__version__",
]
