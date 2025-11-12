"""
Core Types for MCP-gRPC

This module defines the core data types used throughout the Secure MCP-gRPC system.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class MCPRequest:
    """Model Context Protocol request."""

    id: str
    method: str
    params: Optional[Dict[str, Any]] = None


@dataclass
class MCPError:
    """Error object for MCP responses."""

    code: int
    message: str
    data: Optional[Any] = None


@dataclass
class MCPResponse:
    """Model Context Protocol response."""

    id: str
    result: Optional[Any] = None
    error: Optional[MCPError] = None


@dataclass
class ReflectionRequest:
    """Request for server capability reflection."""

    id: str


@dataclass
class ReflectionResponse:
    """Response containing server capabilities."""

    id: str
    tools: Optional[List[Dict[str, Any]]] = None
    resources: Optional[List[Dict[str, Any]]] = None
    parameterized_prompts: Optional[List[Dict[str, Any]]] = None
    sampling: Optional[Dict[str, Any]] = None


@dataclass
class AuthResult:
    """Result of an authentication attempt."""

    success: bool
    user_id: Optional[str] = None
    error_code: int = 0
    error_message: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)


@dataclass
class SecurityContext:
    """Security context for a request."""

    auth_type: Optional[str] = None
    auth_token: Optional[str] = None
    client_id: Optional[str] = None
    request_id: Optional[str] = None
    timestamp: Optional[int] = None
    metadata: Dict[str, Any] = field(default_factory=dict)
