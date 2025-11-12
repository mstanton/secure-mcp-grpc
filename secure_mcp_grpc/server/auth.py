"""
Authentication Providers for Secure MCP-gRPC

This module implements various authentication strategies for the gRPC server.
"""

from abc import ABC, abstractmethod
from typing import List, Optional
import logging

from secure_mcp_grpc.core.types import AuthResult, SecurityContext

logger = logging.getLogger(__name__)


class AuthProvider(ABC):
    """Base class for authentication providers."""

    @abstractmethod
    async def authenticate(
        self, context: Optional[SecurityContext] = None, grpc_context: Optional[Any] = None
    ) -> AuthResult:
        """
        Authenticate a request.

        Args:
            context: Security context from the request
            grpc_context: gRPC context for mTLS authentication

        Returns:
            AuthResult indicating success or failure
        """
        pass

    @abstractmethod
    def supported_methods(self) -> List[str]:
        """Return list of supported authentication methods."""
        pass


class MTLSAuthProvider(AuthProvider):
    """Mutual TLS authentication provider."""

    def __init__(self, ca_cert_path: str):
        """
        Initialize mTLS authentication provider.

        Args:
            ca_cert_path: Path to the CA certificate
        """
        self.ca_cert_path = ca_cert_path

    async def authenticate(
        self, context: Optional[SecurityContext] = None, grpc_context: Optional[Any] = None
    ) -> AuthResult:
        """Authenticate using mTLS."""
        try:
            # In a real implementation, verify the client certificate
            # For now, return success if we have a gRPC context
            if grpc_context:
                # Extract peer info from gRPC context
                peer = grpc_context.peer() if hasattr(grpc_context, "peer") else None
                if peer:
                    return AuthResult(
                        success=True,
                        user_id=f"mtls_user_{peer}",
                        metadata={"auth_method": "mtls", "peer": peer},
                    )

            return AuthResult(
                success=False,
                error_code=-32401,
                error_message="mTLS authentication failed: no valid certificate",
            )
        except Exception as e:
            logger.error(f"mTLS authentication error: {e}")
            return AuthResult(
                success=False, error_code=-32500, error_message=f"Authentication error: {e}"
            )

    def supported_methods(self) -> List[str]:
        """Return supported methods."""
        return ["mtls"]


class JWTAuthProvider(AuthProvider):
    """JWT token authentication provider."""

    def __init__(self, secret_key: str, algorithm: str = "HS256"):
        """
        Initialize JWT authentication provider.

        Args:
            secret_key: Secret key for JWT verification
            algorithm: JWT algorithm to use
        """
        self.secret_key = secret_key
        self.algorithm = algorithm

    async def authenticate(
        self, context: Optional[SecurityContext] = None, grpc_context: Optional[Any] = None
    ) -> AuthResult:
        """Authenticate using JWT."""
        try:
            import jwt

            if not context or not context.auth_token:
                return AuthResult(
                    success=False,
                    error_code=-32401,
                    error_message="JWT authentication failed: no token provided",
                )

            # Decode and verify the JWT
            payload = jwt.decode(
                context.auth_token, self.secret_key, algorithms=[self.algorithm]
            )

            return AuthResult(
                success=True,
                user_id=payload.get("sub", payload.get("user_id", "unknown")),
                metadata={"auth_method": "jwt", "payload": payload},
            )
        except jwt.ExpiredSignatureError:
            return AuthResult(
                success=False,
                error_code=-32401,
                error_message="JWT authentication failed: token expired",
            )
        except jwt.InvalidTokenError as e:
            return AuthResult(
                success=False,
                error_code=-32401,
                error_message=f"JWT authentication failed: {e}",
            )
        except Exception as e:
            logger.error(f"JWT authentication error: {e}")
            return AuthResult(
                success=False, error_code=-32500, error_message=f"Authentication error: {e}"
            )

    def supported_methods(self) -> List[str]:
        """Return supported methods."""
        return ["jwt"]


class OAuth2AuthProvider(AuthProvider):
    """OAuth 2.0 authentication provider."""

    def __init__(self, introspection_url: str, client_id: str, client_secret: str):
        """
        Initialize OAuth2 authentication provider.

        Args:
            introspection_url: OAuth2 token introspection endpoint
            client_id: OAuth2 client ID
            client_secret: OAuth2 client secret
        """
        self.introspection_url = introspection_url
        self.client_id = client_id
        self.client_secret = client_secret

    async def authenticate(
        self, context: Optional[SecurityContext] = None, grpc_context: Optional[Any] = None
    ) -> AuthResult:
        """Authenticate using OAuth2."""
        try:
            import aiohttp

            if not context or not context.auth_token:
                return AuthResult(
                    success=False,
                    error_code=-32401,
                    error_message="OAuth2 authentication failed: no token provided",
                )

            # Introspect the token
            async with aiohttp.ClientSession() as session:
                async with session.post(
                    self.introspection_url,
                    data={"token": context.auth_token},
                    auth=aiohttp.BasicAuth(self.client_id, self.client_secret),
                ) as response:
                    if response.status != 200:
                        return AuthResult(
                            success=False,
                            error_code=-32401,
                            error_message="OAuth2 authentication failed: introspection failed",
                        )

                    result = await response.json()

                    if not result.get("active"):
                        return AuthResult(
                            success=False,
                            error_code=-32401,
                            error_message="OAuth2 authentication failed: token inactive",
                        )

                    return AuthResult(
                        success=True,
                        user_id=result.get("sub", result.get("username", "unknown")),
                        metadata={"auth_method": "oauth2", "introspection_result": result},
                    )
        except Exception as e:
            logger.error(f"OAuth2 authentication error: {e}")
            return AuthResult(
                success=False, error_code=-32500, error_message=f"Authentication error: {e}"
            )

    def supported_methods(self) -> List[str]:
        """Return supported methods."""
        return ["oauth2"]
