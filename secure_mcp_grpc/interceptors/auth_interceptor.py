"""
Authentication Interceptor

gRPC interceptor for handling authentication.
"""

import grpc
from grpc import ServerInterceptor
import logging

logger = logging.getLogger(__name__)


class AuthInterceptor(ServerInterceptor):
    """Interceptor for authentication."""

    def __init__(self, auth_provider):
        """
        Initialize the authentication interceptor.

        Args:
            auth_provider: Authentication provider to use
        """
        self.auth_provider = auth_provider

    def intercept_service(self, continuation, handler_call_details):
        """Intercept and authenticate requests."""
        # Authentication is handled in the servicer methods
        # This interceptor can be used for additional pre-processing
        return continuation(handler_call_details)
