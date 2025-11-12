"""
Rate Limiting Interceptor

gRPC interceptor for rate limiting requests.
"""

import grpc
from grpc import ServerInterceptor
import logging

logger = logging.getLogger(__name__)


class RateLimitInterceptor(ServerInterceptor):
    """Interceptor for rate limiting."""

    def __init__(self, rate_limit: int):
        """
        Initialize the rate limiting interceptor.

        Args:
            rate_limit: Maximum requests per minute
        """
        self.rate_limit = rate_limit

    def intercept_service(self, continuation, handler_call_details):
        """Intercept and rate limit requests."""
        # Rate limiting is handled in the servicer methods
        # This interceptor can be used for additional pre-processing
        return continuation(handler_call_details)
