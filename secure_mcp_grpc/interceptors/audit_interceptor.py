"""
Audit Logging Interceptor

gRPC interceptor for audit logging.
"""

import grpc
from grpc import ServerInterceptor
import logging

logger = logging.getLogger(__name__)


class AuditInterceptor(ServerInterceptor):
    """Interceptor for audit logging."""

    def __init__(self, audit_log_path: str):
        """
        Initialize the audit logging interceptor.

        Args:
            audit_log_path: Path to the audit log file
        """
        self.audit_log_path = audit_log_path

    def intercept_service(self, continuation, handler_call_details):
        """Intercept and log requests for auditing."""
        # Audit logging is handled in the servicer methods via telemetry
        # This interceptor can be used for additional logging
        return continuation(handler_call_details)
