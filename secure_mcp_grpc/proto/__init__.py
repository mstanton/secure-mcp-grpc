"""
Protocol Buffer Definitions

Generated Protocol Buffer code for MCP and telemetry messages.
"""

# Proto files will be compiled to Python modules
# Import them when they're generated
try:
    from secure_mcp_grpc.proto import mcp_pb2, mcp_pb2_grpc, telemetry_pb2

    __all__ = ["mcp_pb2", "mcp_pb2_grpc", "telemetry_pb2"]
except ImportError:
    # Proto files not yet compiled
    __all__ = []
