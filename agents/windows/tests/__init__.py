"""Synthetic tests for the Windows online sidecar primitives.

All socket behaviour is verified against in-memory fakes or OS-assigned
ephemeral ports.  Real local service ports and the locked product group are
never bound by these tests.
"""
