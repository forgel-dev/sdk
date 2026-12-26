"""Thin Python client library (SDK) for the Forgel daemon HTTP REST API contract.

The package depends on the Python standard library only. The version below is
the single declared version value of the distribution: the build backend reads
it from here to record the installed version, so run-time reporting and the
installed version cannot drift apart.
"""

from .connection import (
    API_VERSION,
    DEFAULT_TIMEOUT,
    Connection,
    ConnectionFailure,
    DaemonRefusedFailure,
    DaemonUnavailableFailure,
    FailureCategory,
    InvalidRemoteAddressFailure,
    InvalidRemoteTokenFailure,
    MissingRemoteSettingFailure,
    RefusedLocalAccessFailure,
    UnverifiedPeerFailure,
    connect,
)

__version__ = "0.1.0-alpha.1"

__all__ = [
    "__version__",
    "API_VERSION",
    "DEFAULT_TIMEOUT",
    "Connection",
    "ConnectionFailure",
    "DaemonRefusedFailure",
    "DaemonUnavailableFailure",
    "FailureCategory",
    "InvalidRemoteAddressFailure",
    "InvalidRemoteTokenFailure",
    "MissingRemoteSettingFailure",
    "RefusedLocalAccessFailure",
    "UnverifiedPeerFailure",
    "connect",
]
