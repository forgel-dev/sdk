"""Thin Python client library (SDK) for the Forgel daemon HTTP REST API contract.

The package depends on the Python standard library only. The version below is
the single declared version value of the distribution: the build backend reads
it from here to record the installed version, so run-time reporting and the
installed version cannot drift apart.
"""

from .client import (
    COMMON_RESULT_FIELDS,
    OPERATIONS,
    SUPPORTED_API_VERSIONS,
    Client,
    ForbiddenError,
    InternalError,
    InvalidParametersError,
    MalformedRequestError,
    Operation,
    OperationError,
    OperationFailedError,
    OperationInterruptedError,
    OperationResult,
    Parameter,
    RemoteAccessDisabledError,
    UnauthorizedError,
    UnsupportedOperationError,
    UnprotectedChannelError,
    UntrustedPeerError,
    VersionMismatchError,
)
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

__version__ = "0.1.0-alpha.3"

__all__ = [
    "__version__",
    "API_VERSION",
    "COMMON_RESULT_FIELDS",
    "DEFAULT_TIMEOUT",
    "OPERATIONS",
    "SUPPORTED_API_VERSIONS",
    "Client",
    "Connection",
    "ConnectionFailure",
    "DaemonRefusedFailure",
    "DaemonUnavailableFailure",
    "FailureCategory",
    "ForbiddenError",
    "InternalError",
    "InvalidParametersError",
    "InvalidRemoteAddressFailure",
    "InvalidRemoteTokenFailure",
    "MalformedRequestError",
    "MissingRemoteSettingFailure",
    "Operation",
    "OperationError",
    "OperationFailedError",
    "OperationInterruptedError",
    "OperationResult",
    "Parameter",
    "RefusedLocalAccessFailure",
    "RemoteAccessDisabledError",
    "UnauthorizedError",
    "UnsupportedOperationError",
    "UnprotectedChannelError",
    "UntrustedPeerError",
    "UnverifiedPeerFailure",
    "VersionMismatchError",
    "connect",
]
