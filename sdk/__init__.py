"""Thin Python client library (SDK) for the Forgel daemon HTTP REST API contract.

The package depends on the Python standard library only. The version below is
the single declared version value of the distribution: the build backend reads
it from here and records its PEP 440 form as the installed version, while the
public attribute reports that same form, so run-time reporting and the installed
version cannot drift apart.
"""

from .client import (
    COMMON_RESULT_FIELDS,
    OPERATIONS,
    SUPPORTED_API_VERSIONS,
    AnswerInputRequest,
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
    OperationStream,
    OutputPiece,
    Parameter,
    RemoteAccessDisabledError,
    StreamInterruptedError,
    UnauthorizedError,
    UnsupportedOperationError,
    UnprotectedChannelError,
    UntrustedPeerError,
    VersionMismatchError,
)
from .events import (
    ProjectState,
    SubscriptionAcknowledgement,
    WorkEvent,
    WorkEventStream,
)
from ._version import normalize as _normalize_version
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

__version__ = "0.1.0-alpha.9"
__version__ = _normalize_version(__version__)

__all__ = [
    "__version__",
    "API_VERSION",
    "COMMON_RESULT_FIELDS",
    "DEFAULT_TIMEOUT",
    "OPERATIONS",
    "SUPPORTED_API_VERSIONS",
    "AnswerInputRequest",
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
    "OperationStream",
    "OutputPiece",
    "Parameter",
    "ProjectState",
    "RefusedLocalAccessFailure",
    "RemoteAccessDisabledError",
    "StreamInterruptedError",
    "SubscriptionAcknowledgement",
    "UnauthorizedError",
    "UnsupportedOperationError",
    "UnprotectedChannelError",
    "UntrustedPeerError",
    "UnverifiedPeerFailure",
    "VersionMismatchError",
    "WorkEvent",
    "WorkEventStream",
    "connect",
]
