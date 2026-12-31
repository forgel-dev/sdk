"""Invoke every documented daemon operation with structured outcomes.

The client invokes only the operations the daemon API contract documents and
sends only their documented parameters. A successful call returns the
documented structured outcome — the common outcome fields together with the
operation-specific fields — and a failure raises one structured error carrying
the stable failure code the daemon named, its message unchanged and every
additional structured detail the daemon attached.

Every request states the protocol version the library speaks, unless the
caller states another version for the call; that version is carried unchanged
and is never validated against the versions the library itself speaks. The
protocol version the daemon reports on every reply is checked before the
reply's outcome is used, and a reply reporting an unsupported version, no
version at all, or a daemon refusal of the carried version becomes one clear
version-mismatch error naming the carried version and the versions the daemon
supports. The library never retries a call with another version.

Every request names itself while it is in flight: the identifier the caller
supplied, or one the library names when the caller supplied none, readable from
the running request the caller holds. A request that reads the client's answer
input names that identifier, so the caller addresses its answer input and the
statement that no more input follows to that request while the running request
keeps delivering its output and its terminal outcome.
"""

from __future__ import annotations

import json
import uuid
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any
from urllib.parse import quote

from .connection import (
    API_VERSION,
    MAX_BODY_BYTES,
    Connection,
    DaemonUnavailableFailure,
    _BadReply,
    _BodyTruncated,
)

if TYPE_CHECKING:
    from .events import WorkEventStream

SUPPORTED_API_VERSIONS = (API_VERSION,)
COMMON_RESULT_FIELDS = ("ok", "kind", "text", "error")

_UNSET = object()
_MISSING = object()

_TYPE_DESCRIPTIONS = {
    "string": "a text value",
    "integer": "an integer",
    "boolean": "a boolean",
    "strings": "a list of text values",
}

_NON_EMPTY_PARAMETERS = ("request_id",)
ANSWER_INPUT_OPERATION = "answer_input"


@dataclass(frozen=True)
class Parameter:
    """One documented parameter of an operation."""

    name: str
    kind: str
    required: bool = False


@dataclass(frozen=True)
class Operation:
    """One documented operation: its accepted parameters and result fields."""

    name: str
    parameters: tuple[Parameter, ...]
    result_fields: tuple[str, ...]

    @property
    def callable_name(self) -> str:
        return self.name.replace("-", "_")


def _operation(
    name: str,
    parameters: tuple[tuple[Any, ...], ...],
    result_fields: tuple[str, ...],
) -> Operation:
    specs = tuple(
        Parameter(
            parameter[0],
            parameter[1],
            len(parameter) > 2 and bool(parameter[2]),
        )
        for parameter in parameters
    )
    return Operation(name, specs, tuple(result_fields))


OPERATIONS: dict[str, Operation] = {
    operation.name: operation
    for operation in (
        _operation(
            "say",
            (
                ("text", "string"),
                ("project", "string"),
                ("session", "string"),
                ("actor", "string"),
            ),
            (
                "actions",
                "request",
                "changes",
                "repo",
                "queued",
                "task",
                "task_id",
                "proposal",
                "files",
            ),
        ),
        _operation("projects", (("session", "string"),), ("session", "projects")),
        _operation(
            "session",
            (
                ("session", "string"),
                ("project", "string"),
                ("release", "boolean"),
            ),
            ("session", "project", "questions"),
        ),
        _operation(
            "use",
            (("project", "string", True), ("session", "string")),
            ("session", "project"),
        ),
        _operation(
            "history",
            (("session", "string"), ("limit", "integer")),
            ("session", "project", "history"),
        ),
        _operation(
            "tasks",
            (("project", "string"), ("session", "string")),
            ("project", "tasks"),
        ),
        _operation("active", (("session", "string"),), ("project",)),
        _operation(
            "project-for",
            (("folder", "string", True), ("session", "string")),
            ("folder", "project"),
        ),
        _operation(
            "questions",
            (("project", "string"), ("session", "string")),
            ("project", "questions"),
        ),
        _operation(
            "answer",
            (
                ("project", "string"),
                ("session", "string"),
                ("question_id", "string", True),
                ("options", "strings"),
                ("text", "string"),
                ("decline", "boolean"),
                ("actor", "string"),
            ),
            ("project", "question", "decision"),
        ),
        _operation(
            "interrupt",
            (
                ("request_id", "string", True),
                ("project", "string"),
                ("session", "string"),
            ),
            ("request_id", "interrupted", "reason", "operation", "project"),
        ),
        _operation(
            "status",
            (("project", "string"), ("session", "string")),
            ("project", "release"),
        ),
        _operation(
            "task",
            (
                ("project", "string"),
                ("session", "string"),
                ("action", "string", True),
                ("task_id", "string"),
                ("actor", "string"),
                ("notes", "string"),
                ("title", "string"),
                ("requirements", "strings"),
                ("acceptance", "strings"),
                ("constraints", "strings"),
                ("repo", "string"),
                ("test_command", "string"),
            ),
            ("project", "task"),
        ),
        _operation(
            "plan",
            (
                ("project", "string"),
                ("session", "string"),
                ("goal", "string"),
                ("status", "boolean"),
                ("max_tasks", "integer"),
                ("release_class", "string"),
                ("dry_run", "boolean"),
            ),
            ("project", "plan"),
        ),
        _operation("pause", (("session", "string"),), ("paused",)),
        _operation(
            "resume",
            (("project", "string"), ("session", "string")),
            ("paused", "session", "project"),
        ),
        _operation(
            "settings-list",
            (("project", "string"), ("session", "string")),
            ("project", "settings"),
        ),
        _operation(
            "settings-state",
            (("project", "string"), ("session", "string")),
            ("configured", "missing", "requirements", "project"),
        ),
        _operation(
            "settings-get",
            (
                ("key", "string", True),
                ("project", "string"),
                ("session", "string"),
            ),
            ("project", "setting"),
        ),
        _operation(
            "settings-set",
            (
                ("key", "string", True),
                ("value", "string", True),
                ("project", "string"),
                ("session", "string"),
            ),
            (
                "changed",
                "removed",
                "restart_required",
                "setting",
                "project",
            ),
        ),
        _operation(
            "settings-unset",
            (
                ("key", "string", True),
                ("project", "string"),
                ("session", "string"),
            ),
            (
                "changed",
                "removed",
                "restart_required",
                "setting",
                "project",
            ),
        ),
        _operation(
            "command",
            (("argv", "strings", True),),
            ("exit_code",),
        ),
    )
}


class OperationError(Exception):
    """Structured failure of a daemon operation.

    ``code`` is the stable machine-readable failure code the daemon named,
    unchanged when the library does not know that code. ``message`` is the
    daemon's message unchanged. ``details`` keeps every additional structured
    field the daemon attached to the failure, and ``result`` is the operation's
    own failure result when the daemon reported one.
    """

    code = "operation_error"

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        details: Mapping[str, Any] | None = None,
        result: "OperationResult | None" = None,
        operation: str | None = None,
    ) -> None:
        if code is not None:
            self.code = str(code)
        self.message = str(message)
        self.details: dict[str, Any] = dict(details) if details else {}
        self.result = result
        self.operation = operation
        super().__init__(self.message)

    def __str__(self) -> str:
        if self.operation is not None:
            prefix = f"the operation '{self.operation}' failed"
        else:
            prefix = "the daemon refused the request"
        if self.message:
            return f"{prefix}: {self.message} (error code: {self.code})"
        return f"{prefix} (error code: {self.code})"


class MalformedRequestError(OperationError):
    """The request is not a valid request of the daemon API."""

    code = "malformed_request"


class UnsupportedOperationError(OperationError):
    """The named operation is not part of the daemon API contract."""

    code = "unsupported_operation"


class InvalidParametersError(OperationError):
    """A parameter or context field is unknown or wrongly typed."""

    code = "invalid_params"


class OperationFailedError(OperationError):
    """The operation ran and did not succeed."""

    code = "operation_failed"


class StreamInterruptedError(OperationError):
    """The stream ended before the operation reported its terminal outcome."""

    code = "stream_interrupted"


class OperationInterruptedError(OperationError):
    """The request ended because a client interrupted it."""

    code = "interrupted"


class ForbiddenError(OperationError):
    """The request is valid but not allowed from where it arrived."""

    code = "forbidden"


class InternalError(OperationError):
    """The operation could not complete because of an internal failure."""

    code = "internal_error"


class UnauthorizedError(OperationError):
    """The request carries no valid local credential or access token."""

    code = "unauthorized"


class UntrustedPeerError(OperationError):
    """The connection was not made on the daemon's machine."""

    code = "untrusted_peer"


class RemoteAccessDisabledError(OperationError):
    """The request comes from another machine and network access is disabled."""

    code = "remote_access_disabled"


class UnprotectedChannelError(OperationError):
    """The request comes from another machine without a protected channel."""

    code = "unprotected_channel"


class VersionMismatchError(OperationError):
    """The daemon and the client do not agree on the protocol version."""

    code = "version_mismatch"

    def __init__(
        self,
        message: str = "",
        *,
        client_version: Any,
        supported_versions: Any = (),
        details: Mapping[str, Any] | None = None,
        result: "OperationResult | None" = None,
        operation: str | None = None,
    ) -> None:
        self.client_version = client_version
        self.supported_versions = tuple(supported_versions)
        super().__init__(
            message,
            details=details,
            result=result,
            operation=operation,
        )

    def incompatibility_text(self) -> str:
        return _incompatibility_text(
            self.client_version, self.supported_versions
        )

    def __str__(self) -> str:
        naming = self.incompatibility_text()
        if self.message and self.message != naming:
            return f"{naming}: {self.message}"
        return naming


def _incompatibility_text(
    client_version: Any, supported_versions: tuple[Any, ...]
) -> str:
    client = "none" if client_version is None else str(client_version)
    if supported_versions:
        supported = ", ".join(
            str(version) for version in supported_versions
        )
        return (
            "the daemon and client API versions do not match: the client "
            f"carried API version {client}; the daemon supports API "
            f"version(s) {supported}"
        )
    return (
        "the daemon and client API versions do not match: the client "
        f"carried API version {client}; the daemon reported no supported "
        "API version"
    )


ERROR_CLASSES: dict[str, type[OperationError]] = {
    "malformed_request": MalformedRequestError,
    "unsupported_operation": UnsupportedOperationError,
    "invalid_params": InvalidParametersError,
    "operation_failed": OperationFailedError,
    "interrupted": OperationInterruptedError,
    "forbidden": ForbiddenError,
    "internal_error": InternalError,
    "unauthorized": UnauthorizedError,
    "untrusted_peer": UntrustedPeerError,
    "remote_access_disabled": RemoteAccessDisabledError,
    "unprotected_channel": UnprotectedChannelError,
}


class OperationResult(Mapping[str, Any]):
    """The documented structured outcome of one operation.

    Carries the common outcome fields (``ok``, ``kind``, ``text``, ``error``)
    together with every operation-specific field the daemon reported. Supports
    mapping access and attribute access to every field.
    """

    def __init__(self, operation: str, fields: Mapping[str, Any]) -> None:
        self.operation_name = operation
        self._fields = dict(fields)

    @property
    def ok(self) -> bool:
        return self._fields.get("ok") is True

    @property
    def kind(self) -> str:
        value = self._fields.get("kind", "")
        return value if isinstance(value, str) else ""

    @property
    def text(self) -> str:
        value = self._fields.get("text", "")
        return value if isinstance(value, str) else ""

    @property
    def error(self) -> str:
        value = self._fields.get("error", "")
        return value if isinstance(value, str) else ""

    def __getitem__(self, name: str) -> Any:
        return self._fields[name]

    def __iter__(self) -> Iterator[str]:
        return iter(self._fields)

    def __len__(self) -> int:
        return len(self._fields)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        try:
            return self._fields[name]
        except KeyError:
            raise AttributeError(name) from None

    def to_dict(self) -> dict[str, Any]:
        return dict(self._fields)

    def __repr__(self) -> str:
        return (
            f"OperationResult(operation_name={self.operation_name!r}, "
            f"fields={self._fields!r})"
        )


@dataclass(frozen=True)
class OutputPiece:
    """One output piece of a running operation.

    ``channel`` is ``"stdout"`` for normal output or ``"stderr"`` for error
    output. ``text`` is the piece's textual content unchanged. ``progress``
    carries the daemon's structured progress record when the piece has one, and
    is ``None`` otherwise. ``live`` is true for text the daemon streamed as it
    was written and false for a piece delivered whole.
    """

    channel: str
    text: str
    live: bool = False
    progress: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class AnswerInputRequest:
    """A running request asks the client for its answer input.

    ``request_id`` is the identifier the running request is named by; the
    caller delivers a piece of answer input with
    :meth:`Client.answer_input` and states that no more input follows with
    :meth:`Client.end_answer_input` against that identifier.
    """

    request_id: str


def _progress_record(data: str) -> dict[str, Any] | None:
    """Return the structured progress record carried by a piece of output.

    The contract writes progress events on the operation's output stream as
    JSON objects with a ``kind`` field. Any other content is plain output
    text and is delivered unchanged.
    """
    candidate = data.strip()
    if not candidate.startswith("{"):
        return None
    try:
        decoded = json.loads(candidate)
    except ValueError:
        return None
    if not isinstance(decoded, dict):
        return None
    kind = decoded.get("kind")
    if not isinstance(kind, str) or not kind:
        return None
    return dict(decoded)


def _output_piece(operation: str, frame: Mapping[str, Any]) -> OutputPiece:
    channel = frame.get("stream")
    if not isinstance(channel, str) or channel not in ("stdout", "stderr"):
        raise _malformed_reply(
            operation, "an output frame carries no usable output channel"
        )
    data = frame.get("data")
    if not isinstance(data, str):
        raise _malformed_reply(
            operation, "an output frame carries no textual data"
        )
    record = _progress_record(data)
    if record is None:
        return OutputPiece(channel=channel, text=data)
    textual = record.get("text")
    live = record.get("live")
    return OutputPiece(
        channel=channel,
        text=textual if isinstance(textual, str) else "",
        live=live if isinstance(live, bool) else False,
        progress=record,
    )


class OperationStream:
    """Incrementally delivers one running operation's output and its outcome.

    Iteration yields :class:`OutputPiece` items as the daemon produces them,
    an :class:`AnswerInputRequest` when the running request asks for the
    client's answer input, and ends with the single :class:`OperationResult` of
    a successful operation. A failed operation raises its structured
    :class:`OperationError` instead. ``request_id`` is the identifier the
    running request is named by while it is in flight. The stream is a context
    manager; leaving it or calling :meth:`close` releases the connection at
    once without waiting for the operation to finish.
    """

    def __init__(
        self,
        connection: Connection,
        operation: str,
        status: int,
        reader: Any,
        carried: Any,
        *,
        request_id: str | None = None,
    ) -> None:
        self.connection = connection
        self.operation_name = operation
        self.request_id = request_id
        self._operation = operation
        self._status = status
        self._reader = reader
        self._carried = carried
        self._closed = False

    def __iter__(self) -> "OperationStream":
        return self

    def _interrupted(self) -> StreamInterruptedError:
        return StreamInterruptedError(
            f"the stream of operation '{self._operation}' ended unexpectedly "
            "before the operation reported its terminal outcome",
            operation=self._operation,
        )

    def __next__(self) -> OutputPiece | AnswerInputRequest | OperationResult:
        if self._closed:
            raise StopIteration
        if self._status != 200:
            try:
                body = self._reader.read_all(limit=MAX_BODY_BYTES)
                result = _interpret_response(
                    self.connection,
                    self._operation,
                    self._status,
                    body,
                    self._carried,
                )
            except (OSError, _BadReply, _BodyTruncated):
                self.close()
                raise self._interrupted() from None
            except BaseException:
                self.close()
                raise
            self.close()
            return result
        while True:
            try:
                item = self._reader.read_line()
            except (OSError, _BadReply, _BodyTruncated):
                self.close()
                raise self._interrupted() from None
            if item is None:
                self.close()
                raise self._interrupted()
            line, complete = item
            if not line.strip():
                continue
            try:
                text = line.decode("utf-8")
            except UnicodeDecodeError:
                self.close()
                if not complete:
                    raise self._interrupted() from None
                raise _malformed_reply(
                    self._operation, "a reply frame is not UTF-8 text"
                ) from None
            try:
                frame = json.loads(text)
            except ValueError:
                self.close()
                if not complete:
                    raise self._interrupted() from None
                raise _malformed_reply(
                    self._operation, "a reply frame is not JSON"
                ) from None
            if not isinstance(frame, dict):
                self.close()
                if not complete:
                    raise self._interrupted() from None
                raise _malformed_reply(
                    self._operation, "a reply frame is not a JSON object"
                )
            try:
                _check_reply_version(self._operation, frame, self._carried)
                frame_type = frame.get("type")
                if (
                    frame_type == "error"
                    and frame.get("ok") is False
                    and isinstance(frame.get("error"), dict)
                ):
                    raise _error_from_payload(
                        self._operation,
                        frame["error"],
                        self._carried,
                        frame=frame,
                    )
                if frame_type == "result":
                    result = _result_from_frame(
                        self._operation, frame, self._carried
                    )
                    self.close()
                    return result
                if frame_type == "need_stdin":
                    return AnswerInputRequest(request_id=self.request_id or "")
                if frame_type == "output":
                    return _output_piece(self._operation, frame)
            except BaseException:
                self.close()
                raise

    def close(self) -> None:
        """Stop reading and release the stream's connection at once."""

        if self._closed:
            return
        self._closed = True
        try:
            self._reader.close()
        except OSError:
            pass

    def __enter__(self) -> "OperationStream":
        return self

    def __exit__(self, *_exc_info: Any) -> bool:
        self.close()
        return False

    def __del__(self) -> None:
        try:
            self.close()
        except Exception:
            pass


def _matches(kind: str, value: Any) -> bool:
    if kind == "string":
        return isinstance(value, str)
    if kind == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if kind == "boolean":
        return isinstance(value, bool)
    if kind == "strings":
        return isinstance(value, list) and all(
            isinstance(item, str) for item in value
        )
    return False


def _validate_parameters(
    operation: Operation, params: Mapping[str, Any]
) -> dict[str, Any]:
    if not isinstance(params, Mapping):
        raise InvalidParametersError(
            f"the parameters of operation '{operation.name}' must be an object",
            operation=operation.name,
        )
    known = {parameter.name: parameter for parameter in operation.parameters}
    for name in params:
        if name not in known:
            raise InvalidParametersError(
                f"the parameter '{name}' is not part of operation "
                f"'{operation.name}'",
                operation=operation.name,
            )
    validated: dict[str, Any] = {}
    for parameter in operation.parameters:
        if parameter.name not in params:
            if parameter.required:
                raise InvalidParametersError(
                    f"the required parameter '{parameter.name}' of operation "
                    f"'{operation.name}' is missing",
                    operation=operation.name,
                )
            continue
        value = params[parameter.name]
        if not _matches(parameter.kind, value):
            raise InvalidParametersError(
                f"the parameter '{parameter.name}' of operation "
                f"'{operation.name}' must be "
                f"{_TYPE_DESCRIPTIONS[parameter.kind]}",
                operation=operation.name,
            )
        if parameter.name in _NON_EMPTY_PARAMETERS and value == "":
            raise InvalidParametersError(
                f"the parameter '{parameter.name}' of operation "
                f"'{operation.name}' must not be empty",
                operation=operation.name,
            )
        validated[parameter.name] = value
    return validated


def _checked_request_id(value: Any, *, operation: str | None = None) -> str:
    if not isinstance(value, str) or not value:
        raise InvalidParametersError(
            "the request identifier must be a non-empty text value",
            operation=operation,
        )
    return value


def _named_request_id(value: Any) -> str:
    """The caller's request identifier, or one the library names itself."""

    if value is None:
        return uuid.uuid4().hex
    return _checked_request_id(value)


def _carried_version(api_version: Any) -> Any:
    if api_version is None:
        return API_VERSION
    if isinstance(api_version, bool) or not isinstance(api_version, (int, str)):
        raise ValueError("the protocol version must be an integer or a text value")
    if isinstance(api_version, str) and (
        not api_version
        or not api_version.isascii()
        or any(
            character.isspace() or ord(character) < 32 or ord(character) >= 127
            for character in api_version
        )
    ):
        raise ValueError("the protocol version is not usable in a request header")
    return api_version


def _malformed_reply(operation: str, detail: str) -> OperationError:
    return OperationError(
        f"the daemon answered operation '{operation}' without a usable "
        f"result: {detail}",
        code="malformed_reply",
        operation=operation,
    )


def _check_reply_version(
    operation: str, reply: Mapping[str, Any], carried: Any = API_VERSION
) -> None:
    reported = reply.get("api_version", _MISSING)
    if (
        not isinstance(reported, bool)
        and isinstance(reported, int)
        and reported in SUPPORTED_API_VERSIONS
    ):
        return
    if reported is _MISSING or reported is None:
        supported_versions: tuple[Any, ...] = ()
    else:
        supported_versions = (reported,)
    raise VersionMismatchError(
        _incompatibility_text(carried, supported_versions),
        client_version=carried,
        supported_versions=supported_versions,
        operation=operation,
    )


def _parse_ndjson(operation: str, body: bytes) -> list[dict[str, Any]]:
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError:
        raise _malformed_reply(operation, "the reply is not UTF-8 text") from None
    frames: list[dict[str, Any]] = []
    for line in text.splitlines():
        if not line.strip():
            continue
        try:
            frame = json.loads(line)
        except ValueError:
            raise _malformed_reply(
                operation, "a reply frame is not JSON"
            ) from None
        if not isinstance(frame, dict):
            raise _malformed_reply(
                operation, "a reply frame is not a JSON object"
            )
        frames.append(frame)
    return frames


def _parse_object(body: bytes) -> dict[str, Any] | None:
    try:
        payload = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None
    return payload if isinstance(payload, dict) else None


def _error_from_payload(
    operation: str,
    error: Mapping[str, Any],
    carried: Any,
    *,
    frame: Mapping[str, Any],
) -> OperationError:
    code = error.get("code")
    if not isinstance(code, str) or not code:
        return _malformed_reply(operation, "a failure carries no failure code")
    raw_message = error.get("message")
    message = raw_message if isinstance(raw_message, str) else ""
    details = {
        key: value for key, value in error.items() if key not in ("code", "message")
    }
    raw_result = frame.get("result")
    result = (
        OperationResult(operation, raw_result)
        if isinstance(raw_result, dict)
        else None
    )
    if code == "version_mismatch":
        reported_client = details.get("client_version", carried)
        if reported_client is None:
            reported_client = carried
        reported_supported = details.get("supported_versions")
        if not isinstance(reported_supported, (list, tuple)):
            reported_supported = ()
        mismatch_message = message or _incompatibility_text(
            reported_client, tuple(reported_supported)
        )
        return VersionMismatchError(
            mismatch_message,
            client_version=reported_client,
            supported_versions=tuple(reported_supported),
            details=details,
            result=None,
            operation=operation,
        )
    error_class = ERROR_CLASSES.get(code)
    if error_class is None:
        return OperationError(
            message,
            code=code,
            details=details,
            result=result,
            operation=operation,
        )
    return error_class(
        message,
        details=details,
        result=result,
        operation=operation,
    )


def _result_from_frame(
    operation: str, frame: Mapping[str, Any], carried: Any
) -> OperationResult:
    ok = frame.get("ok")
    if ok is True:
        raw = frame.get("result")
        if not isinstance(raw, dict):
            raise _malformed_reply(
                operation, "a successful result frame carries no result object"
            )
        return OperationResult(operation, raw)
    if ok is False:
        error = frame.get("error")
        if not isinstance(error, dict):
            raise _malformed_reply(
                operation, "a failed result frame carries no error object"
            )
        raise _error_from_payload(operation, error, carried, frame=frame)
    raise _malformed_reply(
        operation, "the result frame carries no structured success indication"
    )


def _interpret_response(
    connection: Connection,
    operation: str,
    status: int,
    body: bytes,
    carried: Any,
) -> OperationResult:
    if status == 200:
        frames = _parse_ndjson(operation, body)
        terminal: dict[str, Any] | None = None
        for frame in frames:
            _check_reply_version(operation, frame, carried)
            if (
                frame.get("type") == "error"
                and frame.get("ok") is False
                and isinstance(frame.get("error"), dict)
            ):
                raise _error_from_payload(
                    operation, frame["error"], carried, frame=frame
                )
            if frame.get("type") == "result":
                terminal = frame
        if terminal is None:
            raise _malformed_reply(
                operation, "the daemon sent no terminal result frame"
            )
        return _result_from_frame(operation, terminal, carried)
    payload = _parse_object(body)
    if payload is None:
        raise DaemonUnavailableFailure(
            f"the daemon at {connection.base_url} is unavailable: the "
            f"listener answered with HTTP status {status} and not as the daemon"
        )
    _check_reply_version(operation, payload, carried)
    if (
        payload.get("type") == "error"
        and payload.get("ok") is False
        and isinstance(payload.get("error"), dict)
    ):
        raise _error_from_payload(
            operation, payload["error"], carried, frame=payload
        )
    if payload.get("type") == "result":
        return _result_from_frame(operation, payload, carried)
    raise _malformed_reply(
        operation,
        f"the daemon sent no usable outcome with HTTP status {status}",
    )


def _prepare_invocation(
    operation: str,
    params: Mapping[str, Any] | None,
    api_version: Any,
    *,
    request_id: Any = None,
    answer_input: bool = False,
) -> tuple[Any, bytes, str]:
    spec = OPERATIONS.get(operation)
    if spec is None:
        raise UnsupportedOperationError(
            f"the operation '{operation}' is not part of the daemon API "
            "contract",
            details={"supported_operations": list(OPERATIONS)},
        )
    supplied = _validate_parameters(
        spec, {} if params is None else params
    )
    carried = _carried_version(api_version)
    if not isinstance(answer_input, bool):
        raise InvalidParametersError(
            "the answer input declaration must be a boolean",
            operation=operation,
        )
    named = _named_request_id(request_id)
    payload: dict[str, Any] = {"params": supplied, "request_id": named}
    if answer_input:
        payload["context"] = {
            "stdin": {"present": True, "isatty": False, "answerable": True}
        }
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return carried, body, named


def _invoke(
    connection: Connection,
    operation: str,
    params: Mapping[str, Any] | None,
    *,
    api_version: Any,
    request_id: Any = None,
) -> OperationResult:
    carried, body, _named = _prepare_invocation(
        operation, params, api_version, request_id=request_id
    )
    status, _headers, reply = connection._post(
        f"/v1/operations/{operation}",
        body,
        api_version=str(carried),
    )
    return _interpret_response(connection, operation, status, reply, carried)


def _stream(
    connection: Connection,
    operation: str,
    params: Mapping[str, Any] | None,
    *,
    api_version: Any,
    request_id: Any = None,
    answer_input: bool = False,
) -> OperationStream:
    carried, body, named = _prepare_invocation(
        operation,
        params,
        api_version,
        request_id=request_id,
        answer_input=answer_input,
    )
    status, _headers, reader = connection._post_stream(
        f"/v1/operations/{operation}",
        body,
        api_version=str(carried),
    )
    return OperationStream(
        connection, operation, status, reader, carried, request_id=named
    )


def _input_request_id(value: Any) -> str:
    if value is _UNSET:
        raise InvalidParametersError(
            "the required parameter 'request_id' of the answer input is missing",
            operation=ANSWER_INPUT_OPERATION,
        )
    return _checked_request_id(value, operation=ANSWER_INPUT_OPERATION)


def _send_answer_input(
    connection: Connection,
    request_id: str,
    payload: Mapping[str, Any],
    *,
    api_version: Any,
) -> OperationResult:
    carried = _carried_version(api_version)
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    status, _headers, reply = connection._post(
        f"/v1/requests/{quote(request_id, safe='')}/input",
        body,
        api_version=str(carried),
    )
    return _interpret_answer_input(connection, status, reply, carried)


def _interpret_answer_input(
    connection: Connection,
    status: int,
    reply: bytes,
    carried: Any,
) -> OperationResult:
    if status != 200:
        return _interpret_response(
            connection, ANSWER_INPUT_OPERATION, status, reply, carried
        )
    payload = _parse_object(reply)
    if payload is None:
        raise _malformed_reply(
            ANSWER_INPUT_OPERATION,
            "the daemon answered the answer input without an acknowledgement",
        )
    _check_reply_version(ANSWER_INPUT_OPERATION, payload, carried)
    if (
        payload.get("ok") is False
        and isinstance(payload.get("error"), dict)
    ):
        raise _error_from_payload(
            ANSWER_INPUT_OPERATION, payload["error"], carried, frame=payload
        )
    if payload.get("type") == "input" and payload.get("ok") is True:
        return OperationResult(ANSWER_INPUT_OPERATION, payload)
    raise _malformed_reply(
        ANSWER_INPUT_OPERATION,
        "the daemon sent no structured acknowledgement of the answer input",
    )


def _collect(**values: Any) -> dict[str, Any]:
    return {
        name: value for name, value in values.items() if value is not _UNSET
    }


class Client:
    """Invokes every operation the daemon API contract documents.

    A client consumes an authorized :class:`Connection` established by
    :func:`sdk.connect`. Each documented operation has one callable taking the
    documented parameters; ``api_version`` states the protocol version the
    request carries, defaulting to the version the library speaks. Every
    request names itself while it is in flight: ``request_id`` is the
    caller's identifier or one the library names when the caller supplies none,
    which a streamed running request reports as its own identifier.
    """

    def __init__(self, connection: Connection) -> None:
        self.connection = connection

    def call(
        self,
        operation: str,
        params: Mapping[str, Any] | None = None,
        *,
        request_id: Any = None,
        api_version: Any = None,
    ) -> OperationResult:
        """Invoke the named documented operation with the supplied parameters."""

        return _invoke(
            self.connection,
            operation,
            params,
            request_id=request_id,
            api_version=api_version,
        )

    def stream(
        self,
        operation: str,
        params: Mapping[str, Any] | None = None,
        *,
        request_id: Any = None,
        answer_input: bool = False,
        api_version: Any = None,
    ) -> OperationStream:
        """Invoke the named operation and stream its output and terminal outcome.

        ``request_id`` names the running request while it is in flight; the
        library names the request when the caller supplies none, and the
        identifier is readable from the returned stream. ``answer_input``
        declares that the client supplies the running request's answer input,
        so the stream presents an :class:`AnswerInputRequest` when the request
        asks for it.
        """

        return _stream(
            self.connection,
            operation,
            params,
            request_id=request_id,
            answer_input=answer_input,
            api_version=api_version,
        )

    def answer_input(
        self,
        *,
        request_id: Any = _UNSET,
        data: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        """Deliver one piece of answer input to the named running request.

        The returned outcome is the daemon's acknowledgement of the accepted
        input.
        """

        identifier = _input_request_id(request_id)
        if not isinstance(data, str):
            raise InvalidParametersError(
                "the parameter 'data' of the answer input must be a text value",
                operation=ANSWER_INPUT_OPERATION,
            )
        return _send_answer_input(
            self.connection,
            identifier,
            {"type": "stdin", "data": data},
            api_version=api_version,
        )

    def end_answer_input(
        self,
        *,
        request_id: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        """State that no more answer input follows for the named request."""

        identifier = _input_request_id(request_id)
        return _send_answer_input(
            self.connection,
            identifier,
            {"type": "stdin_eof"},
            api_version=api_version,
        )

    def work_events(
        self,
        *,
        project: Any = None,
        api_version: Any = None,
    ) -> WorkEventStream:
        """Open the daemon's live work-event stream for one project or all.

        The returned stream yields the subscription acknowledgement, the
        current state of each project in scope and then each work event as it
        arrives. A lost accepted subscription is restored from a fresh
        subscription and fresh state until the caller stops the stream.
        """

        from .events import WorkEventStream

        return WorkEventStream(
            self.connection, project=project, api_version=api_version
        )

    def say(
        self,
        *,
        text: Any = _UNSET,
        project: Any = _UNSET,
        session: Any = _UNSET,
        actor: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "say",
            _collect(
                text=text, project=project, session=session, actor=actor
            ),
            api_version=api_version,
        )

    def projects(
        self,
        *,
        session: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "projects", _collect(session=session), api_version=api_version
        )

    def session(
        self,
        *,
        session: Any = _UNSET,
        project: Any = _UNSET,
        release: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "session",
            _collect(session=session, project=project, release=release),
            api_version=api_version,
        )

    def use(
        self,
        *,
        project: Any = _UNSET,
        session: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "use",
            _collect(project=project, session=session),
            api_version=api_version,
        )

    def history(
        self,
        *,
        session: Any = _UNSET,
        limit: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "history",
            _collect(session=session, limit=limit),
            api_version=api_version,
        )

    def tasks(
        self,
        *,
        project: Any = _UNSET,
        session: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "tasks",
            _collect(project=project, session=session),
            api_version=api_version,
        )

    def active(
        self,
        *,
        session: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "active", _collect(session=session), api_version=api_version
        )

    def project_for(
        self,
        *,
        folder: Any = _UNSET,
        session: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "project-for",
            _collect(folder=folder, session=session),
            api_version=api_version,
        )

    def questions(
        self,
        *,
        project: Any = _UNSET,
        session: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "questions",
            _collect(project=project, session=session),
            api_version=api_version,
        )

    def answer(
        self,
        *,
        project: Any = _UNSET,
        session: Any = _UNSET,
        question_id: Any = _UNSET,
        options: Any = _UNSET,
        text: Any = _UNSET,
        decline: Any = _UNSET,
        actor: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "answer",
            _collect(
                project=project,
                session=session,
                question_id=question_id,
                options=options,
                text=text,
                decline=decline,
                actor=actor,
            ),
            api_version=api_version,
        )

    def interrupt(
        self,
        *,
        request_id: Any = _UNSET,
        project: Any = _UNSET,
        session: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "interrupt",
            _collect(
                request_id=request_id, project=project, session=session
            ),
            api_version=api_version,
        )

    def status(
        self,
        *,
        project: Any = _UNSET,
        session: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "status",
            _collect(project=project, session=session),
            api_version=api_version,
        )

    def task(
        self,
        *,
        project: Any = _UNSET,
        session: Any = _UNSET,
        action: Any = _UNSET,
        task_id: Any = _UNSET,
        actor: Any = _UNSET,
        notes: Any = _UNSET,
        title: Any = _UNSET,
        requirements: Any = _UNSET,
        acceptance: Any = _UNSET,
        constraints: Any = _UNSET,
        repo: Any = _UNSET,
        test_command: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "task",
            _collect(
                project=project,
                session=session,
                action=action,
                task_id=task_id,
                actor=actor,
                notes=notes,
                title=title,
                requirements=requirements,
                acceptance=acceptance,
                constraints=constraints,
                repo=repo,
                test_command=test_command,
            ),
            api_version=api_version,
        )

    def plan(
        self,
        *,
        project: Any = _UNSET,
        session: Any = _UNSET,
        goal: Any = _UNSET,
        status: Any = _UNSET,
        max_tasks: Any = _UNSET,
        release_class: Any = _UNSET,
        dry_run: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "plan",
            _collect(
                project=project,
                session=session,
                goal=goal,
                status=status,
                max_tasks=max_tasks,
                release_class=release_class,
                dry_run=dry_run,
            ),
            api_version=api_version,
        )

    def pause(
        self,
        *,
        session: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "pause", _collect(session=session), api_version=api_version
        )

    def resume(
        self,
        *,
        project: Any = _UNSET,
        session: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "resume",
            _collect(project=project, session=session),
            api_version=api_version,
        )

    def settings_list(
        self,
        *,
        project: Any = _UNSET,
        session: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "settings-list",
            _collect(project=project, session=session),
            api_version=api_version,
        )

    def settings_state(
        self,
        *,
        project: Any = _UNSET,
        session: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "settings-state",
            _collect(project=project, session=session),
            api_version=api_version,
        )

    def settings_get(
        self,
        *,
        key: Any = _UNSET,
        project: Any = _UNSET,
        session: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "settings-get",
            _collect(key=key, project=project, session=session),
            api_version=api_version,
        )

    def settings_set(
        self,
        *,
        key: Any = _UNSET,
        value: Any = _UNSET,
        project: Any = _UNSET,
        session: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "settings-set",
            _collect(
                key=key, value=value, project=project, session=session
            ),
            api_version=api_version,
        )

    def settings_unset(
        self,
        *,
        key: Any = _UNSET,
        project: Any = _UNSET,
        session: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "settings-unset",
            _collect(key=key, project=project, session=session),
            api_version=api_version,
        )

    def command(
        self,
        *,
        argv: Any = _UNSET,
        api_version: Any = None,
    ) -> OperationResult:
        return self.call(
            "command", _collect(argv=argv), api_version=api_version
        )


__all__ = [
    "API_VERSION",
    "COMMON_RESULT_FIELDS",
    "ERROR_CLASSES",
    "OPERATIONS",
    "SUPPORTED_API_VERSIONS",
    "AnswerInputRequest",
    "Client",
    "ForbiddenError",
    "InternalError",
    "InvalidParametersError",
    "MalformedRequestError",
    "Operation",
    "OperationError",
    "OperationFailedError",
    "OperationInterruptedError",
    "OperationResult",
    "OperationStream",
    "OutputPiece",
    "Parameter",
    "StreamInterruptedError",
    "RemoteAccessDisabledError",
    "UnauthorizedError",
    "UnsupportedOperationError",
    "UnprotectedChannelError",
    "UntrustedPeerError",
    "VersionMismatchError",
]
