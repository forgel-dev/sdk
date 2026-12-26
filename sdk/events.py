"""Stream the daemon's live work-event feed with restoration and fresh state.

The daemon's published contract exposes a live work-event subscription as an
NDJSON response on the event endpoint. The subscription is scoped to one named
project or covers every project. Every accepted subscription opens with the
daemon's acknowledgement frame, then a snapshot frame carrying the current
state of each project in scope (its active work, its tasks and its releases),
then event frames in the order the daemon sent them. Every frame carries the
protocol version the reply speaks.

The library presents the acknowledgement, the snapshot and each event as
structured values in that order. Events reach the caller as they arrive while
the subscription stays open, without buffering the stream until it ends.

When an accepted subscription loses its connection — the daemon closes the
stream, the connection breaks, or the stream ends while the user has not
stopped it — the library opens a fresh subscription on its own. Attempts to
restore a lost subscription are separated by a bounded wait, a fresh
subscription always presents its own acknowledgement and a fresh snapshot
before any further event, and no event or state from an earlier subscription is
replayed or carried over. A subscription the daemon refuses ends the stream
with a clear failure carrying the daemon's own reason and message and is never
retried; opening a stream against a daemon that does not answer fails with the
daemon unavailable. The library never starts, stops or reports on the daemon.
"""

from __future__ import annotations

import json
import threading
from collections.abc import Iterator, Mapping
from typing import Any
from urllib.parse import urlencode

from .client import (
    InvalidParametersError,
    OperationError,
    StreamInterruptedError,
    _carried_version,
    _check_reply_version,
    _error_from_payload,
    _malformed_reply,
    _parse_object,
)
from .connection import (
    MAX_BODY_BYTES,
    Connection,
    DaemonUnavailableFailure,
    _BadReply,
    _BodyTruncated,
)

EVENTS_PATH = "/v1/events"
EVENTS_OPERATION = "events"
RECONNECT_WAIT = 0.2

_ACK_FRAME = "subscribed"
_SNAPSHOT_FRAME = "snapshot"
_EVENT_FRAME = "event"


class _FieldMapping(Mapping[str, Any]):
    """Structured value keeping every field the daemon sent unchanged."""

    _fields: dict[str, Any]

    def __getitem__(self, name: str) -> Any:
        return self._fields[name]

    def __iter__(self) -> Iterator[str]:
        return iter(self._fields)

    def __len__(self) -> int:
        return len(self._fields)

    def get(self, name: str, default: Any = None) -> Any:
        return self._fields.get(name, default)

    def to_dict(self) -> dict[str, Any]:
        return dict(self._fields)

    def __getattr__(self, name: str) -> Any:
        if name.startswith("_"):
            raise AttributeError(name)
        try:
            return self._fields[name]
        except KeyError:
            raise AttributeError(name) from None


class SubscriptionAcknowledgement(_FieldMapping):
    """The daemon's acknowledgement of an accepted work-event subscription.

    ``project`` is the project the subscription is scoped to, or ``None`` when
    the subscription covers every project. Every field the daemon sent in the
    acknowledgement remains available through mapping access.
    """

    def __init__(self, project: str | None, fields: Mapping[str, Any]) -> None:
        self.project = project
        self._fields = dict(fields)

    @property
    def all_projects(self) -> bool:
        return self.project is None

    def __repr__(self) -> str:
        return (
            "SubscriptionAcknowledgement("
            f"project={self.project!r}, fields={self._fields!r})"
        )


class ProjectState(_FieldMapping):
    """The current state of one project in scope of a subscription."""

    def __init__(self, fields: Mapping[str, Any]) -> None:
        self._fields = dict(fields)

    @property
    def project(self) -> str:
        value = self._fields.get("project")
        return value if isinstance(value, str) else ""

    @property
    def active(self) -> Any:
        return self._fields.get("active")

    @property
    def tasks(self) -> Any:
        value = self._fields.get("tasks")
        return value if value is not None else []

    @property
    def releases(self) -> Any:
        value = self._fields.get("releases")
        return value if value is not None else []

    def __repr__(self) -> str:
        return (
            f"ProjectState(project={self.project!r}, "
            f"fields={self._fields!r})"
        )


class WorkEventSnapshot(_FieldMapping):
    """The current state of every project in scope of one subscription.

    ``projects`` holds one :class:`ProjectState` per project in scope. The
    snapshot arrives before any further event of that subscription and is
    fresh for every new subscription.
    """

    def __init__(
        self, projects: list[ProjectState], fields: Mapping[str, Any]
    ) -> None:
        self.projects = tuple(projects)
        self._fields = dict(fields)

    def project(self, name: str) -> ProjectState | None:
        for state in self.projects:
            if state.project == name:
                return state
        return None

    def __repr__(self) -> str:
        return (
            f"WorkEventSnapshot(projects={self.projects!r}, "
            f"fields={self._fields!r})"
        )


class WorkEvent(_FieldMapping):
    """One work event delivered by the live stream.

    ``kind`` names what happened and ``project``, ``release``, ``task`` and
    ``stage`` carry the event's attribution directly. Every other field the
    daemon sent with the event stays available through mapping access and
    :meth:`to_dict`.
    """

    def __init__(self, fields: Mapping[str, Any]) -> None:
        self._fields = dict(fields)

    @property
    def kind(self) -> str:
        value = self._fields.get("kind")
        return value if isinstance(value, str) else ""

    @property
    def project(self) -> Any:
        return self._fields.get("project")

    @property
    def release(self) -> Any:
        return self._fields.get("release")

    @property
    def task(self) -> Any:
        return self._fields.get("task")

    @property
    def stage(self) -> Any:
        return self._fields.get("stage")

    def __repr__(self) -> str:
        return f"WorkEvent(fields={self._fields!r})"


def _project_scoped_path(project: str | None) -> str:
    if project is None:
        return EVENTS_PATH
    return EVENTS_PATH + "?" + urlencode({"project": project})


def _snapshot_from_frame(
    operation: str, frame: Mapping[str, Any]
) -> WorkEventSnapshot:
    if "projects" in frame:
        raw_projects = frame.get("projects")
        if not isinstance(raw_projects, list):
            raise _malformed_reply(
                operation, "a snapshot frame carries no list of projects"
            )
        entries = raw_projects
    else:
        entries = [frame]
    states: list[ProjectState] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise _malformed_reply(
                operation, "a snapshot entry is not a project state object"
            )
        name = entry.get("project")
        if not isinstance(name, str) or not name:
            raise _malformed_reply(
                operation, "a snapshot entry carries no project name"
            )
        states.append(ProjectState(entry))
    return WorkEventSnapshot(states, frame)


def _event_from_frame(
    operation: str, frame: Mapping[str, Any]
) -> WorkEvent:
    payload = frame.get("event")
    if not isinstance(payload, dict):
        raise _malformed_reply(operation, "an event frame carries no event object")
    kind = payload.get("kind")
    if not isinstance(kind, str) or not kind:
        raise _malformed_reply(operation, "an event carries no kind")
    return WorkEvent(payload)


class WorkEventStream:
    """The daemon's live work-event feed as an iterator of structured values.

    Iteration yields a :class:`SubscriptionAcknowledgement`, then a
    :class:`WorkEventSnapshot`, then each :class:`WorkEvent` as it arrives.
    When an accepted subscription is lost the stream opens a fresh
    subscription after a bounded wait and again yields its acknowledgement and
    a fresh snapshot before further events. :meth:`stop` (also :meth:`close`)
    ends the stream promptly from the consumer or from another thread and
    releases the open connection.
    """

    def __init__(
        self,
        connection: Connection,
        *,
        project: Any = None,
        api_version: Any = None,
    ) -> None:
        if project is not None:
            if not isinstance(project, str) or not project:
                raise InvalidParametersError(
                    "the parameter 'project' of the work-event stream must be "
                    "a non-empty text value",
                    operation=EVENTS_OPERATION,
                )
        self.connection = connection
        self.project: str | None = project
        self._carried = _carried_version(api_version)
        self._path = _project_scoped_path(self.project)
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._reader: Any = None
        self._accepted = False
        self._ever_accepted = False
        self._acknowledged = False
        self._snapshot_seen = False
        self._finished = False

    def __iter__(self) -> "WorkEventStream":
        return self

    def stop(self) -> None:
        """Stop the stream at once, ending the subscription and releasing it."""

        self._stop.set()
        with self._lock:
            reader = self._reader
            self._reader = None
        if reader is not None:
            try:
                reader.abort()
            except Exception:
                pass

    close = stop

    def __enter__(self) -> "WorkEventStream":
        return self

    def __exit__(self, *_exc_info: Any) -> bool:
        self.stop()
        return False

    def __del__(self) -> None:
        try:
            self.stop()
        except Exception:
            pass

    def _terminate(self) -> None:
        self._finished = True
        with self._lock:
            reader = self._reader
            self._reader = None
        if reader is not None:
            try:
                reader.abort()
            except Exception:
                pass

    def _drop_reader(self) -> None:
        with self._lock:
            reader = self._reader
            self._reader = None
        if reader is not None:
            try:
                reader.close()
            except Exception:
                pass

    def _interrupted(self) -> StreamInterruptedError:
        return StreamInterruptedError(
            "the work-event stream ended before the daemon acknowledged the "
            "subscription",
            operation=EVENTS_OPERATION,
        )

    def _open(self) -> None:
        status, _headers, reader = self.connection._get_stream(
            self._path, api_version=str(self._carried)
        )
        if status != 200:
            try:
                body = reader.read_all(limit=MAX_BODY_BYTES)
            except (OSError, _BadReply, _BodyTruncated):
                reader.close()
                raise self._interrupted() from None
            reader.close()
            self._raise_refusal(status, body)
        with self._lock:
            self._reader = reader
        self._accepted = True
        self._ever_accepted = True
        self._acknowledged = False
        self._snapshot_seen = False

    def _raise_refusal(self, status: int, body: bytes) -> None:
        payload = _parse_object(body)
        if payload is None:
            raise DaemonUnavailableFailure(
                f"the daemon at {self.connection.base_url} is unavailable: the "
                f"listener answered with HTTP status {status} and not as the "
                "daemon"
            )
        _check_reply_version(EVENTS_OPERATION, payload, self._carried)
        error = payload.get("error")
        if payload.get("ok") is False and isinstance(error, dict):
            raise _error_from_payload(
                EVENTS_OPERATION, error, self._carried, frame=payload
            )
        raise _malformed_reply(
            EVENTS_OPERATION,
            f"the daemon sent no usable outcome with HTTP status {status}",
        )

    def _read_item(self) -> (
        SubscriptionAcknowledgement | WorkEventSnapshot | WorkEvent | None
    ):
        reader = self._reader
        if reader is None:
            return None
        while True:
            try:
                item = reader.read_line()
            except (OSError, _BadReply, _BodyTruncated):
                return None
            if item is None:
                return None
            line, complete = item
            if not line.strip():
                continue
            if not complete:
                return None
            try:
                text = line.decode("utf-8")
            except UnicodeDecodeError:
                raise _malformed_reply(
                    EVENTS_OPERATION, "a stream frame is not UTF-8 text"
                ) from None
            try:
                frame = json.loads(text)
            except ValueError:
                raise _malformed_reply(
                    EVENTS_OPERATION, "a stream frame is not JSON"
                ) from None
            if not isinstance(frame, dict):
                raise _malformed_reply(
                    EVENTS_OPERATION, "a stream frame is not a JSON object"
                )
            _check_reply_version(EVENTS_OPERATION, frame, self._carried)
            frame_type = frame.get("type")
            if frame_type == "error":
                error = frame.get("error")
                if frame.get("ok") is False and isinstance(error, dict):
                    raise _error_from_payload(
                        EVENTS_OPERATION, error, self._carried, frame=frame
                    )
                raise _malformed_reply(
                    EVENTS_OPERATION, "a failure frame carries no error object"
                )
            if not self._acknowledged:
                if frame_type != _ACK_FRAME:
                    raise _malformed_reply(
                        EVENTS_OPERATION,
                        "the daemon sent a frame before acknowledging the "
                        "subscription",
                    )
                self._acknowledged = True
                return SubscriptionAcknowledgement(self.project, frame)
            if frame_type == _SNAPSHOT_FRAME:
                snapshot = _snapshot_from_frame(EVENTS_OPERATION, frame)
                self._snapshot_seen = True
                return snapshot
            if frame_type == _EVENT_FRAME:
                if not self._snapshot_seen:
                    raise _malformed_reply(
                        EVENTS_OPERATION,
                        "an event arrived before the subscription's current "
                        "state snapshot",
                    )
                return _event_from_frame(EVENTS_OPERATION, frame)
            if frame_type == _ACK_FRAME:
                raise _malformed_reply(
                    EVENTS_OPERATION,
                    "the daemon sent a second subscription acknowledgement",
                )
            raise _malformed_reply(
                EVENTS_OPERATION,
                "the daemon sent a stream frame of an unknown kind",
            )

    def _reset_subscription(self) -> None:
        self._accepted = False
        self._acknowledged = False
        self._snapshot_seen = False

    def __next__(self) -> SubscriptionAcknowledgement | WorkEventSnapshot | WorkEvent:
        while True:
            if self._stop.is_set():
                self._terminate()
                raise StopIteration
            if self._finished:
                raise StopIteration
            if self._reader is None:
                if self._ever_accepted:
                    if self._stop.wait(RECONNECT_WAIT):
                        self._terminate()
                        raise StopIteration
                try:
                    self._open()
                except DaemonUnavailableFailure:
                    if self._ever_accepted:
                        continue
                    self._terminate()
                    raise
                except BaseException:
                    self._terminate()
                    raise
                if self._stop.is_set():
                    self._terminate()
                    raise StopIteration
            try:
                item = self._read_item()
            except BaseException:
                self._terminate()
                raise
            if item is None:
                self._drop_reader()
                self._reset_subscription()
                continue
            if self._stop.is_set():
                self._terminate()
                raise StopIteration
            return item


__all__ = [
    "EVENTS_PATH",
    "RECONNECT_WAIT",
    "ProjectState",
    "SubscriptionAcknowledgement",
    "WorkEvent",
    "WorkEventSnapshot",
    "WorkEventStream",
]
