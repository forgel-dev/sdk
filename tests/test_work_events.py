"""Live work-event stream proofs against locally served contract-speaking peers.

Each peer is a plain standard-library socket server speaking the published
daemon API contract: the handshake and the live work-event endpoint whose reply
is an NDJSON stream of `subscribed`, `event` and refusal `result` frames. The
snapshot of a project is an `event` frame whose `event` field is `snapshot`
and which carries `work`, `tasks` and `releases` plus the attribution fields;
every ordinary event carries its kind in `event` with the attribution at frame
level. No engine component is needed.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import pathlib
import socket
import tempfile
import threading
import time
import unittest
from unittest import mock
from urllib.parse import parse_qs

import sdk
import sdk.events as events_module

LOCAL_CREDENTIAL = "local-credential-secret-value"


def _home_instance(home: pathlib.Path) -> str:
    resolved = str(pathlib.Path(home).expanduser().resolve())
    return hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:24]


def _http_response(
    status: int, body: bytes, content_type: str = "application/json"
) -> bytes:
    reason = {
        200: "OK",
        400: "Bad Request",
        401: "Unauthorized",
        403: "Forbidden",
        409: "Conflict",
    }.get(status, "Status")
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: {content_type}\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")
    return head + body


def _send_json(connection: socket.socket, status: int, payload: dict) -> None:
    body = json.dumps(payload).encode("utf-8")
    connection.sendall(_http_response(status, body))


def _error_payload(
    code: str, message: str, *, api_version: int = 1, **details: object
) -> dict:
    error: dict = {"code": code, "message": message}
    error.update(details)
    return {
        "api_version": api_version,
        "type": "error",
        "ok": False,
        "error": error,
    }


def _result_error_frame(
    code: str, message: str, *, api_version: int = 1, **details: object
) -> dict:
    """A contract-shaped refusal delivered inside the accepted stream."""

    error: dict = {"code": code, "message": message}
    error.update(details)
    return {
        "api_version": api_version,
        "type": "result",
        "operation": "events",
        "ok": False,
        "exit_code": 1,
        "error": error,
    }


class _StreamReply:
    """Send an HTTP NDJSON response incrementally."""

    def __init__(
        self, connection: socket.socket, *, status: int = 200
    ) -> None:
        self.connection = connection
        self.status = status

    def start(self) -> None:
        reason = {200: "OK"}.get(self.status, "Status")
        head = (
            f"HTTP/1.1 {self.status} {reason}\r\n"
            "Content-Type: application/x-ndjson\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Connection: close\r\n"
            "\r\n"
        )
        self.connection.sendall(head.encode("ascii"))

    def send_bytes(self, data: bytes) -> None:
        self.connection.sendall(
            f"{len(data):X}\r\n".encode("ascii") + data + b"\r\n"
        )

    def send_frame(self, frame: dict) -> None:
        self.send_bytes(json.dumps(frame).encode("utf-8") + b"\n")

    def end(self) -> None:
        self.connection.sendall(b"0\r\n\r\n")


def _ack_frame(project: str | None = None) -> dict:
    frame: dict = {"api_version": 1, "type": "subscribed", "ok": True}
    if project is not None:
        frame["project"] = project
    return frame


def _snapshot_frame(
    project: str,
    *,
    work: dict | None = None,
    tasks: list | None = None,
    releases: list | None = None,
    release: str | None = "r1",
    task: str | None = None,
    stage: str | None = None,
) -> dict:
    """A contract-shaped snapshot event for one project in scope.

    The daemon delivers the snapshot as an `event` frame whose `event` field
    is the string `snapshot`, carrying the project's active work, its tasks
    and its releases with the attribution at frame level.
    """

    active = work if work is not None else {
        "task": task or "task-1",
        "stage": stage or "build",
        "status": "running",
    }
    return {
        "api_version": 1,
        "type": "event",
        "event": "snapshot",
        "project": project,
        "release": release,
        "task": task,
        "stage": stage,
        "work": active,
        "tasks": tasks
        if tasks is not None
        else [
            {
                "id": task or "task-1",
                "title": f"Task for {project}",
                "status": "running",
            }
        ],
        "releases": releases
        if releases is not None
        else [{"version": "0.1.0", "status": "running", "name": "release"}],
    }


def _event_frame(
    kind: str,
    *,
    project: str = "alpha",
    release: str | None = "r1",
    task: str | None = "t1",
    stage: str | None = "build",
    **extra: object,
) -> dict:
    """A contract-shaped work-event frame with attribution at frame level.

    The event kind is the daemon's own string; the peer sends representative
    kinds here and the library preserves whatever kind the daemon sends.
    """

    frame: dict = {
        "api_version": 1,
        "type": "event",
        "event": kind,
        "project": project,
        "release": release,
        "task": task,
        "stage": stage,
    }
    frame.update(extra)
    return frame


def _wait_for_close(
    connection: socket.socket, closed: threading.Event, timeout: float = 3.0
) -> None:
    deadline = time.monotonic() + timeout
    connection.settimeout(0.05)
    while time.monotonic() < deadline:
        try:
            data = connection.recv(1)
        except socket.timeout:
            continue
        except OSError:
            closed.set()
            return
        if not data:
            closed.set()
            return
    closed.set()


class _Server:
    """A tiny local peer that records requests and serves them incrementally."""

    def __init__(self, handler) -> None:
        self.handler = handler
        self.requests: list[dict] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._listener.bind(("127.0.0.1", 0))
        self._listener.listen(32)
        self._listener.settimeout(0.05)
        _host, port = self._listener.getsockname()[:2]
        self.port = port
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                raw, _address = self._listener.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(
                target=self._handle, args=(raw,), daemon=True
            ).start()

    def _handle(self, connection: socket.socket) -> None:
        try:
            connection.settimeout(5.0)
            head = bytearray()
            while b"\r\n\r\n" not in head:
                chunk = connection.recv(65536)
                if not chunk:
                    return
                head.extend(chunk)
                if len(head) > 65536:
                    return
            raw_head, _separator, rest = bytes(head).partition(b"\r\n\r\n")
            lines = raw_head.decode("iso-8859-1").split("\r\n")
            method, target, _protocol = lines[0].split(" ", 2)
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" not in line:
                    continue
                name, value = line.split(":", 1)
                headers[name.strip().lower()] = value.strip()
            length = int(headers.get("content-length", "0") or "0")
            body = bytearray(rest)
            while len(body) < length:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                body.extend(chunk)
            raw_body = bytes(body[:length]) if length else b""
            payload = None
            if raw_body:
                try:
                    payload = json.loads(raw_body.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    payload = None
            path, _, query = target.partition("?")
            record = {
                "method": method,
                "target": target,
                "path": path,
                "query": parse_qs(query, keep_blank_values=True),
                "headers": headers,
                "body": raw_body,
                "json": payload,
                "at": time.monotonic(),
            }
            with self._lock:
                self.requests.append(record)
            self.handler(record, connection)
        except (OSError, ValueError, TimeoutError):
            pass
        finally:
            try:
                connection.close()
            except OSError:
                pass

    def event_requests(self) -> list[dict]:
        with self._lock:
            return [
                request
                for request in self.requests
                if request["path"] == events_module.EVENTS_PATH
            ]

    def close(self) -> None:
        self._stop.set()
        try:
            self._listener.close()
        except OSError:
            pass
        self._thread.join(2.0)


class _WorkEventsFixture:
    def make_root(self) -> pathlib.Path:
        directory = tempfile.TemporaryDirectory(prefix="sdk-events-")
        self.addCleanup(directory.cleanup)
        return pathlib.Path(directory.name)

    def write_local(self, home: pathlib.Path, *, port: int) -> None:
        home.mkdir(parents=True, exist_ok=True)
        endpoint = home / "daemon.endpoint"
        endpoint.write_text(
            json.dumps({"address": "127.0.0.1", "port": port}) + "\n",
            encoding="utf-8",
        )
        os.chmod(endpoint, 0o600)
        token = home / "daemon.token"
        token.write_text(LOCAL_CREDENTIAL + "\n", encoding="utf-8")
        os.chmod(token, 0o600)
        os.chmod(home, 0o700)

    def make_local_client(self, handler):
        root = self.make_root()
        home = root / "home"
        expected = _home_instance(home)

        def responder(request: dict, connection: socket.socket) -> None:
            if request["path"] == "/v1/handshake":
                _send_json(
                    connection,
                    200,
                    {
                        "api_version": 1,
                        "type": "daemon",
                        "ok": True,
                        "instance": expected,
                    },
                )
                return
            handler(request, connection)

        server = _Server(responder)
        self.addCleanup(server.close)
        self.write_local(home, port=server.port)
        client = sdk.Client(sdk.connect(engine_home=home))
        return server, client, home


class WorkEventStreamTests(_WorkEventsFixture, unittest.TestCase):
    def test_opening_scoped_stream_presents_ack_first_and_scoped_query(self) -> None:
        frames = [
            _ack_frame("alpha"),
            _snapshot_frame("alpha", task="task-1", stage="build"),
            _event_frame(
                "model_action",
                project="alpha",
                text="running tests",
                action="run-tests",
                extra={"nested": [1, 2]},
            ),
            _event_frame(
                "task_status",
                project="alpha",
                release="r2",
                task="t2",
                stage="review",
                text="review passed",
            ),
        ]

        def handler(request: dict, connection: socket.socket) -> None:
            reply = _StreamReply(connection)
            reply.start()
            for frame in frames:
                reply.send_frame(frame)
            reply.end()

        server, client, _home = self.make_local_client(handler)
        with client.work_events(project="alpha") as stream:
            items = [next(stream) for _ in range(4)]
        requests = server.event_requests()
        self.assertEqual(len(requests), 1)
        request = requests[0]
        self.assertEqual(request["method"], "GET")
        self.assertEqual(request["path"], "/v1/events")
        self.assertEqual(request["query"].get("project"), ["alpha"])
        self.assertEqual(
            request["headers"].get("x-forgel-api-version"),
            str(sdk.API_VERSION),
        )
        self.assertEqual(
            request["headers"].get("authorization"),
            "Bearer " + LOCAL_CREDENTIAL,
        )
        acknowledgement, snapshot, first, second = items
        self.assertIsInstance(acknowledgement, sdk.SubscriptionAcknowledgement)
        self.assertEqual(acknowledgement.project, "alpha")
        self.assertFalse(acknowledgement.all_projects)
        self.assertEqual(acknowledgement["type"], "subscribed")
        self.assertIsInstance(snapshot, sdk.ProjectState)
        self.assertEqual(snapshot.project, "alpha")
        self.assertIsInstance(first, sdk.WorkEvent)
        self.assertEqual(first.kind, "model_action")
        self.assertEqual(first.project, "alpha")
        self.assertEqual(first.release, "r1")
        self.assertEqual(first.task, "t1")
        self.assertEqual(first.stage, "build")
        self.assertNotIn("text", first.kind)
        self.assertEqual(first["text"], "running tests")
        self.assertEqual(first["action"], "run-tests")
        self.assertEqual(first["extra"], {"nested": [1, 2]})
        self.assertEqual(first.to_dict()["text"], "running tests")
        self.assertEqual(first.to_dict()["event"], "model_action")
        self.assertEqual(second.kind, "task_status")
        self.assertEqual(second.release, "r2")
        self.assertEqual(second.task, "t2")
        self.assertEqual(second.stage, "review")

    def test_unscoped_stream_covers_every_project_and_keeps_attribution(self) -> None:
        frames = [
            _ack_frame(),
            _snapshot_frame("alpha", task="alpha-task"),
            _snapshot_frame("beta", task="beta-task"),
            _event_frame("model_action", project="alpha"),
            _event_frame("runtime_action", project="beta"),
        ]

        def handler(request: dict, connection: socket.socket) -> None:
            reply = _StreamReply(connection)
            reply.start()
            for frame in frames:
                reply.send_frame(frame)
            reply.end()

        server, client, _home = self.make_local_client(handler)
        with client.work_events() as stream:
            items = [next(stream) for _ in range(5)]
        requests = server.event_requests()
        self.assertEqual(len(requests), 1)
        self.assertNotIn("project", requests[0]["query"])
        (
            acknowledgement,
            alpha_state,
            beta_state,
            alpha_event,
            beta_event,
        ) = items
        self.assertIsNone(acknowledgement.project)
        self.assertTrue(acknowledgement.all_projects)
        self.assertEqual(
            [alpha_state.project, beta_state.project], ["alpha", "beta"]
        )
        self.assertEqual(
            [event.project for event in (alpha_event, beta_event)],
            ["alpha", "beta"],
        )
        self.assertEqual(
            [event.kind for event in (alpha_event, beta_event)],
            ["model_action", "runtime_action"],
        )

    def test_each_event_reaches_the_user_before_the_next_is_sent(self) -> None:
        allow_next = threading.Event()

        def handler(request: dict, connection: socket.socket) -> None:
            reply = _StreamReply(connection)
            reply.start()
            reply.send_frame(_ack_frame("alpha"))
            reply.send_frame(_snapshot_frame("alpha"))
            reply.send_frame(
                _event_frame("model_action", project="alpha", seq=1)
            )
            if not allow_next.wait(5.0):
                return
            reply.send_frame(
                _event_frame("model_action", project="alpha", seq=2)
            )
            reply.end()

        _server, client, _home = self.make_local_client(handler)
        with client.work_events(project="alpha") as stream:
            self.assertIsInstance(next(stream), sdk.SubscriptionAcknowledgement)
            self.assertIsInstance(next(stream), sdk.ProjectState)
            first = next(stream)
            self.assertIsInstance(first, sdk.WorkEvent)
            self.assertEqual(first["seq"], 1)
            self.assertFalse(allow_next.is_set())
            allow_next.set()
            second = next(stream)
            self.assertEqual(second["seq"], 2)

    def test_events_arrive_in_order_without_drop_reorder_or_merge(self) -> None:
        sent = [
            _event_frame(
                "model_action",
                project="alpha",
                seq=index,
                detail=f"item-{index}",
            )
            for index in range(1, 21)
        ]
        frames = [
            _ack_frame("alpha"),
            _snapshot_frame("alpha"),
            *sent,
        ]

        def handler(request: dict, connection: socket.socket) -> None:
            reply = _StreamReply(connection)
            reply.start()
            for frame in frames:
                reply.send_frame(frame)
            reply.end()

        _server, client, _home = self.make_local_client(handler)
        with client.work_events(project="alpha") as stream:
            self.assertIsInstance(next(stream), sdk.SubscriptionAcknowledgement)
            self.assertIsInstance(next(stream), sdk.ProjectState)
            received = [next(stream) for _ in range(len(sent))]
        self.assertEqual(
            [event["seq"] for event in received],
            [frame["seq"] for frame in sent],
        )
        self.assertEqual(
            [event["detail"] for event in received],
            [frame["detail"] for frame in sent],
        )

    def test_snapshot_exposes_work_tasks_and_releases_structurally(self) -> None:
        self.test_snapshot_exposes_active_tasks_and_releases_structurally()

    def test_snapshot_exposes_active_tasks_and_releases_structurally(self) -> None:
        state = _snapshot_frame(
            "alpha",
            work={"task": "task-7", "stage": "review", "status": "running"},
            tasks=[
                {"id": "task-7", "title": "Active", "status": "running"},
                {"id": "task-8", "title": "Second", "status": "queued"},
            ],
            releases=[{"version": "0.1.0", "status": "running"}],
            release="r1",
            task="task-7",
            stage="review",
        )
        state["extra_state"] = {"owner": "nobody"}

        def handler(request: dict, connection: socket.socket) -> None:
            reply = _StreamReply(connection)
            reply.start()
            reply.send_frame(_ack_frame("alpha"))
            reply.send_frame(state)
            reply.send_frame(_event_frame("model_action", project="alpha"))
            reply.end()

        _server, client, _home = self.make_local_client(handler)
        with client.work_events(project="alpha") as stream:
            next(stream)
            snapshot = next(stream)
            event = next(stream)
        self.assertIsInstance(snapshot, sdk.ProjectState)
        self.assertEqual(snapshot.project, "alpha")
        self.assertEqual(snapshot["project"], "alpha")
        self.assertEqual(snapshot["task"], "task-7")
        self.assertEqual(snapshot["stage"], "review")
        self.assertEqual(snapshot.work["task"], "task-7")
        self.assertEqual(snapshot.work["stage"], "review")
        self.assertEqual(
            [task["id"] for task in snapshot.tasks], ["task-7", "task-8"]
        )
        self.assertEqual(snapshot.releases[0]["version"], "0.1.0")
        self.assertEqual(snapshot["extra_state"], {"owner": "nobody"})
        self.assertEqual(snapshot.to_dict()["work"]["task"], "task-7")
        self.assertIsInstance(event, sdk.WorkEvent)


class WorkEventRestorationTests(_WorkEventsFixture, unittest.TestCase):
    def test_lost_accepted_stream_restores_with_fresh_state(self) -> None:
        self.test_lost_accepted_stream_restores_with_fresh_snapshot()

    def test_lost_accepted_stream_restores_with_fresh_snapshot(self) -> None:
        request_count = {"n": 0}
        lock = threading.Lock()

        def handler(request: dict, connection: socket.socket) -> None:
            with lock:
                request_count["n"] += 1
                number = request_count["n"]
            reply = _StreamReply(connection)
            reply.start()
            if number == 1:
                reply.send_frame(_ack_frame("alpha"))
                reply.send_frame(
                    _snapshot_frame(
                        "alpha",
                        work={"task": "old-task", "stage": "build"},
                        task="old-task",
                    )
                )
                reply.send_frame(
                    _event_frame(
                        "model_action",
                        project="alpha",
                        task="old-task",
                        seq="old-1",
                    )
                )
                reply.end()
                return
            reply.send_frame(_ack_frame("alpha"))
            reply.send_frame(
                _snapshot_frame(
                    "alpha",
                    work={"task": "new-task", "stage": "build"},
                    task="new-task",
                )
            )
            reply.send_frame(
                _event_frame(
                    "model_action",
                    project="alpha",
                    task="new-task",
                    seq="new-1",
                )
            )
            reply.end()

        server, client, _home = self.make_local_client(handler)
        with client.work_events(project="alpha") as stream:
            first_ack = next(stream)
            first_state = next(stream)
            first_event = next(stream)
            second_ack = next(stream)
            second_state = next(stream)
            second_event = next(stream)
        self.assertIsInstance(first_ack, sdk.SubscriptionAcknowledgement)
        self.assertIsInstance(second_ack, sdk.SubscriptionAcknowledgement)
        self.assertIsInstance(first_state, sdk.ProjectState)
        self.assertIsInstance(second_state, sdk.ProjectState)
        self.assertEqual(first_state.work["task"], "old-task")
        self.assertEqual(second_state.work["task"], "new-task")
        self.assertEqual(first_event["seq"], "old-1")
        self.assertEqual(second_event["seq"], "new-1")
        self.assertEqual(len(server.event_requests()), 2)

    def test_closed_accepted_stream_without_events_still_restores(self) -> None:
        request_count = {"n": 0}
        lock = threading.Lock()

        def handler(request: dict, connection: socket.socket) -> None:
            with lock:
                request_count["n"] += 1
                number = request_count["n"]
            reply = _StreamReply(connection)
            reply.start()
            if number == 1:
                reply.send_frame(_ack_frame())
                reply.end()
                return
            reply.send_frame(_ack_frame())
            reply.send_frame(_snapshot_frame("alpha"))
            reply.send_frame(_snapshot_frame("beta"))
            reply.send_frame(_event_frame("model_action", project="alpha"))
            reply.end()

        server, client, _home = self.make_local_client(handler)
        with client.work_events() as stream:
            first_ack = next(stream)
            second_ack = next(stream)
            alpha = next(stream)
            beta = next(stream)
            event = next(stream)
        self.assertIsInstance(first_ack, sdk.SubscriptionAcknowledgement)
        self.assertIsInstance(second_ack, sdk.SubscriptionAcknowledgement)
        self.assertIsInstance(alpha, sdk.ProjectState)
        self.assertIsInstance(beta, sdk.ProjectState)
        self.assertEqual([alpha.project, beta.project], ["alpha", "beta"])
        self.assertIsInstance(event, sdk.WorkEvent)
        self.assertEqual(len(server.event_requests()), 2)

    def test_restoration_attempts_are_separated_by_a_bounded_wait(self) -> None:
        def handler(request: dict, connection: socket.socket) -> None:
            reply = _StreamReply(connection)
            reply.start()
            reply.send_frame(_ack_frame("alpha"))
            reply.send_frame(_snapshot_frame("alpha"))
            reply.send_frame(
                _event_frame(
                    "model_action", project="alpha", seq=request["at"]
                )
            )
            reply.end()

        server, client, _home = self.make_local_client(handler)
        with client.work_events(project="alpha") as stream:
            for _ in range(3):
                self.assertIsInstance(
                    next(stream), sdk.SubscriptionAcknowledgement
                )
                self.assertIsInstance(next(stream), sdk.ProjectState)
                self.assertIsInstance(next(stream), sdk.WorkEvent)
        times = [request["at"] for request in server.event_requests()]
        self.assertGreaterEqual(len(times), 3)
        gaps = [later - earlier for earlier, later in zip(times, times[1:])]
        wait = events_module.RECONNECT_WAIT
        self.assertTrue(math.isfinite(wait))
        self.assertGreater(wait, 0.0)
        for gap in gaps[:2]:
            self.assertGreaterEqual(gap, wait * 0.75)
            self.assertLessEqual(gap, wait + 3.0)

    def test_stop_while_waiting_for_the_next_event_is_prompt(self) -> None:
        closed = threading.Event()

        def handler(request: dict, connection: socket.socket) -> None:
            reply = _StreamReply(connection)
            reply.start()
            reply.send_frame(_ack_frame("alpha"))
            reply.send_frame(_snapshot_frame("alpha"))
            reply.send_frame(
                _event_frame("model_action", project="alpha", seq=1)
            )
            _wait_for_close(connection, closed)

        _server, client, _home = self.make_local_client(handler)
        stream = client.work_events(project="alpha")
        self.assertIsInstance(next(stream), sdk.SubscriptionAcknowledgement)
        self.assertIsInstance(next(stream), sdk.ProjectState)
        self.assertEqual(next(stream)["seq"], 1)
        outcome: dict = {}

        def consume() -> None:
            try:
                stream.__next__()
                outcome["item"] = "item"
            except StopIteration:
                outcome["item"] = "stopped"
            except BaseException as exc:  # pragma: no cover - failure path
                outcome["item"] = exc

        consumer = threading.Thread(target=consume, daemon=True)
        consumer.start()
        time.sleep(0.1)
        started = time.monotonic()
        stream.stop()
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 0.5)
        consumer.join(2.0)
        self.assertFalse(consumer.is_alive())
        self.assertIs(outcome.get("item"), "stopped")
        self.assertTrue(closed.wait(2.0))

    def test_stop_while_waiting_before_another_attempt_is_prompt(self) -> None:
        first_closed = threading.Event()
        request_count = {"n": 0}
        lock = threading.Lock()

        def handler(request: dict, connection: socket.socket) -> None:
            with lock:
                request_count["n"] += 1
                number = request_count["n"]
            reply = _StreamReply(connection)
            reply.start()
            if number == 1:
                reply.send_frame(_ack_frame("alpha"))
                reply.send_frame(_snapshot_frame("alpha"))
                reply.send_frame(
                    _event_frame("model_action", project="alpha", seq=1)
                )
                reply.end()
                first_closed.set()
                return
            reply.send_frame(_ack_frame("alpha"))
            reply.send_frame(_snapshot_frame("alpha"))
            reply.end()

        server, client, _home = self.make_local_client(handler)
        with mock.patch.object(events_module, "RECONNECT_WAIT", 5.0):
            stream = client.work_events(project="alpha")
            self.assertIsInstance(next(stream), sdk.SubscriptionAcknowledgement)
            self.assertIsInstance(next(stream), sdk.ProjectState)
            self.assertEqual(next(stream)["seq"], 1)
            self.assertTrue(first_closed.wait(1.0))
            outcome: dict = {}

            def consume() -> None:
                try:
                    stream.__next__()
                    outcome["item"] = "item"
                except StopIteration:
                    outcome["item"] = "stopped"
                except BaseException as exc:  # pragma: no cover - failure path
                    outcome["item"] = exc

            consumer = threading.Thread(target=consume, daemon=True)
            consumer.start()
            time.sleep(0.1)
            started = time.monotonic()
            stream.stop()
            consumer.join(1.0)
            elapsed = time.monotonic() - started
            self.assertLess(elapsed, 0.5)
            self.assertFalse(consumer.is_alive())
            self.assertIs(outcome.get("item"), "stopped")
            self.assertEqual(len(server.event_requests()), 1)

    def test_stop_presents_no_further_event_and_releases_connection(self) -> None:
        closed = threading.Event()

        def handler(request: dict, connection: socket.socket) -> None:
            reply = _StreamReply(connection)
            reply.start()
            reply.send_frame(_ack_frame("alpha"))
            reply.send_frame(_snapshot_frame("alpha"))
            reply.send_frame(
                _event_frame("model_action", project="alpha", seq=1)
            )
            reply.send_frame(
                _event_frame("model_action", project="alpha", seq=2)
            )
            _wait_for_close(connection, closed)

        _server, client, _home = self.make_local_client(handler)
        with client.work_events(project="alpha") as stream:
            next(stream)
            next(stream)
            first = next(stream)
            self.assertEqual(first["seq"], 1)
            stream.stop()
            with self.assertRaises(StopIteration):
                next(stream)
        self.assertTrue(closed.wait(2.0))

    def test_restored_subscription_repeats_no_old_event_and_carries_no_state(self) -> None:
        request_count = {"n": 0}
        lock = threading.Lock()

        def handler(request: dict, connection: socket.socket) -> None:
            with lock:
                request_count["n"] += 1
                number = request_count["n"]
            reply = _StreamReply(connection)
            reply.start()
            if number == 1:
                reply.send_frame(_ack_frame("alpha"))
                reply.send_frame(
                    _snapshot_frame(
                        "alpha",
                        work={"task": "first-task", "stage": "build"},
                        task="first-task",
                    )
                )
                reply.send_frame(
                    _event_frame("model_action", project="alpha", seq="a")
                )
                reply.send_frame(
                    _event_frame("model_action", project="alpha", seq="b")
                )
                reply.end()
                return
            reply.send_frame(_ack_frame("alpha"))
            reply.send_frame(
                _snapshot_frame(
                    "alpha",
                    work={"task": "second-task", "stage": "build"},
                    task="second-task",
                )
            )
            reply.send_frame(
                _event_frame("model_action", project="alpha", seq="c")
            )
            reply.end()

        _server, client, _home = self.make_local_client(handler)
        items: list = []
        with client.work_events(project="alpha") as stream:
            items = [next(stream) for _ in range(7)]
        kinds = [
            isinstance(item, sdk.SubscriptionAcknowledgement)
            and "ack"
            or isinstance(item, sdk.ProjectState)
            and "snapshot"
            or "event"
            for item in items
        ]
        self.assertEqual(
            kinds,
            ["ack", "snapshot", "event", "event", "ack", "snapshot", "event"],
        )
        events = [item for item in items if isinstance(item, sdk.WorkEvent)]
        self.assertEqual([event["seq"] for event in events], ["a", "b", "c"])
        states = [item for item in items if isinstance(item, sdk.ProjectState)]
        self.assertEqual(states[0].work["task"], "first-task")
        self.assertEqual(states[1].work["task"], "second-task")
        self.assertEqual(request_count["n"], 2)


class WorkEventRefusalTests(_WorkEventsFixture, unittest.TestCase):
    def test_http_refusals_keep_the_daemon_reason_and_are_not_retried(self) -> None:
        self.test_refused_subscriptions_keep_the_daemon_reason_and_are_not_retried()

    def test_refused_subscriptions_keep_the_daemon_reason_and_are_not_retried(self) -> None:
        cases = (
            (
                401,
                "unauthorized",
                "the supplied credential is not accepted",
                sdk.UnauthorizedError,
            ),
            (
                403,
                "remote_access_disabled",
                "remote access is disabled for this daemon",
                sdk.RemoteAccessDisabledError,
            ),
            (
                403,
                "unprotected_channel",
                "remote access requires a protected channel",
                sdk.UnprotectedChannelError,
            ),
        )
        for status, code, message, error_class in cases:
            with self.subTest(code=code):

                def handler(
                    request: dict,
                    connection: socket.socket,
                    *,
                    status: int = status,
                    code: str = code,
                    message: str = message,
                ) -> None:
                    _send_json(
                        connection,
                        status,
                        _error_payload(code, message),
                    )

                server, client, _home = self.make_local_client(handler)
                with self.assertRaises(error_class) as caught:
                    next(client.work_events(project="ghost"))
                error = caught.exception
                self.assertEqual(error.code, code)
                self.assertEqual(error.message, message)
                self.assertIn(message, str(error))
                self.assertEqual(len(server.event_requests()), 1)

    def test_unknown_project_is_refused_inside_the_accepted_stream(self) -> None:
        message = "the project 'ghost' is unknown"

        def handler(request: dict, connection: socket.socket) -> None:
            reply = _StreamReply(connection)
            reply.start()
            reply.send_frame(
                _result_error_frame("operation_failed", message)
            )
            reply.end()

        server, client, _home = self.make_local_client(handler)
        with self.assertRaises(sdk.OperationFailedError) as caught:
            next(client.work_events(project="ghost"))
        error = caught.exception
        self.assertEqual(error.code, "operation_failed")
        self.assertEqual(error.message, message)
        self.assertIn(message, str(error))
        self.assertEqual(len(server.event_requests()), 1)

    def test_unsupported_contract_version_is_a_single_version_mismatch_failure(self) -> None:
        message = "API version 1 is not supported; supported versions: 2"

        def stream_handler(request: dict, connection: socket.socket) -> None:
            reply = _StreamReply(connection)
            reply.start()
            reply.send_frame(
                _result_error_frame(
                    "version_mismatch",
                    message,
                    client_version=1,
                    supported_versions=[2],
                )
            )
            reply.end()

        server, client, _home = self.make_local_client(stream_handler)
        with self.assertRaises(sdk.VersionMismatchError) as caught:
            next(client.work_events())
        self.assertEqual(caught.exception.code, "version_mismatch")
        self.assertEqual(caught.exception.message, message)
        self.assertEqual(caught.exception.supported_versions, (2,))
        self.assertIn(message, str(caught.exception))
        self.assertEqual(len(server.event_requests()), 1)

        def rendered_handler(request: dict, connection: socket.socket) -> None:
            reply = _StreamReply(connection)
            reply.start()
            reply.send_frame(
                {"api_version": 2, "type": "subscribed", "ok": True}
            )
            reply.end()

        server, client, _home = self.make_local_client(rendered_handler)
        with self.assertRaises(sdk.VersionMismatchError) as caught:
            next(client.work_events())
        self.assertEqual(caught.exception.client_version, 1)
        self.assertEqual(caught.exception.supported_versions, (2,))
        self.assertEqual(len(server.event_requests()), 1)

    def test_refusal_during_restoration_ends_the_stream_once(self) -> None:
        request_count = {"n": 0}
        lock = threading.Lock()
        message = "the project 'alpha' no longer exists"

        def handler(request: dict, connection: socket.socket) -> None:
            with lock:
                request_count["n"] += 1
                number = request_count["n"]
            reply = _StreamReply(connection)
            reply.start()
            if number == 1:
                reply.send_frame(_ack_frame("alpha"))
                reply.send_frame(_snapshot_frame("alpha"))
                reply.send_frame(
                    _event_frame("model_action", project="alpha")
                )
                reply.end()
                return
            reply.send_frame(
                _result_error_frame("operation_failed", message)
            )
            reply.end()

        server, client, _home = self.make_local_client(handler)
        with client.work_events(project="alpha") as stream:
            next(stream)
            next(stream)
            next(stream)
            with self.assertRaises(sdk.OperationFailedError) as caught:
                next(stream)
            with self.assertRaises(StopIteration):
                next(stream)
        self.assertEqual(caught.exception.code, "operation_failed")
        self.assertEqual(caught.exception.message, message)
        self.assertEqual(len(server.event_requests()), 2)

    def test_unavailable_daemon_is_a_clear_failure(self) -> None:
        def handler(request: dict, connection: socket.socket) -> None:
            _send_json(connection, 200, _ack_frame())

        server, client, _home = self.make_local_client(handler)
        server.close()
        with self.assertRaises(sdk.DaemonUnavailableFailure) as caught:
            next(client.work_events())
        self.assertIn("unavailable", caught.exception.message)

    def test_invalid_stream_requests_contact_no_daemon(self) -> None:
        def handler(request: dict, connection: socket.socket) -> None:
            raise AssertionError("no request should arrive")

        server, client, _home = self.make_local_client(handler)
        with self.assertRaises(sdk.InvalidParametersError):
            client.work_events(project="")
        with self.assertRaises(sdk.InvalidParametersError):
            client.work_events(project=7)
        with self.assertRaises(ValueError):
            client.work_events(project="alpha", api_version="bad version")
        self.assertEqual(server.event_requests(), [])


if __name__ == "__main__":
    unittest.main()
