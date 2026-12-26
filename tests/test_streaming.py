"""Streaming-operation proofs against locally served contract-speaking daemons.

The peers are plain standard-library sockets speaking the published daemon API
contract: the handshake and the operation endpoint whose reply is a stream of
NDJSON output frames followed by a terminal result or error frame. No engine
component is needed.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import pathlib
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from unittest import mock

import sdk
import sdk.connection as connection_module

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
TLS_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "remote_tls.json"
LOCAL_CREDENTIAL = "local-credential-secret-value"
REMOTE_TOKEN = "remote-token-secret-value"


def _home_instance(home: pathlib.Path) -> str:
    resolved = str(pathlib.Path(home).expanduser().resolve())
    return hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:24]


def _http_response(
    status: int, body: bytes, content_type: str = "application/json"
) -> bytes:
    reason = {
        200: "OK",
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


def _output_frame(
    data: str,
    *,
    stream: str = "stdout",
    api_version: int = 1,
) -> dict:
    return {
        "api_version": api_version,
        "type": "output",
        "stream": stream,
        "data": data,
    }


def _text_progress(text: str, *, live: bool) -> str:
    """A contract-shaped text progress record carried in an output frame."""
    return json.dumps({"kind": "text", "text": text, "live": live})


def _result_frame(
    operation: str = "say",
    *,
    result: dict | None = None,
    ok: bool = True,
    error: dict | None = None,
    api_version: int = 1,
) -> dict:
    frame: dict = {
        "api_version": api_version,
        "type": "result",
        "operation": operation,
        "ok": ok,
        "exit_code": 0 if ok else 1,
    }
    if result is not None:
        frame["result"] = result
    if error is not None:
        frame["error"] = error
    return frame


def _envelope(operation: str = "say", **overrides: object) -> dict:
    envelope: dict = {
        "ok": True,
        "kind": "answer",
        "text": "done",
        "error": "",
    }
    envelope.update(overrides)
    return envelope


class _StreamReply:
    """Send an HTTP NDJSON response incrementally."""

    def __init__(
        self,
        connection: socket.socket,
        *,
        mode: str = "chunked",
        status: int = 200,
        content_type: str = "application/x-ndjson",
    ) -> None:
        self.connection = connection
        self.mode = mode
        self.status = status
        self.content_type = content_type

    def start(self) -> None:
        reason = {200: "OK", 401: "Unauthorized", 403: "Forbidden"}.get(
            self.status, "Status"
        )
        lines = [
            f"HTTP/1.1 {self.status} {reason}",
            f"Content-Type: {self.content_type}",
        ]
        if self.mode == "chunked":
            lines.append("Transfer-Encoding: chunked")
        lines.append("Connection: close")
        self.connection.sendall(
            ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
        )

    def send_bytes(self, data: bytes) -> None:
        if self.mode == "chunked":
            self.connection.sendall(
                f"{len(data):X}\r\n".encode("ascii") + data + b"\r\n"
            )
        else:
            self.connection.sendall(data)

    def send_frame(self, frame: dict) -> None:
        self.send_bytes(json.dumps(frame).encode("utf-8") + b"\n")

    def end(self) -> None:
        if self.mode == "chunked":
            self.connection.sendall(b"0\r\n\r\n")


def _write_frames(
    connection: socket.socket,
    frames: list[dict],
    *,
    mode: str = "chunked",
) -> None:
    reply = _StreamReply(connection, mode=mode)
    reply.start()
    for frame in frames:
        reply.send_frame(frame)
    reply.end()


class _Server:
    """A tiny local peer that records requests and serves them incrementally."""

    def __init__(self, handler, *, tls_context: ssl.SSLContext | None = None) -> None:
        self.handler = handler
        self.tls_context = tls_context
        self.requests: list[dict] = []
        self.connections = 0
        self.handshakes = 0
        self.received_bytes = bytearray()
        self.handshake_errors: list[str] = []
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
            with self._lock:
                self.connections += 1
            threading.Thread(
                target=self._handle, args=(raw,), daemon=True
            ).start()

    def _handle(self, raw: socket.socket) -> None:
        connection = raw
        try:
            connection.settimeout(5.0)
            if self.tls_context is not None:
                try:
                    connection = self.tls_context.wrap_socket(
                        raw, server_side=True
                    )
                except (OSError, ssl.SSLError) as exc:
                    with self._lock:
                        self.handshake_errors.append(str(exc))
                    return
                with self._lock:
                    self.handshakes += 1
                connection.settimeout(5.0)
            head = bytearray()
            while b"\r\n\r\n" not in head:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                head.extend(chunk)
                with self._lock:
                    self.received_bytes.extend(chunk)
                if len(head) > 65536:
                    return
            if not head:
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
                with self._lock:
                    self.received_bytes.extend(chunk)
            raw_body = bytes(body[:length]) if length else b""
            payload = None
            if raw_body:
                try:
                    payload = json.loads(raw_body.decode("utf-8"))
                except (UnicodeDecodeError, ValueError):
                    payload = None
            record = {
                "method": method,
                "target": target,
                "path": target.split("?", 1)[0],
                "headers": headers,
                "body": raw_body,
                "json": payload,
            }
            with self._lock:
                self.requests.append(record)
            self.handler(record, connection)
        except (OSError, ValueError, TimeoutError, ssl.SSLError):
            pass
        finally:
            try:
                connection.close()
            except OSError:
                pass
            if connection is not raw:
                try:
                    raw.close()
                except OSError:
                    pass

    def operation_requests(self) -> list[dict]:
        with self._lock:
            return [
                request
                for request in self.requests
                if request["path"].startswith("/v1/operations/")
            ]

    def raw_text(self) -> str:
        with self._lock:
            return bytes(self.received_bytes).decode("iso-8859-1", "replace")

    def close(self) -> None:
        self._stop.set()
        try:
            self._listener.close()
        except OSError:
            pass
        self._thread.join(2.0)


@contextlib.contextmanager
def _environment(**changes: str | None):
    previous = {name: os.environ.get(name) for name in changes}
    for name, value in changes.items():
        if value is None:
            os.environ.pop(name, None)
        else:
            os.environ[name] = value
    try:
        yield
    finally:
        for name, value in previous.items():
            if value is None:
                os.environ.pop(name, None)
            else:
                os.environ[name] = value


@contextlib.contextmanager
def _trusted(certificate: pathlib.Path):
    with _environment(SSL_CERT_FILE=str(certificate)):
        yield


def _collect(stream: sdk.OperationStream):
    pieces: list[sdk.OutputPiece] = []
    terminal: sdk.OperationResult | None = None
    with stream:
        for item in stream:
            if isinstance(item, sdk.OperationResult):
                terminal = item
            else:
                pieces.append(item)
    return pieces, terminal


class _StreamingTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tls_directory = tempfile.TemporaryDirectory(prefix="sdk-stream-tls-")
        root = pathlib.Path(cls._tls_directory.name)
        material = json.loads(TLS_FIXTURE.read_text(encoding="utf-8"))
        cls.certificate = root / "certificate.pem"
        cls.key = root / "key.pem"
        cls.certificate.write_bytes(base64.b64decode(material["certificate"]))
        cls.key.write_bytes(base64.b64decode(material["key"]))

    @classmethod
    def tearDownClass(cls) -> None:
        cls._tls_directory.cleanup()

    def make_root(self) -> pathlib.Path:
        directory = tempfile.TemporaryDirectory(prefix="sdk-streaming-")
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

    def start_server(
        self, handler, *, tls_context: ssl.SSLContext | None = None
    ) -> _Server:
        server = _Server(handler, tls_context=tls_context)
        self.addCleanup(server.close)
        return server

    def local_responder(self, home: pathlib.Path, handler):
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

        return responder

    def remote_responder(self, handler):
        def responder(request: dict, connection: socket.socket) -> None:
            if request["path"] == "/v1/handshake":
                _send_json(
                    connection,
                    200,
                    {
                        "api_version": 1,
                        "type": "daemon",
                        "ok": True,
                        "instance": "remote-instance-id",
                    },
                )
                return
            handler(request, connection)

        return responder

    def make_local_client(self, handler):
        root = self.make_root()
        home = root / "home"
        server = self.start_server(self.local_responder(home, handler))
        self.write_local(home, port=server.port)
        client = sdk.Client(sdk.connect(engine_home=home))
        return server, client, home

    def make_remote_client(self, handler):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.certificate), str(self.key))
        server = self.start_server(
            self.remote_responder(handler), tls_context=context
        )
        with _trusted(self.certificate):
            connection = sdk.connect(
                remote_address=f"https://localhost:{server.port}",
                token=REMOTE_TOKEN,
                timeout=2.0,
            )
        return server, sdk.Client(connection)

    def succeeding_handler(self, frames: list[dict], *, mode: str = "chunked"):
        def handler(request: dict, connection: socket.socket) -> None:
            operation = request["path"].rsplit("/", 1)[1]
            _write_frames(
                connection,
                [
                    frame if frame.get("type") != "result"
                    else _result_frame(
                        operation,
                        result=frame.get("result"),
                        ok=frame.get("ok", True),
                        error=frame.get("error"),
                        api_version=frame.get("api_version", 1),
                    )
                    for frame in frames
                ],
                mode=mode,
            )

        return handler


class StreamingDeliveryTests(_StreamingTestCase):
    def test_first_piece_arrives_before_the_next_is_sent_and_before_the_end(self) -> None:
        allow_next = threading.Event()

        def handler(request: dict, connection: socket.socket) -> None:
            reply = _StreamReply(connection)
            reply.start()
            reply.send_frame(_output_frame(_text_progress("first", live=True)))
            if not allow_next.wait(5.0):
                return
            reply.send_frame(_output_frame(_text_progress("second", live=True)))
            reply.send_frame(
                _result_frame("say", result=_envelope("say"))
            )
            reply.end()

        server, client, _home = self.make_local_client(handler)
        with client.stream("say", {"text": "run"}) as stream:
            iterator = iter(stream)
            first = next(iterator)
            self.assertIsInstance(first, sdk.OutputPiece)
            self.assertEqual(first.text, "first")
            self.assertEqual(first.channel, "stdout")
            self.assertFalse(allow_next.is_set())
            allow_next.set()
            second = next(iterator)
            self.assertEqual(second.text, "second")
            result = next(iterator)
            self.assertIsInstance(result, sdk.OperationResult)
            self.assertTrue(result.ok)
            with self.assertRaises(StopIteration):
                next(iterator)
        requests = server.operation_requests()
        self.assertEqual(len(requests), 1)
        request = requests[0]
        self.assertEqual(request["method"], "POST")
        self.assertEqual(request["path"], "/v1/operations/say")
        self.assertEqual(request["json"]["params"], {"text": "run"})
        self.assertTrue(request["json"]["request_id"])
        self.assertEqual(
            request["headers"].get("x-forgel-api-version"),
            str(sdk.API_VERSION),
        )
        self.assertEqual(
            request["headers"].get("authorization"),
            "Bearer " + LOCAL_CREDENTIAL,
        )

    def test_every_piece_keeps_production_order_and_channel(self) -> None:
        frames = [
            _output_frame("out-1", stream="stdout"),
            _output_frame("err-1", stream="stderr"),
            _output_frame("out-2", stream="stdout"),
            _output_frame("err-2", stream="stderr"),
            _result_frame("say", result=_envelope("say")),
            _output_frame("after-terminal", stream="stdout"),
        ]
        _server, client, _home = self.make_local_client(
            self.succeeding_handler(frames)
        )
        pieces, terminal = _collect(client.stream("say", {"text": "run"}))
        self.assertEqual(
            [(piece.channel, piece.text) for piece in pieces],
            [
                ("stdout", "out-1"),
                ("stderr", "err-1"),
                ("stdout", "out-2"),
                ("stderr", "err-2"),
            ],
        )
        self.assertIsNotNone(terminal)
        self.assertTrue(terminal.ok)

    def test_operation_with_no_output_yields_only_its_terminal_outcome(self) -> None:
        _server, client, _home = self.make_local_client(
            self.succeeding_handler(
                [_result_frame("say", result=_envelope("say"))]
            )
        )
        pieces, terminal = _collect(client.stream("say", {"text": "run"}))
        self.assertEqual(pieces, [])
        self.assertIsNotNone(terminal)
        self.assertTrue(terminal.ok)
        self.assertEqual(terminal.operation_name, "say")

    def test_streaming_and_non_streaming_terminal_results_match(self) -> None:
        frames = [
            _output_frame("some output"),
            _result_frame(
                "say",
                result=_envelope(
                    "say", text="same", fields={"answer": "value"}
                ),
            ),
        ]
        _server, client, _home = self.make_local_client(
            self.succeeding_handler(frames)
        )
        non_streaming = client.call("say", {"text": "run"})
        _pieces, streaming = _collect(client.stream("say", {"text": "run"}))
        self.assertIsNotNone(streaming)
        self.assertEqual(streaming.operation_name, non_streaming.operation_name)
        self.assertEqual(streaming.to_dict(), non_streaming.to_dict())

    def test_stream_over_content_length_reply(self) -> None:
        def handler(request: dict, connection: socket.socket) -> None:
            body = b"".join(
                json.dumps(frame).encode("utf-8") + b"\n"
                for frame in (
                    _output_frame("whole"),
                    _result_frame("say", result=_envelope("say")),
                )
            )
            connection.sendall(_http_response(200, body, "application/x-ndjson"))

        _server, client, _home = self.make_local_client(handler)
        pieces, terminal = _collect(client.stream("say", {"text": "run"}))
        self.assertEqual([piece.text for piece in pieces], ["whole"])
        self.assertTrue(terminal.ok)

    def test_every_documented_operation_can_be_streamed(self) -> None:
        def sample(kind: str) -> object:
            if kind == "string":
                return "sample-value"
            if kind == "integer":
                return 7
            if kind == "boolean":
                return True
            if kind == "strings":
                return ["first", "second"]
            raise AssertionError(kind)

        def handler(request: dict, connection: socket.socket) -> None:
            operation = request["path"].rsplit("/", 1)[1]
            _write_frames(
                connection,
                [_result_frame(operation, result=_envelope(operation))],
            )

        server, client, _home = self.make_local_client(handler)
        for name, spec in sdk.OPERATIONS.items():
            with self.subTest(operation=name):
                params = {
                    parameter.name: sample(parameter.kind)
                    for parameter in spec.parameters
                }
                pieces, terminal = _collect(client.stream(name, params))
                self.assertEqual(pieces, [])
                self.assertIsInstance(terminal, sdk.OperationResult)
                self.assertEqual(terminal.operation_name, name)
                self.assertTrue(terminal.ok)
        requests = server.operation_requests()
        self.assertEqual(len(requests), len(sdk.OPERATIONS))
        for request, name in zip(requests, sdk.OPERATIONS):
            self.assertEqual(request["path"], f"/v1/operations/{name}")

    def test_invalid_streaming_invocations_contact_no_daemon(self) -> None:
        server, client, _home = self.make_local_client(
            self.succeeding_handler(
                [_result_frame("say", result=_envelope("say"))]
            )
        )
        with self.assertRaises(sdk.UnsupportedOperationError):
            client.stream("teleport", {})
        with self.assertRaises(sdk.InvalidParametersError):
            client.stream("use", {})
        with self.assertRaises(sdk.InvalidParametersError):
            client.stream("pause", {"extra": 1})
        with self.assertRaises(ValueError):
            client.stream("pause", api_version="bad version")
        self.assertEqual(server.operation_requests(), [])


class StreamingProgressTests(_StreamingTestCase):
    def test_structured_progress_and_plain_text_are_exposed_without_parsing(self) -> None:
        text_record = {"kind": "text", "text": "building", "live": True}
        progress_record = {
            "kind": "progress",
            "stage": "build",
            "percent": 40,
            "text": "building",
            "live": False,
        }
        frames = [
            _output_frame(json.dumps(text_record)),
            _output_frame(json.dumps(progress_record) + "\n"),
            _output_frame('{"not": "a progress record"}'),
            _output_frame('{"kind": broken'),
            _output_frame("plain\n"),
            _result_frame("say", result=_envelope("say")),
        ]
        _server, client, _home = self.make_local_client(
            self.succeeding_handler(frames)
        )
        pieces, _terminal = _collect(client.stream("say", {"text": "run"}))
        self.assertEqual(pieces[0].text, "building")
        self.assertEqual(pieces[0].progress, text_record)
        self.assertTrue(pieces[0].live)
        self.assertEqual(pieces[1].text, "building")
        self.assertEqual(pieces[1].progress, progress_record)
        self.assertFalse(pieces[1].live)
        self.assertEqual(pieces[2].text, '{"not": "a progress record"}')
        self.assertIsNone(pieces[2].progress)
        self.assertEqual(pieces[3].text, '{"kind": broken')
        self.assertIsNone(pieces[3].progress)
        self.assertEqual(pieces[4].text, "plain\n")
        self.assertIsNone(pieces[4].progress)

    def test_live_text_is_distinguished_from_whole_text(self) -> None:
        whole = _text_progress("whole", live=False)
        frames = [
            _output_frame(_text_progress("live", live=True)),
            _output_frame(whole),
            _output_frame("unmarked"),
            _result_frame("say", result=_envelope("say")),
        ]
        _server, client, _home = self.make_local_client(
            self.succeeding_handler(frames)
        )
        pieces, _terminal = _collect(client.stream("say", {"text": "run"}))
        self.assertEqual(
            [piece.live for piece in pieces], [True, False, False]
        )
        self.assertEqual([piece.text for piece in pieces], ["live", "whole", "unmarked"])
        self.assertEqual(pieces[1].progress, json.loads(whole))


class StreamingEarlyStopTests(_StreamingTestCase):
    def test_stopping_early_returns_at_once_and_later_calls_work(self) -> None:
        release_operation = threading.Event()
        connection_closed_seen = threading.Event()
        first_request = threading.Event()
        counter = {"n": 0}
        lock = threading.Lock()

        def handler(request: dict, connection: socket.socket) -> None:
            with lock:
                counter["n"] += 1
                number = counter["n"]
            if number == 1:
                first_request.set()
                reply = _StreamReply(connection)
                reply.start()
                reply.send_frame(_output_frame(_text_progress("first", live=True)))
                if not release_operation.wait(5.0):
                    return
                for _index in range(100):
                    try:
                        reply.send_frame(
                            _output_frame(_text_progress("never read", live=True))
                        )
                    except OSError:
                        connection_closed_seen.set()
                        return
                    time.sleep(0.01)
                return
            _write_frames(
                connection,
                [_result_frame("say", result=_envelope("say", text="second"))],
            )

        _server, client, _home = self.make_local_client(handler)
        stream = client.stream("say", {"text": "first"})
        iterator = iter(stream)
        self.assertEqual(next(iterator).text, "first")
        started = time.monotonic()
        stream.close()
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 1.0)
        with self.assertRaises(StopIteration):
            next(iterator)
        self.assertTrue(first_request.is_set())
        self.assertFalse(release_operation.is_set())

        without_threads = {
            thread.name
            for thread in threading.enumerate()
            if thread.name.startswith("sdk-") and thread.is_alive()
        }
        self.assertEqual(without_threads, set())

        result = client.call("say", {"text": "second"})
        self.assertTrue(result.ok)
        self.assertEqual(result.text, "second")

        stream_after = client.stream("say", {"text": "second"})
        _pieces, terminal = _collect(stream_after)
        self.assertTrue(terminal.ok)
        self.assertEqual(terminal.text, "second")

        release_operation.set()
        self.assertTrue(connection_closed_seen.wait(2.0))

    def test_partially_read_stream_never_misreads_the_next_reply(self) -> None:
        def handler(request: dict, connection: socket.socket) -> None:
            label = request["json"]["params"].get("text", "unlabelled")
            reply = _StreamReply(connection)
            reply.start()
            reply.send_frame(_output_frame(f"{label}-piece-1"))
            reply.send_frame(_output_frame(f"{label}-piece-2"))
            reply.send_frame(
                _result_frame("say", result=_envelope("say", text=label))
            )
            reply.end()

        _server, client, _home = self.make_local_client(handler)
        with client.stream("say", {"text": "one"}) as stream:
            first = next(iter(stream))
            self.assertEqual(first.text, "one-piece-1")
        result = client.call("say", {"text": "one"})
        self.assertTrue(result.ok)
        self.assertEqual(result.text, "one")
        pieces, terminal = _collect(client.stream("say", {"text": "two"}))
        self.assertEqual(
            [piece.text for piece in pieces],
            ["two-piece-1", "two-piece-2"],
        )
        self.assertEqual(terminal.text, "two")

    def test_closed_stream_is_idempotent_and_stops_iteration(self) -> None:
        release = threading.Event()

        def handler(request: dict, connection: socket.socket) -> None:
            reply = _StreamReply(connection)
            reply.start()
            reply.send_frame(_output_frame("first"))
            release.wait(5.0)

        _server, client, _home = self.make_local_client(handler)
        stream = client.stream("say", {"text": "run"})
        self.assertEqual(next(stream).text, "first")
        stream.close()
        stream.close()
        with self.assertRaises(StopIteration):
            next(stream)
        release.set()


class StreamingFailureTests(_StreamingTestCase):
    def test_lost_connection_before_terminal_outcome_is_distinct_and_client_stays_usable(
        self,
    ) -> None:
        for mode in ("chunked", "close"):
            with self.subTest(mode=mode):
                counter = {"n": 0}
                lock = threading.Lock()

                def handler(request: dict, connection: socket.socket) -> None:
                    with lock:
                        counter["n"] += 1
                        number = counter["n"]
                    if number == 1:
                        reply = _StreamReply(connection, mode=mode)
                        reply.start()
                        reply.send_frame(_output_frame("partial"))
                        return
                    _write_frames(
                        connection,
                        [_result_frame("say", result=_envelope("say", text="later"))],
                    )

                _server, client, _home = self.make_local_client(handler)
                pieces: list[sdk.OutputPiece] = []
                with self.assertRaises(sdk.StreamInterruptedError) as caught:
                    with client.stream("say", {"text": "run"}) as stream:
                        for item in stream:
                            if isinstance(item, sdk.OutputPiece):
                                pieces.append(item)
                error = caught.exception
                self.assertEqual([piece.text for piece in pieces], ["partial"])
                self.assertIsInstance(error, sdk.OperationError)
                self.assertNotIsInstance(error, sdk.OperationFailedError)
                self.assertEqual(error.code, "stream_interrupted")
                self.assertIn("ended unexpectedly", str(error).lower())
                later = client.call("say", {"text": "later"})
                self.assertTrue(later.ok)
                self.assertEqual(later.text, "later")

    def test_refusal_before_operation_runs_is_a_structured_error(self) -> None:
        replies = [
            _http_response(
                401,
                json.dumps(
                    {
                        "api_version": 1,
                        "type": "error",
                        "ok": False,
                        "error": {
                            "code": "unauthorized",
                            "message": "the request carries no valid token",
                            "detail": "missing",
                        },
                    }
                ).encode("utf-8"),
            ),
            b"".join(
                json.dumps(frame).encode("utf-8") + b"\n"
                for frame in (
                    {
                        "api_version": 1,
                        "type": "error",
                        "ok": False,
                        "error": {
                            "code": "forbidden",
                            "message": "not allowed here",
                            "detail": "scope",
                        },
                    },
                )
            ),
        ]

        def handler(request: dict, connection: socket.socket) -> None:
            reply = replies.pop(0)
            if reply.startswith(b"HTTP/"):
                connection.sendall(reply)
            else:
                connection.sendall(
                    _http_response(200, reply, "application/x-ndjson")
                )

        _server, client, _home = self.make_local_client(handler)
        with self.assertRaises(sdk.UnauthorizedError) as first:
            _collect(client.stream("say", {"text": "run"}))
        self.assertEqual(first.exception.code, "unauthorized")
        self.assertEqual(
            first.exception.message, "the request carries no valid token"
        )
        self.assertEqual(first.exception.details, {"detail": "missing"})
        with self.assertRaises(sdk.ForbiddenError) as second:
            _collect(client.stream("say", {"text": "run"}))
        self.assertEqual(second.exception.code, "forbidden")
        self.assertEqual(second.exception.message, "not allowed here")
        self.assertEqual(second.exception.details, {"detail": "scope"})

    def test_failed_operation_is_a_structured_error_after_its_output(self) -> None:
        frames = [
            _output_frame("started"),
            _result_frame(
                "say",
                result={"ok": False, "kind": "failed", "text": "partial", "error": "boom"},
                ok=False,
                error={"code": "operation_failed", "message": "boom"},
            ),
        ]
        _server, client, _home = self.make_local_client(
            self.succeeding_handler(frames)
        )
        pieces: list[sdk.OutputPiece] = []
        with self.assertRaises(sdk.OperationFailedError) as caught:
            with client.stream("say", {"text": "run"}) as stream:
                for item in stream:
                    if isinstance(item, sdk.OutputPiece):
                        pieces.append(item)
        self.assertEqual([piece.text for piece in pieces], ["started"])
        self.assertEqual(caught.exception.code, "operation_failed")
        self.assertEqual(caught.exception.message, "boom")
        self.assertEqual(caught.exception.operation, "say")

    def test_incompatible_contract_version_is_reported_and_never_success(
        self,
    ) -> None:
        cases = (
            [_output_frame("early", api_version=2), _result_frame("say", result=_envelope("say"))],
            [_output_frame("valid"), _result_frame("say", result=_envelope("say"), api_version=2)],
        )
        for frames in cases:
            with self.subTest(first_frame_version=frames[0].get("api_version")):
                _server, client, _home = self.make_local_client(
                    self.succeeding_handler(frames)
                )
                delivered: list[object] = []
                with self.assertRaises(sdk.VersionMismatchError) as caught:
                    with client.stream("say", {"text": "run"}) as stream:
                        for item in stream:
                            delivered.append(item)
                error = caught.exception
                self.assertEqual(error.code, "version_mismatch")
                self.assertEqual(error.client_version, sdk.API_VERSION)
                self.assertEqual(error.supported_versions, (2,))
                self.assertIsNone(error.result)
                self.assertIn(str(sdk.API_VERSION), str(error))
                self.assertIn("2", str(error))
                self.assertNotIn(
                    "OperationResult",
                    [type(item).__name__ for item in delivered],
                )

    def test_incompatibility_error_names_the_caller_stated_version(self) -> None:
        frames = [
            _output_frame("early", api_version=2),
            _result_frame("say", result=_envelope("say")),
        ]
        _server, client, _home = self.make_local_client(
            self.succeeding_handler(frames)
        )
        with self.assertRaises(sdk.VersionMismatchError) as caught:
            _collect(client.stream("say", {"text": "run"}, api_version=9))
        error = caught.exception
        self.assertEqual(error.client_version, 9)
        self.assertEqual(error.supported_versions, (2,))
        self.assertIn("9", str(error))
        self.assertIn("2", str(error))

    def test_long_running_stream_outlives_the_bounded_setup_wait(self) -> None:
        def handler(request: dict, connection: socket.socket) -> None:
            reply = _StreamReply(connection)
            reply.start()
            time.sleep(0.3)
            reply.send_frame(_output_frame(_text_progress("first", live=True)))
            time.sleep(0.25)
            reply.send_frame(_output_frame(_text_progress("second", live=True)))
            time.sleep(0.25)
            reply.send_frame(_output_frame(_text_progress("third", live=True)))
            reply.send_frame(_result_frame("say", result=_envelope("say")))
            reply.end()

        _server, client, _home = self.make_local_client(handler)
        with mock.patch.object(connection_module, "DEFAULT_TIMEOUT", 0.15):
            started = time.monotonic()
            pieces, terminal = _collect(client.stream("say", {"text": "run"}))
            elapsed = time.monotonic() - started
        self.assertEqual(
            [piece.text for piece in pieces], ["first", "second", "third"]
        )
        self.assertTrue(terminal.ok)
        self.assertGreaterEqual(elapsed, 0.6)

    def test_unavailable_daemon_failure_starts_nothing_and_delivers_nothing(self) -> None:
        _server, client, _home = self.make_local_client(
            self.succeeding_handler(
                [_result_frame("say", result=_envelope("say"))]
            )
        )
        _server.close()
        with mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("started a process")
        ), mock.patch.object(
            subprocess, "run", side_effect=AssertionError("started a process")
        ), mock.patch.object(
            os, "system", side_effect=AssertionError("ran a command")
        ), mock.patch.object(
            os, "popen", side_effect=AssertionError("ran a command")
        ):
            with self.assertRaises(sdk.DaemonUnavailableFailure) as caught:
                client.stream("say", {"text": "run"})
        error = caught.exception
        self.assertEqual(
            error.category, sdk.FailureCategory.DAEMON_UNAVAILABLE
        )
        self.assertIn("unavailable", str(error).lower())


class StreamingAccessTests(_StreamingTestCase):
    def test_local_and_remote_streams_yield_the_same_pieces_and_outcome(
        self,
    ) -> None:
        def handler(request: dict, connection: socket.socket) -> None:
            operation = request["path"].rsplit("/", 1)[1]
            _write_frames(
                connection,
                [
                    _output_frame(
                        _text_progress("out", live=True), stream="stdout"
                    ),
                    _output_frame(
                        json.dumps(
                            {
                                "kind": "progress",
                                "step": 2,
                                "text": "err",
                                "live": False,
                            }
                        ),
                        stream="stderr",
                    ),
                    _result_frame(
                        operation,
                        result=_envelope(operation, text="stream-ok"),
                    ),
                ],
            )

        local_server, local_client, _home = self.make_local_client(handler)
        remote_server, remote_client = self.make_remote_client(handler)

        local_pieces, local_terminal = _collect(
            local_client.stream("say", {"text": "run"})
        )
        remote_pieces, remote_terminal = _collect(
            remote_client.stream("say", {"text": "run"})
        )
        self.assertEqual(
            [
                (piece.channel, piece.text, piece.live, piece.progress)
                for piece in local_pieces
            ],
            [
                (piece.channel, piece.text, piece.live, piece.progress)
                for piece in remote_pieces
            ],
        )
        self.assertEqual(local_terminal.to_dict(), remote_terminal.to_dict())

        local_request = local_server.operation_requests()[0]
        remote_request = remote_server.operation_requests()[0]
        self.assertEqual(
            local_request["headers"].get("authorization"),
            "Bearer " + LOCAL_CREDENTIAL,
        )
        self.assertEqual(
            remote_request["headers"].get("authorization"),
            "Bearer " + REMOTE_TOKEN,
        )
        self.assertGreaterEqual(remote_server.handshakes, 2)
        self.assertNotIn(REMOTE_TOKEN, local_server.raw_text())
        self.assertEqual(local_server.handshakes, 0)

    def test_local_and_remote_streams_yield_the_same_structured_errors(
        self,
    ) -> None:
        def handler(request: dict, connection: socket.socket) -> None:
            _write_frames(
                connection,
                [
                    _output_frame("started"),
                    _result_frame(
                        "say",
                        result={"ok": False, "kind": "failed", "text": "", "error": "failed"},
                        ok=False,
                        error={
                            "code": "operation_failed",
                            "message": "the operation failed",
                        },
                    ),
                ],
            )

        _local_server, local_client, _home = self.make_local_client(handler)
        _remote_server, remote_client = self.make_remote_client(handler)
        errors = []
        for client in (local_client, remote_client):
            with self.assertRaises(sdk.OperationFailedError) as caught:
                _collect(client.stream("say", {"text": "run"}))
            errors.append((caught.exception.code, caught.exception.message))
        self.assertEqual(errors[0], errors[1])

    def test_remote_stream_refuses_unverified_peer_before_any_token(self) -> None:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.certificate), str(self.key))

        def handler(request: dict, connection: socket.socket) -> None:
            _write_frames(
                connection,
                [_result_frame("say", result=_envelope("say"))],
            )

        server = self.start_server(
            self.remote_responder(handler), tls_context=context
        )
        with _environment(SSL_CERT_FILE=None, SSL_CERT_DIR=None):
            with self.assertRaises(sdk.UnverifiedPeerFailure):
                sdk.connect(
                    remote_address=f"https://localhost:{server.port}",
                    token=REMOTE_TOKEN,
                    timeout=1.0,
                )
        self.assertEqual(server.requests, [])
        self.assertNotIn(REMOTE_TOKEN, server.raw_text())


if __name__ == "__main__":
    unittest.main()
