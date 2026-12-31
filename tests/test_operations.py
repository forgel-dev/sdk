"""Operation-invocation proofs against a locally served contract-speaking daemon.

The daemon is a plain standard-library socket server speaking the published
daemon API contract: the handshake and the operation endpoint with its reply
frames. No engine component is needed and no documentation file is read; the
expected surface is stated here from the contract.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import socket
import tempfile
import threading
import unittest

import sdk

LOCAL_CREDENTIAL = "local-credential-secret-value"

DOCUMENTED_OPERATIONS = {
    "say": {
        "parameters": [
            ("text", "string", False),
            ("project", "string", False),
            ("session", "string", False),
            ("actor", "string", False),
        ],
        "result_fields": [
            "actions",
            "request",
            "changes",
            "repo",
            "queued",
            "task",
            "task_id",
            "proposal",
            "files",
        ],
    },
    "projects": {
        "parameters": [("session", "string", False)],
        "result_fields": ["session", "projects"],
    },
    "session": {
        "parameters": [
            ("session", "string", False),
            ("project", "string", False),
            ("release", "boolean", False),
        ],
        "result_fields": ["session", "project", "questions"],
    },
    "use": {
        "parameters": [
            ("project", "string", True),
            ("session", "string", False),
        ],
        "result_fields": ["session", "project"],
    },
    "history": {
        "parameters": [
            ("session", "string", False),
            ("limit", "integer", False),
        ],
        "result_fields": ["session", "project", "history"],
    },
    "tasks": {
        "parameters": [
            ("project", "string", False),
            ("session", "string", False),
        ],
        "result_fields": ["project", "tasks"],
    },
    "active": {
        "parameters": [("session", "string", False)],
        "result_fields": ["project"],
    },
    "project-for": {
        "parameters": [
            ("folder", "string", True),
            ("session", "string", False),
        ],
        "result_fields": ["folder", "project"],
    },
    "questions": {
        "parameters": [
            ("project", "string", False),
            ("session", "string", False),
        ],
        "result_fields": ["project", "questions"],
    },
    "answer": {
        "parameters": [
            ("project", "string", False),
            ("session", "string", False),
            ("question_id", "string", True),
            ("options", "strings", False),
            ("text", "string", False),
            ("decline", "boolean", False),
            ("actor", "string", False),
        ],
        "result_fields": ["project", "question", "decision"],
    },
    "interrupt": {
        "parameters": [
            ("request_id", "string", True),
            ("project", "string", False),
            ("session", "string", False),
        ],
        "result_fields": [
            "request_id",
            "interrupted",
            "reason",
            "operation",
            "project",
        ],
    },
    "status": {
        "parameters": [
            ("project", "string", False),
            ("session", "string", False),
        ],
        "result_fields": ["project", "release"],
    },
    "task": {
        "parameters": [
            ("project", "string", False),
            ("session", "string", False),
            ("action", "string", True),
            ("task_id", "string", False),
            ("actor", "string", False),
            ("notes", "string", False),
            ("title", "string", False),
            ("requirements", "strings", False),
            ("acceptance", "strings", False),
            ("constraints", "strings", False),
            ("repo", "string", False),
            ("test_command", "string", False),
        ],
        "result_fields": ["project", "task"],
    },
    "plan": {
        "parameters": [
            ("project", "string", False),
            ("session", "string", False),
            ("goal", "string", False),
            ("status", "boolean", False),
            ("max_tasks", "integer", False),
            ("release_class", "string", False),
            ("dry_run", "boolean", False),
        ],
        "result_fields": ["project", "plan"],
    },
    "pause": {
        "parameters": [("session", "string", False)],
        "result_fields": ["paused"],
    },
    "resume": {
        "parameters": [
            ("project", "string", False),
            ("session", "string", False),
        ],
        "result_fields": ["paused", "session", "project"],
    },
    "settings-list": {
        "parameters": [
            ("project", "string", False),
            ("session", "string", False),
        ],
        "result_fields": ["project", "settings"],
    },
    "settings-state": {
        "parameters": [
            ("project", "string", False),
            ("session", "string", False),
        ],
        "result_fields": ["configured", "missing", "requirements", "project"],
    },
    "settings-get": {
        "parameters": [
            ("key", "string", True),
            ("project", "string", False),
            ("session", "string", False),
        ],
        "result_fields": ["project", "setting"],
    },
    "settings-set": {
        "parameters": [
            ("key", "string", True),
            ("value", "string", True),
            ("project", "string", False),
            ("session", "string", False),
        ],
        "result_fields": [
            "changed",
            "removed",
            "restart_required",
            "setting",
            "project",
        ],
    },
    "settings-unset": {
        "parameters": [
            ("key", "string", True),
            ("project", "string", False),
            ("session", "string", False),
        ],
        "result_fields": [
            "changed",
            "removed",
            "restart_required",
            "setting",
            "project",
        ],
    },
    "command": {
        "parameters": [("argv", "strings", True)],
        "result_fields": ["exit_code"],
    },
}

DOCUMENTED_FAILURES = (
    ("malformed_request", sdk.MalformedRequestError),
    ("unsupported_operation", sdk.UnsupportedOperationError),
    ("invalid_params", sdk.InvalidParametersError),
    ("operation_failed", sdk.OperationFailedError),
    ("interrupted", sdk.OperationInterruptedError),
    ("forbidden", sdk.ForbiddenError),
    ("internal_error", sdk.InternalError),
    ("unauthorized", sdk.UnauthorizedError),
    ("untrusted_peer", sdk.UntrustedPeerError),
    ("remote_access_disabled", sdk.RemoteAccessDisabledError),
    ("unprotected_channel", sdk.UnprotectedChannelError),
)

ACCESS_REFUSAL_STATUS = {
    "unauthorized": 401,
    "untrusted_peer": 403,
    "remote_access_disabled": 403,
    "unprotected_channel": 403,
}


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
        404: "Not Found",
        405: "Method Not Allowed",
        411: "Length Required",
        413: "Payload Too Large",
    }.get(status, "Status")
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: {content_type}\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")
    return head + body


def _json_object(payload: dict) -> bytes:
    return json.dumps(payload).encode("utf-8")


def _json_response(status: int, payload: dict) -> bytes:
    return _http_response(status, _json_object(payload))


def _ndjson_response(*frames: dict, status: int = 200) -> bytes:
    body = b"".join(_json_object(frame) + b"\n" for frame in frames)
    return _http_response(
        status, body, content_type="application/x-ndjson"
    )


def _error_body(
    code: str,
    message: str,
    *,
    api_version: object = 1,
    **extras: object,
) -> dict:
    error: dict = {"code": code, "message": message}
    error.update(extras)
    payload: dict = {
        "type": "error",
        "ok": False,
        "error": error,
    }
    if api_version is not None:
        payload["api_version"] = api_version
    return payload


_OMIT = object()


def _result_frame(
    operation: str,
    result: object = None,
    *,
    ok: bool = True,
    error: dict | None = None,
    api_version: object = 1,
    **extras: object,
) -> dict:
    frame: dict = {
        "type": "result",
        "operation": operation,
        "ok": ok,
        "exit_code": 0 if ok else 1,
    }
    if api_version is not _OMIT:
        frame["api_version"] = api_version
    if result is not None:
        frame["result"] = result
    if error is not None:
        frame["error"] = error
    frame.update(extras)
    return frame


def _envelope(
    operation: str,
    *,
    ok: bool = True,
    kind: str = "answer",
    text: str = "done",
    error: str = "",
    fields: dict | None = None,
) -> dict:
    if fields is None:
        fields = {
            field: f"{operation}.{field}"
            for field in DOCUMENTED_OPERATIONS[operation]["result_fields"]
        }
    return {
        "ok": ok,
        "kind": kind,
        "text": text,
        "error": error,
        **fields,
    }


def _sample_value(kind: str) -> object:
    if kind == "string":
        return "sample-value"
    if kind == "integer":
        return 7
    if kind == "boolean":
        return True
    if kind == "strings":
        return ["first", "second"]
    raise AssertionError(f"unknown parameter kind {kind!r}")


def _all_parameters(operation: str) -> dict:
    return {
        name: _sample_value(kind)
        for name, kind, _required in DOCUMENTED_OPERATIONS[operation][
            "parameters"
        ]
    }


def _succeeding_daemon(request: dict) -> bytes:
    operation = request["path"].rsplit("/", 1)[1]
    return _ndjson_response(
        _result_frame(operation, _envelope(operation))
    )


class _Server:
    """A tiny local peer that records requests and answers with a responder."""

    def __init__(self, responder) -> None:
        self.responder = responder
        self.requests: list[dict] = []
        self.connections = 0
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
        try:
            raw.settimeout(2.0)
            data = bytearray()
            while b"\r\n\r\n" not in data:
                chunk = raw.recv(65536)
                if not chunk:
                    break
                data.extend(chunk)
            if not data:
                return
            head, _separator, rest = bytes(data).partition(b"\r\n\r\n")
            lines = head.decode("iso-8859-1").split("\r\n")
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
                chunk = raw.recv(65536)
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
            response = self.responder(record)
            if response is not None:
                raw.sendall(response)
        except (OSError, ValueError, TimeoutError):
            pass
        finally:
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

    def close(self) -> None:
        self._stop.set()
        try:
            self._listener.close()
        except OSError:
            pass
        self._thread.join(2.0)


class _OperationTestCase(unittest.TestCase):
    def make_root(self) -> pathlib.Path:
        directory = tempfile.TemporaryDirectory(prefix="sdk-operations-")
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

    def start_daemon(self, home: pathlib.Path, handler) -> _Server:
        expected_instance = _home_instance(home)

        def responder(request: dict) -> bytes:
            if request["path"] == "/v1/handshake":
                return _json_response(
                    200,
                    {
                        "api_version": 1,
                        "type": "daemon",
                        "ok": True,
                        "instance": expected_instance,
                    },
                )
            return handler(request)

        server = _Server(responder)
        self.addCleanup(server.close)
        self.write_local(home, port=server.port)
        return server

    def make_client(
        self, handler=_succeeding_daemon
    ) -> tuple[_Server, sdk.Client, pathlib.Path]:
        root = self.make_root()
        home = root / "home"
        server = self.start_daemon(home, handler)
        return server, sdk.Client(sdk.connect(engine_home=home)), home


class OperationSurfaceTests(_OperationTestCase):
    def test_library_offers_exactly_the_documented_operations(self) -> None:
        self.assertEqual(
            set(sdk.OPERATIONS), set(DOCUMENTED_OPERATIONS)
        )

    def test_accepted_parameters_match_the_documented_surface(self) -> None:
        for name, documented in DOCUMENTED_OPERATIONS.items():
            with self.subTest(operation=name):
                spec = sdk.OPERATIONS[name]
                actual = [
                    (parameter.name, parameter.kind, parameter.required)
                    for parameter in spec.parameters
                ]
                self.assertEqual(actual, documented["parameters"])

    def test_returned_result_fields_match_the_documented_surface(self) -> None:
        for name, documented in DOCUMENTED_OPERATIONS.items():
            with self.subTest(operation=name):
                spec = sdk.OPERATIONS[name]
                self.assertEqual(
                    list(spec.result_fields), documented["result_fields"]
                )
        self.assertEqual(
            set(sdk.COMMON_RESULT_FIELDS),
            {"ok", "kind", "text", "error"},
        )

    def test_client_exposes_one_callable_per_operation_and_none_invented(
        self,
    ) -> None:
        public = {
            name
            for name in dir(sdk.Client)
            if not name.startswith("_")
            and callable(getattr(sdk.Client, name))
        }
        documented = {
            name.replace("-", "_") for name in DOCUMENTED_OPERATIONS
        }
        self.assertEqual(
            public,
            documented
            | {
                "call",
                "stream",
                "work_events",
                "answer_input",
                "end_answer_input",
            },
        )

    def test_every_documented_operation_can_be_invoked_with_its_parameters(
        self,
    ) -> None:
        server, client, _home = self.make_client()
        for name in DOCUMENTED_OPERATIONS:
            with self.subTest(operation=name):
                params = _all_parameters(name)
                method = getattr(client, name.replace("-", "_"))
                result = method(**params)
                self.assertIsInstance(result, sdk.OperationResult)
                self.assertEqual(result.operation_name, name)
                self.assertTrue(result.ok)
        requests = server.operation_requests()
        self.assertEqual(
            [request["path"] for request in requests],
            [
                f"/v1/operations/{name}"
                for name in DOCUMENTED_OPERATIONS
            ],
        )
        for name, request in zip(DOCUMENTED_OPERATIONS, requests):
            with self.subTest(operation=name):
                self.assertEqual(request["method"], "POST")
                self.assertEqual(
                    request["json"]["params"], _all_parameters(name)
                )
                self.assertEqual(
                    request["headers"].get("authorization"),
                    "Bearer " + LOCAL_CREDENTIAL,
                )

    def test_omitted_optional_parameters_are_not_filled_in(self) -> None:
        server, client, _home = self.make_client()
        client.pause()
        requests = server.operation_requests()
        self.assertEqual(len(requests), 1)
        self.assertEqual(requests[0]["path"], "/v1/operations/pause")
        self.assertEqual(requests[0]["json"]["params"], {})

    def test_undocumented_operation_is_refused_without_contacting_a_daemon(
        self,
    ) -> None:
        server, client, _home = self.make_client()
        with self.assertRaises(sdk.UnsupportedOperationError) as caught:
            client.call("teleport", {})
        self.assertEqual(caught.exception.code, "unsupported_operation")
        self.assertEqual(server.operation_requests(), [])

    def test_undocumented_missing_or_wrongly_typed_parameters_are_refused(
        self,
    ) -> None:
        server, client, _home = self.make_client()
        cases = (
            lambda: client.call("pause", {"session": "local", "extra": 1}),
            lambda: client.call("pause", "not-an-object"),
            lambda: client.use(),
            lambda: client.use(project=3),
            lambda: client.history(limit="10"),
            lambda: client.history(limit=True),
            lambda: client.command(argv="status"),
            lambda: client.answer(question_id="q", options="one"),
        )
        for action in cases:
            with self.subTest(action=action):
                with self.assertRaises(sdk.InvalidParametersError) as caught:
                    action()
                self.assertEqual(caught.exception.code, "invalid_params")
        self.assertEqual(server.operation_requests(), [])


class StructuredResultTests(_OperationTestCase):
    def test_successful_call_exposes_common_and_operation_specific_fields(
        self,
    ) -> None:
        def responder(request: dict) -> bytes:
            operation = request["path"].rsplit("/", 1)[1]
            fields = {
                field: {
                    "operation": operation,
                    "field": field,
                    "position": position,
                }
                for position, field in enumerate(
                    DOCUMENTED_OPERATIONS[operation]["result_fields"]
                )
            }
            envelope = {
                "ok": True,
                "kind": f"{operation}-kind",
                "text": f"{operation}-text",
                "error": "",
                **fields,
            }
            return _ndjson_response(_result_frame(operation, envelope))

        _server, client, _home = self.make_client(responder)
        for name in DOCUMENTED_OPERATIONS:
            with self.subTest(operation=name):
                result = getattr(client, name.replace("-", "_"))(
                    **_all_parameters(name)
                )
                self.assertTrue(result.ok)
                self.assertEqual(result.kind, f"{name}-kind")
                self.assertEqual(result.text, f"{name}-text")
                self.assertEqual(result.error, "")
                for position, field in enumerate(
                    DOCUMENTED_OPERATIONS[name]["result_fields"]
                ):
                    expected = {
                        "operation": name,
                        "field": field,
                        "position": position,
                    }
                    self.assertEqual(result[field], expected)
                    self.assertEqual(getattr(result, field), expected)
                self.assertEqual(dict(result), result.to_dict())

    def test_success_and_failure_follow_the_structured_indication_alone(
        self,
    ) -> None:
        replies = []

        def responder(request: dict) -> bytes:
            return replies.pop(0)

        _server, client, _home = self.make_client(responder)
        replies.append(
            _ndjson_response(
                _result_frame(
                    "say",
                    _envelope(
                        "say",
                        ok=True,
                        text="",
                        error="this text says the operation failed",
                    ),
                )
            )
        )
        result = client.say(text="hello")
        self.assertTrue(result.ok)
        self.assertEqual(result.text, "")
        self.assertEqual(result.error, "this text says the operation failed")

        replies.append(
            _ndjson_response(
                _result_frame(
                    "say",
                    _envelope(
                        "say",
                        ok=False,
                        text="everything succeeded, nothing failed",
                        error="looks fine",
                    ),
                    ok=False,
                    error={
                        "code": "operation_failed",
                        "message": "the daemon's own failure message",
                    },
                )
            )
        )
        with self.assertRaises(sdk.OperationFailedError) as caught:
            client.say(text="hello")
        self.assertEqual(caught.exception.code, "operation_failed")
        self.assertEqual(
            caught.exception.message, "the daemon's own failure message"
        )
        self.assertIn(
            "the daemon's own failure message", str(caught.exception)
        )

        replies.append(
            _ndjson_response(
                _result_frame(
                    "say",
                    {"ok": False, "kind": "answer", "text": "", "error": ""},
                    ok=False,
                    error={"code": "internal_error", "message": ""},
                )
            )
        )
        with self.assertRaises(sdk.InternalError) as caught:
            client.say(text="hello")
        self.assertEqual(caught.exception.code, "internal_error")
        self.assertEqual(caught.exception.message, "")

    def test_failed_operation_exposes_its_own_failure_result(self) -> None:
        own_result = {
            "ok": False,
            "kind": "failed",
            "text": "partial work",
            "error": "the operation failed midway",
            "answer_so_far": "partial",
            "steps": [1, 2, 3],
        }

        def responder(request: dict) -> bytes:
            return _ndjson_response(
                _result_frame(
                    "say",
                    own_result,
                    ok=False,
                    error={
                        "code": "operation_failed",
                        "message": "the operation did not finish",
                    },
                )
            )

        _server, client, _home = self.make_client(responder)
        with self.assertRaises(sdk.OperationFailedError) as caught:
            client.say(text="hello")
        error = caught.exception
        self.assertIsInstance(error.result, sdk.OperationResult)
        self.assertEqual(error.result.operation_name, "say")
        self.assertFalse(error.result.ok)
        self.assertEqual(error.result.kind, "failed")
        self.assertEqual(error.result.text, "partial work")
        self.assertEqual(error.result.error, "the operation failed midway")
        self.assertEqual(error.result["answer_so_far"], "partial")
        self.assertEqual(error.result["steps"], [1, 2, 3])


class StructuredFailureTests(_OperationTestCase):
    def test_every_documented_failure_category_carries_its_code_and_message(
        self,
    ) -> None:
        codes = [code for code, _expected in DOCUMENTED_FAILURES]
        expected_classes = dict(DOCUMENTED_FAILURES)
        replies: list[bytes] = []
        messages: list[tuple[str, str]] = []

        def responder(request: dict) -> bytes:
            return replies.pop(0)

        _server, client, _home = self.make_client(responder)
        for index, code in enumerate(codes):
            message = f"daemon message for {code} #{index}"
            messages.append((code, message))
            if code in ACCESS_REFUSAL_STATUS:
                replies.append(
                    _json_response(
                        ACCESS_REFUSAL_STATUS[code],
                        _error_body(
                            code,
                            message,
                            detail_field="detail-value",
                        ),
                    )
                )
            else:
                replies.append(
                    _ndjson_response(
                        _result_frame(
                            "say",
                            {
                                "ok": False,
                                "kind": "answer",
                                "text": "text not used for classification",
                                "error": "failure reason",
                            },
                            ok=False,
                            error={
                                "code": code,
                                "message": message,
                                "detail_field": "detail-value",
                            },
                        )
                    )
                )
        for code, message in messages:
            with self.subTest(code=code):
                with self.assertRaises(expected_classes[code]) as caught:
                    client.say(text="hello")
                error = caught.exception
                self.assertIsInstance(error, sdk.OperationError)
                self.assertEqual(type(error), expected_classes[code])
                self.assertEqual(error.code, code)
                self.assertEqual(error.message, message)
                self.assertEqual(
                    error.details, {"detail_field": "detail-value"}
                )

    def test_malformed_request_http_refusals_are_structured(self) -> None:
        replies: list[bytes] = []

        def responder(request: dict) -> bytes:
            return replies.pop(0)

        _server, client, _home = self.make_client(responder)
        for status in (400, 404, 405, 411, 413):
            with self.subTest(status=status):
                replies.append(
                    _ndjson_response(
                        _result_frame(
                            "say",
                            ok=False,
                            error={
                                "code": "malformed_request",
                                "message": f"refused with HTTP {status}",
                            },
                        ),
                        status=status,
                    )
                )
                with self.assertRaises(sdk.MalformedRequestError) as caught:
                    client.say(text="hello")
                self.assertEqual(caught.exception.code, "malformed_request")
                self.assertEqual(
                    caught.exception.message, f"refused with HTTP {status}"
                )

    def test_unknown_failure_code_and_attached_detail_reach_the_caller(
        self,
    ) -> None:
        extras = {
            "retry_after": 30,
            "daemon_versions": [1, 2],
            "nested": {"items": [1, 2, None], "flag": False},
        }

        def responder(request: dict) -> bytes:
            return _ndjson_response(
                _result_frame(
                    "say",
                    {
                        "ok": False,
                        "kind": "quota",
                        "text": "quota reached",
                        "error": "slow down",
                        "quota_remaining": 0,
                    },
                    ok=False,
                    error={
                        "code": "quota_exhausted",
                        "message": "the daemon is busier than this library knows",
                        **extras,
                    },
                )
            )

        _server, client, _home = self.make_client(responder)
        with self.assertRaises(sdk.OperationError) as caught:
            client.say(text="hello")
        error = caught.exception
        self.assertEqual(type(error), sdk.OperationError)
        self.assertEqual(error.code, "quota_exhausted")
        self.assertEqual(
            error.message, "the daemon is busier than this library knows"
        )
        self.assertEqual(error.details, extras)
        self.assertIsInstance(error.result, sdk.OperationResult)
        self.assertEqual(error.result["quota_remaining"], 0)

    def test_unsupported_operations_detail_stays(
        self,
    ) -> None:
        def responder(request: dict) -> bytes:
            return _ndjson_response(
                _result_frame(
                    "say",
                    ok=False,
                    error={
                        "code": "unsupported_operation",
                        "message": "not supported here",
                        "supported_operations": ["say", "status"],
                    },
                )
            )

        _server, client, _home = self.make_client(responder)
        with self.assertRaises(sdk.UnsupportedOperationError) as caught:
            client.say(text="hello")
        self.assertEqual(
            caught.exception.details,
            {"supported_operations": ["say", "status"]},
        )


class ProtocolVersionTests(_OperationTestCase):
    def test_every_default_request_states_the_library_protocol_version(
        self,
    ) -> None:
        server, client, _home = self.make_client()
        for name in DOCUMENTED_OPERATIONS:
            with self.subTest(operation=name):
                result = getattr(client, name.replace("-", "_"))(
                    **_all_parameters(name)
                )
                self.assertTrue(result.ok)
        requests = server.operation_requests()
        self.assertEqual(len(requests), len(DOCUMENTED_OPERATIONS))
        for request in requests:
            self.assertEqual(
                request["headers"].get("x-forgel-api-version"),
                str(sdk.API_VERSION),
            )

    def test_caller_stated_version_is_carried_unchanged_for_every_operation(
        self,
    ) -> None:
        server, client, _home = self.make_client()
        for name in DOCUMENTED_OPERATIONS:
            with self.subTest(operation=name):
                result = getattr(client, name.replace("-", "_"))(
                    **_all_parameters(name), api_version=9
                )
                self.assertTrue(result.ok)
        requests = server.operation_requests()
        self.assertEqual(len(requests), len(DOCUMENTED_OPERATIONS))
        for request in requests:
            self.assertEqual(
                request["headers"].get("x-forgel-api-version"), "9"
            )

    def test_call_without_stated_version_is_the_default_agreement(self) -> None:
        server, client, _home = self.make_client()
        result = client.say(text="hello")
        self.assertTrue(result.ok)
        requests = server.operation_requests()
        self.assertEqual(len(requests), 1)
        self.assertEqual(
            requests[0]["headers"].get("x-forgel-api-version"),
            str(sdk.API_VERSION),
        )

    def test_reply_with_unsupported_version_raises_incompatibility_error(
        self,
    ) -> None:
        def responder(request: dict) -> bytes:
            return _ndjson_response(
                _result_frame(
                    "say",
                    _envelope("say"),
                    api_version=2,
                )
            )

        server, client, _home = self.make_client(responder)
        with self.assertRaises(sdk.VersionMismatchError) as caught:
            client.say(text="hello")
        error = caught.exception
        self.assertEqual(error.code, "version_mismatch")
        self.assertEqual(error.client_version, sdk.API_VERSION)
        self.assertEqual(error.supported_versions, (2,))
        self.assertIsNone(error.result)
        text = str(error)
        self.assertIn(str(sdk.API_VERSION), text)
        self.assertIn("2", text)
        requests = server.operation_requests()
        self.assertEqual(len(requests), 1)
        self.assertEqual(
            requests[0]["headers"].get("x-forgel-api-version"),
            str(sdk.API_VERSION),
        )

    def test_reply_with_output_frame_of_unsupported_version_is_refused(
        self,
    ) -> None:
        def responder(request: dict) -> bytes:
            return _ndjson_response(
                {
                    "api_version": 2,
                    "type": "output",
                    "stream": "stdout",
                    "data": "progress",
                },
                _result_frame("say", _envelope("say"), api_version=1),
            )

        server, client, _home = self.make_client(responder)
        with self.assertRaises(sdk.VersionMismatchError) as caught:
            client.say(text="hello")
        self.assertEqual(caught.exception.client_version, sdk.API_VERSION)
        self.assertEqual(caught.exception.supported_versions, (2,))
        self.assertEqual(len(server.operation_requests()), 1)

    def test_reply_reporting_no_version_raises_incompatibility_error(
        self,
    ) -> None:
        for api_version in (None, _OMIT):
            with self.subTest(api_version=repr(api_version)):

                def responder(request: dict) -> bytes:
                    return _ndjson_response(
                        _result_frame(
                            "say",
                            _envelope("say"),
                            api_version=api_version,
                        )
                    )

                server, client, _home = self.make_client(responder)
                with self.assertRaises(sdk.VersionMismatchError) as caught:
                    client.say(text="hello")
                error = caught.exception
                self.assertEqual(error.code, "version_mismatch")
                self.assertEqual(error.client_version, sdk.API_VERSION)
                self.assertEqual(error.supported_versions, ())
                self.assertIsNone(error.result)
                self.assertIn(str(sdk.API_VERSION), str(error))
                self.assertIn("version", str(error).lower())
                requests = server.operation_requests()
                self.assertEqual(len(requests), 1)
                self.assertEqual(
                    requests[0]["headers"].get("x-forgel-api-version"),
                    str(sdk.API_VERSION),
                )

    def test_daemon_refusal_of_caller_stated_version_is_one_incompatibility_error(
        self,
    ) -> None:
        daemon_message = (
            "the daemon and client API versions do not match"
        )

        def responder(request: dict) -> bytes:
            header = request["headers"].get("x-forgel-api-version")
            if header == str(sdk.API_VERSION):
                return _ndjson_response(
                    _result_frame("say", _envelope("say"))
                )
            return _ndjson_response(
                _result_frame(
                    "say",
                    ok=False,
                    error={
                        "code": "version_mismatch",
                        "message": daemon_message,
                        "client_version": int(header),
                        "supported_versions": [1],
                    },
                )
            )

        server, client, _home = self.make_client(responder)
        with self.assertRaises(sdk.VersionMismatchError) as caught:
            client.say(text="hello", api_version=7)
        error = caught.exception
        self.assertEqual(error.code, "version_mismatch")
        self.assertEqual(error.client_version, 7)
        self.assertEqual(error.supported_versions, (1,))
        self.assertEqual(
            error.details, {"client_version": 7, "supported_versions": [1]}
        )
        self.assertEqual(error.message, daemon_message)
        self.assertIsNone(error.result)
        text = str(error)
        self.assertIn("7", text)
        self.assertIn("1", text)
        requests = server.operation_requests()
        self.assertEqual(len(requests), 1)
        self.assertEqual(
            requests[0]["headers"].get("x-forgel-api-version"), "7"
        )

        result = client.say(text="hello")
        self.assertTrue(result.ok)
        self.assertEqual(
            server.operation_requests()[-1]["headers"].get(
                "x-forgel-api-version"
            ),
            str(sdk.API_VERSION),
        )

    def test_daemon_refusal_of_library_version_is_one_incompatibility_error(
        self,
    ) -> None:
        def responder(request: dict) -> bytes:
            return _ndjson_response(
                _result_frame(
                    "say",
                    ok=False,
                    error={
                        "code": "version_mismatch",
                        "message": "the daemon and client API versions do not match",
                        "client_version": sdk.API_VERSION,
                        "supported_versions": [2],
                    },
                    api_version=2,
                )
            )

        server, client, _home = self.make_client(responder)
        with self.assertRaises(sdk.VersionMismatchError) as caught:
            client.say(text="hello")
        error = caught.exception
        self.assertEqual(error.client_version, sdk.API_VERSION)
        self.assertEqual(error.supported_versions, (2,))
        self.assertIsNone(error.result)
        text = str(error)
        self.assertIn(str(sdk.API_VERSION), text)
        self.assertIn("2", text)
        requests = server.operation_requests()
        self.assertEqual(len(requests), 1)
        self.assertEqual(
            requests[0]["headers"].get("x-forgel-api-version"),
            str(sdk.API_VERSION),
        )

    def test_version_mismatch_delivered_as_error_body_is_incompatibility_error(
        self,
    ) -> None:
        def error_payload() -> dict:
            return _error_body(
                "version_mismatch",
                "the daemon and client API versions do not match",
                client_version=6,
                supported_versions=[1],
            )

        for reply in (
            _json_response(409, error_payload()),
            _ndjson_response(error_payload()),
        ):
            with self.subTest(reply=reply):
                replies = [reply]

                def responder(request: dict) -> bytes:
                    return replies.pop(0)

                server, client, _home = self.make_client(responder)
                with self.assertRaises(sdk.VersionMismatchError) as caught:
                    client.say(text="hello", api_version=6)
                error = caught.exception
                self.assertEqual(error.client_version, 6)
                self.assertEqual(error.supported_versions, (1,))
                self.assertIsNone(error.result)
                self.assertIn("6", str(error))
                self.assertIn("1", str(error))
                self.assertEqual(len(server.operation_requests()), 1)

    def test_unsupported_version_refusal_leaves_default_agreement_intact(
        self,
    ) -> None:
        def responder(request: dict) -> bytes:
            header = request["headers"].get("x-forgel-api-version")
            if header == str(sdk.API_VERSION):
                operation = request["path"].rsplit("/", 1)[1]
                return _ndjson_response(
                    _result_frame(operation, _envelope(operation))
                )
            return _ndjson_response(
                _result_frame(
                    request["path"].rsplit("/", 1)[1],
                    ok=False,
                    error={
                        "code": "version_mismatch",
                        "message": "the daemon and client API versions do not match",
                        "client_version": int(header),
                        "supported_versions": [1],
                    },
                )
            )

        server, client, _home = self.make_client(responder)
        self.assertTrue(client.say(text="hello").ok)
        self.assertTrue(client.projects().ok)
        with self.assertRaises(sdk.VersionMismatchError) as caught:
            client.say(text="hello", api_version=4)
        self.assertEqual(caught.exception.client_version, 4)
        self.assertEqual(caught.exception.supported_versions, (1,))
        self.assertTrue(client.tasks().ok)
        requests = server.operation_requests()
        self.assertEqual(
            [request["headers"].get("x-forgel-api-version") for request in requests],
            ["1", "1", "4", "1"],
        )


if __name__ == "__main__":
    unittest.main()
