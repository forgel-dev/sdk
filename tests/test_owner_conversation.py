"""Owner questions, answers, answer input and interruption over the SDK.

The proofs run against a locally served implementation of the published daemon
API contract: plain standard-library sockets speaking the contract's handshake,
operation endpoint, answer-input endpoint, reply frames and structured errors.
No engine component is needed and no documentation file is read; the expected
surface is stated here from the contract.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import pathlib
import queue
import socket
import ssl
import sys
import tempfile
import threading
import unittest
from urllib.parse import unquote

import sdk

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
TLS_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "remote_tls.json"
LOCAL_CREDENTIAL = "local-credential-secret-value"
REMOTE_TOKEN = "remote-token-secret-value"
ANSWER_INPUT_OPERATION = "answer_input"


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
        404: "Not Found",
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
    connection.sendall(
        _http_response(status, json.dumps(payload).encode("utf-8"))
    )


class _StreamReply:
    """Send an HTTP NDJSON response incrementally."""

    def __init__(self, connection: socket.socket) -> None:
        self.connection = connection
        self._started = False
        self._ended = False

    def start(self) -> None:
        self._started = True
        head = (
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: application/x-ndjson\r\n"
            "Transfer-Encoding: chunked\r\n"
            "Connection: close\r\n"
            "\r\n"
        )
        self.connection.sendall(head.encode("ascii"))

    def send_frame(self, frame: dict) -> None:
        data = json.dumps(frame).encode("utf-8") + b"\n"
        self.connection.sendall(
            f"{len(data):X}\r\n".encode("ascii") + data + b"\r\n"
        )

    def end(self) -> None:
        if self._started and not self._ended:
            self._ended = True
            self.connection.sendall(b"0\r\n\r\n")


def _write_frames(connection: socket.socket, frames: list[dict]) -> None:
    reply = _StreamReply(connection)
    reply.start()
    for frame in frames:
        reply.send_frame(frame)
    reply.end()


def _result_frame(
    operation: str,
    result: dict,
    *,
    request_id: str = "",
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
    if request_id:
        frame["request_id"] = request_id
    frame["result"] = result
    if error is not None:
        frame["error"] = error
    return frame


def _error_frame(
    code: str,
    message: str,
    *,
    operation: str = "",
    api_version: int = 1,
    **extras: object,
) -> dict:
    error: dict = {"code": code, "message": message}
    error.update(extras)
    return {
        "api_version": api_version,
        "type": "result",
        "operation": operation,
        "ok": False,
        "exit_code": 1,
        "error": error,
    }


def _output_frame(text: str, *, api_version: int = 1) -> dict:
    return {
        "api_version": api_version,
        "type": "output",
        "stream": "stdout",
        "data": json.dumps({"kind": "text", "text": text, "live": True}),
    }


class _ContractFailure(Exception):
    """A structured refusal of one operation of the contract."""

    def __init__(self, code: str, message: str) -> None:
        self.code = code
        self.message = message
        super().__init__(message)


class _ContractDaemon:
    """The published contract's question, answer, input and interrupt rules."""

    def __init__(self, *, instance: str, credential: str) -> None:
        self.instance = instance
        self.credential = credential
        self.reply_version = 1
        self.input_reply_version: int | None = None
        self.lock = threading.Condition()
        self.projects = {
            "alpha": {"id": "alpha", "name": "Alpha"},
            "beta": {"id": "beta", "name": "Beta"},
        }
        self.active_project = "alpha"
        self.questions: list[dict] = []
        self.confirmations: list[dict] = []
        self.requests: dict[str, dict] = {}
        self.finished: dict[str, dict] = {}
        self.agent_deliveries: dict[str, int] = {}
        self.say_steps: dict[str, list[str]] = {}
        self.step_gates: dict[str, list[threading.Event]] = {}
        self.step_reached: dict[str, threading.Event] = {}
        self.started: dict[str, threading.Event] = {}
        self.finish_gates: dict[str, threading.Event] = {}
        self.not_interruptible: set[str] = set()
        self.step_sent: list[str] = []
        self.completed: list[str] = []
        self._next_question = 0

    # -- setup ---------------------------------------------------------

    def add_question(
        self,
        project: str,
        *,
        agent: str = "planner",
        prompt: str = "Choose how to continue",
        options: tuple[tuple[str, str], ...] = (
            ("proceed", "Continue the work"),
            ("stop", "Stop the work"),
        ),
        multi_select: bool = False,
        asked_at: str = "2026-12-26T10:00:00+00:00",
        session: str = "local",
    ) -> str:
        with self.lock:
            self._next_question += 1
            identifier = f"q-{self._next_question}"
            self.questions.append(
                {
                    "id": identifier,
                    "project": project,
                    "agent": agent,
                    "session": session,
                    "prompt": prompt,
                    "options": [
                        {"label": label, "description": description}
                        for label, description in options
                    ],
                    "multi_select": multi_select,
                    "free_text": True,
                    "asked_at": asked_at,
                    "status": "waiting",
                    "answer": None,
                    "state": "waiting",
                    "recorded": None,
                }
            )
            return identifier

    def add_pending_confirmation(self, name: str = "proposal-1") -> None:
        with self.lock:
            self.confirmations.append(
                {"proposal": name, "decision": "undecided"}
            )

    def snapshot(self) -> list[dict]:
        with self.lock:
            return json.loads(json.dumps(self.questions))

    def question(self, identifier: str) -> dict:
        with self.lock:
            for question in self.questions:
                if question["id"] == identifier:
                    return json.loads(json.dumps(question))
        raise AssertionError(f"no question {identifier!r}")

    # -- contract helpers ----------------------------------------------

    def _scoped_project(self, params: dict) -> str | None:
        project = params.get("project")
        if isinstance(project, str) and project:
            return project
        return None

    def _resolve_project(self, project: str | None) -> None:
        if project is not None and project not in self.projects:
            raise _ContractFailure(
                "operation_failed",
                f"the project '{project}' is not known to the daemon",
            )

    def _question_view(self, question: dict) -> dict:
        return {
            "id": question["id"],
            "agent": question["agent"],
            "session": question["session"],
            "prompt": question["prompt"],
            "options": [
                {"label": option["label"], "description": option["description"]}
                for option in question["options"]
            ],
            "multi_select": question["multi_select"],
            "free_text": question["free_text"],
            "asked_at": question["asked_at"],
            "status": question["status"],
            "answer": question["answer"],
            "project": self.projects[question["project"]],
        }

    # -- operations ----------------------------------------------------

    def operation_questions(self, params: dict) -> dict:
        project = self._scoped_project(params)
        self._resolve_project(project)
        with self.lock:
            waiting = [
                question
                for question in self.questions
                if question["state"] == "waiting"
                and (project is None or question["project"] == project)
            ]
        if not waiting:
            text = "no decision is waiting"
        elif len(waiting) == 1:
            text = "1 decision is waiting"
        else:
            text = f"{len(waiting)} decisions are waiting"
        return {
            "ok": True,
            "kind": "questions",
            "text": text,
            "error": "",
            "project": self.projects[project] if project else None,
            "questions": [
                self._question_view(question) for question in waiting
            ],
        }

    def operation_answer(self, params: dict) -> dict:
        project = self._scoped_project(params)
        self._resolve_project(project)
        question_id = params.get("question_id")
        with self.lock:
            candidates = [
                question
                for question in self.questions
                if question["id"] == question_id
                and (project is None or question["project"] == project)
            ]
            if not candidates:
                raise _ContractFailure(
                    "operation_failed",
                    f"the question '{question_id}' is not known in the "
                    "requested scope",
                )
            question = candidates[0]
            if params.get("decline") is True:
                return self._decline(question)
            return self._record_answer(question, params)

    def _decline(self, question: dict) -> dict:
        if question["state"] == "answered":
            raise _ContractFailure(
                "operation_failed", "the question already has an answer"
            )
        if question["state"] == "declined":
            raise _ContractFailure(
                "operation_failed", "the question is already declined"
            )
        question["state"] = "declined"
        question["status"] = "declined"
        question["recorded"] = {"declined": True, "choices": [], "text": ""}
        self.agent_deliveries[question["id"]] = (
            self.agent_deliveries.get(question["id"], 0) + 1
        )
        return {
            "ok": True,
            "kind": "answer",
            "text": "the question was declined",
            "error": "",
            "project": self.projects[question["project"]],
            "question": self._question_view(question),
            "decision": self._decision(question, declined=True, chosen=[]),
        }

    def _record_answer(self, question: dict, params: dict) -> dict:
        if question["state"] == "answered":
            raise _ContractFailure(
                "operation_failed", "the question already has an answer"
            )
        chosen_labels = list(params.get("options") or [])
        text = params.get("text") or ""
        if not chosen_labels and text == "":
            raise _ContractFailure(
                "operation_failed",
                "an answer needs a chosen option or the owner's own text",
            )
        offered = {
            option["label"]: option for option in question["options"]
        }
        unknown = [
            label for label in chosen_labels if label not in offered
        ]
        if unknown:
            raise _ContractFailure(
                "operation_failed",
                f"the option '{unknown[0]}' is not offered by the question",
            )
        if not question["multi_select"]:
            if len(chosen_labels) > 1:
                raise _ContractFailure(
                    "operation_failed",
                    "a single-choice question takes exactly one option",
                )
            if chosen_labels and text:
                raise _ContractFailure(
                    "operation_failed",
                    "a single-choice question takes one option or the "
                    "owner's own text, never both",
                )
        chosen = [
            option
            for option in question["options"]
            if option["label"] in chosen_labels
        ]
        question["state"] = "answered"
        question["status"] = "answered"
        question["answer"] = {
            "choices": [option["label"] for option in chosen],
            "text": text,
        }
        question["recorded"] = {
            "declined": False,
            "choices": [dict(option) for option in chosen],
            "text": text,
            "own_text": bool(text),
        }
        self.agent_deliveries[question["id"]] = (
            self.agent_deliveries.get(question["id"], 0) + 1
        )
        return {
            "ok": True,
            "kind": "answer",
            "text": "the answer was recorded",
            "error": "",
            "project": self.projects[question["project"]],
            "question": self._question_view(question),
            "decision": self._decision(
                question, declined=False, chosen=chosen
            ),
        }

    def _decision(
        self,
        question: dict,
        *,
        declined: bool,
        chosen: list[dict],
    ) -> dict:
        recorded = question["recorded"] or {}
        return {
            "question": question["id"],
            "agent": question["agent"],
            "prompt": question["prompt"],
            "multi_select": question["multi_select"],
            "declined": declined,
            "choices": [
                {
                    "label": option["label"],
                    "description": option["description"],
                }
                for option in chosen
            ],
            "text": recorded.get("text", ""),
            "own_text": bool(recorded.get("own_text", False)),
        }

    def operation_interrupt(self, params: dict) -> dict:
        request_id = params.get("request_id")
        if not isinstance(request_id, str) or not request_id:
            raise _ContractFailure(
                "invalid_params",
                "the request_id is required and must not be empty",
            )
        project = self._scoped_project(params)
        self._resolve_project(project)
        with self.lock:
            running = self.requests.get(request_id)
            if running is not None and (
                project is not None and running["project"] != project
            ):
                running = None
            finished = self.finished.get(request_id)
            if running is not None:
                if running["interrupted"]:
                    fields = {
                        "interrupted": False,
                        "reason": "already_interrupted",
                        "operation": running["operation"],
                    }
                elif not running["interruptible"]:
                    fields = {
                        "interrupted": False,
                        "reason": "not_interruptible",
                        "operation": running["operation"],
                    }
                else:
                    running["interrupted"] = True
                    self.lock.notify_all()
                    fields = {
                        "interrupted": True,
                        "reason": "",
                        "operation": running["operation"],
                    }
            elif finished is not None and (
                project is None or finished["project"] == project
            ):
                fields = {
                    "interrupted": False,
                    "reason": "finished",
                    "operation": finished["operation"],
                }
            else:
                fields = {
                    "interrupted": False,
                    "reason": "unknown",
                    "operation": "",
                }
            result = {
                "ok": True,
                "kind": "control",
                "text": (
                    "the request was interrupted"
                    if fields["interrupted"]
                    else "nothing was interrupted"
                ),
                "error": "",
                "request_id": request_id,
                **fields,
            }
            if project is not None:
                result["project"] = self.projects[project]
            return result

    # -- request handling ----------------------------------------------

    def respond(self, request: dict, connection: socket.socket) -> None:
        path = request["path"]
        if path == "/v1/handshake":
            _send_json(
                connection,
                200,
                {
                    "api_version": self.reply_version,
                    "type": "daemon",
                    "ok": True,
                    "instance": self.instance,
                },
            )
            return
        if request["headers"].get("authorization") != (
            "Bearer " + self.credential
        ):
            _send_json(
                connection,
                401,
                {
                    "api_version": self.reply_version,
                    "type": "error",
                    "ok": False,
                    "error": {
                        "code": "unauthorized",
                        "message": "the request carries no valid local "
                        "credential or access token",
                    },
                },
            )
            return
        if request["headers"].get("x-forgel-api-version") != "1":
            _write_frames(
                connection,
                [
                    _error_frame(
                        "version_mismatch",
                        "the daemon and client API versions do not match",
                        api_version=self.reply_version,
                        client_version=request["headers"].get(
                            "x-forgel-api-version"
                        ),
                        supported_versions=[1],
                    )
                ],
            )
            return
        if path.startswith("/v1/operations/"):
            self._handle_operation(request, connection)
            return
        if path.startswith("/v1/requests/") and path.endswith("/input"):
            self._handle_input(request, connection)
            return
        _write_frames(
            connection,
            [
                _error_frame(
                    "malformed_request",
                    "the request target is not part of the daemon API",
                    api_version=self.reply_version,
                )
            ],
        )

    def _handle_operation(
        self, request: dict, connection: socket.socket
    ) -> None:
        operation = request["path"].rsplit("/", 1)[1]
        if operation == "say":
            self._handle_say(request, connection)
            return
        body = request["json"] if isinstance(request["json"], dict) else {}
        params = body.get("params")
        params = params if isinstance(params, dict) else {}
        request_id = body.get("request_id")
        request_id = request_id if isinstance(request_id, str) else ""
        handlers = {
            "questions": self.operation_questions,
            "answer": self.operation_answer,
            "interrupt": self.operation_interrupt,
        }
        handler = handlers.get(operation)
        if handler is None:
            _write_frames(
                connection,
                [
                    _error_frame(
                        "unsupported_operation",
                        f"the operation '{operation}' is not part of this "
                        "contract",
                        operation=operation,
                        api_version=self.reply_version,
                    )
                ],
            )
            return
        try:
            result = handler(params)
        except _ContractFailure as failure:
            _write_frames(
                connection,
                [
                    _error_frame(
                        failure.code,
                        failure.message,
                        operation=operation,
                        api_version=self.reply_version,
                    )
                ],
            )
            return
        _write_frames(
            connection,
            [
                _result_frame(
                    operation,
                    result,
                    request_id=request_id,
                    api_version=self.reply_version,
                )
            ],
        )

    def _handle_say(self, request: dict, connection: socket.socket) -> None:
        operation = "say"
        body = request["json"] if isinstance(request["json"], dict) else {}
        params = body.get("params") if isinstance(body.get("params"), dict) else {}
        raw_id = body.get("request_id")
        request_id = raw_id if isinstance(raw_id, str) and raw_id else ""
        context = body.get("context")
        context = context if isinstance(context, dict) else {}
        stdin = context.get("stdin")
        stdin = stdin if isinstance(stdin, dict) else {}
        wants_input = stdin.get("present") is True
        project = params.get("project")
        if project is not None and project not in self.projects:
            _write_frames(
                connection,
                [
                    _error_frame(
                        "operation_failed",
                        f"the project '{project}' is not known to the daemon",
                        operation=operation,
                        api_version=self.reply_version,
                    )
                ],
            )
            return
        if wants_input and not request_id:
            _write_frames(
                connection,
                [
                    _error_frame(
                        "invalid_params",
                        "an operation that reads answer input names a "
                        "request_id",
                        operation=operation,
                        api_version=self.reply_version,
                    )
                ],
            )
            return
        if not request_id:
            request_id = f"daemon-named-{len(self.completed)}"
        with self.lock:
            if request_id in self.requests:
                _write_frames(
                    connection,
                    [
                        _error_frame(
                            "invalid_params",
                            f"a request named '{request_id}' is already in "
                            "flight",
                            operation=operation,
                            api_version=self.reply_version,
                        )
                    ],
                )
                return
            state = {
                "request_id": request_id,
                "operation": operation,
                "project": project,
                "wants_input": wants_input,
                "interrupted": False,
                "eof": False,
                "pieces": [],
                "delivered": 0,
                "answer_text": "",
                "interruptible": request_id not in self.not_interruptible,
                "steps": list(self.say_steps.get(request_id, ["step-1"])),
                "gates": list(self.step_gates.get(request_id, [])),
            }
            self.requests[request_id] = state
        event = self.started.get(request_id)
        if event is not None:
            event.set()
        reply = _StreamReply(connection)
        reply.start()
        try:
            if wants_input:
                reply.send_frame(
                    {
                        "api_version": self.reply_version,
                        "type": "need_stdin",
                    }
                )
                with self.lock:
                    while True:
                        while (
                            state["delivered"] < len(state["pieces"])
                            and not state["interrupted"]
                        ):
                            piece = state["pieces"][state["delivered"]]
                            state["delivered"] += 1
                            state["answer_text"] += piece
                            reply.send_frame(
                                _output_frame(
                                    piece, api_version=self.reply_version
                                )
                            )
                        if state["interrupted"]:
                            break
                        if (
                            state["eof"]
                            and state["delivered"] == len(state["pieces"])
                        ):
                            break
                        self.lock.wait(timeout=0.05)
            interrupted = state["interrupted"]
            if not interrupted:
                for index, step in enumerate(state["steps"]):
                    if index == 0:
                        reached = self.step_reached.get(request_id)
                        if reached is not None:
                            reached.set()
                    gates = state["gates"]
                    if index < len(gates):
                        gates[index].wait(10.0)
                    self.step_sent.append(f"{request_id}:{step}")
                    reply.send_frame(
                        _output_frame(step, api_version=self.reply_version)
                    )
                    if state["interrupted"]:
                        interrupted = True
                        break
            gate = self.finish_gates.get(request_id)
            if gate is not None:
                gate.wait(10.0)
            if interrupted:
                frame = _result_frame(
                    operation,
                    {
                        "ok": False,
                        "kind": "interrupted",
                        "interrupted": True,
                        "text": state["answer_text"],
                        "error": "the request was interrupted",
                    },
                    request_id=request_id,
                    ok=False,
                    error={
                        "code": "interrupted",
                        "message": "the request was interrupted",
                    },
                    api_version=self.reply_version,
                )
            else:
                frame = _result_frame(
                    operation,
                    {
                        "ok": True,
                        "kind": "answer",
                        "text": state["answer_text"] or "done",
                        "error": "",
                    },
                    request_id=request_id,
                    api_version=self.reply_version,
                )
            reply.send_frame(frame)
            reply.end()
        finally:
            with self.lock:
                self.requests.pop(request_id, None)
                self.finished[request_id] = {
                    "operation": operation,
                    "project": project,
                    "interrupted": state["interrupted"],
                }
                self.completed.append(request_id)

    def _handle_input(
        self, request: dict, connection: socket.socket
    ) -> None:
        target = unquote(request["path"])
        request_id = target[
            len("/v1/requests/") : -len("/input")
        ]
        payload = request["json"] if isinstance(request["json"], dict) else {}
        version = (
            self.input_reply_version
            if self.input_reply_version is not None
            else self.reply_version
        )
        with self.lock:
            state = self.requests.get(request_id)
        if state is None:
            _send_json(
                connection,
                200,
                {
                    "api_version": version,
                    "type": "error",
                    "ok": False,
                    "error": {
                        "code": "operation_failed",
                        "message": f"no request is running under the "
                        f"identifier '{request_id}'",
                    },
                },
            )
            return
        if not state["wants_input"]:
            _send_json(
                connection,
                200,
                {
                    "api_version": version,
                    "type": "error",
                    "ok": False,
                    "error": {
                        "code": "operation_failed",
                        "message": "the request does not read answer input",
                    },
                },
            )
            return
        kind = payload.get("type")
        if kind == "stdin":
            data = payload.get("data")
            if not isinstance(data, str):
                _send_json(
                    connection,
                    200,
                    {
                        "api_version": version,
                        "type": "error",
                        "ok": False,
                        "error": {
                            "code": "invalid_params",
                            "message": "the answer input data must be text",
                        },
                    },
                )
                return
            with self.lock:
                state["pieces"].append(data)
                self.lock.notify_all()
        elif kind == "stdin_eof":
            with self.lock:
                state["eof"] = True
                self.lock.notify_all()
        else:
            _send_json(
                connection,
                200,
                {
                    "api_version": version,
                    "type": "error",
                    "ok": False,
                    "error": {
                        "code": "invalid_params",
                        "message": "the answer input kind is not known",
                    },
                },
            )
            return
        _send_json(
            connection,
            200,
            {"api_version": version, "type": "input", "ok": True},
        )


class _Server:
    """A tiny local peer that records requests and serves them incrementally."""

    def __init__(
        self, handler, *, tls_context: ssl.SSLContext | None = None
    ) -> None:
        self.handler = handler
        self.tls_context = tls_context
        self.requests: list[dict] = []
        self.connections = 0
        self.handshakes = 0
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
            connection.settimeout(10.0)
            if self.tls_context is not None:
                try:
                    connection = self.tls_context.wrap_socket(
                        raw, server_side=True
                    )
                except (OSError, ssl.SSLError):
                    return
                with self._lock:
                    self.handshakes += 1
                connection.settimeout(10.0)
            head = bytearray()
            while b"\r\n\r\n" not in head:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                head.extend(chunk)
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

    def input_requests(self) -> list[dict]:
        with self._lock:
            return [
                request
                for request in self.requests
                if request["path"].startswith("/v1/requests/")
            ]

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


def _drain(stream: sdk.OperationStream) -> list[object]:
    items: list[object] = []
    with stream:
        for item in stream:
            items.append(item)
    return items


class _ConversationTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tls_directory = tempfile.TemporaryDirectory(
            prefix="sdk-conversation-tls-"
        )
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
        directory = tempfile.TemporaryDirectory(prefix="sdk-conversation-")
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

    def make_local(self):
        root = self.make_root()
        home = root / "home"
        daemon = _ContractDaemon(
            instance=_home_instance(home), credential=LOCAL_CREDENTIAL
        )
        server = self.start_server(daemon.respond)
        self.write_local(home, port=server.port)
        client = sdk.Client(sdk.connect(engine_home=home))
        return daemon, server, client, home

    def make_remote(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.certificate), str(self.key))
        daemon = _ContractDaemon(
            instance="remote-instance-id", credential=REMOTE_TOKEN
        )
        server = self.start_server(daemon.respond, tls_context=context)
        with _environment(SSL_CERT_FILE=str(self.certificate)):
            connection = sdk.connect(
                remote_address=f"https://localhost:{server.port}",
                token=REMOTE_TOKEN,
                timeout=2.0,
            )
        return daemon, server, sdk.Client(connection)

    def make_second_client(self, home: pathlib.Path) -> sdk.Client:
        return sdk.Client(sdk.connect(engine_home=home))


class QuestionListingTests(_ConversationTestCase):
    def test_project_scope_returns_only_that_projects_waiting_questions(
        self,
    ) -> None:
        daemon, _server, client, _home = self.make_local()
        alpha_question = daemon.add_question("alpha")
        daemon.add_question("beta")
        answered = daemon.add_question("alpha")
        daemon.questions[2]["state"] = "answered"
        daemon.questions[2]["status"] = "answered"
        result = client.questions(project="alpha")
        self.assertTrue(result.ok)
        self.assertEqual(result.project, {"id": "alpha", "name": "Alpha"})
        self.assertEqual(
            [question["id"] for question in result.questions],
            [alpha_question],
        )
        for question in result.questions:
            self.assertEqual(
                question["project"], {"id": "alpha", "name": "Alpha"}
            )
        self.assertNotIn(answered, [q["id"] for q in result.questions])

    def test_no_project_scope_returns_every_projects_questions_oldest_first(
        self,
    ) -> None:
        daemon, server, client, _home = self.make_local()
        first = daemon.add_question(
            "alpha", asked_at="2026-12-26T10:00:00+00:00"
        )
        second = daemon.add_question(
            "beta", asked_at="2026-12-26T10:05:00+00:00"
        )
        third = daemon.add_question(
            "alpha", asked_at="2026-12-26T10:10:00+00:00"
        )
        result = client.questions()
        self.assertTrue(result.ok)
        self.assertIsNone(result.project)
        self.assertEqual(
            [question["id"] for question in result.questions],
            [first, second, third],
        )
        self.assertEqual(
            [question["project"]["id"] for question in result.questions],
            ["alpha", "beta", "alpha"],
        )
        self.assertEqual(server.operation_requests()[0]["json"]["params"], {})

    def test_each_question_carries_every_documented_field(self) -> None:
        daemon, _server, client, _home = self.make_local()
        daemon.add_question(
            "alpha",
            agent="reviewer",
            prompt="Accept the release?",
            options=(
                ("accept", "Publish the release"),
                ("rework", "Send it back for rework"),
            ),
            multi_select=True,
            asked_at="2026-12-26T11:30:00+00:00",
            session="work-session",
        )
        result = client.questions(project="alpha")
        question = result.questions[0]
        self.assertEqual(question["id"], "q-1")
        self.assertEqual(question["agent"], "reviewer")
        self.assertEqual(question["session"], "work-session")
        self.assertEqual(question["prompt"], "Accept the release?")
        self.assertEqual(
            question["options"],
            [
                {"label": "accept", "description": "Publish the release"},
                {"label": "rework", "description": "Send it back for rework"},
            ],
        )
        self.assertTrue(question["multi_select"])
        self.assertTrue(question["free_text"])
        self.assertEqual(question["asked_at"], "2026-12-26T11:30:00+00:00")
        self.assertEqual(question["status"], "waiting")
        self.assertIsNone(question["answer"])
        self.assertEqual(question["project"], {"id": "alpha", "name": "Alpha"})

    def test_reading_questions_changes_nothing(self) -> None:
        daemon, server, client, _home = self.make_local()
        daemon.add_question("alpha")
        daemon.add_question("beta", multi_select=True)
        before = daemon.snapshot()
        client.questions(project="alpha")
        client.questions()
        client.questions(project="beta")
        self.assertEqual(daemon.snapshot(), before)
        self.assertEqual(
            {request["path"] for request in server.operation_requests()},
            {"/v1/operations/questions"},
        )

    def test_empty_scope_succeeds_and_states_no_decision_is_waiting(
        self,
    ) -> None:
        daemon, _server, client, _home = self.make_local()
        result = client.questions(project="alpha")
        self.assertTrue(result.ok)
        self.assertEqual(result.questions, [])
        self.assertIn("no decision is waiting", result.text.lower())
        all_projects = client.questions()
        self.assertTrue(all_projects.ok)
        self.assertEqual(all_projects.questions, [])
        self.assertIn("no decision is waiting", all_projects.text.lower())
        daemon.add_question("beta")
        waiting = client.questions()
        self.assertEqual(len(waiting.questions), 1)
        self.assertIn("1 decision is waiting", waiting.text.lower())

    def test_unresolvable_project_is_a_structured_failure(self) -> None:
        _daemon, _server, client, _home = self.make_local()
        with self.assertRaises(sdk.OperationFailedError) as caught:
            client.questions(project="nowhere")
        error = caught.exception
        self.assertEqual(error.code, "operation_failed")
        self.assertIn("nowhere", error.message)
        self.assertEqual(error.operation, "questions")


class AnswerRecordingTests(_ConversationTestCase):
    def test_single_choice_answer_records_the_chosen_option(self) -> None:
        daemon, _server, client, _home = self.make_local()
        question = daemon.add_question(
            "alpha",
            agent="coder",
            prompt="Continue with the change?",
            options=(
                ("proceed", "Keep working"),
                ("stop", "Stop the work"),
            ),
        )
        result = client.answer(
            project="alpha", question_id=question, options=["proceed"]
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.project, {"id": "alpha", "name": "Alpha"})
        self.assertEqual(result.question["status"], "answered")
        self.assertIsNotNone(result.question["answer"])
        decision = result.decision
        self.assertEqual(decision["question"], question)
        self.assertEqual(decision["agent"], "coder")
        self.assertEqual(decision["prompt"], "Continue with the change?")
        self.assertFalse(decision["multi_select"])
        self.assertFalse(decision["declined"])
        self.assertEqual(
            decision["choices"],
            [{"label": "proceed", "description": "Keep working"}],
        )
        self.assertEqual(decision["text"], "")
        self.assertFalse(decision["own_text"])
        pending = client.questions(project="alpha")
        self.assertEqual(pending.questions, [])
        self.assertIn("no decision is waiting", pending.text.lower())

    def test_single_choice_question_accepts_the_owners_own_text(self) -> None:
        daemon, _server, client, _home = self.make_local()
        question = daemon.add_question("alpha")
        result = client.answer(
            project="alpha",
            question_id=question,
            text="use the second approach",
        )
        self.assertTrue(result.ok)
        decision = result.decision
        self.assertEqual(decision["choices"], [])
        self.assertEqual(decision["text"], "use the second approach")
        self.assertTrue(decision["own_text"])
        self.assertFalse(decision["declined"])
        self.assertEqual(result.question["status"], "answered")

    def test_multiple_choice_answer_takes_options_and_own_text(self) -> None:
        daemon, _server, client, _home = self.make_local()
        question = daemon.add_question(
            "alpha",
            options=(
                ("lint", "Run the linters"),
                ("tests", "Run the tests"),
                ("build", "Build the package"),
            ),
            multi_select=True,
        )
        result = client.answer(
            project="alpha",
            question_id=question,
            options=["build", "lint"],
            text="and the tests too",
        )
        self.assertTrue(result.ok)
        decision = result.decision
        self.assertTrue(decision["multi_select"])
        self.assertEqual(
            decision["choices"],
            [
                {"label": "lint", "description": "Run the linters"},
                {"label": "build", "description": "Build the package"},
            ],
        )
        self.assertEqual(decision["text"], "and the tests too")
        self.assertTrue(decision["own_text"])
        own_only = daemon.add_question("alpha", multi_select=True)
        result = client.answer(
            project="alpha", question_id=own_only, text="only my words"
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.decision["choices"], [])
        self.assertTrue(result.decision["own_text"])
        options_only = daemon.add_question("alpha", multi_select=True)
        result = client.answer(
            project="alpha",
            question_id=options_only,
            options=["proceed", "stop"],
        )
        self.assertTrue(result.ok)
        self.assertEqual(
            [choice["label"] for choice in result.decision["choices"]],
            ["proceed", "stop"],
        )
        self.assertFalse(result.decision["own_text"])

    def test_decline_settles_the_question_and_it_stays_answerable(
        self,
    ) -> None:
        daemon, _server, client, _home = self.make_local()
        question = daemon.add_question("alpha")
        result = client.answer(
            project="alpha", question_id=question, decline=True
        )
        self.assertTrue(result.ok)
        self.assertEqual(result.question["status"], "declined")
        self.assertTrue(result.decision["declined"])
        self.assertEqual(result.decision["choices"], [])
        self.assertEqual(result.decision["text"], "")
        self.assertEqual(
            client.questions(project="alpha").questions,
            [],
        )
        with self.assertRaises(sdk.OperationFailedError) as caught:
            client.answer(project="alpha", question_id=question, decline=True)
        self.assertIn("already declined", caught.exception.message.lower())
        later = client.answer(
            project="alpha", question_id=question, options=["proceed"]
        )
        self.assertTrue(later.ok)
        self.assertEqual(later.question["status"], "answered")
        self.assertEqual(
            [choice["label"] for choice in later.decision["choices"]],
            ["proceed"],
        )

    def test_each_refused_answer_leaves_the_question_unchanged(self) -> None:
        daemon, _server, client, _home = self.make_local()
        question = daemon.add_question("alpha")
        cases = (
            ({"question_id": question}, "chosen option"),
            ({"question_id": question, "options": ["bogus"]}, "not offered"),
            (
                {"question_id": question, "options": ["proceed", "stop"]},
                "one option",
            ),
            (
                {
                    "question_id": question,
                    "options": ["proceed"],
                    "text": "and my own words",
                },
                "never both",
            ),
            (
                {"question_id": "q-404", "options": ["proceed"]},
                "not known",
            ),
        )
        for params, reason in cases:
            with self.subTest(reason=reason):
                before = daemon.snapshot()
                with self.assertRaises(sdk.OperationFailedError) as caught:
                    client.answer(project="alpha", **params)
                error = caught.exception
                self.assertEqual(error.code, "operation_failed")
                self.assertIn(reason, error.message.lower())
                self.assertEqual(daemon.snapshot(), before)
        accepted = client.answer(
            project="alpha", question_id=question, options=["proceed"]
        )
        self.assertTrue(accepted.ok)
        settled = daemon.snapshot()
        with self.assertRaises(sdk.OperationFailedError) as caught:
            client.answer(
                project="alpha", question_id=question, options=["stop"]
            )
        self.assertIn("already has an answer", caught.exception.message.lower())
        self.assertEqual(daemon.snapshot(), settled)
        with self.assertRaises(sdk.OperationFailedError) as caught:
            client.answer(project="alpha", question_id=question, decline=True)
        self.assertEqual(caught.exception.code, "operation_failed")
        self.assertEqual(daemon.snapshot(), settled)

    def test_explicit_project_confines_answering_to_that_project(self) -> None:
        daemon, _server, client, _home = self.make_local()
        question = daemon.add_question("alpha")
        before = daemon.snapshot()
        with self.assertRaises(sdk.OperationFailedError) as caught:
            client.answer(
                project="beta", question_id=question, options=["proceed"]
            )
        self.assertIn("not known", caught.exception.message.lower())
        self.assertEqual(daemon.snapshot(), before)
        answered = client.answer(
            project="alpha", question_id=question, options=["proceed"]
        )
        self.assertTrue(answered.ok)

    def test_settled_answer_is_the_same_for_every_client(self) -> None:
        daemon, _server, client, home = self.make_local()
        other_client = self.make_second_client(home)
        question = daemon.add_question("alpha")
        remaining = daemon.add_question("alpha")
        accepted = client.answer(
            project="alpha", question_id=question, options=["proceed"]
        )
        self.assertTrue(accepted.ok)
        self.assertEqual(daemon.agent_deliveries[question], 1)
        self.assertEqual(daemon.agent_deliveries.get(remaining, 0), 0)
        self.assertEqual(
            [q["id"] for q in other_client.questions(project="alpha").questions],
            [remaining],
        )
        with self.assertRaises(sdk.OperationFailedError):
            other_client.answer(
                project="alpha", question_id=question, options=["stop"]
            )
        self.assertEqual(daemon.agent_deliveries[question], 1)
        settled = daemon.question(question)
        self.assertEqual(settled["status"], "answered")
        self.assertEqual(settled["answer"]["choices"], ["proceed"])
        self.assertEqual(daemon.question(remaining)["state"], "waiting")


class AnswerInputTests(_ConversationTestCase):
    def test_stream_declares_answer_input_and_carries_its_identifier(
        self,
    ) -> None:
        _daemon, server, client, _home = self.make_local()
        stream = client.stream(
            "say",
            {"text": "run", "project": "alpha"},
            request_id="caller-chosen",
            answer_input=True,
        )
        self.assertEqual(stream.request_id, "caller-chosen")
        items = []
        with stream:
            answer_request = next(stream)
            self.assertIsInstance(answer_request, sdk.AnswerInputRequest)
            self.assertEqual(answer_request.request_id, "caller-chosen")
            self.assertTrue(
                client.answer_input(
                    request_id="caller-chosen", data="the answer"
                ).ok
            )
            self.assertTrue(
                client.end_answer_input(request_id="caller-chosen").ok
            )
            for item in stream:
                items.append(item)
        pieces = [
            item for item in items if isinstance(item, sdk.OutputPiece)
        ]
        terminals = [
            item for item in items if isinstance(item, sdk.OperationResult)
        ]
        self.assertEqual([piece.text for piece in pieces], ["the answer", "step-1"])
        self.assertEqual(len(terminals), 1)
        self.assertTrue(terminals[0].ok)
        self.assertEqual(terminals[0].text, "the answer")
        operation = server.operation_requests()[0]
        self.assertEqual(operation["path"], "/v1/operations/say")
        self.assertEqual(
            operation["json"]["params"], {"text": "run", "project": "alpha"}
        )
        self.assertEqual(operation["json"]["request_id"], "caller-chosen")
        self.assertEqual(
            operation["json"]["context"],
            {"stdin": {"present": True, "isatty": False, "answerable": True}},
        )

    def test_library_names_the_request_when_the_caller_supplies_none(
        self,
    ) -> None:
        _daemon, server, client, _home = self.make_local()
        stream = client.stream(
            "say", {"text": "run", "project": "alpha"}, answer_input=True
        )
        named = stream.request_id
        self.assertTrue(isinstance(named, str) and named)
        with stream:
            answer_request = next(stream)
            self.assertEqual(answer_request.request_id, named)
            self.assertTrue(client.end_answer_input(request_id=named).ok)
            for _item in stream:
                pass
        self.assertEqual(
            server.operation_requests()[0]["json"]["request_id"], named
        )
        self.assertEqual(
            [request["path"] for request in server.input_requests()],
            [f"/v1/requests/{named}/input"],
        )
        interrupted = client.stream(
            "say", {"text": "call", "project": "alpha"}, answer_input=True
        )
        second_name = interrupted.request_id
        self.assertTrue(isinstance(second_name, str) and second_name)
        with interrupted:
            self.assertEqual(next(interrupted).request_id, second_name)
            outcome = client.interrupt(
                request_id=second_name, project="alpha"
            )
            self.assertTrue(outcome["interrupted"])
            self.assertEqual(outcome["request_id"], second_name)
            self.assertEqual(outcome["operation"], "say")
            with self.assertRaises(sdk.OperationInterruptedError):
                next(interrupted)
        self.assertEqual(
            server.operation_requests()[1]["json"]["request_id"], second_name
        )

    def test_each_piece_of_input_is_acknowledged_and_keeps_the_order(
        self,
    ) -> None:
        _daemon, server, client, _home = self.make_local()
        with client.stream(
            "say",
            {"text": "run", "project": "alpha"},
            request_id="run-1",
            answer_input=True,
        ) as stream:
            self.assertIsInstance(next(stream), sdk.AnswerInputRequest)
            first = client.answer_input(request_id="run-1", data="first")
            self.assertIsInstance(first, sdk.OperationResult)
            self.assertTrue(first.ok)
            self.assertEqual(first.type, "input")
            self.assertEqual(next(stream).text, "first")
            second = client.answer_input(request_id="run-1", data="second")
            self.assertTrue(second.ok)
            self.assertEqual(next(stream).text, "second")
            ended = client.end_answer_input(request_id="run-1")
            self.assertTrue(ended.ok)
            self.assertEqual(next(stream).text, "step-1")
            terminal = next(stream)
            self.assertIsInstance(terminal, sdk.OperationResult)
            self.assertTrue(terminal.ok)
            self.assertEqual(terminal.text, "firstsecond")
            with self.assertRaises(StopIteration):
                next(stream)
        inputs = server.input_requests()
        self.assertEqual(
            [request["path"] for request in inputs],
            ["/v1/requests/run-1/input"] * 3,
        )
        self.assertEqual(
            [request["json"] for request in inputs],
            [
                {"type": "stdin", "data": "first"},
                {"type": "stdin", "data": "second"},
                {"type": "stdin_eof"},
            ],
        )
        self.assertEqual(
            [request["headers"].get("authorization") for request in inputs],
            ["Bearer " + LOCAL_CREDENTIAL] * 3,
        )

    def test_input_from_another_thread_leaves_the_stream_ordered(self) -> None:
        _daemon, _server, client, _home = self.make_local()
        items: queue.Queue = queue.Queue()

        def consume() -> None:
            try:
                with client.stream(
                    "say",
                    {"text": "run", "project": "alpha"},
                    request_id="run-thread",
                    answer_input=True,
                ) as stream:
                    for item in stream:
                        items.put(("item", item))
            except BaseException as exc:  # noqa: BLE001
                items.put(("error", exc))
            finally:
                items.put(("end", None))

        runner = threading.Thread(target=consume, daemon=True)
        runner.start()
        kind, answer_request = items.get(timeout=5.0)
        self.assertEqual(kind, "item")
        self.assertIsInstance(answer_request, sdk.AnswerInputRequest)
        self.assertTrue(
            client.answer_input(request_id="run-thread", data="streamed").ok
        )
        kind, piece = items.get(timeout=5.0)
        self.assertEqual(kind, "item")
        self.assertIsInstance(piece, sdk.OutputPiece)
        self.assertEqual(piece.text, "streamed")
        self.assertTrue(
            client.end_answer_input(request_id="run-thread").ok
        )
        kind, piece = items.get(timeout=5.0)
        self.assertEqual(kind, "item")
        self.assertEqual(piece.text, "step-1")
        kind, terminal = items.get(timeout=5.0)
        self.assertEqual(kind, "item")
        self.assertIsInstance(terminal, sdk.OperationResult)
        self.assertTrue(terminal.ok)
        self.assertEqual(terminal.text, "streamed")
        self.assertEqual(items.get(timeout=5.0)[0], "end")
        runner.join(5.0)
        self.assertFalse(runner.is_alive())

    def test_identifier_addresses_the_request_through_its_path(self) -> None:
        _daemon, server, client, _home = self.make_local()
        identifier = "run/one two"
        with client.stream(
            "say",
            {"text": "run", "project": "alpha"},
            request_id=identifier,
            answer_input=True,
        ) as stream:
            self.assertEqual(stream.request_id, identifier)
            self.assertIsInstance(next(stream), sdk.AnswerInputRequest)
            self.assertTrue(
                client.answer_input(request_id=identifier, data="yes").ok
            )
            self.assertEqual(next(stream).text, "yes")
            self.assertTrue(client.end_answer_input(request_id=identifier).ok)
            for _item in stream:
                pass
        self.assertEqual(
            [request["path"] for request in server.input_requests()],
            ["/v1/requests/run%2Fone%20two/input"] * 2,
        )

    def test_input_to_an_unknown_request_is_a_structured_error(self) -> None:
        _daemon, _server, client, _home = self.make_local()
        with self.assertRaises(sdk.OperationFailedError) as caught:
            client.answer_input(request_id="ghost", data="hello")
        error = caught.exception
        self.assertEqual(error.code, "operation_failed")
        self.assertIn("ghost", error.message)
        with self.assertRaises(sdk.OperationFailedError) as caught:
            client.end_answer_input(request_id="ghost")
        self.assertEqual(caught.exception.code, "operation_failed")

    def test_invalid_input_arguments_are_refused_before_any_request(
        self,
    ) -> None:
        _daemon, server, client, _home = self.make_local()
        cases = (
            lambda: client.answer_input(data="hello"),
            lambda: client.answer_input(request_id="", data="hello"),
            lambda: client.answer_input(request_id="run-1", data=7),
            lambda: client.end_answer_input(),
            lambda: client.end_answer_input(request_id=""),
            lambda: client.stream("say", {}, request_id=""),
            lambda: client.stream("say", {}, request_id=7),
            lambda: client.stream("say", {}, answer_input="yes"),
        )
        for action in cases:
            with self.subTest(action=action):
                with self.assertRaises(sdk.InvalidParametersError) as caught:
                    action()
                self.assertEqual(caught.exception.code, "invalid_params")
        self.assertEqual(server.operation_requests(), [])
        self.assertEqual(server.input_requests(), [])


class InterruptionTests(_ConversationTestCase):
    def _running_request(
        self,
        daemon: _ContractDaemon,
        client: sdk.Client,
        request_id: str,
        *,
        project: str = "alpha",
    ) -> tuple[threading.Thread, list[object], list[BaseException]]:
        items: queue.Queue = queue.Queue()
        collected: list[object] = []
        failure: list[BaseException] = []

        def consume() -> None:
            try:
                with client.stream(
                    "say",
                    {"text": "run", "project": project},
                    request_id=request_id,
                    answer_input=True,
                ) as stream:
                    for item in stream:
                        collected.append(item)
                        items.put(item)
            except BaseException as exc:  # noqa: BLE001
                failure.append(exc)
                items.put(exc)

        runner = threading.Thread(target=consume, daemon=True)
        runner.start()
        first = items.get(timeout=5.0)
        self.assertIsInstance(first, sdk.AnswerInputRequest)
        return runner, collected, failure

    def test_interrupt_reports_the_structured_outcome(self) -> None:
        daemon, server, client, _home = self.make_local()
        gate = threading.Event()
        daemon.finish_gates["run-1"] = gate
        runner, _collected, failure = self._running_request(
            daemon, client, "run-1"
        )
        result = client.interrupt(request_id="run-1", project="alpha")
        self.assertTrue(result.ok)
        self.assertEqual(result["request_id"], "run-1")
        self.assertTrue(result["interrupted"])
        self.assertEqual(result["reason"], "")
        self.assertEqual(result["operation"], "say")
        self.assertEqual(result["project"], {"id": "alpha", "name": "Alpha"})
        self.assertIn("interrupted", result.text.lower())
        gate.set()
        runner.join(5.0)
        self.assertEqual(len(failure), 1)
        self.assertIsInstance(failure[0], sdk.OperationInterruptedError)
        interrupt_request = [
            request
            for request in server.operation_requests()
            if request["path"] == "/v1/operations/interrupt"
        ][0]
        self.assertEqual(
            interrupt_request["json"]["params"],
            {"request_id": "run-1", "project": "alpha"},
        )

    def test_unknown_finished_and_repeated_interruptions_succeed(self) -> None:
        daemon, _server, client, _home = self.make_local()
        unknown = client.interrupt(request_id="ghost", project="alpha")
        self.assertTrue(unknown.ok)
        self.assertFalse(unknown["interrupted"])
        self.assertEqual(unknown["reason"], "unknown")
        self.assertIn("nothing was interrupted", unknown.text.lower())
        completed = _drain(
            client.stream(
                "say", {"text": "short", "project": "alpha"}, request_id="done"
            )
        )
        terminal = [
            item
            for item in completed
            if isinstance(item, sdk.OperationResult)
        ][0]
        self.assertTrue(terminal.ok)
        self.assertEqual(terminal.text, "done")
        finished = client.interrupt(request_id="done", project="alpha")
        self.assertTrue(finished.ok)
        self.assertFalse(finished["interrupted"])
        self.assertEqual(finished["reason"], "finished")
        self.assertEqual(finished["operation"], "say")
        self.assertIn("nothing was interrupted", finished.text.lower())
        gate = threading.Event()
        daemon.finish_gates["run-1"] = gate
        runner, _collected, failure = self._running_request(
            daemon, client, "run-1"
        )
        first = client.interrupt(request_id="run-1", project="alpha")
        self.assertTrue(first["interrupted"])
        second = client.interrupt(request_id="run-1", project="alpha")
        self.assertTrue(second.ok)
        self.assertFalse(second["interrupted"])
        self.assertEqual(second["reason"], "already_interrupted")
        self.assertIn("nothing was interrupted", second.text.lower())
        gate.set()
        runner.join(5.0)
        self.assertEqual(len(failure), 1)

    def test_not_interruptible_request_reads_so_and_finishes_naturally(
        self,
    ) -> None:
        daemon, _server, client, _home = self.make_local()
        daemon.not_interruptible.add("run-hold")
        runner, collected, failure = self._running_request(
            daemon, client, "run-hold"
        )
        result = client.interrupt(request_id="run-hold", project="alpha")
        self.assertTrue(result.ok)
        self.assertFalse(result["interrupted"])
        self.assertEqual(result["reason"], "not_interruptible")
        self.assertEqual(result["operation"], "say")
        self.assertTrue(
            client.answer_input(request_id="run-hold", data="go on").ok
        )
        self.assertTrue(client.end_answer_input(request_id="run-hold").ok)
        runner.join(5.0)
        self.assertEqual(failure, [])
        terminal = [
            item
            for item in collected
            if isinstance(item, sdk.OperationResult)
        ][0]
        self.assertTrue(terminal.ok)
        self.assertEqual(terminal.text, "go on")

    def test_interrupted_request_reports_its_outcome_and_delivered_text(
        self,
    ) -> None:
        daemon, _server, client, _home = self.make_local()
        stream = client.stream(
            "say",
            {"text": "run", "project": "alpha"},
            request_id="run-1",
            answer_input=True,
        )
        with stream:
            self.assertIsInstance(next(stream), sdk.AnswerInputRequest)
            self.assertTrue(
                client.answer_input(request_id="run-1", data="said so far").ok
            )
            delivered = next(stream)
            self.assertEqual(delivered.text, "said so far")
            outcome = client.interrupt(request_id="run-1", project="alpha")
            self.assertTrue(outcome["interrupted"])
            with self.assertRaises(sdk.OperationInterruptedError) as caught:
                next(stream)
        error = caught.exception
        self.assertEqual(error.code, "interrupted")
        self.assertEqual(error.message, "the request was interrupted")
        self.assertEqual(error.operation, "say")
        self.assertIsInstance(error.result, sdk.OperationResult)
        self.assertFalse(error.result.ok)
        self.assertEqual(error.result.kind, "interrupted")
        self.assertTrue(error.result["interrupted"])
        self.assertEqual(error.result.text, "said so far")
        self.assertIn("interrupted", error.result.error.lower())

    def test_interrupted_request_without_delivered_text_is_empty(self) -> None:
        daemon, _server, client, _home = self.make_local()
        stream = client.stream(
            "say",
            {"text": "run", "project": "alpha"},
            request_id="run-1",
            answer_input=True,
        )
        with stream:
            self.assertIsInstance(next(stream), sdk.AnswerInputRequest)
            self.assertTrue(
                client.interrupt(request_id="run-1", project="alpha")[
                    "interrupted"
                ]
            )
            with self.assertRaises(sdk.OperationInterruptedError) as caught:
                next(stream)
        self.assertEqual(caught.exception.result.text, "")
        self.assertTrue(caught.exception.result["interrupted"])

    def test_interruption_stops_the_named_request_at_its_step_boundary(
        self,
    ) -> None:
        daemon, _server, client, _home = self.make_local()
        gate = threading.Event()
        reached = threading.Event()
        daemon.say_steps["run-1"] = ["step-1", "step-2"]
        daemon.step_gates["run-1"] = [gate]
        daemon.step_reached["run-1"] = reached
        collected: list[object] = []
        failure: list[BaseException] = []

        def consume() -> None:
            try:
                with client.stream(
                    "say",
                    {"text": "work", "project": "alpha"},
                    request_id="run-1",
                ) as stream:
                    for item in stream:
                        collected.append(item)
            except BaseException as exc:  # noqa: BLE001
                failure.append(exc)

        runner = threading.Thread(target=consume, daemon=True)
        runner.start()
        self.assertTrue(reached.wait(5.0))
        other = _drain(
            client.stream(
                "say", {"text": "other", "project": "beta"}, request_id="run-2"
            )
        )
        self.assertTrue(
            [item for item in other if isinstance(item, sdk.OperationResult)][
                0
            ].ok
        )
        outcome = client.interrupt(request_id="run-1", project="alpha")
        self.assertTrue(outcome["interrupted"])
        gate.set()
        runner.join(5.0)
        self.assertFalse(runner.is_alive())
        self.assertEqual(len(failure), 1)
        self.assertIsInstance(failure[0], sdk.OperationInterruptedError)
        self.assertEqual(
            [
                item.text
                for item in collected
                if isinstance(item, sdk.OutputPiece)
            ],
            ["step-1"],
        )
        self.assertNotIn("run-1:step-2", daemon.step_sent)
        self.assertEqual(daemon.completed.count("run-2"), 1)
        self.assertLess(
            daemon.completed.index("run-2"),
            daemon.completed.index("run-1"),
        )

    def test_project_scope_confines_interruption(self) -> None:
        daemon, _server, client, _home = self.make_local()
        gate = threading.Event()
        daemon.finish_gates["run-1"] = gate
        runner, _collected, _failure = self._running_request(
            daemon, client, "run-1"
        )
        other_project = client.interrupt(
            request_id="run-1", project="beta"
        )
        self.assertTrue(other_project.ok)
        self.assertFalse(other_project["interrupted"])
        self.assertEqual(other_project["reason"], "unknown")
        self.assertEqual(
            other_project["project"], {"id": "beta", "name": "Beta"}
        )
        self.assertFalse(daemon.requests["run-1"]["interrupted"])
        with self.assertRaises(sdk.OperationFailedError) as caught:
            client.interrupt(request_id="run-1", project="nowhere")
        self.assertEqual(caught.exception.code, "operation_failed")
        in_project = client.interrupt(request_id="run-1", project="alpha")
        self.assertTrue(in_project["interrupted"])
        gate.set()
        runner.join(5.0)

    def test_invalid_request_identifier_is_refused_before_any_request(
        self,
    ) -> None:
        _daemon, server, client, _home = self.make_local()
        cases = (
            lambda: client.interrupt(project="alpha"),
            lambda: client.interrupt(request_id="", project="alpha"),
            lambda: client.interrupt(request_id=7, project="alpha"),
        )
        for action in cases:
            with self.subTest(action=action):
                with self.assertRaises(sdk.InvalidParametersError) as caught:
                    action()
                self.assertEqual(caught.exception.code, "invalid_params")
        self.assertEqual(server.operation_requests(), [])

    def test_interruption_leaves_waiting_questions_and_confirmations(
        self,
    ) -> None:
        daemon, _server, client, _home = self.make_local()
        question = daemon.add_question("alpha")
        daemon.add_pending_confirmation("proposal-1")
        before = daemon.snapshot()
        stream = client.stream(
            "say",
            {"text": "run", "project": "alpha"},
            request_id="run-1",
            answer_input=True,
        )
        with stream:
            self.assertIsInstance(next(stream), sdk.AnswerInputRequest)
            self.assertTrue(
                client.interrupt(request_id="run-1", project="alpha")[
                    "interrupted"
                ]
            )
            with self.assertRaises(sdk.OperationInterruptedError):
                next(stream)
        self.assertEqual(daemon.snapshot(), before)
        self.assertEqual(daemon.confirmations[0]["decision"], "undecided")
        settled = client.answer(
            project="alpha", question_id=question, options=["proceed"]
        )
        self.assertTrue(settled.ok)
        self.assertEqual(settled.question["status"], "answered")
        self.assertEqual(daemon.requests, {})
        self.assertEqual(list(daemon.finished), ["run-1"])
        self.assertEqual(daemon.finished["run-1"]["interrupted"], True)


class AccessAndErrorTests(_ConversationTestCase):
    def _scenario(self, client: sdk.Client, daemon: _ContractDaemon) -> dict:
        daemon.add_question("alpha")
        daemon.add_question("beta", multi_select=True)
        observations: dict[str, object] = {}
        unscoped = client.questions()
        observations["unscoped"] = unscoped.to_dict()
        scoped = client.questions(project="alpha")
        observations["scoped"] = scoped.to_dict()
        with self.assertRaises(sdk.OperationFailedError) as caught:
            client.answer(project="alpha", question_id="q-1", options=["bogus"])
        observations["refused"] = (
            caught.exception.code,
            caught.exception.message,
        )
        declined = client.answer(project="beta", question_id="q-2", decline=True)
        observations["declined"] = declined.to_dict()
        answered = client.answer(
            project="alpha", question_id="q-1", options=["proceed"]
        )
        observations["answered"] = answered.to_dict()
        stream = client.stream(
            "say",
            {"text": "run", "project": "alpha"},
            request_id="run-1",
            answer_input=True,
        )
        with stream:
            answer_request = next(stream)
            observations["answer_request"] = (
                type(answer_request).__name__,
                answer_request.request_id,
            )
            acknowledgements = [
                client.answer_input(request_id="run-1", data="part").to_dict(),
                client.end_answer_input(request_id="run-1").to_dict(),
            ]
            observations["acknowledgements"] = acknowledgements
            items = list(stream)
        observations["pieces"] = [
            (item.channel, item.text, item.live)
            for item in items
            if isinstance(item, sdk.OutputPiece)
        ]
        observations["terminal"] = items[-1].to_dict()
        observations["finished"] = client.interrupt(
            request_id="run-1", project="alpha"
        ).to_dict()
        observations["unknown"] = client.interrupt(
            request_id="ghost", project="alpha"
        ).to_dict()
        return observations

    def test_answers_questions_input_and_interruption_match_on_both_paths(
        self,
    ) -> None:
        local_daemon, local_server, local_client, _home = self.make_local()
        remote_daemon, remote_server, remote_client = self.make_remote()
        local = self._scenario(local_client, local_daemon)
        remote = self._scenario(remote_client, remote_daemon)
        self.assertEqual(local, remote)
        local_operation = local_server.operation_requests()[0]
        remote_operation = remote_server.operation_requests()[0]
        self.assertEqual(
            local_operation["headers"].get("authorization"),
            "Bearer " + LOCAL_CREDENTIAL,
        )
        self.assertEqual(
            remote_operation["headers"].get("authorization"),
            "Bearer " + REMOTE_TOKEN,
        )
        self.assertEqual(
            [
                request["headers"].get("x-forgel-api-version")
                for request in local_server.operation_requests()
            ],
            ["1"] * len(local_server.operation_requests()),
        )
        self.assertEqual(
            [
                request["headers"].get("x-forgel-api-version")
                for request in remote_server.input_requests()
            ],
            ["1"] * len(remote_server.input_requests()),
        )
        self.assertGreaterEqual(remote_server.handshakes, 2)

    def test_refused_access_is_a_structured_error_for_every_capability(
        self,
    ) -> None:
        daemon, _server, client, _home = self.make_local()
        question = daemon.add_question("alpha")
        daemon.credential = "rotated-credential"
        calls = (
            lambda: client.questions(project="alpha"),
            lambda: client.answer(
                project="alpha", question_id=question, options=["proceed"]
            ),
            lambda: client.interrupt(request_id="run-1"),
            lambda: client.answer_input(request_id="run-1", data="x"),
            lambda: client.end_answer_input(request_id="run-1"),
            lambda: _drain(
                client.stream(
                    "say", {"text": "run", "project": "alpha"},
                    request_id="run-1",
                )
            ),
        )
        for action in calls:
            with self.subTest(action=action):
                with self.assertRaises(sdk.UnauthorizedError) as caught:
                    action()
                error = caught.exception
                self.assertEqual(error.code, "unauthorized")
                self.assertIn("credential", error.message)

    def test_success_is_read_from_the_structured_indication_alone(
        self,
    ) -> None:
        daemon, _server, client, _home = self.make_local()
        question = daemon.add_question("alpha")
        refused = None
        with self.assertRaises(sdk.OperationFailedError) as caught:
            client.answer(project="alpha", question_id=question, decline=False)
        refused = caught.exception
        self.assertEqual(refused.code, "operation_failed")
        self.assertTrue(refused.message)
        self.assertTrue(refused.result is None or refused.result.ok is False)
        accepted = client.answer(
            project="alpha", question_id=question, options=["proceed"]
        )
        self.assertTrue(accepted.ok)
        self.assertEqual(accepted.error, "")

    def test_unsupported_reply_version_is_an_incompatibility_error(self) -> None:
        daemon, _server, client, _home = self.make_local()
        daemon.reply_version = 2
        with self.assertRaises(sdk.VersionMismatchError) as caught:
            client.questions(project="alpha")
        error = caught.exception
        self.assertEqual(error.code, "version_mismatch")
        self.assertEqual(error.client_version, 1)
        self.assertEqual(error.supported_versions, (2,))
        self.assertIn("do not match", str(error).lower())
        daemon.reply_version = 1
        stream = client.stream(
            "say",
            {"text": "run", "project": "alpha"},
            request_id="run-1",
            answer_input=True,
        )
        with stream:
            self.assertIsInstance(next(stream), sdk.AnswerInputRequest)
            daemon.input_reply_version = 2
            with self.assertRaises(sdk.VersionMismatchError) as caught:
                client.answer_input(request_id="run-1", data="hello")
            self.assertEqual(caught.exception.client_version, 1)
            self.assertEqual(caught.exception.supported_versions, (2,))
            self.assertEqual(
                caught.exception.operation, ANSWER_INPUT_OPERATION
            )
            self.assertIn("do not match", str(caught.exception).lower())
            daemon.input_reply_version = 1
            self.assertTrue(
                client.end_answer_input(request_id="run-1").ok
            )
            for _item in stream:
                pass

    def test_these_capabilities_need_no_engine(self) -> None:
        daemon, _server, client, _home = self.make_local()
        question = daemon.add_question("alpha")
        client.questions(project="alpha")
        client.answer(project="alpha", question_id=question, options=["proceed"])
        _drain(
            client.stream(
                "say", {"text": "run", "project": "alpha"}, request_id="run-1"
            )
        )
        client.interrupt(request_id="run-1", project="alpha")
        engine_modules = [
            name
            for name in sys.modules
            if name == "forgel" or name.startswith("forgel.")
        ]
        self.assertEqual(engine_modules, [])


if __name__ == "__main__":
    unittest.main()
