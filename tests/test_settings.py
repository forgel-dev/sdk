"""Settings-operation proofs against a locally served contract-speaking daemon.

The daemon is a plain standard-library socket server speaking the published
daemon API contract: the handshake and the settings operation endpoint with its
reply frames. No engine component is needed and no documentation file is read;
the expected behaviour is stated here from the contract.
"""

from __future__ import annotations

import base64
import builtins
import contextlib
import hashlib
import io
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

import sdk

TLS_FIXTURE = pathlib.Path(__file__).parent / "fixtures" / "remote_tls.json"
LOCAL_CREDENTIAL = "local-credential-secret-value"
REMOTE_TOKEN = "remote-access-token-value"
SECRET_VALUE = "sk-live-secret-value-0123456789"
SECRET_MASK = "********"

SETTINGS_SURFACE = {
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
}

SETTING_FIELDS = (
    "key",
    "kind",
    "validation",
    "scope",
    "description",
    "secret",
    "restart",
    "aliases",
    "default",
    "has_default",
    "value",
    "source",
    "stored",
    "stored_value",
    "override",
    "present",
)

CATALOG = (
    {
        "key": "model.api_key",
        "kind": "string",
        "validation": "a non-empty text value",
        "scope": "secret",
        "description": "The model provider key.",
        "secret": True,
        "restart": False,
        "aliases": ["FORGEL_API_KEY"],
        "default": None,
        "has_default": False,
    },
    {
        "key": "models.base_url",
        "kind": "string",
        "validation": "an https address",
        "scope": "engine",
        "description": "The model endpoint.",
        "secret": False,
        "restart": False,
        "aliases": ["FORGEL_MODEL_BASE_URL"],
        "default": "https://api.example.com/v1",
        "has_default": True,
    },
    {
        "key": "models.default",
        "kind": "string",
        "validation": "a model name",
        "scope": "engine",
        "description": "The model name.",
        "secret": False,
        "restart": False,
        "aliases": ["FORGEL_MODEL"],
        "default": None,
        "has_default": False,
    },
    {
        "key": "daemon.network_access",
        "kind": "boolean",
        "validation": "true or false",
        "scope": "engine",
        "description": "Whether the daemon serves remote clients.",
        "secret": False,
        "restart": True,
        "aliases": ["FORGEL_NETWORK_ACCESS"],
        "default": False,
        "has_default": True,
    },
    {
        "key": "project.model",
        "kind": "string",
        "validation": "a model name",
        "scope": "project",
        "description": "The model name for one project.",
        "secret": False,
        "restart": False,
        "aliases": ["FORGEL_PROJECT_MODEL"],
        "default": None,
        "has_default": False,
    },
)

CATALOG_BY_KEY = {declaration["key"]: declaration for declaration in CATALOG}
ALIASES = {
    alias.upper(): declaration
    for declaration in CATALOG
    for alias in declaration["aliases"]
}
REQUIREMENT_KEYS = ("model.api_key", "models.base_url", "models.default")


class _Refusal(Exception):
    """A request the daemon refuses with its structured error outcome."""

    def __init__(self, message: str, **details: object) -> None:
        super().__init__(message)
        self.message = message
        self.details = details


def _home_instance(home: pathlib.Path) -> str:
    resolved = str(pathlib.Path(home).expanduser().resolve())
    return hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:24]


def _http_response(status: int, body: bytes, content_type: str) -> bytes:
    reason = {200: "OK", 404: "Not Found"}.get(status, "Status")
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        f"Content-Type: {content_type}\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")
    return head + body


def _json_response(status: int, payload: dict) -> bytes:
    return _http_response(
        status, json.dumps(payload).encode("utf-8"), "application/json"
    )


def _ndjson_response(*frames: dict) -> bytes:
    body = b"".join(
        json.dumps(frame).encode("utf-8") + b"\n" for frame in frames
    )
    return _http_response(200, body, "application/x-ndjson")


def _success_frame(
    operation: str, envelope: dict, *, api_version: object = 1
) -> dict:
    frame: dict = {
        "api_version": api_version,
        "type": "result",
        "operation": operation,
        "ok": True,
        "exit_code": 0,
        "result": envelope,
    }
    return frame


def _error_frame(
    operation: str,
    code: str,
    message: str,
    details: dict,
    *,
    result: dict | None = None,
    api_version: object = 1,
) -> dict:
    error: dict = {"code": code, "message": message}
    error.update(details)
    frame: dict = {
        "api_version": api_version,
        "type": "result",
        "operation": operation,
        "ok": False,
        "exit_code": 1,
        "error": error,
    }
    if result is not None:
        frame["result"] = result
    return frame


def _envelope(kind: str, text: str, **fields: object) -> dict:
    return {
        "ok": True,
        "kind": kind,
        "text": text,
        "error": "",
        **fields,
    }


class _SettingsDaemon:
    """A daemon answering the published settings operations of the contract."""

    def __init__(self, *, instance: str) -> None:
        self.instance = instance
        self.stored: dict[str, str] = {}
        self.environment: dict[str, str] = {}
        self.failures: dict[str, dict] = {}
        self.versions: dict[str, object] = {}

    def store(self, key: str, value: str) -> None:
        self.stored[key] = value

    def fail_next(
        self,
        operation: str,
        *,
        code: str,
        message: str,
        details: dict,
        result: dict | None = None,
    ) -> None:
        self.failures[operation] = {
            "code": code,
            "message": message,
            "details": details,
            "result": result,
        }

    def respond(self, request: dict) -> bytes | None:
        path = request["path"]
        if path == "/v1/handshake":
            return _json_response(
                200,
                {
                    "api_version": 1,
                    "type": "daemon",
                    "ok": True,
                    "instance": self.instance,
                },
            )
        if not path.startswith("/v1/operations/"):
            return _json_response(404, {"error": "unknown path"})
        operation = path.rsplit("/", 1)[1]
        version = self.versions.get(operation, 1)
        failure = self.failures.pop(operation, None)
        if failure is not None:
            return _ndjson_response(
                _error_frame(
                    operation,
                    failure["code"],
                    failure["message"],
                    failure["details"],
                    result=failure["result"],
                    api_version=version,
                )
            )
        params = request["json"]["params"]
        try:
            envelope = self._handle(operation, params)
        except _Refusal as refusal:
            return _ndjson_response(
                _error_frame(
                    operation,
                    "invalid_params",
                    refusal.message,
                    refusal.details,
                    api_version=version,
                )
            )
        return _ndjson_response(
            _success_frame(operation, envelope, api_version=version)
        )

    def _handle(self, operation: str, params: dict) -> dict:
        if operation == "settings-list":
            return self._list(params)
        if operation == "settings-get":
            return self._get(params)
        if operation == "settings-set":
            return self._set(params)
        if operation == "settings-unset":
            return self._unset(params)
        if operation == "settings-state":
            return self._state(params)
        raise _Refusal(f"the daemon does not serve '{operation}'")

    def _project(self, params: dict) -> dict | None:
        if "project" not in params:
            return None
        name = params["project"]
        if name == "alpha":
            return {"id": "alpha", "name": "Alpha"}
        raise _Refusal(
            f"the daemon knows no project '{name}'",
            parameter="project",
            reason="unknown_project",
        )

    def _declaration(self, key: object, operation: str) -> dict:
        if not isinstance(key, str) or not key.strip():
            raise _Refusal(
                f"operation '{operation}' requires a non-empty 'key'",
                parameter="key",
            )
        declaration = CATALOG_BY_KEY.get(key)
        if declaration is not None:
            return declaration
        aliased = ALIASES.get(key.upper())
        if aliased is not None:
            raise _Refusal(
                f"'{key}' is an external override name of the setting "
                f"'{aliased['key']}'; name the setting itself",
                setting=key,
                reason="override_name",
            )
        raise _Refusal(
            f"unknown setting '{key}'",
            setting=key,
            reason="unknown_setting",
        )

    def _validate(self, declaration: dict, value: str) -> None:
        key = declaration["key"]
        if declaration["kind"] == "boolean":
            if value not in ("true", "false"):
                raise _Refusal(
                    f"the value of '{key}' must be true or false",
                    setting=key,
                    reason="invalid_value",
                )
            return
        if not value:
            raise _Refusal(
                f"the value of '{key}' must not be empty",
                setting=key,
                reason="invalid_value",
            )

    def _entry(self, declaration: dict) -> dict:
        key = declaration["key"]
        raw_environment = self.environment.get(key)
        raw_stored = self.stored.get(key)
        if raw_environment is not None:
            source, raw = "environment", raw_environment
        elif raw_stored is not None:
            source, raw = "stored", raw_stored
        elif declaration["default"] is not None:
            source, raw = "default", declaration["default"]
        else:
            source, raw = "none", None
        present = raw is not None
        if declaration["secret"]:
            value = SECRET_MASK if present else None
            stored_value = (
                SECRET_MASK if raw_stored is not None else None
            )
        else:
            value = raw
            stored_value = raw_stored
        return {
            "key": key,
            "kind": declaration["kind"],
            "validation": declaration["validation"],
            "scope": declaration["scope"],
            "description": declaration["description"],
            "secret": declaration["secret"],
            "restart": declaration["restart"],
            "aliases": list(declaration["aliases"]),
            "default": declaration["default"],
            "has_default": declaration["has_default"],
            "value": value,
            "source": source,
            "stored": raw_stored is not None,
            "stored_value": stored_value,
            "override": (
                raw_environment is not None and raw_stored is not None
            ),
            "present": present,
        }

    @staticmethod
    def _entry_text(entry: dict) -> str:
        return f"{entry['key']} = {entry['value']} ({entry['source']})"

    def _list(self, params: dict) -> dict:
        project = self._project(params)
        entries = [self._entry(declaration) for declaration in CATALOG]
        text = "\n".join(self._entry_text(entry) for entry in entries)
        return _envelope(
            "settings", text, project=project, settings=entries
        )

    def _get(self, params: dict) -> dict:
        declaration = self._declaration(params.get("key"), "settings-get")
        project = self._project(params)
        entry = self._entry(declaration)
        return _envelope(
            "setting", self._entry_text(entry), project=project, setting=entry
        )

    def _set(self, params: dict) -> dict:
        declaration = self._declaration(params.get("key"), "settings-set")
        key = declaration["key"]
        if "value" not in params:
            raise _Refusal(
                "operation 'settings-set' requires a 'value'", parameter="value"
            )
        raw = params["value"]
        if not isinstance(raw, str):
            raise _Refusal(
                "parameter 'value' of operation 'settings-set' must be a string",
                parameter="value",
            )
        project = self._project(params)
        if declaration["scope"] == "project" and project is None:
            raise _Refusal(
                f"{key} is a project setting; name a project or select one in "
                "the session",
                setting=key,
                reason="no_project",
            )
        self._validate(declaration, raw)
        self.stored[key] = raw
        entry = self._entry(declaration)
        restart_required = bool(declaration["restart"])
        text = f"{key} = {entry['value']} ({entry['source']})"
        if restart_required:
            text += "; restart the engine to apply it"
        return _envelope(
            "setting",
            text,
            changed=True,
            removed=False,
            restart_required=restart_required,
            setting=entry,
            project=project,
        )

    def _unset(self, params: dict) -> dict:
        declaration = self._declaration(params.get("key"), "settings-unset")
        key = declaration["key"]
        project = self._project(params)
        if declaration["scope"] == "project" and project is None:
            raise _Refusal(
                f"{key} is a project setting; name a project or select one in "
                "the session",
                setting=key,
                reason="no_project",
            )
        removed = key in self.stored
        if removed:
            del self.stored[key]
        entry = self._entry(declaration)
        restart_required = bool(declaration["restart"] and removed)
        text = f"{key} now reports {entry['value']} ({entry['source']})"
        if restart_required:
            text += "; restart the engine to apply it"
        return _envelope(
            "setting",
            text,
            changed=removed,
            removed=removed,
            restart_required=restart_required,
            setting=entry,
            project=project,
        )

    def _state(self, params: dict) -> dict:
        project = self._project(params)
        requirements = []
        missing = []
        for key in REQUIREMENT_KEYS:
            declaration = CATALOG_BY_KEY[key]
            entry = self._entry(declaration)
            satisfied = bool(entry["present"])
            if not satisfied:
                missing.append(key)
            requirements.append(
                {
                    "key": key,
                    "satisfied": satisfied,
                    "source": entry["source"],
                    "secret": declaration["secret"],
                }
            )
        configured = not missing
        if configured:
            text = "the engine is configured"
        else:
            text = "the engine is not configured: set " + ", ".join(missing)
        return _envelope(
            "configuration",
            text,
            project=project,
            configured=configured,
            missing=missing,
            requirements=requirements,
        )


class _Server:
    """A tiny local peer that records requests and answers with a responder."""

    def __init__(self, responder, *, tls_context=None) -> None:
        self.responder = responder
        self.tls_context = tls_context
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

    def _handle(self, raw: socket.socket) -> None:
        connection = raw
        try:
            connection.settimeout(5.0)
            if self.tls_context is not None:
                connection = self.tls_context.wrap_socket(
                    raw, server_side=True
                )
            head = bytearray()
            while b"\r\n\r\n" not in head:
                chunk = connection.recv(65536)
                if not chunk:
                    break
                head.extend(chunk)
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
            response = self.responder(record)
            if response is not None:
                connection.sendall(response)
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


def _tree(root: pathlib.Path) -> dict[str, object]:
    state: dict[str, object] = {}
    for path in sorted(root.rglob("*")):
        relative = str(path.relative_to(root))
        if path.is_dir():
            state[relative + "/"] = None
        else:
            state[relative] = path.read_bytes()
    return state


class _SettingsTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tls_directory = tempfile.TemporaryDirectory(
            prefix="sdk-settings-tls-"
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
        directory = tempfile.TemporaryDirectory(prefix="sdk-settings-")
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

    def start_local(
        self, home: pathlib.Path, daemon: _SettingsDaemon
    ) -> _Server:
        server = _Server(daemon.respond)
        self.addCleanup(server.close)
        self.write_local(home, port=server.port)
        return server

    def make_local(self):
        root = self.make_root()
        home = root / "home"
        daemon = _SettingsDaemon(instance=_home_instance(home))
        server = self.start_local(home, daemon)
        client = sdk.Client(sdk.connect(engine_home=home))
        return daemon, server, client, home

    def make_remote(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.certificate), str(self.key))
        daemon = _SettingsDaemon(instance="remote-instance-id")
        server = _Server(daemon.respond, tls_context=context)
        self.addCleanup(server.close)
        with _environment(SSL_CERT_FILE=str(self.certificate)):
            connection = sdk.connect(
                remote_address=f"https://localhost:{server.port}",
                token=REMOTE_TOKEN,
                timeout=2.0,
            )
        return daemon, server, sdk.Client(connection)


class SettingsSurfaceTests(_SettingsTestCase):
    def test_published_surface_has_exactly_the_settings_operations(self) -> None:
        for name, documented in SETTINGS_SURFACE.items():
            with self.subTest(operation=name):
                self.assertIn(name, sdk.OPERATIONS)
                spec = sdk.OPERATIONS[name]
                self.assertEqual(
                    [
                        (parameter.name, parameter.kind, parameter.required)
                        for parameter in spec.parameters
                    ],
                    documented["parameters"],
                )
                self.assertEqual(
                    list(spec.result_fields), documented["result_fields"]
                )
        settings_named = {
            name
            for name in sdk.OPERATIONS
            if "setting" in name or "configur" in name
        }
        self.assertEqual(settings_named, set(SETTINGS_SURFACE))

    def test_each_settings_operation_is_callable_on_its_own_and_by_name(
        self,
    ) -> None:
        operations = (
            ("settings-list", {}, lambda client: client.settings_list()),
            (
                "settings-state",
                {},
                lambda client: client.settings_state(),
            ),
            (
                "settings-get",
                {"key": "models.base_url"},
                lambda client: client.settings_get(key="models.base_url"),
            ),
            (
                "settings-set",
                {"key": "models.default", "value": "gpt-4o"},
                lambda client: client.settings_set(
                    key="models.default", value="gpt-4o"
                ),
            ),
            (
                "settings-unset",
                {"key": "models.base_url"},
                lambda client: client.settings_unset(key="models.base_url"),
            ),
        )
        for name, params, action in operations:
            with self.subTest(operation=name):
                daemon, server, client, _home = self.make_local()
                daemon.store("models.default", "stored-model")
                generic_daemon, generic_server, generic_client, _home = (
                    self.make_local()
                )
                generic_daemon.store("models.default", "stored-model")
                individual = action(client)
                generic = generic_client.call(name, params)
                self.assertEqual(individual.operation_name, name)
                self.assertEqual(
                    individual.to_dict(), generic.to_dict()
                )
                requests = server.operation_requests()
                generic_requests = generic_server.operation_requests()
                self.assertEqual(len(requests), 1)
                self.assertEqual(len(generic_requests), 1)
                self.assertEqual(
                    requests[0]["path"], f"/v1/operations/{name}"
                )
                self.assertEqual(
                    generic_requests[0]["path"], requests[0]["path"]
                )
                self.assertEqual(
                    generic_requests[0]["json"]["params"],
                    requests[0]["json"]["params"],
                )

    def test_invalid_settings_parameters_are_refused_before_any_request(
        self,
    ) -> None:
        _daemon, server, client, _home = self.make_local()
        cases = (
            (
                lambda c: c.call("settings-list", {"unexpected": "x"}),
                "unexpected",
            ),
            (
                lambda c: c.call(
                    "settings-get",
                    {"key": "models.default", "extra": 1},
                ),
                "extra",
            ),
            (
                lambda c: c.call("settings-set", {"value": "gpt-4o"}),
                "key",
            ),
            (lambda c: c.settings_get(), "key"),
            (lambda c: c.settings_get(key=7), "key"),
            (lambda c: c.settings_set(key="models.default"), "value"),
            (lambda c: c.settings_set(value="gpt-4o"), "key"),
            (
                lambda c: c.settings_set(key="models.default", value=7),
                "value",
            ),
            (
                lambda c: c.settings_set(
                    key="models.default", value=["first"]
                ),
                "value",
            ),
            (lambda c: c.settings_unset(), "key"),
            (lambda c: c.settings_unset(key=True), "key"),
            (lambda c: c.settings_state(project=1), "project"),
            (lambda c: c.settings_list(session=["local"]), "session"),
        )
        for action, parameter in cases:
            with self.subTest(parameter=parameter):
                with self.assertRaises(sdk.InvalidParametersError) as caught:
                    action(client)
                self.assertEqual(caught.exception.code, "invalid_params")
                self.assertIn(parameter, caught.exception.message)
        self.assertEqual(server.operation_requests(), [])

    def test_omitted_optional_parameters_are_not_sent(self) -> None:
        _daemon, server, client, _home = self.make_local()
        client.settings_list()
        client.settings_state()
        client.settings_get(key="models.base_url")
        client.settings_set(key="models.default", value="gpt-4o")
        client.settings_unset(key="models.default")
        expected = [
            ("settings-list", {}),
            ("settings-state", {}),
            ("settings-get", {"key": "models.base_url"}),
            ("settings-set", {"key": "models.default", "value": "gpt-4o"}),
            ("settings-unset", {"key": "models.default"}),
        ]
        requests = server.operation_requests()
        self.assertEqual(
            [request["path"] for request in requests],
            [f"/v1/operations/{name}" for name, _params in expected],
        )
        self.assertEqual(
            [request["json"]["params"] for request in requests],
            [params for _name, params in expected],
        )


class SettingsOutcomeTests(_SettingsTestCase):
    def test_listing_reports_catalog_facts_values_and_sources(self) -> None:
        daemon, _server, client, _home = self.make_local()
        daemon.store("model.api_key", SECRET_VALUE)
        daemon.environment["models.default"] = "env-model"
        result = client.settings_list(project="alpha")
        self.assertTrue(result.ok)
        self.assertEqual(result.kind, "settings")
        self.assertEqual(result.project, {"id": "alpha", "name": "Alpha"})
        by_key = {item["key"]: item for item in result.settings}
        self.assertEqual([item["key"] for item in result.settings], [
            declaration["key"] for declaration in CATALOG
        ])
        for declaration in CATALOG:
            item = by_key[declaration["key"]]
            with self.subTest(setting=declaration["key"]):
                self.assertEqual(set(item), set(SETTING_FIELDS))
                self.assertEqual(item["kind"], declaration["kind"])
                self.assertEqual(
                    item["validation"], declaration["validation"]
                )
                self.assertEqual(item["scope"], declaration["scope"])
                self.assertEqual(
                    item["description"], declaration["description"]
                )
                self.assertEqual(item["secret"], declaration["secret"])
                self.assertEqual(item["restart"], declaration["restart"])
                self.assertEqual(item["aliases"], declaration["aliases"])
                self.assertEqual(item["default"], declaration["default"])
                self.assertEqual(
                    item["has_default"], declaration["has_default"]
                )
        secret = by_key["model.api_key"]
        self.assertTrue(secret["secret"])
        self.assertNotIn(SECRET_VALUE, json.dumps(result.to_dict()))
        self.assertEqual(secret["value"], SECRET_MASK)
        self.assertEqual(secret["source"], "stored")
        self.assertTrue(secret["stored"])
        self.assertEqual(secret["stored_value"], SECRET_MASK)
        self.assertTrue(secret["present"])
        environment = by_key["models.default"]
        self.assertEqual(environment["value"], "env-model")
        self.assertEqual(environment["source"], "environment")
        self.assertFalse(environment["stored"])
        self.assertIsNone(environment["stored_value"])
        self.assertFalse(environment["override"])
        defaulted = by_key["models.base_url"]
        self.assertEqual(defaulted["value"], "https://api.example.com/v1")
        self.assertEqual(defaulted["source"], "default")
        self.assertTrue(defaulted["restart"] is False)
        nothing = by_key["project.model"]
        self.assertIsNone(nothing["value"])
        self.assertEqual(nothing["source"], "none")
        self.assertFalse(nothing["present"])

    def test_get_returns_the_setting_object_the_listing_reports(self) -> None:
        daemon, _server, client, _home = self.make_local()
        daemon.store("models.default", "stored-model")
        listing = client.settings_list(project="alpha")
        by_key = {item["key"]: item for item in listing.settings}
        result = client.settings_get(key="models.default", project="alpha")
        self.assertTrue(result.ok)
        self.assertEqual(result.kind, "setting")
        self.assertEqual(result.project, listing.project)
        self.assertEqual(result.setting, by_key["models.default"])
        self.assertEqual(result.setting["value"], "stored-model")
        self.assertEqual(result.setting["source"], "stored")

    def test_unaccepted_setting_keys_are_the_engines_structured_failure(
        self,
    ) -> None:
        for key in ("models.unknown", "FORGEL_MODEL"):
            with self.subTest(key=key):
                daemon, _server, client, _home = self.make_local()
                with self.assertRaises(sdk.InvalidParametersError) as caught:
                    client.settings_get(key=key)
                error = caught.exception
                self.assertEqual(error.code, "invalid_params")
                self.assertEqual(error.operation, "settings-get")
                self.assertEqual(error.details["setting"], key)
                self.assertEqual(
                    error.details["reason"],
                    "override_name"
                    if key == "FORGEL_MODEL"
                    else "unknown_setting",
                )
                self.assertEqual(
                    error.message,
                    (
                        f"'{key}' is an external override name of the setting "
                        "'models.default'; name the setting itself"
                        if key == "FORGEL_MODEL"
                        else f"unknown setting '{key}'"
                    ),
                )
                self.assertIsNone(error.result)
                self.assertEqual(len(_server.operation_requests()), 1)

    def test_set_reports_effective_state_restart_and_environment_override(
        self,
    ) -> None:
        daemon, _server, client, _home = self.make_local()
        immediate = client.settings_set(
            key="models.default", value="gpt-4o"
        )
        self.assertTrue(immediate.ok)
        self.assertEqual(immediate.kind, "setting")
        self.assertTrue(immediate.changed)
        self.assertFalse(immediate.removed)
        self.assertFalse(immediate.restart_required)
        self.assertEqual(immediate.setting["value"], "gpt-4o")
        self.assertEqual(immediate.setting["source"], "stored")
        self.assertIsNone(immediate.project)
        restarted = client.settings_set(
            key="daemon.network_access", value="true"
        )
        self.assertTrue(restarted.changed)
        self.assertTrue(restarted.restart_required)
        self.assertIn("restart", restarted.text.lower())
        self.assertEqual(restarted.setting["value"], "true")
        daemon.environment["models.default"] = "env-model"
        overridden = client.settings_set(
            key="models.default", value="other-model"
        )
        self.assertFalse(overridden.restart_required)
        self.assertEqual(overridden.setting["value"], "env-model")
        self.assertEqual(overridden.setting["source"], "environment")
        self.assertEqual(
            overridden.setting["stored_value"], "other-model"
        )
        self.assertTrue(overridden.setting["override"])
        self.assertTrue(overridden.setting["stored"])
        with self.assertRaises(sdk.InvalidParametersError) as caught:
            client.settings_set(
                key="daemon.network_access", value="perhaps"
            )
        error = caught.exception
        self.assertEqual(error.code, "invalid_params")
        self.assertEqual(error.operation, "settings-set")
        self.assertEqual(
            error.details,
            {"setting": "daemon.network_access", "reason": "invalid_value"},
        )
        unchanged = client.settings_get(key="daemon.network_access")
        self.assertEqual(unchanged.setting["value"], "true")

    def test_unset_passes_through_what_the_engine_reports(self) -> None:
        daemon, _server, client, _home = self.make_local()
        daemon.store("models.default", "stored-model")
        removed = client.settings_unset(key="models.default")
        self.assertTrue(removed.ok)
        self.assertTrue(removed.changed)
        self.assertTrue(removed.removed)
        self.assertFalse(removed.restart_required)
        self.assertIsNone(removed.setting["value"])
        self.assertEqual(removed.setting["source"], "none")
        nothing = client.settings_unset(key="models.default")
        self.assertTrue(nothing.ok)
        self.assertFalse(nothing.changed)
        self.assertFalse(nothing.removed)
        self.assertIsNone(nothing.setting["value"])
        daemon.environment["models.default"] = "env-model"
        daemon.store("models.default", "stored-model")
        environment = client.settings_unset(key="models.default")
        self.assertTrue(environment.removed)
        self.assertEqual(environment.setting["value"], "env-model")
        self.assertEqual(environment.setting["source"], "environment")
        daemon.store("daemon.network_access", "true")
        defaulted = client.settings_unset(key="daemon.network_access")
        self.assertTrue(defaulted.removed)
        self.assertTrue(defaulted.restart_required)
        self.assertEqual(defaulted.setting["value"], False)
        self.assertEqual(defaulted.setting["source"], "default")
        with self.assertRaises(sdk.InvalidParametersError) as caught:
            client.settings_unset(key="models.unknown")
        self.assertEqual(
            caught.exception.details,
            {"setting": "models.unknown", "reason": "unknown_setting"},
        )

    def test_unset_with_nothing_stored_follows_the_engine_outcome(self) -> None:
        daemon, _server, client, _home = self.make_local()
        daemon.fail_next(
            "settings-unset",
            code="operation_failed",
            message="the stored configuration could not be changed",
            details={"setting": "models.default"},
        )
        with self.assertRaises(sdk.OperationFailedError) as caught:
            client.settings_unset(key="models.default")
        self.assertEqual(caught.exception.code, "operation_failed")
        self.assertEqual(
            caught.exception.message,
            "the stored configuration could not be changed",
        )

    def test_configured_state_comes_from_the_engine_reply(self) -> None:
        daemon, server, client, _home = self.make_local()
        unconfigured = client.settings_state(project="alpha")
        self.assertTrue(unconfigured.ok)
        self.assertEqual(unconfigured.kind, "configuration")
        self.assertFalse(unconfigured.configured)
        self.assertEqual(
            unconfigured.missing, ["model.api_key", "models.default"]
        )
        self.assertEqual(
            unconfigured.project, {"id": "alpha", "name": "Alpha"}
        )
        requirements = unconfigured.requirements
        self.assertEqual(
            [item["key"] for item in requirements],
            ["model.api_key", "models.base_url", "models.default"],
        )
        for item in requirements:
            self.assertEqual(
                set(item), {"key", "satisfied", "source", "secret"}
            )
        self.assertEqual(
            requirements[0],
            {
                "key": "model.api_key",
                "satisfied": False,
                "source": "none",
                "secret": True,
            },
        )
        self.assertEqual(
            requirements[1],
            {
                "key": "models.base_url",
                "satisfied": True,
                "source": "default",
                "secret": False,
            },
        )
        daemon.store("model.api_key", SECRET_VALUE)
        daemon.store("models.default", "gpt-4o")
        configured = client.settings_state()
        self.assertTrue(configured.configured)
        self.assertEqual(configured.missing, [])
        self.assertIsNone(configured.project)
        self.assertNotIn(SECRET_VALUE, json.dumps(configured.to_dict()))
        self.assertEqual(len(server.operation_requests()), 2)

    def test_settings_operations_stream_their_outcome_like_other_operations(
        self,
    ) -> None:
        _daemon, _server, client, _home = self.make_local()
        directed = client.settings_get(key="models.base_url")
        items = []
        with client.stream(
            "settings-get", {"key": "models.base_url"}
        ) as stream:
            for item in stream:
                items.append(item)
        self.assertEqual(len(items), 1)
        terminal = items[-1]
        self.assertIsInstance(terminal, sdk.OperationResult)
        self.assertEqual(terminal.operation_name, "settings-get")
        self.assertEqual(terminal.to_dict(), directed.to_dict())


class SettingsSecretTests(_SettingsTestCase):
    def test_no_secret_value_appears_in_outcomes_errors_or_representations(
        self,
    ) -> None:
        _daemon, server, client, _home = self.make_local()
        set_result = client.settings_set(
            key="model.api_key", value=SECRET_VALUE
        )
        get_result = client.settings_get(key="model.api_key")
        list_result = client.settings_list()
        self.assertEqual(
            set_result.setting["value"], SECRET_MASK
        )
        self.assertEqual(
            get_result.setting["value"], SECRET_MASK
        )
        listed = [
            item
            for item in list_result.settings
            if item["key"] == "model.api_key"
        ]
        self.assertEqual(listed[0]["value"], SECRET_MASK)
        self.assertEqual(listed[0]["stored_value"], SECRET_MASK)
        reasons = [
            set_result,
            get_result,
            list_result,
            client,
        ]
        for item in reasons:
            with self.subTest(item=type(item).__name__):
                self.assertNotIn(SECRET_VALUE, repr(item))
                self.assertNotIn(SECRET_VALUE, str(item))
        for result in (set_result, get_result, list_result):
            self.assertNotIn(
                SECRET_VALUE, json.dumps(result.to_dict())
            )
        requests = server.operation_requests()
        self.assertEqual(
            json.loads(requests[0]["body"])["params"]["value"], SECRET_VALUE
        )

    def test_secret_value_never_appears_in_a_failure(self) -> None:
        _daemon, _server, client, _home = self.make_local()
        with self.assertRaises(sdk.InvalidParametersError) as caught:
            client.settings_set(key="model.api_key", value=[SECRET_VALUE])
        error = caught.exception
        self.assertNotIn(SECRET_VALUE, str(error))
        self.assertNotIn(SECRET_VALUE, repr(error))
        self.assertNotIn(
            SECRET_VALUE, json.dumps(error.details, default=str)
        )

    def test_a_secret_is_not_kept_after_it_is_removed(self) -> None:
        daemon, _server, client, _home = self.make_local()
        client.settings_set(key="model.api_key", value=SECRET_VALUE)
        removed = client.settings_unset(key="model.api_key")
        self.assertIsNone(removed.setting["value"])
        self.assertEqual(removed.setting["source"], "none")
        self.assertFalse(removed.setting["stored"])
        self.assertFalse(removed.setting["present"])
        self.assertNotIn(SECRET_VALUE, removed.setting["stored_value"] or "")
        self.assertNotIn(SECRET_VALUE, json.dumps(removed.to_dict()))
        self.assertNotIn(SECRET_VALUE, json.dumps(daemon.stored))


class SettingsBoundaryTests(_SettingsTestCase):
    def test_settings_calls_need_no_command_and_touch_no_local_configuration(
        self,
    ) -> None:
        _daemon, _server, client, home = self.make_local()
        before = _tree(home)
        environment_before = dict(os.environ)
        modules_before = set(sys.modules)
        opened: list[str] = []
        real_open = builtins.open

        def recording_open(file, *args, **kwargs):
            opened.append(str(file))
            return real_open(file, *args, **kwargs)

        with mock.patch.object(
            builtins, "open", recording_open
        ), mock.patch.object(
            io, "open", recording_open, create=True
        ), mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("started a process")
        ), mock.patch.object(
            subprocess, "run", side_effect=AssertionError("started a process")
        ), mock.patch.object(
            os, "system", side_effect=AssertionError("ran a command")
        ), mock.patch.object(
            os, "popen", side_effect=AssertionError("ran a command")
        ):
            client.settings_list(project="alpha")
            client.settings_get(key="models.base_url", project="alpha")
            client.settings_set(
                key="models.default", value="gpt-4o", project="alpha"
            )
            client.settings_unset(key="models.default", project="alpha")
            client.settings_state(project="alpha")
        self.assertEqual(_tree(home), before)
        self.assertEqual(dict(os.environ), environment_before)
        self.assertEqual(
            [name for name in set(sys.modules) - modules_before if name.startswith("forgel")],
            [],
        )
        self.assertEqual(
            [path for path in opened if str(home) in path or "config" in path],
            [],
        )

    def test_no_engine_answering_fails_as_daemon_unavailable(self) -> None:
        root = self.make_root()
        home = root / "home"
        daemon = _SettingsDaemon(instance=_home_instance(home))
        server = self.start_local(home, daemon)
        client = sdk.Client(sdk.connect(engine_home=home))
        server.close()
        before = _tree(home)
        environment_before = dict(os.environ)
        actions = (
            lambda: client.settings_list(),
            lambda: client.settings_get(key="models.base_url"),
            lambda: client.settings_set(
                key="models.default", value="gpt-4o"
            ),
            lambda: client.settings_unset(key="models.default"),
            lambda: client.settings_state(),
        )
        for action in actions:
            with self.subTest(action=action):
                with self.assertRaises(
                    sdk.DaemonUnavailableFailure
                ) as caught:
                    action()
                self.assertEqual(
                    caught.exception.category,
                    sdk.FailureCategory.DAEMON_UNAVAILABLE,
                )
        self.assertEqual(_tree(home), before)
        self.assertEqual(dict(os.environ), environment_before)

    def test_local_and_remote_connections_yield_identical_outcomes(
        self,
    ) -> None:
        local_daemon, local_server, local_client, _home = self.make_local()
        remote_daemon, remote_server, remote_client = self.make_remote()
        for daemon in (local_daemon, remote_daemon):
            daemon.store("model.api_key", SECRET_VALUE)
            daemon.store("models.default", "stored-model")
            daemon.environment["models.base_url"] = (
                "https://env.example.com"
            )
        operations = (
            ("settings-list", lambda c: c.settings_list()),
            ("settings-state", lambda c: c.settings_state()),
            (
                "settings-get",
                lambda c: c.settings_get(key="models.default"),
            ),
            (
                "settings-set",
                lambda c: c.settings_set(
                    key="models.default", value="gpt-4o"
                ),
            ),
            (
                "settings-unset",
                lambda c: c.settings_unset(key="models.default"),
            ),
        )
        for name, action in operations:
            with self.subTest(operation=name):
                self.assertEqual(
                    action(local_client).to_dict(),
                    action(remote_client).to_dict(),
                )
        local_requests = [
            (request["path"], request["json"]["params"])
            for request in local_server.operation_requests()
        ]
        remote_requests = [
            (request["path"], request["json"]["params"])
            for request in remote_server.operation_requests()
        ]
        self.assertEqual(local_requests, remote_requests)

    def test_local_and_remote_connections_yield_identical_failures(
        self,
    ) -> None:
        local_daemon, _local_server, local_client, _home = self.make_local()
        remote_daemon, _remote_server, remote_client = self.make_remote()

        def failures(client) -> list[tuple]:
            collected = []
            actions = (
                lambda: client.settings_get(key="models.unknown"),
                lambda: client.settings_set(
                    key="daemon.network_access", value="perhaps"
                ),
                lambda: client.settings_unset(key="project.model"),
                lambda: client.settings_list(project="nowhere"),
            )
            for action in actions:
                with self.assertRaises(sdk.InvalidParametersError) as caught:
                    action()
                error = caught.exception
                collected.append(
                    (
                        type(error).__name__,
                        error.code,
                        error.message,
                        error.details,
                        error.operation,
                    )
                )
            return collected

        self.assertEqual(
            failures(local_client), failures(remote_client)
        )
        self.assertEqual(local_daemon.stored, {})
        self.assertEqual(remote_daemon.stored, {})


class SettingsFailureTests(_SettingsTestCase):
    def test_known_codes_map_and_unknown_codes_pass_through_unchanged(
        self,
    ) -> None:
        daemon, server, client, _home = self.make_local()
        failure_result = {
            "ok": False,
            "kind": "setting",
            "text": "refused",
            "error": "refused",
        }
        cases = (
            ("invalid_params", sdk.InvalidParametersError),
            ("operation_failed", sdk.OperationFailedError),
            ("forbidden", sdk.ForbiddenError),
            ("internal_error", sdk.InternalError),
            ("custom_settings_failure", sdk.OperationError),
        )
        for code, expected_class in cases:
            with self.subTest(code=code):
                message = f"the engine refused with {code}"
                details = {
                    "setting": "models.default",
                    "reason": "unknown_setting",
                    "attached": {"one": 1},
                }
                daemon.fail_next(
                    "settings-unset",
                    code=code,
                    message=message,
                    details=details,
                    result=failure_result,
                )
                with self.assertRaises(expected_class) as caught:
                    client.settings_unset(key="models.default")
                error = caught.exception
                self.assertEqual(type(error), expected_class)
                self.assertEqual(error.code, code)
                self.assertEqual(error.message, message)
                self.assertEqual(error.details, details)
                self.assertEqual(error.operation, "settings-unset")
                self.assertEqual(
                    error.result.to_dict(), failure_result
                )
        self.assertEqual(
            len(server.operation_requests()), len(cases)
        )

    def test_incompatible_version_is_one_version_mismatch_failure(self) -> None:
        daemon, server, client, _home = self.make_local()
        daemon.versions["settings-list"] = 2
        with self.assertRaises(sdk.VersionMismatchError) as caught:
            client.settings_list()
        error = caught.exception
        self.assertEqual(error.code, "version_mismatch")
        self.assertEqual(error.client_version, sdk.API_VERSION)
        self.assertEqual(error.supported_versions, (2,))
        self.assertIsNone(error.result)
        self.assertEqual(len(server.operation_requests()), 1)


if __name__ == "__main__":
    unittest.main()
