"""Connection-layer proofs against locally served contract-speaking peers.

The peers are plain standard-library sockets, one of them with TLS from a
project test certificate fixture. They speak just the handshake the published
daemon API contract defines, so no engine component is needed.
"""

from __future__ import annotations

import base64
import builtins
import contextlib
import hashlib
import ipaddress
import json
import os
import pathlib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import sdk

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
TLS_FIXTURE = REPO_ROOT / "tests" / "fixtures" / "remote_tls.json"
LOCAL_CREDENTIAL = "local-credential-secret-value"
REMOTE_TOKEN = "remote-token-secret-value"


def _home_instance(home: pathlib.Path) -> str:
    resolved = str(pathlib.Path(home).expanduser().resolve())
    return hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:24]


def _json_response(status: int, payload: dict) -> bytes:
    body = json.dumps(payload).encode("utf-8")
    reason = {200: "OK", 401: "Unauthorized", 403: "Forbidden"}.get(
        status, "Status"
    )
    head = (
        f"HTTP/1.1 {status} {reason}\r\n"
        "Content-Type: application/json\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "\r\n"
    ).encode("ascii")
    return head + body


def _handshake_payload(instance: str, api_version: int = 1) -> dict:
    return {
        "api_version": api_version,
        "type": "daemon",
        "ok": True,
        "instance": instance,
    }


def _error_payload(code: str, message: str, api_version: int = 1) -> dict:
    return {
        "api_version": api_version,
        "type": "error",
        "ok": False,
        "error": {"code": code, "message": message},
    }


def _parse_request(raw: bytes) -> dict:
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.decode("iso-8859-1").split("\r\n")
    method, target, _protocol = lines[0].split(" ", 2)
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers[name.strip().lower()] = value.strip()
    return {
        "raw": raw,
        "method": method,
        "target": target,
        "path": target.split("?", 1)[0],
        "headers": headers,
        "body": body,
    }


class _Server:
    """A tiny local peer that records connections and requests."""

    def __init__(
        self,
        responder,
        *,
        bind: tuple[str, int] = ("127.0.0.1", 0),
        tls_context: ssl.SSLContext | None = None,
        immediate: bytes | None = None,
    ) -> None:
        self.responder = responder
        self.tls_context = tls_context
        self.immediate = immediate
        self.connections = 0
        self.handshakes = 0
        self.requests: list[dict] = []
        self.received_bytes = bytearray()
        self.handshake_errors: list[str] = []
        self._lock = threading.Lock()
        self._stop = threading.Event()
        family = socket.AF_INET6 if ":" in bind[0] else socket.AF_INET
        self._listener = socket.socket(family, socket.SOCK_STREAM)
        try:
            self._listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            if family == socket.AF_INET6:
                try:
                    self._listener.setsockopt(
                        socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0
                    )
                except OSError:
                    pass
            self._listener.bind(bind)
            self._listener.listen(32)
        except OSError:
            self._listener.close()
            raise
        self._listener.settimeout(0.05)
        host, port = self._listener.getsockname()[:2]
        self.host = host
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
            if self.immediate is not None:
                raw.settimeout(0.2)
                try:
                    data = raw.recv(65536)
                    if data:
                        with self._lock:
                            self.received_bytes.extend(data)
                except (OSError, TimeoutError):
                    pass
                try:
                    raw.sendall(self.immediate)
                except OSError:
                    pass
                return
            if self.tls_context is not None:
                raw.settimeout(2.0)
                try:
                    connection = self.tls_context.wrap_socket(
                        raw, server_side=True
                    )
                except (OSError, ssl.SSLError) as exc:
                    with self._lock:
                        self.handshake_errors.append(str(exc))
                    try:
                        raw.close()
                    except OSError:
                        pass
                    return
                with self._lock:
                    self.handshakes += 1
            try:
                connection.settimeout(0.5)
                data = bytearray()
                while b"\r\n\r\n" not in data:
                    chunk = connection.recv(65536)
                    if not chunk:
                        break
                    data.extend(chunk)
                    with self._lock:
                        self.received_bytes.extend(chunk)
                    if len(data) > 65536:
                        break
                if not data:
                    return
                record = _parse_request(bytes(data))
                with self._lock:
                    self.requests.append(record)
                response = self.responder(record)
                if response is None:
                    self._stop.wait(5.0)
                    return
                connection.sendall(response)
            except (OSError, ssl.SSLError, TimeoutError, ValueError):
                return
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

    def close(self) -> None:
        self._stop.set()
        try:
            self._listener.close()
        except OSError:
            pass
        self._thread.join(2.0)

    def raw_text(self) -> str:
        with self._lock:
            return bytes(self.received_bytes).decode("iso-8859-1", "replace")


@contextlib.contextmanager
def _name_resolves_to(name: str, addresses: list[tuple[int, str]]):
    """Resolve one local name to the stated addresses without any resolver."""

    original = socket.getaddrinfo

    def resolve(host, port, *args, **kwargs):
        if host != name:
            return original(host, port, *args, **kwargs)
        targets = []
        for family, address in addresses:
            if family == socket.AF_INET6:
                sockaddr = (address, port, 0, 0)
            else:
                sockaddr = (address, port)
            targets.append((family, socket.SOCK_STREAM, 6, "", sockaddr))
        return targets

    with mock.patch.object(socket, "getaddrinfo", side_effect=resolve):
        yield


def _is_loopback_text(address: str) -> bool:
    try:
        return ipaddress.ip_address(address).is_loopback
    except ValueError:
        return False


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


@contextlib.contextmanager
def _untrusted():
    with _environment(SSL_CERT_FILE=None, SSL_CERT_DIR=None):
        yield


class _ConnectionTestCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls._tls_directory = tempfile.TemporaryDirectory(prefix="sdk-tls-")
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
        directory = tempfile.TemporaryDirectory(prefix="sdk-connection-")
        self.addCleanup(directory.cleanup)
        return pathlib.Path(directory.name)

    def write_local(
        self,
        home: pathlib.Path,
        *,
        address: str = "127.0.0.1",
        port: int = 1,
        credential: str = LOCAL_CREDENTIAL,
        endpoint_mode: int = 0o600,
        token_mode: int = 0o600,
        home_mode: int = 0o700,
        write_endpoint: bool = True,
        write_token: bool = True,
        endpoint_content: str | None = None,
    ) -> pathlib.Path:
        home.mkdir(parents=True, exist_ok=True)
        if write_endpoint:
            content = (
                endpoint_content
                if endpoint_content is not None
                else json.dumps({"address": address, "port": port}) + "\n"
            )
            endpoint = home / "daemon.endpoint"
            endpoint.write_text(content, encoding="utf-8")
            os.chmod(endpoint, endpoint_mode)
        if write_token:
            token = home / "daemon.token"
            token.write_text(credential + "\n", encoding="utf-8")
            os.chmod(token, token_mode)
        os.chmod(home, home_mode)
        return home

    def start_server(
        self, responder, *, tls_context: ssl.SSLContext | None = None, bind=("127.0.0.1", 0)
    ) -> _Server:
        server = _Server(responder, bind=bind, tls_context=tls_context)
        self.addCleanup(server.close)
        return server

    def local_daemon(
        self,
        home: pathlib.Path,
        *,
        instance: str | None = None,
        responder=None,
    ) -> _Server:
        expected = instance if instance is not None else _home_instance(home)

        def answer(request: dict) -> bytes:
            if request["path"] == "/v1/handshake":
                return _json_response(200, _handshake_payload(expected))
            return _json_response(404, _error_payload("malformed_request", "no"))

        return self.start_server(responder or answer)

    def assert_secret_absent(self, secret: str, error: object) -> None:
        texts = [
            str(error),
            repr(error),
            str(getattr(error, "args", "")),
            str(getattr(error, "message", "")),
        ]
        for text in texts:
            self.assertNotIn(secret, text)

    def assert_no_connections(self, server: _Server, wait: float = 0.1) -> None:
        time.sleep(wait)
        self.assertEqual(server.connections, 0)


class LocalConnectionTests(_ConnectionTestCase):
    def test_connects_to_local_daemon_without_configuring_a_token(self) -> None:
        root = self.make_root()
        home = root / "home"
        server = self.local_daemon(home)
        self.write_local(home, port=server.port)

        connection = sdk.connect(engine_home=home)

        self.assertEqual(connection.mode, "local")
        self.assertFalse(connection.is_remote)
        self.assertEqual(connection.engine_home, home.resolve())
        self.assertEqual(connection.base_url, f"http://127.0.0.1:{server.port}")
        self.assertEqual(connection.instance, _home_instance(home))
        self.assertEqual(connection.api_version, 1)
        self.assertEqual(
            connection._authorization_header(), "Bearer " + LOCAL_CREDENTIAL
        )
        self.assertEqual(len(server.requests), 1)
        request = server.requests[0]
        self.assertEqual(request["method"], "GET")
        self.assertEqual(request["path"], "/v1/handshake")
        self.assertEqual(request["headers"].get("x-forgel-api-version"), "1")
        self.assertNotIn("authorization", request["headers"])
        self.assertNotIn(LOCAL_CREDENTIAL, request["raw"].decode("iso-8859-1"))
        self.assertNotIn(LOCAL_CREDENTIAL, repr(connection))
        self.assertNotIn(LOCAL_CREDENTIAL, str(connection))

    def test_default_engine_home_is_the_users_engine_home(self) -> None:
        root = self.make_root()
        userhome = root / "user"
        home = userhome / ".forgel"
        server = self.local_daemon(home)
        self.write_local(home, port=server.port)

        with _environment(HOME=str(userhome), FORGEL_HOME=None):
            connection = sdk.connect()

        self.assertEqual(connection.engine_home, home.resolve())

    def test_configured_engine_home_environment_is_used_by_default(self) -> None:
        root = self.make_root()
        home = root / "configured"
        server = self.local_daemon(home)
        self.write_local(home, port=server.port)

        with _environment(FORGEL_HOME=str(home)):
            connection = sdk.connect()

        self.assertEqual(connection.engine_home, home.resolve())

    def test_explicit_engine_home_overrides_the_default(self) -> None:
        root = self.make_root()
        named = root / "named"
        server = self.local_daemon(named)
        self.write_local(named, port=server.port)
        other = root / "other"

        with _environment(FORGEL_HOME=str(other)):
            connection = sdk.connect(engine_home=named)

        self.assertEqual(connection.engine_home, named.resolve())
        self.assertEqual(len(server.requests), 1)

    def test_refuses_local_material_not_private_to_the_current_user(self) -> None:
        root = self.make_root()
        for label, endpoint_mode, token_mode in (
            ("both", 0o644, 0o644),
            ("endpoint", 0o644, 0o600),
            ("credential", 0o600, 0o644),
        ):
            with self.subTest(material=label):
                home = root / label
                server = self.start_server(lambda request: None)
                self.write_local(
                    home,
                    port=server.port,
                    endpoint_mode=endpoint_mode,
                    token_mode=token_mode,
                    home_mode=0o755,
                )
                with self.assertRaises(
                    sdk.RefusedLocalAccessFailure
                ) as context:
                    sdk.connect(engine_home=home)
                error = context.exception
                self.assertEqual(
                    error.category, sdk.FailureCategory.REFUSED_LOCAL_ACCESS
                )
                self.assertIsInstance(error, sdk.DaemonUnavailableFailure)
                self.assertIn("private", error.message.lower())
                self.assertIn("refus", error.message.lower())
                self.assert_secret_absent(LOCAL_CREDENTIAL, error)
                self.assert_no_connections(server)

    def test_accepts_private_access_files_inside_a_private_folder(self) -> None:
        root = self.make_root()
        home = root / "home"
        server = self.local_daemon(home)
        self.write_local(
            home,
            port=server.port,
            endpoint_mode=0o644,
            token_mode=0o644,
            home_mode=0o700,
        )

        connection = sdk.connect(engine_home=home)

        self.assertEqual(connection.mode, "local")

    def test_refuses_non_loopback_recorded_address_without_connecting(self) -> None:
        root = self.make_root()
        for index, address in enumerate(
            ("0.0.0.0", "192.0.2.10", "", "bad/host")
        ):
            with self.subTest(address=address):
                home = root / f"home-{index}"
                server = self.start_server(lambda request: None)
                self.write_local(home, address=address, port=server.port)
                with self.assertRaises(
                    sdk.RefusedLocalAccessFailure
                ) as context:
                    sdk.connect(engine_home=home)
                error = context.exception
                self.assertEqual(
                    error.category, sdk.FailureCategory.REFUSED_LOCAL_ACCESS
                )
                self.assertIsInstance(error, sdk.DaemonUnavailableFailure)
                self.assertIn("not local to the machine", error.message.lower())
                self.assertIn("unavailable", error.message.lower())
                self.assertIn("refus", error.message.lower())
                self.assert_secret_absent(LOCAL_CREDENTIAL, error)
                self.assert_no_connections(server)

    def test_refuses_recorded_address_not_local_to_the_machine_without_connecting(
        self,
    ) -> None:
        root = self.make_root()
        for index, address in enumerate(
            ("192.0.2.10", "203.0.113.5", "2001:db8::5")
        ):
            with self.subTest(address=address):
                home = root / f"home-{index}"
                server = self.start_server(lambda request: None)
                self.write_local(home, address=address, port=server.port)
                with self.assertRaises(
                    sdk.RefusedLocalAccessFailure
                ) as context:
                    sdk.connect(engine_home=home)
                error = context.exception
                self.assertEqual(
                    error.category, sdk.FailureCategory.REFUSED_LOCAL_ACCESS
                )
                self.assertIsInstance(error, sdk.DaemonUnavailableFailure)
                self.assertIn("not local to the machine", error.message.lower())
                self.assertIn("unavailable", error.message.lower())
                self.assertIn("refus", error.message.lower())
                self.assertIn(address, error.message)
                self.assert_secret_absent(LOCAL_CREDENTIAL, error)
                self.assert_no_connections(server)

    def test_connects_to_local_daemon_recorded_under_a_local_name(self) -> None:
        root = self.make_root()
        home = root / "home"
        server = self.local_daemon(home)
        self.write_local(home, address="localhost", port=server.port)

        connection = sdk.connect(engine_home=home)

        self.assertEqual(connection.mode, "local")
        self.assertFalse(connection.is_remote)
        self.assertEqual(connection.engine_home, home.resolve())
        self.assertEqual(connection.base_url, f"http://localhost:{server.port}")
        self.assertEqual(connection.instance, _home_instance(home))
        self.assertEqual(connection.api_version, 1)
        self.assertEqual(
            connection._authorization_header(), "Bearer " + LOCAL_CREDENTIAL
        )
        self.assertNotIn(LOCAL_CREDENTIAL, repr(connection))
        self.assertNotIn(LOCAL_CREDENTIAL, str(connection))
        self.assertEqual(len(server.requests), 1)
        request = server.requests[0]
        self.assertEqual(request["method"], "GET")
        self.assertEqual(request["path"], "/v1/handshake")
        self.assertNotIn("authorization", request["headers"])
        self.assertNotIn(LOCAL_CREDENTIAL, request["raw"].decode("iso-8859-1"))

    def test_local_name_with_several_local_addresses_reaches_the_listening_one(
        self,
    ) -> None:
        root = self.make_root()
        home = root / "home"
        server = self.local_daemon(home)
        self.write_local(home, address="several.local", port=server.port)

        started = time.monotonic()
        with _name_resolves_to(
            "several.local",
            [
                (socket.AF_INET6, "::1"),
                (socket.AF_INET, "127.0.0.1"),
            ],
        ):
            connection = sdk.connect(engine_home=home, timeout=2.0)
        elapsed = time.monotonic() - started

        self.assertEqual(connection.mode, "local")
        self.assertFalse(connection.is_remote)
        self.assertEqual(connection.base_url, f"http://several.local:{server.port}")
        self.assertEqual(connection.instance, _home_instance(home))
        self.assertEqual(connection.api_version, 1)
        self.assertLess(elapsed, 2.0)
        self.assertEqual(len(server.requests), 1)

    def test_refuses_name_resolving_outside_the_machine_before_connecting(
        self,
    ) -> None:
        root = self.make_root()
        cases = (
            ("outside-only", [(socket.AF_INET, "192.0.2.10")]),
            (
                "mixed",
                [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET, "192.0.2.10")],
            ),
        )
        for index, (label, addresses) in enumerate(cases):
            with self.subTest(resolution=label):
                home = root / f"home-{index}"
                server = self.start_server(lambda request: None)
                self.write_local(
                    home, address="outside.local", port=server.port
                )
                with _name_resolves_to("outside.local", addresses):
                    with self.assertRaises(
                        sdk.RefusedLocalAccessFailure
                    ) as context:
                        sdk.connect(engine_home=home)
                error = context.exception
                self.assertEqual(
                    error.category, sdk.FailureCategory.REFUSED_LOCAL_ACCESS
                )
                self.assertIsInstance(error, sdk.DaemonUnavailableFailure)
                self.assertIn("not local to the machine", error.message.lower())
                self.assertIn("refus", error.message.lower())
                self.assert_secret_absent(LOCAL_CREDENTIAL, error)
                self.assert_no_connections(server)

    def test_refuses_local_name_that_cannot_be_resolved_before_connecting(
        self,
    ) -> None:
        root = self.make_root()
        home = root / "home"
        server = self.start_server(lambda request: None)
        self.write_local(home, address="unresolvable.local", port=server.port)
        original = socket.getaddrinfo

        def fail_lookup(host, port, *args, **kwargs):
            if host == "unresolvable.local":
                raise socket.gaierror(socket.EAI_NONAME, "not resolvable")
            return original(host, port, *args, **kwargs)

        with mock.patch.object(
            socket, "getaddrinfo", side_effect=fail_lookup
        ):
            with self.assertRaises(sdk.RefusedLocalAccessFailure) as context:
                sdk.connect(engine_home=home)
        error = context.exception
        self.assertEqual(
            error.category, sdk.FailureCategory.REFUSED_LOCAL_ACCESS
        )
        self.assertIsInstance(error, sdk.DaemonUnavailableFailure)
        self.assertIn("not local to the machine", error.message.lower())
        self.assertIn("refus", error.message.lower())
        self.assert_secret_absent(LOCAL_CREDENTIAL, error)
        self.assert_no_connections(server)

    def test_never_attempts_a_connection_outside_the_machine(self) -> None:
        root = self.make_root()
        original_connect = socket.socket.connect

        def run_case(index, label, address, resolution, expected_success):
            home = root / f"home-{index}"
            server = self.local_daemon(home)
            self.write_local(home, address=address, port=server.port)
            attempted: list[str] = []

            def recording_connect(sock, target):
                attempted.append(target[0])
                return original_connect(sock, target)

            with self.subTest(scenario=label):
                with mock.patch.object(
                    socket.socket, "connect", recording_connect
                ):
                    if resolution is None:
                        with contextlib.nullcontext():
                            connection = self._try_connect(
                                home, expected_success
                            )
                    else:
                        with _name_resolves_to(address, resolution):
                            connection = self._try_connect(
                                home, expected_success
                            )
                for target in attempted:
                    self.assertTrue(
                        _is_loopback_text(target),
                        f"connection attempted outside the machine: {target}",
                    )
                if expected_success:
                    self.assertIsNotNone(connection)
                    self.assertEqual(len(server.requests), 1)
                else:
                    self.assertIsNone(connection)
                    self.assertEqual(attempted, [])
                    self.assert_no_connections(server)

        run_case(0, "loopback", "127.0.0.1", None, True)
        run_case(1, "outside-address", "192.0.2.10", None, False)
        run_case(
            2,
            "local-name",
            "localname.local",
            [(socket.AF_INET6, "::1"), (socket.AF_INET, "127.0.0.1")],
            True,
        )
        run_case(
            3,
            "outside-name",
            "outside.local",
            [(socket.AF_INET, "192.0.2.10")],
            False,
        )
        run_case(
            4,
            "mixed-name",
            "mixed.local",
            [(socket.AF_INET, "127.0.0.1"), (socket.AF_INET, "192.0.2.10")],
            False,
        )

    def _try_connect(self, home: pathlib.Path, expected_success: bool):
        try:
            connection = sdk.connect(engine_home=home, timeout=2.0)
        except sdk.ConnectionFailure:
            if expected_success:
                raise
            return None
        if not expected_success:
            self.fail("the connection unexpectedly succeeded")
        return connection

    def test_local_name_refuses_non_private_material_before_connecting(
        self,
    ) -> None:
        root = self.make_root()
        home = root / "home"
        server = self.start_server(lambda request: None)
        self.write_local(
            home,
            address="localhost",
            port=server.port,
            endpoint_mode=0o644,
            home_mode=0o755,
        )
        with self.assertRaises(sdk.RefusedLocalAccessFailure) as context:
            sdk.connect(engine_home=home)
        error = context.exception
        self.assertIn("private", error.message.lower())
        self.assertIn("refus", error.message.lower())
        self.assert_secret_absent(LOCAL_CREDENTIAL, error)
        self.assert_no_connections(server)

    def test_local_name_confirms_the_listener_before_sending_the_credential(
        self,
    ) -> None:
        root = self.make_root()
        scenarios = (
            (
                "other-daemon",
                lambda request: _json_response(
                    200, _handshake_payload("0" * 24)
                ),
            ),
            (
                "not-the-daemon",
                lambda request: _json_response(
                    404, _error_payload("malformed_request", "not here")
                ),
            ),
        )
        for index, (label, responder) in enumerate(scenarios):
            with self.subTest(listener=label):
                home = root / f"home-{index}"
                server = self.start_server(responder)
                self.write_local(
                    home, address="localhost", port=server.port
                )
                with self.assertRaises(
                    sdk.DaemonUnavailableFailure
                ) as context:
                    sdk.connect(engine_home=home)
                error = context.exception
                self.assertEqual(
                    error.category, sdk.FailureCategory.DAEMON_UNAVAILABLE
                )
                self.assertNotIsInstance(error, sdk.RefusedLocalAccessFailure)
                self.assertEqual(len(server.requests), 1)
                request = server.requests[0]
                self.assertNotIn("authorization", request["headers"])
                self.assertNotIn(
                    LOCAL_CREDENTIAL, request["raw"].decode("iso-8859-1")
                )
                self.assert_secret_absent(LOCAL_CREDENTIAL, error)

    def test_local_name_silent_listener_fails_within_the_bounded_wait(
        self,
    ) -> None:
        root = self.make_root()
        home = root / "home"
        server = self.start_server(lambda request: None)
        self.write_local(home, address="localhost", port=server.port)

        started = time.monotonic()
        with self.assertRaises(sdk.DaemonUnavailableFailure) as context:
            sdk.connect(engine_home=home, timeout=0.25)
        elapsed = time.monotonic() - started

        self.assertEqual(
            context.exception.category, sdk.FailureCategory.DAEMON_UNAVAILABLE
        )
        self.assertLess(elapsed, 2.0)
        self.assertGreaterEqual(server.connections, 1)
        self.assertIn("did not answer", context.exception.message.lower())
        self.assert_secret_absent(LOCAL_CREDENTIAL, context.exception)
        for request in server.requests:
            self.assertNotIn(
                LOCAL_CREDENTIAL, request["raw"].decode("iso-8859-1")
            )

    def test_local_name_with_nothing_listening_reports_unavailable_without_starting_one(
        self,
    ) -> None:
        root = self.make_root()
        home = root / "home"
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind(("127.0.0.1", 0))
            free_port = probe.getsockname()[1]
        finally:
            probe.close()
        self.write_local(home, address="empty.local", port=free_port)

        started = time.monotonic()
        with _name_resolves_to(
            "empty.local", [(socket.AF_INET, "127.0.0.1")]
        ), mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("started a process")
        ), mock.patch.object(
            subprocess, "run", side_effect=AssertionError("started a process")
        ), mock.patch.object(
            os, "system", side_effect=AssertionError("ran a command")
        ), mock.patch.object(
            os, "popen", side_effect=AssertionError("ran a command")
        ):
            with self.assertRaises(sdk.DaemonUnavailableFailure) as context:
                sdk.connect(engine_home=home, timeout=0.5)
        elapsed = time.monotonic() - started

        error = context.exception
        self.assertEqual(
            error.category, sdk.FailureCategory.DAEMON_UNAVAILABLE
        )
        self.assertNotIsInstance(error, sdk.RefusedLocalAccessFailure)
        self.assertLess(elapsed, 2.0)
        self.assertIn("unavailable", error.message.lower())
        self.assertIn("does not start a daemon", error.message)
        self.assert_secret_absent(LOCAL_CREDENTIAL, error)

    def test_missing_or_unusable_local_material_reports_unavailable(self) -> None:
        root = self.make_root()
        missing_home = root / "missing"
        server = self.start_server(lambda request: None)
        self.write_local(missing_home, port=server.port, write_endpoint=False, write_token=False)
        with self.assertRaises(sdk.DaemonUnavailableFailure) as context:
            sdk.connect(engine_home=missing_home)
        error = context.exception
        self.assertEqual(error.category, sdk.FailureCategory.DAEMON_UNAVAILABLE)
        self.assertNotIsInstance(error, sdk.RefusedLocalAccessFailure)
        self.assertIn("unavailable", error.message.lower())
        self.assertIn("does not start a daemon", error.message)
        self.assert_no_connections(server)

        with self.subTest(material="absent-home"):
            with self.assertRaises(sdk.DaemonUnavailableFailure):
                sdk.connect(engine_home=root / "never-created")

        cases = (
            ("no-token", {"write_token": False}),
            ("empty-token", {"credential": ""}),
            ("bad-json", {"endpoint_content": "not json\n"}),
            ("not-object", {"endpoint_content": "[1, 2]\n"}),
            ("zero-port", {"port": 0}),
            ("high-port", {"port": 70000}),
            ("text-port", {"endpoint_content": '{"address": "127.0.0.1", "port": "80"}\n'}),
            ("bool-port", {"endpoint_content": '{"address": "127.0.0.1", "port": true}\n'}),
        )
        for label, overrides in cases:
            with self.subTest(material=label):
                home = root / label
                options = {"port": server.port}
                options.update(overrides)
                if options.get("credential") == "":
                    home.mkdir(parents=True, exist_ok=True)
                    self.write_local(home, port=server.port)
                    token = home / "daemon.token"
                    token.write_text("\n", encoding="utf-8")
                    os.chmod(token, 0o600)
                else:
                    self.write_local(home, **options)
                with self.assertRaises(
                    sdk.RefusedLocalAccessFailure
                ) as context:
                    sdk.connect(engine_home=home)
                self.assertEqual(
                    context.exception.category,
                    sdk.FailureCategory.REFUSED_LOCAL_ACCESS,
                )
                self.assertIsInstance(
                    context.exception, sdk.DaemonUnavailableFailure
                )
                self.assertIn("refus", context.exception.message.lower())
                self.assert_secret_absent(LOCAL_CREDENTIAL, context.exception)
        self.assert_no_connections(server)

    def test_identity_is_confirmed_before_the_credential_is_ever_sent(self) -> None:
        root = self.make_root()
        scenarios = (
            (
                "other-daemon",
                lambda request: _json_response(
                    200, _handshake_payload("0" * 24)
                ),
            ),
            (
                "not-the-daemon",
                lambda request: _json_response(
                    200, {"type": "service", "ok": True, "instance": "x"}
                ),
            ),
            (
                "http-error",
                lambda request: _json_response(
                    404, _error_payload("malformed_request", "not here")
                ),
            ),
            (
                "not-json",
                lambda request: (
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nnope"
                ),
            ),
        )
        for index, (label, responder) in enumerate(scenarios):
            with self.subTest(listener=label):
                home = root / f"home-{index}"
                server = self.start_server(responder)
                self.write_local(home, port=server.port)
                with self.assertRaises(
                    sdk.DaemonUnavailableFailure
                ) as context:
                    sdk.connect(engine_home=home)
                error = context.exception
                self.assertEqual(
                    error.category, sdk.FailureCategory.DAEMON_UNAVAILABLE
                )
                self.assertEqual(len(server.requests), 1)
                request = server.requests[0]
                self.assertNotIn("authorization", request["headers"])
                raw = request["raw"].decode("iso-8859-1")
                self.assertNotIn(LOCAL_CREDENTIAL, raw)
                self.assert_secret_absent(LOCAL_CREDENTIAL, error)

    def test_no_daemon_reports_unavailable_without_starting_one(self) -> None:
        root = self.make_root()
        home = root / "home"
        home.mkdir()
        with mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("started a process")
        ), mock.patch.object(
            subprocess, "run", side_effect=AssertionError("started a process")
        ), mock.patch.object(
            os, "system", side_effect=AssertionError("ran a command")
        ), mock.patch.object(
            os, "popen", side_effect=AssertionError("ran a command")
        ):
            with self.assertRaises(sdk.DaemonUnavailableFailure) as context:
                sdk.connect(engine_home=home)
        self.assertEqual(
            context.exception.category, sdk.FailureCategory.DAEMON_UNAVAILABLE
        )
        self.assertIn("does not start a daemon", context.exception.message)
        self.assertEqual(list(home.iterdir()), [])

    def test_silent_listener_fails_within_the_bounded_wait(self) -> None:
        root = self.make_root()
        home = root / "home"
        server = self.start_server(lambda request: None)
        self.write_local(home, port=server.port)

        started = time.monotonic()
        with self.assertRaises(sdk.DaemonUnavailableFailure) as context:
            sdk.connect(engine_home=home, timeout=0.25)
        elapsed = time.monotonic() - started

        self.assertEqual(
            context.exception.category, sdk.FailureCategory.DAEMON_UNAVAILABLE
        )
        self.assertLess(elapsed, 2.0)
        self.assertGreaterEqual(server.connections, 1)
        self.assertIn("did not answer", context.exception.message.lower())
        self.assert_secret_absent(LOCAL_CREDENTIAL, context.exception)
        for request in server.requests:
            self.assertNotIn(LOCAL_CREDENTIAL, request["raw"].decode("iso-8859-1"))

    def test_timeout_must_be_a_positive_finite_number(self) -> None:
        root = self.make_root()
        home = root / "home"
        self.write_local(home)
        for value in (0, -1, float("inf"), float("nan"), True, "1"):
            with self.subTest(timeout=value):
                with self.assertRaises(ValueError):
                    sdk.connect(engine_home=home, timeout=value)


class RemoteValidationTests(_ConnectionTestCase):
    def test_malformed_remote_addresses_refused_before_connecting(self) -> None:
        server = self.start_server(lambda request: None)
        port = server.port
        cases = (
            (f"http://127.0.0.1:{port}", "https"),
            (f"ftp://127.0.0.1:{port}", "https"),
            (f"https://127.0.0.1:{port}/some/path", "path"),
            (f"https://127.0.0.1:{port}/", "path"),
            (f"https://127.0.0.1:{port}?x=1", "query"),
            (f"https://127.0.0.1:{port}?", "query"),
            (f"https://127.0.0.1:{port}#part", "fragment"),
            (f"https://alice:topsecretpw@127.0.0.1:{port}", "user name or password"),
            (f"https://alice@127.0.0.1:{port}", "user name or password"),
            ("https://", "host"),
            ("https://:443", "host"),
            (f"https://bad host:{port}", "host"),
            ("https://127.0.0.1:notaport", "port"),
            ("https://127.0.0.1:70000", "port"),
            ("https://127.0.0.1:0", "port"),
            ("https://127.0.0.1:", "port"),
            ("https://[::1", "address"),
            ("not a url", "host"),
        )
        for address, keyword in cases:
            with self.subTest(address=address):
                with self.assertRaises(
                    sdk.InvalidRemoteAddressFailure
                ) as context:
                    sdk.connect(
                        remote_address=address,
                        token=REMOTE_TOKEN,
                        timeout=0.5,
                    )
                error = context.exception
                self.assertEqual(
                    error.category, sdk.FailureCategory.INVALID_REMOTE_ADDRESS
                )
                self.assertIn(keyword, error.message.lower())
                self.assert_secret_absent(REMOTE_TOKEN, error)
                self.assert_secret_absent("topsecretpw", error)
                self.assert_secret_absent("alice", error)
        self.assert_no_connections(server)

    def test_missing_remote_settings_refused_without_any_connection(self) -> None:
        root = self.make_root()
        remote_server = self.start_server(lambda request: None)
        local_server = self.start_server(lambda request: None)
        local_home = root / "local"
        self.write_local(
            local_home,
            port=local_server.port,
            endpoint_mode=0o644,
            token_mode=0o644,
            home_mode=0o755,
        )

        with _environment(FORGEL_HOME=str(local_home)):
            with self.subTest(case="address-without-token"):
                with self.assertRaises(
                    sdk.MissingRemoteSettingFailure
                ) as context:
                    sdk.connect(
                        remote_address=f"https://127.0.0.1:{remote_server.port}",
                        timeout=0.5,
                    )
                self.assertEqual(
                    context.exception.category,
                    sdk.FailureCategory.MISSING_REMOTE_SETTING,
                )
                self.assertIn("token", context.exception.message.lower())
                self.assertIn("missing", context.exception.message.lower())
            with self.subTest(case="empty-token"):
                with self.assertRaises(
                    sdk.MissingRemoteSettingFailure
                ) as context:
                    sdk.connect(
                        remote_address=f"https://127.0.0.1:{remote_server.port}",
                        token="",
                        timeout=0.5,
                    )
                self.assertIn("token", context.exception.message.lower())
            with self.subTest(case="token-without-address"):
                with self.assertRaises(
                    sdk.MissingRemoteSettingFailure
                ) as context:
                    sdk.connect(token=REMOTE_TOKEN, timeout=0.5)
                self.assertEqual(
                    context.exception.category,
                    sdk.FailureCategory.MISSING_REMOTE_SETTING,
                )
                self.assertIn("address", context.exception.message.lower())
                self.assertIn("missing", context.exception.message.lower())
                self.assert_secret_absent(REMOTE_TOKEN, context.exception)
            with self.subTest(case="empty-address"):
                with self.assertRaises(
                    sdk.MissingRemoteSettingFailure
                ) as context:
                    sdk.connect(
                        remote_address="", token=REMOTE_TOKEN, timeout=0.5
                    )
                self.assertIn("address", context.exception.message.lower())
                self.assert_secret_absent(REMOTE_TOKEN, context.exception)

        self.assert_no_connections(remote_server)
        self.assert_no_connections(local_server)

    def test_unusable_token_refused_before_connecting(self) -> None:
        server = self.start_server(lambda request: None)
        address = f"https://127.0.0.1:{server.port}"
        tokens = (
            "secret token value",
            "secret\ttoken\tvalue",
            "secret\ntoken\nvalue",
            "secret\rtoken",
            "secret\x00token",
            "secret\x7ftoken",
            "secret-tökén-value",
        )
        for token in tokens:
            with self.subTest(token=token):
                with self.assertRaises(
                    sdk.InvalidRemoteTokenFailure
                ) as context:
                    sdk.connect(
                        remote_address=address,
                        token=token,
                        timeout=0.5,
                    )
                error = context.exception
                self.assertEqual(
                    error.category, sdk.FailureCategory.INVALID_REMOTE_TOKEN
                )
                self.assertIn("token", error.message.lower())
                self.assertIn("unusable", error.message.lower())
                self.assert_secret_absent(token, error)
        self.assert_no_connections(server)


class RemoteTlsTests(_ConnectionTestCase):
    def tls_server(self, responder, *, bind=("127.0.0.1", 0)) -> _Server:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(self.certificate), str(self.key))
        return self.start_server(responder, tls_context=context, bind=bind)

    def test_remote_connection_verifies_peer_and_sends_token_over_tls(self) -> None:
        server = self.tls_server(
            lambda request: _json_response(
                200, _handshake_payload("remote-instance-id")
            )
        )
        with _trusted(self.certificate):
            connection = sdk.connect(
                remote_address=f"https://localhost:{server.port}",
                token=REMOTE_TOKEN,
                timeout=2.0,
            )

        self.assertEqual(connection.mode, "remote")
        self.assertTrue(connection.is_remote)
        self.assertIsNone(connection.engine_home)
        self.assertEqual(connection.instance, "remote-instance-id")
        self.assertEqual(connection.api_version, 1)
        self.assertEqual(
            connection.base_url, f"https://localhost:{server.port}"
        )
        self.assertEqual(
            connection._authorization_header(), "Bearer " + REMOTE_TOKEN
        )
        self.assert_secret_absent(REMOTE_TOKEN, connection)
        self.assertEqual(server.handshakes, 1)
        self.assertEqual(len(server.requests), 1)
        request = server.requests[0]
        self.assertEqual(request["method"], "GET")
        self.assertEqual(request["path"], "/v1/handshake")
        self.assertEqual(request["headers"].get("x-forgel-api-version"), "1")
        self.assertEqual(
            request["headers"].get("authorization"), "Bearer " + REMOTE_TOKEN
        )
        self.assertEqual(
            request["headers"].get("host"), f"localhost:{server.port}"
        )

    def test_untrusted_peer_certificate_refuses_without_sending_the_token(self) -> None:
        server = self.tls_server(
            lambda request: _json_response(
                200, _handshake_payload("remote-instance-id")
            )
        )
        with _untrusted():
            with self.assertRaises(sdk.UnverifiedPeerFailure) as context:
                sdk.connect(
                    remote_address=f"https://127.0.0.1:{server.port}",
                    token=REMOTE_TOKEN,
                    timeout=2.0,
                )
        error = context.exception
        self.assertEqual(error.category, sdk.FailureCategory.UNVERIFIED_PEER)
        self.assertIn("verif", error.message.lower())
        self.assertIn("access token", error.message.lower())
        self.assert_secret_absent(REMOTE_TOKEN, error)
        self.assertEqual(server.requests, [])
        self.assertNotIn(REMOTE_TOKEN, server.raw_text())

    def test_hostname_mismatch_refuses_without_sending_the_token(self) -> None:
        server = self.tls_server(
            lambda request: _json_response(
                200, _handshake_payload("remote-instance-id")
            ),
            bind=("::", 0),
        )
        with _trusted(self.certificate):
            with self.assertRaises(sdk.UnverifiedPeerFailure) as context:
                sdk.connect(
                    remote_address=f"https://[::ffff:127.0.0.1]:{server.port}",
                    token=REMOTE_TOKEN,
                    timeout=2.0,
                )
        error = context.exception
        self.assertEqual(error.category, sdk.FailureCategory.UNVERIFIED_PEER)
        self.assert_secret_absent(REMOTE_TOKEN, error)
        time.sleep(0.05)
        self.assertGreaterEqual(server.connections, 1)
        self.assertEqual(server.requests, [])
        self.assertNotIn(REMOTE_TOKEN, server.raw_text())

    def test_plaintext_peer_is_never_given_the_token(self) -> None:
        server = _Server(
            lambda request: None,
            immediate=b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
        )
        self.addCleanup(server.close)
        with _trusted(self.certificate):
            with self.assertRaises(sdk.UnverifiedPeerFailure) as context:
                sdk.connect(
                    remote_address=f"https://127.0.0.1:{server.port}",
                    token=REMOTE_TOKEN,
                    timeout=1.0,
                )
        error = context.exception
        self.assertEqual(error.category, sdk.FailureCategory.UNVERIFIED_PEER)
        self.assert_secret_absent(REMOTE_TOKEN, error)
        self.assertEqual(server.requests, [])
        self.assertNotIn(REMOTE_TOKEN, server.raw_text())

    def test_silent_tls_peer_fails_within_the_bounded_wait(self) -> None:
        raw_server = self.start_server(lambda request: None)
        started = time.monotonic()
        with _trusted(self.certificate):
            with self.assertRaises(sdk.DaemonUnavailableFailure) as context:
                sdk.connect(
                    remote_address=f"https://127.0.0.1:{raw_server.port}",
                    token=REMOTE_TOKEN,
                    timeout=0.25,
                )
        elapsed = time.monotonic() - started
        self.assertEqual(
            context.exception.category, sdk.FailureCategory.DAEMON_UNAVAILABLE
        )
        self.assertLess(elapsed, 2.0)
        self.assert_secret_absent(REMOTE_TOKEN, context.exception)
        self.assertNotIn(REMOTE_TOKEN, raw_server.raw_text())

    def test_daemon_refusals_report_the_daemons_own_code_and_message(self) -> None:
        cases = (
            (401, "unauthorized", "the request carries no valid remote access token"),
            (403, "remote_access_disabled", "remote access is disabled"),
            (403, "unprotected_channel", "the protected channel is not confirmed"),
            (403, "untrusted_peer", "the connection was not made on the daemon machine"),
        )
        for status, code, message in cases:
            with self.subTest(code=code):
                server = self.tls_server(
                    lambda request, status=status, code=code, message=message: (
                        _json_response(
                            status, _error_payload(code, message)
                        )
                    )
                )
                with _trusted(self.certificate):
                    with self.assertRaises(sdk.DaemonRefusedFailure) as context:
                        sdk.connect(
                            remote_address=f"https://localhost:{server.port}",
                            token=REMOTE_TOKEN,
                            timeout=2.0,
                        )
                error = context.exception
                self.assertEqual(
                    error.category, sdk.FailureCategory.DAEMON_REFUSED
                )
                self.assertEqual(error.code, code)
                self.assertEqual(error.message, message)
                self.assertIn(code, str(error))
                self.assertIn(message, str(error))
                self.assertEqual(len(server.requests), 1)
                self.assertEqual(
                    server.requests[0]["headers"].get("authorization"),
                    "Bearer " + REMOTE_TOKEN,
                )

    def test_daemon_message_cannot_disclose_the_access_token(self) -> None:
        server = self.tls_server(
            lambda request: _json_response(
                401,
                _error_payload(
                    "unauthorized", f"the token {REMOTE_TOKEN} was revoked"
                ),
            )
        )
        with _trusted(self.certificate):
            with self.assertRaises(sdk.DaemonRefusedFailure) as context:
                sdk.connect(
                    remote_address=f"https://localhost:{server.port}",
                    token=REMOTE_TOKEN,
                    timeout=2.0,
                )
        error = context.exception
        self.assertEqual(error.code, "unauthorized")
        self.assert_secret_absent(REMOTE_TOKEN, error)
        self.assertIn("[redacted]", error.message)

    def test_remote_attempt_never_reads_local_material_or_addresses_a_local_daemon(
        self,
    ) -> None:
        root = self.make_root()
        local_server = self.start_server(lambda request: None)
        local_home = root / "local"
        self.write_local(
            local_home,
            port=local_server.port,
            endpoint_mode=0o644,
            token_mode=0o644,
            home_mode=0o755,
        )
        remote_server = self.tls_server(
            lambda request: _json_response(
                200, _handshake_payload("remote-instance-id")
            )
        )

        with _environment(FORGEL_HOME=str(local_home)):
            with self.subTest(case="valid-remote"):
                with _trusted(self.certificate):
                    connection = sdk.connect(
                        remote_address=f"https://localhost:{remote_server.port}",
                        token=REMOTE_TOKEN,
                        timeout=2.0,
                    )
                self.assertTrue(connection.is_remote)
                self.assertIsNone(connection.engine_home)
            with self.subTest(case="missing-token"):
                with self.assertRaises(sdk.MissingRemoteSettingFailure):
                    sdk.connect(
                        remote_address=f"https://localhost:{remote_server.port}",
                        timeout=0.5,
                    )
            with self.subTest(case="unusable-token"):
                with self.assertRaises(sdk.InvalidRemoteTokenFailure):
                    sdk.connect(
                        remote_address=f"https://localhost:{remote_server.port}",
                        token="bad token",
                        timeout=0.5,
                    )

        self.assert_no_connections(local_server)


class BoundaryTests(_ConnectionTestCase):
    def test_categories_are_distinguishable_and_stable(self) -> None:
        expected = {
            "daemon_unavailable",
            "refused_local_access",
            "invalid_remote_address",
            "missing_remote_setting",
            "invalid_remote_token",
            "unverified_peer",
            "daemon_refused",
        }
        values = {category.value for category in sdk.FailureCategory}
        self.assertEqual(values, expected)
        self.assertEqual(
            len(values), len(list(sdk.FailureCategory))
        )
        self.assertEqual(
            sdk.DaemonUnavailableFailure("x").category,
            sdk.FailureCategory.DAEMON_UNAVAILABLE,
        )
        self.assertEqual(
            sdk.RefusedLocalAccessFailure("x").category,
            sdk.FailureCategory.REFUSED_LOCAL_ACCESS,
        )
        self.assertIsInstance(
            sdk.RefusedLocalAccessFailure("x"), sdk.DaemonUnavailableFailure
        )
        self.assertEqual(
            sdk.InvalidRemoteAddressFailure("x").category,
            sdk.FailureCategory.INVALID_REMOTE_ADDRESS,
        )
        self.assertEqual(
            sdk.MissingRemoteSettingFailure("x").category,
            sdk.FailureCategory.MISSING_REMOTE_SETTING,
        )
        self.assertEqual(
            sdk.InvalidRemoteTokenFailure("x").category,
            sdk.FailureCategory.INVALID_REMOTE_TOKEN,
        )
        self.assertEqual(
            sdk.UnverifiedPeerFailure("x").category,
            sdk.FailureCategory.UNVERIFIED_PEER,
        )
        refused = sdk.DaemonRefusedFailure("unauthorized", "denied")
        self.assertEqual(
            refused.category, sdk.FailureCategory.DAEMON_REFUSED
        )
        self.assertEqual(refused.code, "unauthorized")
        self.assertEqual(refused.message, "denied")

    def test_connections_need_no_engine_and_invoke_no_command(self) -> None:
        root = self.make_root()
        home = root / "home"
        local_server = self.local_daemon(home)
        self.write_local(home, port=local_server.port)

        tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls_context.load_cert_chain(str(self.certificate), str(self.key))
        remote_server = self.start_server(
            lambda request: _json_response(
                200, _handshake_payload("remote-instance-id")
            ),
            tls_context=tls_context,
        )
        original_import = builtins.__import__

        def guarded_import(name, *args, **kwargs):
            if name == "forgel" or name.startswith("forgel."):
                raise ImportError(f"engine module {name!r} is not loadable")
            return original_import(name, *args, **kwargs)

        with mock.patch.object(
            subprocess, "Popen", side_effect=AssertionError("started a process")
        ), mock.patch.object(
            subprocess, "run", side_effect=AssertionError("started a process")
        ), mock.patch.object(
            os, "system", side_effect=AssertionError("ran a command")
        ), mock.patch.object(
            os, "popen", side_effect=AssertionError("ran a command")
        ), mock.patch("builtins.__import__", side_effect=guarded_import):
            local_connection = sdk.connect(engine_home=home)
            with _trusted(self.certificate):
                remote_connection = sdk.connect(
                    remote_address=f"https://localhost:{remote_server.port}",
                    token=REMOTE_TOKEN,
                    timeout=2.0,
                )
        self.assertEqual(local_connection.mode, "local")
        self.assertEqual(remote_connection.mode, "remote")
        self.assertFalse(
            any(
                name == "forgel" or name.startswith("forgel.")
                for name in sys.modules
            )
        )


if __name__ == "__main__":
    unittest.main()
