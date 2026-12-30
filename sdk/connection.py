"""Establish an authorized connection to a local or a remote Forgel daemon.

Same-machine access needs nothing configured by the caller: the daemon records
its local interface and its per-user local credential in the engine home, and
the library uses them automatically only when they are private to the current
operating-system user and name an address on this machine, either directly or
through a local name that resolves only to addresses on this machine. Only
addresses on this machine are ever contacted; a recorded interface that cannot
be shown to belong only to this machine is refused before anything is
contacted. The listener is confirmed with the contract's handshake before the
credential is ever sent.

Remote access is explicit: the caller supplies the daemon's protected-channel
address behind its TLS-terminating reverse proxy and an access token. The peer
identity is verified through the protected channel's certificate and host-name
verification before the token is transmitted, and the token travels only over
that verified channel.

The library never starts, stops, restarts or reconfigures a daemon and never
depends on engine internals or the engine command line.
"""

from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import os
import socket
import ssl
import stat
import threading
import time
from collections.abc import Mapping
from enum import StrEnum
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

API_VERSION = 1
VERSION_HEADER = "X-Forgel-Api-Version"
AUTHORIZATION_HEADER = "Authorization"
HANDSHAKE_PATH = "/v1/handshake"
ENDPOINT_FILE = "daemon.endpoint"
CREDENTIAL_FILE = "daemon.token"
DEFAULT_TIMEOUT = 10.0
DEFAULT_HTTPS_PORT = 443
MAX_HEADER_BYTES = 65536
MAX_BODY_BYTES = 16 * 1024 * 1024


class FailureCategory(StrEnum):
    """Stable machine-readable category of every connection failure."""

    DAEMON_UNAVAILABLE = "daemon_unavailable"
    REFUSED_LOCAL_ACCESS = "refused_local_access"
    INVALID_REMOTE_ADDRESS = "invalid_remote_address"
    MISSING_REMOTE_SETTING = "missing_remote_setting"
    INVALID_REMOTE_TOKEN = "invalid_remote_token"
    UNVERIFIED_PEER = "unverified_peer"
    DAEMON_REFUSED = "daemon_refused"


class ConnectionFailure(Exception):
    """Base class of every failure to establish an authorized connection."""

    category: FailureCategory = FailureCategory.DAEMON_UNAVAILABLE

    def __init__(self, message: str) -> None:
        self.message = str(message)
        super().__init__(self.message)


class DaemonUnavailableFailure(ConnectionFailure):
    """No daemon answered, or the listener did not answer as the daemon."""

    category = FailureCategory.DAEMON_UNAVAILABLE


class RefusedLocalAccessFailure(DaemonUnavailableFailure):
    """The local access material is not usable for the current user."""

    category = FailureCategory.REFUSED_LOCAL_ACCESS


class InvalidRemoteAddressFailure(ConnectionFailure):
    """The remote address is not an https host[:port] address."""

    category = FailureCategory.INVALID_REMOTE_ADDRESS


class MissingRemoteSettingFailure(ConnectionFailure):
    """A remote address or a remote access token is missing."""

    category = FailureCategory.MISSING_REMOTE_SETTING


class InvalidRemoteTokenFailure(ConnectionFailure):
    """The remote access token cannot travel as a bearer credential."""

    category = FailureCategory.INVALID_REMOTE_TOKEN


class UnverifiedPeerFailure(ConnectionFailure):
    """The protected channel's peer identity was not verified."""

    category = FailureCategory.UNVERIFIED_PEER


class DaemonRefusedFailure(ConnectionFailure):
    """The daemon refused the request with its own error code and message."""

    category = FailureCategory.DAEMON_REFUSED

    def __init__(self, code: str, message: str) -> None:
        self.code = str(code)
        super().__init__(message)

    def __str__(self) -> str:
        return (
            f"the daemon refused the request: {self.message} "
            f"(daemon error code: {self.code})"
        )


class Connection:
    """An authorized connection target for one local or remote daemon.

    The connection carries the verified endpoint and the authorization
    material later requests need. Its representation never discloses the
    credential or the access token.
    """

    __slots__ = (
        "mode",
        "base_url",
        "engine_home",
        "instance",
        "api_version",
        "_host",
        "_port",
        "_host_header",
        "_scheme",
        "_secret",
        "_ssl_context",
    )

    def __init__(
        self,
        *,
        mode: str,
        base_url: str,
        engine_home: Path | None,
        instance: str,
        api_version: Any,
        host: str,
        port: int,
        host_header: str,
        scheme: str,
        secret: str,
        ssl_context: ssl.SSLContext | None,
    ) -> None:
        self.mode = mode
        self.base_url = base_url
        self.engine_home = engine_home
        self.instance = instance
        self.api_version = api_version
        self._host = host
        self._port = port
        self._host_header = host_header
        self._scheme = scheme
        self._secret = secret
        self._ssl_context = ssl_context

    @property
    def is_remote(self) -> bool:
        return self.mode == "remote"

    def _authorization_header(self) -> str:
        """The bearer authorization value later requests carry."""

        return "Bearer " + self._secret

    def __repr__(self) -> str:
        if self.engine_home is not None:
            return (
                f"Connection(mode={self.mode!r}, base_url={self.base_url!r}, "
                f"engine_home={str(self.engine_home)!r})"
            )
        return f"Connection(mode={self.mode!r}, base_url={self.base_url!r})"

    def _open_transport(self, timeout: float) -> socket.socket:
        """Open the verified transport socket within the bounded wait."""

        deadline = time.monotonic() + timeout
        raw: socket.socket | None = None
        try:
            try:
                raw = _open_tcp(self._host, self._port, deadline)
            except (TimeoutError, socket.timeout):
                raise DaemonUnavailableFailure(
                    f"the daemon at {self.base_url} is unavailable: it did not "
                    f"accept a connection within {timeout:g} seconds"
                ) from None
            except OSError as exc:
                raise DaemonUnavailableFailure(
                    f"the daemon at {self.base_url} is unavailable: nothing "
                    f"accepted a connection ({exc.__class__.__name__}); the "
                    "library does not start a daemon"
                ) from None
            if self._scheme == "https":
                assert self._ssl_context is not None
                raw.settimeout(_remaining(deadline))
                try:
                    return self._ssl_context.wrap_socket(
                        raw, server_hostname=self._host
                    )
                except (TimeoutError, socket.timeout):
                    raise DaemonUnavailableFailure(
                        f"the daemon at {self.base_url} is unavailable: the "
                        "protected channel was not established within the "
                        f"bounded wait of {timeout:g} seconds"
                    ) from None
                except (ssl.SSLError, OSError):
                    raise DaemonUnavailableFailure(
                        f"the daemon at {self.base_url} is unavailable: the "
                        "protected channel could not be verified"
                    ) from None
            return raw
        except BaseException:
            if raw is not None:
                try:
                    raw.close()
                except OSError:
                    pass
            raise

    def _post(
        self, path: str, body: bytes, *, api_version: str
    ) -> tuple[int, dict[str, str], bytes]:
        """Send one JSON POST carrying the stated contract version.

        Establishing the socket is bounded; once the connection is
        established the reply is awaited without truncating the daemon's
        work.
        """

        connection = self._open_transport(DEFAULT_TIMEOUT)
        try:
            try:
                _send_post_request(
                    connection,
                    self._host_header,
                    path,
                    {
                        VERSION_HEADER: api_version,
                        AUTHORIZATION_HEADER: self._authorization_header(),
                    },
                    body,
                    None,
                )
                status, headers, reply = _read_http_response(connection, None)
            except _BadReply:
                raise DaemonUnavailableFailure(
                    f"the daemon at {self.base_url} is unavailable: the "
                    "listener does not answer as the daemon"
                ) from None
            except OSError as exc:
                raise DaemonUnavailableFailure(
                    f"the daemon at {self.base_url} is unavailable: the "
                    f"request failed ({exc.__class__.__name__})"
                ) from None
            return status, headers, reply
        finally:
            try:
                connection.close()
            except OSError:
                pass

    def _post_stream(
        self, path: str, body: bytes, *, api_version: str
    ) -> tuple[int, dict[str, str], "_HttpBodyReader"]:
        """Send one JSON POST and return its reply body as an incremental reader.

        Establishing the socket and receiving the reply head are bounded; once
        the daemon answers, reading the running operation's body has no
        deadline.
        """

        connection = self._open_transport(DEFAULT_TIMEOUT)
        try:
            head_deadline = time.monotonic() + DEFAULT_TIMEOUT
            try:
                _send_post_request(
                    connection,
                    self._host_header,
                    path,
                    {
                        VERSION_HEADER: api_version,
                        AUTHORIZATION_HEADER: self._authorization_header(),
                    },
                    body,
                    head_deadline,
                )
                status, headers, leftover = _read_http_head(
                    connection, head_deadline
                )
                reader = _HttpBodyReader(
                    connection,
                    headers,
                    leftover,
                    deadline=None,
                    max_bytes=None,
                )
            except (TimeoutError, socket.timeout):
                raise DaemonUnavailableFailure(
                    f"the daemon at {self.base_url} is unavailable: it did not "
                    "answer within the bounded wait of "
                    f"{DEFAULT_TIMEOUT:g} seconds"
                ) from None
            except _BadReply:
                raise DaemonUnavailableFailure(
                    f"the daemon at {self.base_url} is unavailable: the "
                    "listener does not answer as the daemon"
                ) from None
            except OSError as exc:
                raise DaemonUnavailableFailure(
                    f"the daemon at {self.base_url} is unavailable: the "
                    f"request failed ({exc.__class__.__name__})"
                ) from None
            connection.settimeout(None)
            return status, headers, reader
        except BaseException:
            try:
                connection.close()
            except OSError:
                pass
            raise

    def _get_stream(
        self, path: str, *, api_version: str
    ) -> tuple[int, dict[str, str], "_HttpBodyReader"]:
        """Send one GET and return its reply body as an incremental reader.

        Establishing the socket and receiving the reply head are bounded; once
        the daemon answers, reading the stream holds no deadline so the stream
        stays open until it ends or the caller releases it.
        """

        connection = self._open_transport(DEFAULT_TIMEOUT)
        try:
            head_deadline = time.monotonic() + DEFAULT_TIMEOUT
            try:
                _send_get_request(
                    connection,
                    self._host_header,
                    path,
                    {
                        VERSION_HEADER: api_version,
                        AUTHORIZATION_HEADER: self._authorization_header(),
                    },
                    head_deadline,
                )
                status, headers, leftover = _read_http_head(
                    connection, head_deadline
                )
                reader = _HttpBodyReader(
                    connection,
                    headers,
                    leftover,
                    deadline=None,
                    max_bytes=None,
                )
            except (TimeoutError, socket.timeout):
                raise DaemonUnavailableFailure(
                    f"the daemon at {self.base_url} is unavailable: it did not "
                    "answer within the bounded wait of "
                    f"{DEFAULT_TIMEOUT:g} seconds"
                ) from None
            except _BadReply:
                raise DaemonUnavailableFailure(
                    f"the daemon at {self.base_url} is unavailable: the "
                    "listener does not answer as the daemon"
                ) from None
            except OSError as exc:
                raise DaemonUnavailableFailure(
                    f"the daemon at {self.base_url} is unavailable: the "
                    f"request failed ({exc.__class__.__name__})"
                ) from None
            connection.settimeout(None)
            return status, headers, reader
        except BaseException:
            try:
                connection.close()
            except OSError:
                pass
            raise


def _redact(text: str, secrets: tuple[str, ...]) -> str:
    result = str(text)
    for secret in secrets:
        if secret:
            result = result.replace(secret, "[redacted]")
    return result


def _validate_timeout(timeout: float) -> float:
    if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
        raise ValueError("the connection timeout must be a number of seconds")
    value = float(timeout)
    if not math.isfinite(value) or value <= 0:
        raise ValueError(
            "the connection timeout must be a positive finite number of seconds"
        )
    return value


def _default_engine_home() -> Path:
    configured = os.environ.get("FORGEL_HOME")
    if configured:
        return Path(configured).expanduser()
    return Path.home() / ".forgel"


def _resolve_home(home: Path | str) -> Path:
    return Path(home).expanduser().resolve()


def _home_instance(home: Path) -> str:
    resolved = str(home)
    return hashlib.sha256(resolved.encode("utf-8")).hexdigest()[:24]


def _current_uid() -> int | None:
    getter = getattr(os, "geteuid", None)
    if getter is None:
        return None
    try:
        return int(getter())
    except OSError:
        return None


def _private_state(path: Path, label: str) -> tuple[str, str]:
    """Whether a local access file is private to the current user."""

    uid = _current_uid()
    try:
        info = os.lstat(path)
    except FileNotFoundError:
        return "absent", ""
    except OSError as exc:
        return "refused", (
            f"the {label} at {path} cannot be inspected ({exc}); "
            "refusing to connect"
        )
    if uid is None:
        return "refused", (
            f"the {label} at {path} cannot be verified as private to the "
            "current operating-system user on this platform; refusing to "
            "connect"
        )
    if not stat.S_ISREG(info.st_mode):
        return "refused", (
            f"the {label} at {path} is not a regular file; refusing to connect"
        )
    if info.st_uid != uid:
        return "refused", (
            f"the {label} at {path} is not owned by the current operating-system "
            "user; refusing to connect"
        )
    if (info.st_mode & 0o077) == 0:
        return "trusted", ""
    try:
        parent = os.lstat(path.parent)
    except OSError as exc:
        return "refused", (
            f"the {label} at {path} is not private to the current "
            f"operating-system user and its folder cannot be inspected "
            f"({exc}); refusing to connect"
        )
    if parent.st_uid == uid and (parent.st_mode & 0o077) == 0:
        return "trusted", ""
    return "refused", (
        f"the {label} at {path} is not private to the current operating-system "
        "user; refusing to connect"
    )


def _address_on_this_machine(address: str, scope_id: int = 0) -> bool:
    """Whether an address belongs to this machine."""

    try:
        parsed = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return False
    if parsed.is_loopback:
        return True
    if parsed.is_unspecified or parsed.is_multicast:
        return False
    family = socket.AF_INET6 if parsed.version == 6 else socket.AF_INET
    probe = socket.socket(family, socket.SOCK_STREAM)
    try:
        if family == socket.AF_INET6:
            probe.bind((address, 0, 0, scope_id))
        else:
            probe.bind((address, 0))
    except (OSError, ValueError):
        return False
    finally:
        probe.close()
    return True


def _usable_local_host(address: str) -> bool:
    """Whether a recorded local interface is a usable address or host name."""

    if not address:
        return False
    return not any(
        character.isspace()
        or ord(character) < 32
        or ord(character) == 127
        or character in "/\\"
        for character in address
    )


def _not_local_failure(
    endpoint_path: Path, address: str
) -> RefusedLocalAccessFailure:
    return RefusedLocalAccessFailure(
        f"the daemon is unavailable: the local daemon interface record at "
        f"{endpoint_path} names the address {address!r}, which is not local to "
        "the machine; the connection is refused"
    )


def _read_local_access(home: Path) -> tuple[str, int, str]:
    """Read the recorded local interface and credential for ``home``."""

    endpoint_path = home / ENDPOINT_FILE
    credential_path = home / CREDENTIAL_FILE
    record_state, reason = _private_state(
        endpoint_path, "local daemon interface record"
    )
    if record_state == "refused":
        raise RefusedLocalAccessFailure(reason)
    credential_state, reason = _private_state(
        credential_path, "local access credential"
    )
    if credential_state == "refused":
        raise RefusedLocalAccessFailure(reason)
    if record_state == "absent":
        raise DaemonUnavailableFailure(
            f"the daemon for the engine home at {home} is unavailable: no "
            "local daemon interface is recorded for that engine home; the "
            "library does not start a daemon"
        )
    if credential_state == "absent":
        raise RefusedLocalAccessFailure(
            f"the local access credential at {credential_path} is missing; "
            "refusing to connect"
        )
    try:
        record = json.loads(endpoint_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        raise RefusedLocalAccessFailure(
            f"the local daemon interface record at {endpoint_path} cannot be "
            f"read ({exc}); refusing to connect"
        ) from None
    if not isinstance(record, dict):
        raise RefusedLocalAccessFailure(
            f"the local daemon interface record at {endpoint_path} is not a "
            "JSON object; refusing to connect"
        )
    raw_address = record.get("address")
    address = raw_address if isinstance(raw_address, str) else ""
    if not _usable_local_host(address):
        raise _not_local_failure(endpoint_path, address)
    port = record.get("port")
    if (
        isinstance(port, bool)
        or not isinstance(port, int)
        or not 0 < port < 65536
    ):
        raise RefusedLocalAccessFailure(
            f"the local daemon interface record at {endpoint_path} names no "
            "usable port; refusing to connect"
        )
    try:
        credential = credential_path.read_text(encoding="utf-8").strip()
    except (OSError, UnicodeDecodeError):
        raise RefusedLocalAccessFailure(
            f"the local access credential at {credential_path} cannot be read; "
            "refusing to connect"
        ) from None
    if not credential:
        raise RefusedLocalAccessFailure(
            f"the local access credential at {credential_path} is empty; "
            "refusing to connect"
        )
    return address, int(port), credential


def _format_url_host(host: str) -> str:
    if ":" in host and not host.startswith("["):
        return f"[{host}]"
    return host


def _format_base_url(scheme: str, host: str, port: int, default_port: int) -> str:
    formatted = _format_url_host(host)
    if port == default_port:
        return f"{scheme}://{formatted}"
    return f"{scheme}://{formatted}:{port}"


def _format_host_header(host: str, port: int, default_port: int) -> str:
    formatted = _format_url_host(host)
    if port == default_port:
        return formatted
    return f"{formatted}:{port}"


def _validate_remote_token(token: str) -> None:
    if any(
        character.isspace()
        or ord(character) < 32
        or ord(character) >= 127
        for character in token
    ):
        raise InvalidRemoteTokenFailure(
            "the remote access token is unusable: it contains whitespace, "
            "control or non-ASCII characters and cannot be carried safely as "
            "a bearer credential"
        )


def _parse_remote_address(address: str) -> tuple[str, int]:
    """Validate an https://host[:port] address and return host and port."""

    text = address.strip()
    if not text:
        raise InvalidRemoteAddressFailure(
            "the remote address is invalid: it is empty and must name an "
            "https:// host with an optional port"
        )
    try:
        parts = urlsplit(text)
    except ValueError:
        raise InvalidRemoteAddressFailure(
            "the remote address is invalid: it is not an https://host[:port] "
            "address"
        ) from None
    scheme = parts.scheme.lower()
    if not scheme or not parts.netloc:
        raise InvalidRemoteAddressFailure(
            "the remote address is invalid: it must name a host as an "
            "https://host[:port] address"
        )
    if scheme != "https":
        raise InvalidRemoteAddressFailure(
            "the remote address is invalid: it must use the https protected "
            f"channel, not the {parts.scheme!r} scheme"
        )
    if parts.username is not None or parts.password is not None:
        raise InvalidRemoteAddressFailure(
            "the remote address is invalid: it must not carry a user name or "
            "password"
        )
    if parts.path != "":
        raise InvalidRemoteAddressFailure(
            "the remote address is invalid: it must not contain a path"
        )
    if parts.query or parts.fragment or "?" in text or "#" in text:
        if "?" in text or parts.query:
            raise InvalidRemoteAddressFailure(
                "the remote address is invalid: it must not contain a query"
            )
        raise InvalidRemoteAddressFailure(
            "the remote address is invalid: it must not contain a fragment"
        )
    host = parts.hostname
    if not host:
        raise InvalidRemoteAddressFailure(
            "the remote address is invalid: it names no usable host"
        )
    if any(
        character.isspace()
        or ord(character) < 32
        or ord(character) == 127
        or character in "/\\"
        for character in host
    ):
        raise InvalidRemoteAddressFailure(
            "the remote address is invalid: its host is not usable"
        )
    authority = parts.netloc
    if authority.endswith(":"):
        raise InvalidRemoteAddressFailure(
            "the remote address is invalid: its port is not usable"
        )
    try:
        port = parts.port
    except ValueError:
        raise InvalidRemoteAddressFailure(
            "the remote address is invalid: its port is not usable"
        ) from None
    if port is None:
        port = DEFAULT_HTTPS_PORT
    if not 0 < port < 65536:
        raise InvalidRemoteAddressFailure(
            "the remote address is invalid: its port is not usable"
        )
    port_text = None
    if ":" in authority:
        if authority.startswith("["):
            closing = authority.find("]")
            if closing >= 0 and authority[closing + 1 :].startswith(":"):
                port_text = authority[closing + 2 :]
        else:
            port_text = authority.rsplit(":", 1)[1]
    if port_text is not None and (
        not port_text or not port_text.isascii() or not port_text.isdigit()
    ):
        raise InvalidRemoteAddressFailure(
            "the remote address is invalid: its port is not usable"
        )
    return host, int(port)


class _BadReply(Exception):
    """The listener did not answer as the HTTP daemon contract requires."""


class _BodyTruncated(Exception):
    """The reply body ended before its HTTP framing completed."""


def _remaining(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("timed out")
    return remaining


def _is_link_local_target(target: Any) -> bool:
    try:
        address = str(target[4][0]).split("%", 1)[0]
        return ipaddress.ip_address(address).is_link_local
    except (ValueError, IndexError):
        return False


def _resolve(host: str, port: int, deadline: float) -> list[Any]:
    outcome: dict[str, Any] = {}
    finished = threading.Event()

    def lookup() -> None:
        try:
            outcome["targets"] = socket.getaddrinfo(
                host, port, type=socket.SOCK_STREAM
            )
        except BaseException as exc:  # noqa: BLE001 - reported to the caller
            outcome["error"] = exc
        finally:
            finished.set()

    worker = threading.Thread(
        target=lookup, name="sdk-connection-resolve", daemon=True
    )
    worker.start()
    if not finished.wait(_remaining(deadline)):
        raise TimeoutError("the address did not resolve within the bounded wait")
    if "error" in outcome:
        raise outcome["error"]
    targets = list(outcome["targets"])
    targets.sort(key=_is_link_local_target)
    return targets


def _connect_targets(targets: list[Any], deadline: float) -> socket.socket:
    last_error: OSError | None = None
    for family, socktype, protocol, _name, address in targets:
        remaining = _remaining(deadline)
        candidate = socket.socket(family, socktype, protocol)
        try:
            candidate.settimeout(remaining)
            candidate.connect(address)
        except TimeoutError:
            candidate.close()
            raise
        except OSError as exc:
            candidate.close()
            last_error = exc
            continue
        return candidate
    if last_error is not None:
        raise last_error
    raise OSError("the address resolves to no usable destination")


def _open_tcp(host: str, port: int, deadline: float) -> socket.socket:
    return _connect_targets(_resolve(host, port, deadline), deadline)


def _local_targets(
    host: str, port: int, deadline: float, endpoint_path: Path
) -> list[Any]:
    """Resolve a recorded local interface to addresses on this machine only."""

    try:
        targets = _resolve(host, port, deadline)
    except (OSError, TimeoutError, ValueError, UnicodeError):
        raise _not_local_failure(endpoint_path, host) from None
    if not targets:
        raise _not_local_failure(endpoint_path, host)
    for _family, _socktype, _protocol, _name, address in targets:
        scope_id = int(address[3]) if len(address) > 3 else 0
        if not _address_on_this_machine(str(address[0]), scope_id):
            raise _not_local_failure(endpoint_path, host)
    return targets


def _recv(sock: socket.socket, deadline: float | None) -> bytes:
    sock.settimeout(None if deadline is None else _remaining(deadline))
    return sock.recv(65536)


def _read_http_head(
    sock: socket.socket, deadline: float | None
) -> tuple[int, dict[str, str], bytes]:
    buffer = bytearray()
    while b"\r\n\r\n" not in buffer:
        if len(buffer) > MAX_HEADER_BYTES:
            raise _BadReply("the reply head is too large")
        chunk = _recv(sock, deadline)
        if not chunk:
            raise _BadReply("the connection closed before a reply arrived")
        buffer.extend(chunk)
    index = buffer.find(b"\r\n\r\n")
    head = bytes(buffer[:index])
    del buffer[: index + 4]
    lines = head.decode("iso-8859-1").split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[0].startswith("HTTP/"):
        raise _BadReply("the reply is not an HTTP response")
    try:
        status = int(parts[1])
    except ValueError:
        raise _BadReply("the HTTP status is unreadable") from None
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" not in line:
            continue
        name, value = line.split(":", 1)
        headers[name.strip().lower()] = value.strip()
    return status, headers, bytes(buffer)


class _HttpBodyReader:
    """Read an HTTP reply body incrementally or in full.

    Supports Content-Length, chunked transfer encoding and a body delimited by
    the connection closing. Lines are exposed as soon as their newline arrives
    so a running operation's output reaches the caller before the reply ends.
    """

    def __init__(
        self,
        sock: socket.socket,
        headers: Mapping[str, str],
        leftover: bytes,
        *,
        deadline: float | None,
        max_bytes: int | None = None,
    ) -> None:
        self._sock = sock
        self._deadline = deadline
        self._max_bytes = max_bytes
        self._closed = False
        self._eof = False
        self._buffer = bytearray()
        self._raw = bytearray(leftover)
        self._chunked = "chunked" in headers.get("transfer-encoding", "").lower()
        self._remaining: int | None = None
        self._chunk_state = "size"
        self._chunk_remaining = 0
        if not self._chunked:
            self._raw.clear()
            if "content-length" in headers:
                try:
                    length = int(headers["content-length"])
                except ValueError:
                    raise _BadReply("the Content-Length is unreadable") from None
                if length < 0 or (
                    max_bytes is not None and length > max_bytes
                ):
                    raise _BadReply("the reply body size is not usable")
                already = leftover[:length]
                self._buffer.extend(already)
                self._remaining = length - len(already)
            else:
                self._remaining = None
                self._buffer.extend(leftover)

    def _receive(self) -> bool:
        chunk = _recv(self._sock, self._deadline)
        if not chunk:
            self._eof = True
            return False
        if self._chunked:
            self._raw.extend(chunk)
        elif self._remaining is None:
            self._buffer.extend(chunk)
        elif self._remaining > 0:
            part = chunk[: self._remaining]
            self._remaining -= len(part)
            self._buffer.extend(part)
        return True

    def _chunked_step(self) -> None:
        if self._chunk_state == "size":
            index = self._raw.find(b"\r\n")
            if index < 0:
                if not self._receive():
                    raise _BodyTruncated()
                return
            line = bytes(self._raw[:index])
            del self._raw[: index + 2]
            token = line.split(b";", 1)[0].strip()
            try:
                size = int(token.decode("ascii"), 16)
            except (UnicodeDecodeError, ValueError):
                raise _BadReply("the reply chunk size is unreadable") from None
            if size < 0:
                raise _BadReply("the reply chunk size is unreadable")
            if size == 0:
                self._chunk_state = "trailer"
            else:
                self._chunk_remaining = size
                self._chunk_state = "data"
        elif self._chunk_state == "data":
            if self._chunk_remaining == 0:
                self._chunk_state = "data_crlf"
                return
            if not self._raw:
                if not self._receive():
                    raise _BodyTruncated()
                return
            take = min(len(self._raw), self._chunk_remaining)
            self._buffer.extend(self._raw[:take])
            del self._raw[:take]
            self._chunk_remaining -= take
            if self._chunk_remaining == 0:
                self._chunk_state = "data_crlf"
        elif self._chunk_state == "data_crlf":
            if len(self._raw) < 2:
                if not self._receive():
                    raise _BodyTruncated()
                return
            if bytes(self._raw[:2]) != b"\r\n":
                raise _BadReply("the reply chunk framing is malformed")
            del self._raw[:2]
            self._chunk_state = "size"
        elif self._chunk_state == "trailer":
            index = self._raw.find(b"\r\n")
            if index < 0:
                if not self._receive():
                    raise _BodyTruncated()
                return
            line = bytes(self._raw[:index])
            del self._raw[: index + 2]
            if not line:
                self._chunk_state = "done"

    def _drain_chunked(self) -> None:
        while self._chunk_state != "done":
            self._chunked_step()

    def read_line(self) -> tuple[bytes, bool] | None:
        """Return the next line and whether it ended with a newline."""

        if self._closed:
            return None
        while True:
            index = self._buffer.find(b"\n")
            if index >= 0:
                line = bytes(self._buffer[:index])
                del self._buffer[: index + 1]
                if line.endswith(b"\r"):
                    line = line[:-1]
                return line, True
            if self._chunked:
                if self._chunk_state == "done":
                    break
                self._chunked_step()
                continue
            if self._remaining is not None and self._remaining == 0:
                break
            if self._eof:
                break
            self._receive()
        if self._remaining is not None and self._remaining > 0 and self._eof:
            raise _BodyTruncated()
        if self._buffer:
            line = bytes(self._buffer)
            self._buffer.clear()
            return line, False
        return None

    def read_all(self, limit: int | None = None) -> bytes:
        """Read the complete body, optionally capped at ``limit`` bytes."""

        cap = self._max_bytes if limit is None else limit
        if self._max_bytes is not None and cap is not None:
            cap = min(cap, self._max_bytes)
        out = bytearray()
        while True:
            if self._buffer:
                out.extend(self._buffer)
                self._buffer.clear()
                if cap is not None and len(out) > cap:
                    raise _BadReply("the reply body is too large")
            if self._chunked:
                if self._chunk_state == "done":
                    break
                self._chunked_step()
                continue
            if self._remaining is not None:
                if self._remaining == 0 or self._eof:
                    break
            elif self._eof:
                break
            self._receive()
        if self._buffer:
            out.extend(self._buffer)
            self._buffer.clear()
        if cap is not None and len(out) > cap:
            raise _BadReply("the reply body is too large")
        return bytes(out)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._sock.close()
        except OSError:
            pass

    def abort(self) -> None:
        """Close the reader and wake a read blocked on another thread at once."""

        try:
            self._sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.close()


def _read_http_response(
    sock: socket.socket, deadline: float | None
) -> tuple[int, dict[str, str], bytes]:
    status, headers, leftover = _read_http_head(sock, deadline)
    reader = _HttpBodyReader(
        sock,
        headers,
        leftover,
        deadline=deadline,
        max_bytes=MAX_BODY_BYTES,
    )
    try:
        body = reader.read_all()
    except _BodyTruncated:
        raise _BadReply(
            "the reply body ended before its framing completed"
        ) from None
    return status, headers, body


def _send_request(
    sock: socket.socket,
    host_header: str,
    headers: dict[str, str],
    deadline: float | None,
) -> None:
    lines = [
        f"GET {HANDSHAKE_PATH} HTTP/1.1",
        f"Host: {host_header}",
        "Connection: close",
        f"{VERSION_HEADER}: {API_VERSION}",
    ]
    for name, value in headers.items():
        lines.append(f"{name}: {value}")
    request = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1")
    sock.settimeout(None if deadline is None else _remaining(deadline))
    sock.sendall(request)


def _send_post_request(
    sock: socket.socket,
    host_header: str,
    path: str,
    headers: dict[str, str],
    body: bytes,
    deadline: float | None,
) -> None:
    lines = [
        f"POST {path} HTTP/1.1",
        f"Host: {host_header}",
        "Connection: close",
        "Content-Type: application/json",
        f"Content-Length: {len(body)}",
    ]
    for name, value in headers.items():
        lines.append(f"{name}: {value}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1")
    sock.settimeout(None if deadline is None else _remaining(deadline))
    sock.sendall(head + body)


def _send_get_request(
    sock: socket.socket,
    host_header: str,
    path: str,
    headers: dict[str, str],
    deadline: float | None,
) -> None:
    lines = [
        f"GET {path} HTTP/1.1",
        f"Host: {host_header}",
        "Connection: close",
    ]
    for name, value in headers.items():
        lines.append(f"{name}: {value}")
    request = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1")
    sock.settimeout(None if deadline is None else _remaining(deadline))
    sock.sendall(request)


def _parse_json(body: bytes) -> Any:
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None


def _daemon_handshake(
    payload: Any, *, expected_instance: str | None
) -> tuple[str, Any] | None:
    if not isinstance(payload, dict):
        return None
    if payload.get("type") != "daemon" or payload.get("ok") is not True:
        return None
    instance = payload.get("instance")
    if not isinstance(instance, str) or not instance:
        return None
    if expected_instance is not None and instance != expected_instance:
        return None
    return instance, payload.get("api_version")


def _daemon_error(payload: Any) -> tuple[str, str] | None:
    if not isinstance(payload, dict):
        return None
    if payload.get("type") != "error" or payload.get("ok") is not False:
        return None
    error = payload.get("error")
    if not isinstance(error, dict):
        return None
    code = error.get("code")
    if not isinstance(code, str) or not code:
        return None
    message = error.get("message")
    return code, message if isinstance(message, str) else ""


def _establish_local(
    home: Path, timeout: float
) -> Connection:
    address, port, credential = _read_local_access(home)
    expected_instance = _home_instance(home)
    deadline = time.monotonic() + timeout
    targets = _local_targets(address, port, deadline, home / ENDPOINT_FILE)
    host_header = _format_host_header(address, port, 80)
    base_url = _format_base_url("http", address, port, 80)
    sock: socket.socket | None = None
    connected_address = address
    try:
        try:
            sock = _connect_targets(targets, deadline)
            connected_address = sock.getpeername()[0]
            _send_request(sock, host_header, {}, deadline)
            status, _headers, body = _read_http_response(sock, deadline)
        except (TimeoutError, socket.timeout):
            raise DaemonUnavailableFailure(
                f"the daemon for the engine home at {home} is unavailable: "
                f"the listener at {address}:{port} did not answer as the "
                f"daemon within {timeout:g} seconds; refusing to wait "
                "indefinitely"
            ) from None
        except _BadReply:
            raise DaemonUnavailableFailure(
                f"the daemon for the engine home at {home} is unavailable: "
                f"the listener at {address}:{port} does not answer as the "
                "daemon; refusing to send the local credential"
            ) from None
        except OSError as exc:
            raise DaemonUnavailableFailure(
                f"the daemon for the engine home at {home} is unavailable: "
                f"nothing accepted a connection at {address}:{port} "
                f"({exc.__class__.__name__}); the library does not start a "
                "daemon"
            ) from None
    finally:
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
    parsed = _parse_json(body) if status == 200 else None
    confirmed = _daemon_handshake(parsed, expected_instance=expected_instance)
    if confirmed is None:
        raise DaemonUnavailableFailure(
            f"the daemon for the engine home at {home} is unavailable: the "
            f"listener at {address}:{port} does not answer as the daemon of "
            "that engine home; refusing to send the local credential"
        )
    instance, api_version = confirmed
    return Connection(
        mode="local",
        base_url=base_url,
        engine_home=home,
        instance=instance,
        api_version=api_version,
        host=connected_address,
        port=port,
        host_header=host_header,
        scheme="http",
        secret=credential,
        ssl_context=None,
    )


def _establish_remote(
    address: str, token: str, timeout: float
) -> Connection:
    _validate_remote_token(token)
    host, port = _parse_remote_address(address)
    deadline = time.monotonic() + timeout
    base_url = _format_base_url("https", host, port, DEFAULT_HTTPS_PORT)
    host_header = _format_host_header(host, port, DEFAULT_HTTPS_PORT)
    try:
        context = ssl.create_default_context()
    except (OSError, ValueError, ssl.SSLError):
        raise UnverifiedPeerFailure(
            f"the remote peer at {base_url} cannot be verified: the protected "
            "channel's certificate verification is unavailable; refusing to "
            "send the access token"
        ) from None
    context.verify_mode = ssl.CERT_REQUIRED
    context.check_hostname = True
    raw: socket.socket | None = None
    connection: socket.socket | None = None
    try:
        try:
            raw = _open_tcp(host, port, deadline)
        except (TimeoutError, socket.timeout):
            raise DaemonUnavailableFailure(
                f"the remote daemon at {base_url} is unavailable: it did not "
                f"accept a connection within {timeout:g} seconds; refusing "
                "to wait indefinitely"
            ) from None
        except OSError as exc:
            raise DaemonUnavailableFailure(
                f"the remote daemon at {base_url} is unavailable: nothing "
                f"accepted a connection ({exc.__class__.__name__})"
            ) from None
        raw.settimeout(_remaining(deadline))
        try:
            connection = context.wrap_socket(raw, server_hostname=host)
        except (TimeoutError, socket.timeout):
            raise DaemonUnavailableFailure(
                f"the remote daemon at {base_url} is unavailable: the "
                "protected channel was not established within the bounded "
                f"wait of {timeout:g} seconds"
            ) from None
        except (ssl.SSLError, OSError):
            raise UnverifiedPeerFailure(
                f"the remote peer at {base_url} could not be verified "
                "through the protected channel's certificate and host "
                "name verification; refusing to send the access token"
            ) from None
        try:
            _send_request(
                connection,
                host_header,
                {AUTHORIZATION_HEADER: "Bearer " + token},
                deadline,
            )
            status, _headers, body = _read_http_response(
                connection, deadline
            )
        except (TimeoutError, socket.timeout):
            raise DaemonUnavailableFailure(
                f"the remote daemon at {base_url} is unavailable: it did "
                f"not answer as the daemon within {timeout:g} seconds; "
                "refusing to wait indefinitely"
            ) from None
        except _BadReply:
            raise DaemonUnavailableFailure(
                f"the remote daemon at {base_url} is unavailable: the "
                "listener does not answer as the daemon"
            ) from None
        except OSError as exc:
            raise DaemonUnavailableFailure(
                f"the remote daemon at {base_url} is unavailable: the "
                f"request failed ({exc.__class__.__name__})"
            ) from None
    finally:
        if connection is not None:
            try:
                connection.close()
            except OSError:
                pass
        if raw is not None:
            try:
                raw.close()
            except OSError:
                pass
    parsed = _parse_json(body)
    if status == 200:
        confirmed = _daemon_handshake(parsed, expected_instance=None)
        if confirmed is not None:
            instance, api_version = confirmed
            return Connection(
                mode="remote",
                base_url=base_url,
                engine_home=None,
                instance=instance,
                api_version=api_version,
                host=host,
                port=port,
                host_header=host_header,
                scheme="https",
                secret=token,
                ssl_context=context,
            )
        raise DaemonUnavailableFailure(
            f"the remote daemon at {base_url} is unavailable: the listener "
            "does not answer as the daemon"
        )
    refusal = _daemon_error(parsed)
    if refusal is not None:
        code, message = refusal
        safe_message = _redact(message, (token,))
        if not safe_message:
            safe_message = "the daemon refused the request"
        raise DaemonRefusedFailure(code, safe_message)
    raise DaemonUnavailableFailure(
        f"the remote daemon at {base_url} is unavailable: the listener "
        f"answered with HTTP status {status} and not as the daemon"
    )


def connect(
    engine_home: str | os.PathLike[str] | None = None,
    *,
    remote_address: str | None = None,
    token: str | None = None,
    timeout: float = DEFAULT_TIMEOUT,
) -> Connection:
    """Open an authorized connection to a local or a remote daemon.

    With no ``remote_address`` and no ``token`` the daemon of the current
    user's engine home (or the named ``engine_home``) is used on the same
    machine with its per-user local credential. With ``remote_address`` and
    ``token`` the explicit daemon behind its TLS-terminating reverse proxy is
    used over a verified protected channel.

    ``timeout`` bounds establishing the connection only; work performed after
    the connection is established is never truncated by it.
    """

    bounded = _validate_timeout(timeout)
    if not isinstance(remote_address, (str, type(None))):
        raise InvalidRemoteAddressFailure(
            "the remote address is invalid: it must be a text https:// address"
        )
    if not isinstance(token, (str, type(None))):
        raise InvalidRemoteTokenFailure(
            "the remote access token is unusable: it must be a text value"
        )
    address_supplied = isinstance(remote_address, str) and bool(
        remote_address.strip()
    )
    token_supplied = isinstance(token, str) and token != ""
    if remote_address is not None or token is not None:
        if not address_supplied and not token_supplied:
            pass
        else:
            if not address_supplied and token_supplied:
                raise MissingRemoteSettingFailure(
                    "the remote daemon address is missing: a remote access "
                    "token was supplied without a remote address"
                )
            if address_supplied and not token_supplied:
                raise MissingRemoteSettingFailure(
                    "the remote access token is missing: a remote address was "
                    "supplied without an access token"
                )
            assert remote_address is not None and token is not None
            return _establish_remote(remote_address, token, bounded)

    home = _resolve_home(
        _default_engine_home() if engine_home is None else engine_home
    )
    return _establish_local(home, bounded)


__all__ = [
    "API_VERSION",
    "DEFAULT_TIMEOUT",
    "Connection",
    "ConnectionFailure",
    "DaemonRefusedFailure",
    "DaemonUnavailableFailure",
    "FailureCategory",
    "InvalidRemoteAddressFailure",
    "InvalidRemoteTokenFailure",
    "MissingRemoteSettingFailure",
    "RefusedLocalAccessFailure",
    "UnverifiedPeerFailure",
    "connect",
]
