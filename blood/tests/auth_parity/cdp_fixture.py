"""Loopback HTTP discovery + WebSocket CDP fixture for refresh parity tests.

The fixture listens on 127.0.0.1 for both ``GET /json/version`` and a raw
DevTools WebSocket endpoint on the same ephemeral port.  It never touches a
real browser, network interface, or host port outside the private namespace.
"""
from __future__ import annotations

import base64
import hashlib
import json
import socket
import socketserver
import struct
import threading
from typing import Any

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
DEFAULT_WS_PATH = "/devtools/browser/synthetic-1"


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    chunks: list[bytes] = []
    remaining = size
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise ConnectionError("peer closed during frame read")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def _read_http_request(sock: socket.socket) -> tuple[str, str, dict[str, str]]:
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("peer closed before request headers")
        data += chunk
        if len(data) > 65536:
            raise ConnectionError("request headers too large")
    head = data.split(b"\r\n\r\n", 1)[0].decode("iso-8859-1")
    lines = head.split("\r\n")
    parts = lines[0].split(" ", 2)
    if len(parts) < 2:
        raise ConnectionError("malformed request line")
    method, path = parts[0], parts[1]
    headers: dict[str, str] = {}
    for line in lines[1:]:
        if ":" in line:
            name, value = line.split(":", 1)
            headers[name.strip().lower()] = value.strip()
    return method, path, headers


def _send_http(
    sock: socket.socket,
    status: int,
    reason: str,
    headers: dict[str, str],
    body: bytes,
) -> None:
    lines = [f"HTTP/1.1 {status} {reason}"]
    for name, value in headers.items():
        lines.append(f"{name}: {value}")
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode("iso-8859-1") + body
    sock.sendall(raw)


def _websocket_accept(key: str) -> str:
    digest = hashlib.sha1((key + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


def _read_client_frame(sock: socket.socket) -> tuple[int, bytes]:
    first = _recv_exact(sock, 2)
    opcode = first[0] & 0x0F
    masked = bool(first[1] & 0x80)
    length = first[1] & 0x7F
    if length == 126:
        length = struct.unpack(">H", _recv_exact(sock, 2))[0]
    elif length == 127:
        length = struct.unpack(">Q", _recv_exact(sock, 8))[0]
    if length > 2 * 1024 * 1024:
        raise ConnectionError("client frame too large")
    mask = _recv_exact(sock, 4) if masked else b""
    payload = _recv_exact(sock, length) if length else b""
    if masked:
        payload = bytes(byte ^ mask[index % 4] for index, byte in enumerate(payload))
    return opcode, payload


def _server_text_frame(text: str) -> bytes:
    payload = text.encode("utf-8")
    header = bytearray([0x81])
    length = len(payload)
    if length < 126:
        header.append(length)
    elif length < 65536:
        header.append(126)
        header.extend(struct.pack(">H", length))
    else:
        header.append(127)
        header.extend(struct.pack(">Q", length))
    return bytes(header) + payload


class _CdpHandler(socketserver.BaseRequestHandler):
    def handle(self) -> None:
        fixture: CdpFixture = self.server.fixture  # type: ignore[attr-defined]
        sock: socket.socket = self.request
        sock.settimeout(3.0)
        try:
            method, path, headers = _read_http_request(sock)
        except (OSError, ConnectionError):
            return
        if path == "/json/version" and method == "GET":
            with fixture._lock:
                fixture.http_hits.append(path)
            body = json.dumps(
                {
                    "Browser": "SyntheticChrome/1.0",
                    "Protocol-Version": "1.3",
                    "webSocketDebuggerUrl": fixture.ws_url,
                }
            ).encode("utf-8")
            try:
                _send_http(
                    sock,
                    200,
                    "OK",
                    {
                        "Content-Type": "application/json",
                        "Content-Length": str(len(body)),
                        "Connection": "close",
                    },
                    body,
                )
            except OSError:
                pass
            return

        with fixture._lock:
            fixture.ws_hits.append(path)
            fixture.ws_headers.append(dict(headers))
        if path != fixture.ws_path:
            try:
                _send_http(sock, 404, "Not Found", {"Content-Length": "0"}, b"")
            except OSError:
                pass
            return

        upgrade = headers.get("upgrade", "").lower()
        key = headers.get("sec-websocket-key", "")
        with fixture._lock:
            fixture.upgrade_attempts += 1
        if upgrade != "websocket" or not key:
            with fixture._lock:
                fixture.handshake_rejected.append("upgrade_header")
            try:
                _send_http(sock, 400, "Bad Request", {"Content-Length": "0"}, b"")
            except OSError:
                pass
            return

        if fixture.mode == "upgrade_403":
            with fixture._lock:
                fixture.handshake_rejected.append("status_403")
            try:
                _send_http(sock, 403, "Forbidden", {"Content-Length": "0"}, b"")
            except OSError:
                pass
            return

        if fixture.mode == "malformed_handshake":
            with fixture._lock:
                fixture.handshake_rejected.append("bad_accept")
            try:
                _send_http(
                    sock,
                    101,
                    "Switching Protocols",
                    {
                        "Upgrade": "websocket",
                        "Connection": "Upgrade",
                        "Sec-WebSocket-Accept": "invalid-accept-value",
                    },
                    b"",
                )
            except OSError:
                pass
            return

        accept = _websocket_accept(key)
        try:
            _send_http(
                sock,
                101,
                "Switching Protocols",
                {
                    "Upgrade": "websocket",
                    "Connection": "Upgrade",
                    "Sec-WebSocket-Accept": accept,
                },
                b"",
            )
        except OSError:
            return
        with fixture._lock:
            fixture.handshake_ok += 1

        if fixture.mode == "close_after_upgrade":
            return

        try:
            sock.settimeout(2.0)
            opcode, payload = _read_client_frame(sock)
        except (OSError, TimeoutError, ConnectionError):
            return
        if opcode != 0x1:
            return
        text = payload.decode("utf-8", errors="replace")
        request: Any = None
        try:
            request = json.loads(text)
        except ValueError:
            pass
        with fixture._lock:
            fixture.client_frames.append(text)
            fixture.client_requests.append(request)

        if fixture.mode == "no_reply":
            # Silent until teardown, so only the client's own timeout ends it.
            fixture._stop_event.wait(timeout=25.0 if fixture.legacy else None)
            return

        request_id = request.get("id") if isinstance(request, dict) else 1
        method = request.get("method") if isinstance(request, dict) else None
        if method != fixture.expected_method:
            # Real Chromium: the browser target has no Network domain.
            reply_text = json.dumps(
                {"id": request_id, "error": {"code": -32601, "message": f"'{method}' wasn't found"}}
            )
        elif fixture.mode == "malformed_json":
            reply_text = "not-json"
        elif fixture.mode == "invalid_shape":
            reply_text = json.dumps(
                {"id": request_id, "result": {"cookies": "not-an-array"}}
            )
        elif fixture.mode == "non_object":
            reply_text = "[]"
        elif fixture.mode == "success":
            reply_text = json.dumps(
                {"id": request_id, "result": {"cookies": list(fixture.cookies)}}
            )
        elif fixture.mode == "missing_cookies":
            reply_text = json.dumps(
                {"id": request_id, "result": {"cookies": list(fixture.cookies)}}
            )
        elif fixture.mode == "empty_cookies":
            reply_text = json.dumps({"id": request_id, "result": {"cookies": []}})
        else:
            raise AssertionError(f"unknown CDP fixture mode {fixture.mode}")
        with fixture._lock:  # counted before a snapshot can see the client finish
            try:
                sock.sendall(_server_text_frame(reply_text))
                sock.shutdown(socket.SHUT_WR)
            except OSError:
                return
            fixture.replies_sent += 1
        # Let the client read the complete frame before the TCP close races it.
        try:
            sock.settimeout(0.2)
            sock.recv(1024)
        except OSError:
            pass


class _ThreadingServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True
    block_on_close = False


class CdpFixture:
    """One loopback CDP server exposing discovery and WebSocket endpoints."""

    def __init__(
        self,
        *,
        mode: str = "success",
        cookies: list[dict[str, Any]] | None = None,
        advertise_host: str = "127.0.0.1",
        ws_path: str = DEFAULT_WS_PATH,
        legacy: bool = False,
    ) -> None:
        # The Python CLI asks for Network.getAllCookies, which a real browser
        # target refuses, and it gives up only when the connection closes.
        self.legacy = legacy
        self.expected_method = "Network.getAllCookies" if legacy else "Storage.getCookies"
        self.mode = mode
        self.cookies = [] if cookies is None else list(cookies)
        self.advertise_host = advertise_host
        self.ws_path = ws_path
        self._lock = threading.Lock()
        self._stop_event = threading.Event()
        self._connections: list[socket.socket] = []
        self.http_hits: list[str] = []
        self.ws_hits: list[str] = []
        self.ws_headers: list[dict[str, str]] = []
        self.handshake_rejected: list[str] = []
        self.upgrade_attempts = 0
        self.handshake_ok = 0
        self.client_frames: list[str] = []
        self.client_requests: list[Any] = []
        self.replies_sent = 0
        self._thread: threading.Thread | None = None
        self._httpd: _ThreadingServer | None = None
        self.port = 0
        self.ws_url = ""

    def __enter__(self) -> "CdpFixture":
        httpd = _ThreadingServer(("127.0.0.1", 0), _CdpHandler)
        httpd.fixture = self  # type: ignore[attr-defined]
        self._httpd = httpd
        self.port = int(httpd.server_address[1])
        self.ws_url = f"ws://{self.advertise_host}:{self.port}{self.ws_path}"
        self._thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self._stop_event.set()
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
        if self._thread is not None:
            self._thread.join(timeout=5)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "expected_method": self.expected_method,
                "http_hits": list(self.http_hits),
                "ws_hits": list(self.ws_hits),
                "ws_headers": [dict(item) for item in self.ws_headers],
                "handshake_rejected": list(self.handshake_rejected),
                "upgrade_attempts": self.upgrade_attempts,
                "handshake_ok": self.handshake_ok,
                "client_frames": list(self.client_frames),
                "client_requests": list(self.client_requests),
                "replies_sent": self.replies_sent,
            }
