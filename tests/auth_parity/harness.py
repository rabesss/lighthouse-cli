"""Sandbox, synthetic HTTPS fixture and CLI adapters for auth parity tests.

The reference Python CLI accepts only the built-in canonical HTTPS origins
(no port override).  To run it unmodified against a local fixture we enter a
private Linux user+network+mount namespace, bind-mount a private ``/etc/hosts``
mapping the four canonical hosts to 127.0.0.1, and serve one HTTPS listener on
127.0.0.1:443 with a test CA whose certificate carries DNS SANs for all four
canonical hosts plus an IP SAN for 127.0.0.1 (used by the native fixture
routes).  Nothing outside the namespace is reachable and no host file is
changed.
"""
from __future__ import annotations

import contextlib
import datetime as _datetime
import fcntl
import http.server
import json
import os
import re
import pty
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Iterator

REF_DEPS = Path("/tmp/lh-ref-deps")
# Real websockets wheel (repo-compatible pin) installed task-locally, never
# globally.  The path is always added to the reference PYTHONPATH: if it is
# missing, CDP success cases fail instead of silently skipping the dependency.
REF_WS_DEPS = Path(os.environ.get("LH_REF_WS_DEPS", "/tmp/lh-ref-ws-deps"))
REPO_ROOT = Path(__file__).resolve().parents[2]
# The last Python release, unpacked by scripts/setup-reference.sh.
REFERENCE_ROOT = Path(os.environ.get("LH_REFERENCE_ROOT", REPO_ROOT / ".reference")).resolve()

CANONICAL_ORIGINS = (
    "https://lighthouse.manipal.edu",
    "https://login.microsoftonline.com",
    "https://login.live.com",
    "https://autologon.microsoftazuread-sso.com",
)
CANONICAL_HOSTS = {
    urllib.parse.urlsplit(origin).hostname or "": origin
    for origin in CANONICAL_ORIGINS
}
COOKIE_NAMES = (
    "d2lSameSiteCanaryA",
    "d2lSameSiteCanaryB",
    "d2lSecureSessionVal",
    "d2lSessionVal",
)
WHOAMI_PATH = "/d2l/api/lp/1.47/users/whoami"

NS_MARKER = "LH_AUTH_PARITY_IN_NS"
DEFAULT_PASSPHRASE = "auth-parity-passphrase-v1"

REF_CLI_CODE = "from lighthouse_cli.cli import cli; cli()"
REF_OVERRIDE_CODE = (
    "import os\n"
    "from pathlib import Path\n"
    "import lighthouse_cli.connection as c\n"
    "c._override = c.Connection("
    "os.environ['LH_TEST_OVERRIDE_ORIGIN'], "
    "Path(os.environ['LH_TEST_OVERRIDE_COOKIE_DIR']))\n"
    "from lighthouse_cli.cli import cli\n"
    "cli()\n"
)


def ensure_user_namespace(argv: list[str]) -> None:
    """Re-exec the current script inside a private user/net/mount namespace."""
    if os.environ.get(NS_MARKER) == "1":
        return
    unshare = shutil.which("unshare")
    if not unshare:
        raise SystemExit("auth-parity: unshare is required for isolated reference runs")
    env = os.environ.copy()
    env[NS_MARKER] = "1"
    script = os.path.abspath(sys.argv[0])
    os.execvpe(
        unshare,
        [unshare, "-Urnm", "--map-root-user", sys.executable, script, *argv],
        env,
    )


def configure_namespace(workspace: Path) -> Path:
    """Bring up loopback and bind-mount a private /etc/hosts mapping."""
    if os.environ.get(NS_MARKER) != "1":
        raise RuntimeError("configure_namespace called outside the private namespace")
    ip = shutil.which("ip") or "/usr/sbin/ip"
    result = subprocess.run([ip, "link", "set", "lo", "up"], capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(f"could not bring up loopback: {result.stderr.strip()}")
    hosts = workspace / "hosts"
    lines = ["127.0.0.1 localhost lh-auth-parity"]
    lines.append("127.0.0.1 " + " ".join(CANONICAL_HOSTS))
    hosts.write_text("\n".join(lines) + "\n", encoding="utf-8")
    hosts.chmod(0o644)
    mount = shutil.which("mount") or "/usr/bin/mount"
    result = subprocess.run(
        [mount, "--bind", str(hosts), "/etc/hosts"], capture_output=True, text=True
    )
    if result.returncode != 0:
        raise RuntimeError(f"could not bind private hosts file: {result.stderr.strip()}")
    for host in CANONICAL_HOSTS:
        try:
            resolved = socket.gethostbyname(host)
        except OSError as exc:
            raise RuntimeError(f"private hosts mapping failed for a canonical host: {exc}") from None
        if resolved != "127.0.0.1":
            raise RuntimeError("private hosts mapping did not resolve to loopback")
    return hosts


# ---------------------------------------------------------------------------
# Test CA and certificate
# ---------------------------------------------------------------------------

def _ensure_ref_deps_importable() -> None:
    if str(REF_DEPS) not in sys.path:
        sys.path.insert(0, str(REF_DEPS))


@dataclass(frozen=True)
class TlsMaterial:
    ca_file: Path
    server_cert: Path
    server_key: Path


def generate_tls_material(workspace: Path) -> TlsMaterial:
    _ensure_ref_deps_importable()
    import ipaddress

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = _datetime.datetime.now(_datetime.UTC)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lh-auth-parity-test-ca")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _datetime.timedelta(days=1))
        .not_valid_after(now + _datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )

    leaf_key = ec.generate_private_key(ec.SECP256R1())
    leaf_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lh-auth-parity-fixture")])
    san_entries: list[x509.GeneralName] = [
        x509.DNSName(host) for host in CANONICAL_HOSTS
    ]
    san_entries.append(x509.IPAddress(ipaddress.ip_address("127.0.0.1")))
    leaf_cert = (
        x509.CertificateBuilder()
        .subject_name(leaf_name)
        .issuer_name(ca_name)
        .public_key(leaf_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _datetime.timedelta(days=1))
        .not_valid_after(now + _datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False
        )
        .sign(ca_key, hashes.SHA256())
    )

    tls_dir = workspace / "tls"
    tls_dir.mkdir(mode=0o700, exist_ok=True)
    ca_pem = ca_cert.public_bytes(serialization.Encoding.PEM)
    cert_pem = leaf_cert.public_bytes(serialization.Encoding.PEM)
    key_pem = leaf_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    ca_file = tls_dir / "ca.pem"
    cert_file = tls_dir / "server.crt"
    key_file = tls_dir / "server.key"
    ca_file.write_bytes(ca_pem)
    cert_file.write_bytes(cert_pem)
    key_file.write_bytes(key_pem)
    ca_file.chmod(0o644)
    cert_file.chmod(0o644)
    key_file.chmod(0o600)
    return TlsMaterial(ca_file=ca_file, server_cert=cert_file, server_key=key_file)


# ---------------------------------------------------------------------------
# Synthetic fixture server
# ---------------------------------------------------------------------------

@dataclass
class Reply:
    status: int = 200
    headers: dict[str, str] = field(default_factory=dict)
    body: bytes = b""

    @classmethod
    def json(cls, status: int, data: Any, headers: dict[str, str] | None = None) -> "Reply":
        merged = {"Content-Type": "application/json; charset=utf-8"}
        if headers:
            merged.update(headers)
        return cls(status=status, headers=merged, body=json.dumps(data).encode("utf-8"))


@dataclass(frozen=True)
class RecordedRequest:
    canonical_origin: str
    listener_origin: str
    host_header: str
    method: str
    path: str
    query: str
    cookies: dict[str, str] = field(repr=False)
    headers: dict[str, str] = field(repr=False)
    body: bytes = field(default=b"", repr=False)

    def cookie_names(self) -> list[str]:
        return sorted(self.cookies)

    def __repr__(self) -> str:
        return (
            f"<request {self.method} {self.canonical_origin}{self.path}"
            f"{('?' + self.query) if self.query else ''} cookies={self.cookie_names()}>"
        )


Scenario = Callable[[RecordedRequest], Reply]


def _parse_cookie_header(value: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for part in value.split(";"):
        name, separator, cookie_value = part.strip().partition("=")
        if not separator or not name:
            continue
        parsed[name.strip()] = cookie_value.strip()
    return parsed


class _FixtureHandler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "LHAuthParityFixture/1.0"

    def log_message(self, _format: str, *_args: Any) -> None:
        return

    def _dispatch(self) -> None:
        parsed = urllib.parse.urlsplit(self.path)
        headers = {key.lower(): value for key, value in self.headers.items()}
        try:
            content_length = int(headers.get("content-length") or "0")
        except ValueError:
            content_length = 0
        body = self.rfile.read(content_length) if content_length > 0 else b""
        host_header = headers.get("host", "")
        host_only = host_header.split(":", 1)[0].lower()
        server: FixtureServer = self.server  # type: ignore[assignment]
        canonical = server.fixed_origin or CANONICAL_HOSTS.get(host_only, "")
        record = RecordedRequest(
            canonical_origin=canonical,
            listener_origin=server.listener_origin,
            host_header=host_header,
            method=self.command,
            path=parsed.path,
            query=parsed.query,
            cookies=_parse_cookie_header(headers.get("cookie", "")),
            headers=headers,
            body=body,
        )
        reply = server.fixture_state.dispatch(record)
        body_out = reply.body
        self.send_response(reply.status)
        sent_headers: dict[str, str] = dict(reply.headers)
        if not any(key.lower() == "content-type" for key in sent_headers):
            sent_headers["Content-Type"] = "text/plain; charset=utf-8"
        sent_headers["Content-Length"] = str(len(body_out))
        sent_headers["Connection"] = "close"
        for key, value in sent_headers.items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body_out)
        self.close_connection = True

    do_GET = _dispatch
    do_POST = _dispatch
    do_PUT = _dispatch
    do_DELETE = _dispatch
    do_HEAD = _dispatch


class FixtureState:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._requests: list[RecordedRequest] = []
        self._scenario: Scenario = lambda _req: Reply.json(404, {"Message": "unset scenario"})

    def reset(self, scenario: Scenario) -> None:
        with self._lock:
            self._requests.clear()
            self._scenario = scenario

    def dispatch(self, request: RecordedRequest) -> Reply:
        with self._lock:
            self._requests.append(request)
            scenario = self._scenario
        return scenario(request)

    def snapshot(self) -> int:
        with self._lock:
            return len(self._requests)

    def since(self, mark: int) -> list[RecordedRequest]:
        with self._lock:
            return list(self._requests[mark:])


class FixtureServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        address: tuple[str, int],
        *,
        tls: TlsMaterial,
        fixture_state: FixtureState,
        listener_origin: str,
        fixed_origin: str | None,
    ) -> None:
        self.fixture_state = fixture_state
        self.listener_origin = listener_origin
        self.fixed_origin = fixed_origin
        super().__init__(address, _FixtureHandler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(str(tls.server_cert), str(tls.server_key))
        self.socket = context.wrap_socket(self.socket, server_side=True)


class Fixture:
    """Synthetic HTTPS listeners: one on 443 for reference, one per native origin."""

    def __init__(self, workspace: Path, tls: TlsMaterial) -> None:
        self.workspace = workspace
        self.tls = tls
        self.state = FixtureState()
        self._servers: list[FixtureServer] = []
        self._threads: list[threading.Thread] = []
        self.native_routes: dict[str, str] = {}

        ref_server = FixtureServer(
            ("127.0.0.1", 443),
            tls=tls,
            fixture_state=self.state,
            listener_origin="https://lighthouse.manipal.edu",
            fixed_origin=None,
        )
        self._start_server(ref_server)
        for origin in CANONICAL_ORIGINS:
            server = FixtureServer(
                ("127.0.0.1", 0),
                tls=tls,
                fixture_state=self.state,
                listener_origin="https://127.0.0.1",
                fixed_origin=origin,
            )
            port = server.server_address[1]
            self.native_routes[origin] = f"https://127.0.0.1:{port}"
            self._start_server(server)

    def _start_server(self, server: FixtureServer) -> None:
        thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
        thread.start()
        self._servers.append(server)
        self._threads.append(thread)

    def reset(self, scenario: Scenario) -> None:
        self.state.reset(scenario)

    def close(self) -> None:
        for server in self._servers:
            with contextlib.suppress(Exception):
                server.shutdown()
            with contextlib.suppress(Exception):
                server.server_close()
        for thread in self._threads:
            thread.join(timeout=2)


def whoami_scenario(
    expected_cookies: dict[str, str] | None = None,
    *,
    valid: bool = True,
    identifier: int = 900001,
) -> Scenario:
    """A whoami responder that only accepts the exact expected cookie pairs."""

    def handler(request: RecordedRequest) -> Reply:
        if request.method != "GET" or request.path != WHOAMI_PATH or request.query:
            return Reply.json(404, {"Message": "unexpected fixture request"})
        if expected_cookies is not None and request.cookies != expected_cookies:
            return Reply.json(403, {"Message": "signed out"})
        if not valid:
            return Reply.json(403, {"Message": "signed out"})
        return Reply.json(200, {"Identifier": identifier})

    return handler


def fixed_status_scenario(status: int, *, headers: dict[str, str] | None = None) -> Scenario:
    def handler(_request: RecordedRequest) -> Reply:
        return Reply.json(status, {"Message": "synthetic status"}, headers=headers)

    return handler


# ---------------------------------------------------------------------------
# CLI adapters
# ---------------------------------------------------------------------------

OLD_COMMAND_RE = re.compile(
    r"\blighthouse (?:auth|config|courses|semesters|assignments)\b"
)


@dataclass
class Result:
    target: str
    exit_code: int
    stdout: str
    stderr: str
    duration: float
    requests: list[RecordedRequest]
    argv: list[str] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        # canonical_message() treats old and new command names as equal, so the
        # native side must be checked separately for leftover old names.
        if self.target == "native":
            match = OLD_COMMAND_RE.search(self.stdout) or OLD_COMMAND_RE.search(self.stderr)
            if match:
                raise AssertionError(f"native output names the old command: {match.group(0)}")

    def __repr__(self) -> str:
        # Never include stdout/stderr by default: tests deal with secrets.
        return (
            f"<Result target={self.target} exit={self.exit_code} "
            f"stdout_bytes={len(self.stdout.encode())} stderr_bytes={len(self.stderr.encode())} "
            f"requests={len(self.requests)}>"
        )


def synthetic_cookies(tag: str = "A") -> dict[str, str]:
    """Four synthetic cookie values in canonical name order."""
    return {
        name: f"SYNTH{tag}-{index}-{len(name)}"
        for index, name in enumerate(COOKIE_NAMES, 1)
    }


def assert_no_secret_text(text: str, secrets: dict[str, str], where: str) -> None:
    if not isinstance(text, str):
        return
    for label, value in secrets.items():
        if value and value in text:
            raise AssertionError(f"{where}: synthetic secret {label} leaked")
        encoded = urllib.parse.quote(value, safe="")
        if encoded != value and encoded and encoded in text:
            raise AssertionError(f"{where}: URL-encoded synthetic secret {label} leaked")


def assert_no_secret_bytes(blob: bytes, secrets: dict[str, str], where: str) -> None:
    for label, value in secrets.items():
        if value.encode("utf-8") in blob:
            raise AssertionError(f"{where}: synthetic secret {label} leaked")
        encoded = urllib.parse.quote(value, safe="").encode()
        if encoded != value.encode("utf-8") and encoded in blob:
            raise AssertionError(f"{where}: URL-encoded synthetic secret {label} leaked")


def assert_no_secret_tree(root: Path, secrets: dict[str, str]) -> None:
    if not root.exists():
        return
    for path in sorted(root.rglob("*")):
        if path.is_symlink() or not path.is_file():
            continue
        assert_no_secret_bytes(path.read_bytes(), secrets, f"file {path.name}")


def assert_private_tree(root: Path, *, allow: set[str] | None = None) -> None:
    """Assert the config directory is 0700 and regular files are 0600."""
    mode = root.stat().st_mode & 0o777
    if mode != 0o700:
        raise AssertionError(f"config directory mode is {oct(mode)}, expected 0700")
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if allow is not None and rel in allow:
            continue
        if path.is_symlink():
            continue
        if path.is_dir():
            if (path.stat().st_mode & 0o777) != 0o700:
                raise AssertionError(f"directory {path.name} mode is not 0700")
        elif path.is_file():
            if (path.stat().st_mode & 0o777) != 0o600:
                raise AssertionError(f"file {path.name} mode is not 0600")


class TargetImpl:
    kind: str
    is_native: bool

    def __init__(self, fixture: Fixture, native_bin: Path | None = None) -> None:
        self.fixture = fixture
        self.native_bin = native_bin

    def make_case(self, root: Path) -> "TargetCase":
        raise NotImplementedError


class ReferenceImpl(TargetImpl):
    kind = "reference"
    is_native = False

    def make_case(self, root: Path) -> "TargetCase":
        return TargetCase(self, root)


class NativeImpl(TargetImpl):
    kind = "native"
    is_native = True

    def __init__(self, fixture: Fixture, native_bin: Path) -> None:
        native_bin = native_bin.resolve()  # cases run from their own directory
        super().__init__(fixture, native_bin)
        if not native_bin.is_file() or not os.access(native_bin, os.X_OK):
            raise ValueError(f"native fixture binary is not executable: {native_bin}")

    def make_case(self, root: Path) -> "TargetCase":
        return TargetCase(self, root)


class TargetCase:
    """One isolated test directory plus process environment for one target."""

    def __init__(self, target: TargetImpl, root: Path) -> None:
        self.target = target
        self.kind = target.kind
        self.is_native = target.is_native
        self.fixture = target.fixture
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.home = self._private_dir(self.root / "home")
        self.xdg = self._private_dir(self.root / "xdg")
        self.tmp = self._private_dir(self.root / "tmp")
        self.cwd = self._private_dir(self.root / "cwd")
        self.config = self.root / "config"
        self.native_routes: dict[str, str] = dict(self.fixture.native_routes)

    @staticmethod
    def _private_dir(path: Path) -> Path:
        path.mkdir(mode=0o700, exist_ok=True)
        path.chmod(0o700)
        return path

    @property
    def cookie_file_name(self) -> str:
        return "session.json" if self.is_native else "cookies.json"

    @property
    def cookie_file(self) -> Path:
        return self.config / self.cookie_file_name

    @property
    def lock_file_name(self) -> str:
        return "renewal.lock" if self.is_native else "relogin.lock"

    @property
    def lock_file(self) -> Path:
        return self.config / self.lock_file_name

    @property
    def breaker_file_name(self) -> str:
        return "renewal.json" if self.is_native else "relogin_state.json"

    @property
    def breaker_file(self) -> Path:
        return self.config / self.breaker_file_name

    def env_name(self, suffix: str) -> str:
        return f"{'LH' if self.is_native else 'LIGHTHOUSE'}_{suffix}"

    def _base_env(self) -> dict[str, str]:
        env: dict[str, str] = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "HOME": str(self.home),
            "XDG_CONFIG_HOME": str(self.home / ".config"),
            "XDG_RUNTIME_DIR": str(self.xdg),
            "TMPDIR": str(self.tmp),
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "NO_PROXY": "*",
            "no_proxy": "*",
        }
        if os.environ.get("LD_LIBRARY_PATH"):
            env["LD_LIBRARY_PATH"] = os.environ["LD_LIBRARY_PATH"]
        if self.is_native:
            env["LH_CONFIG_DIR"] = str(self.config)
            env["LH_TEST_CA_FILE"] = str(self.fixture.tls.ca_file)
            env["LH_TEST_ROUTES"] = json.dumps(
                self.native_routes, separators=(",", ":"), sort_keys=True
            )
            # The native Blood fixture links against a private GLib/GIO tree
            # beside the binary; without the TLS module it cannot speak HTTPS.
            # Derive paths from the executable itself (never from the caller's
            # environment) so an isolated test cannot be redirected elsewhere.
            native_bin = self.target.native_bin
            toolchain_root = native_bin.parent if native_bin is not None else None
            if toolchain_root is not None:
                deps_lib = toolchain_root / "deps/usr/lib/x86_64-linux-gnu"
                if deps_lib.is_dir():
                    current = env.get("LD_LIBRARY_PATH", "")
                    parts = [part for part in current.split(":") if part]
                    if str(deps_lib) not in parts:
                        env["LD_LIBRARY_PATH"] = ":".join([str(deps_lib), *parts])
                gio_modules = toolchain_root / "gio"
                if gio_modules.is_dir():
                    env["GIO_EXTRA_MODULES"] = str(gio_modules)
                    env["GIO_USE_TLS"] = "gnutls"
        else:
            env["PYTHONPATH"] = f"{REF_DEPS}:{REF_WS_DEPS}:{REFERENCE_ROOT}"
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            env["PYTHON_KEYRING_BACKEND"] = "keyring.backends.fail.Keyring"
            env["REQUESTS_CA_BUNDLE"] = str(self.fixture.tls.ca_file)
            env["SSL_CERT_FILE"] = str(self.fixture.tls.ca_file)
            env["LIGHTHOUSE_CONFIG_DIR"] = str(self.config)
        return env

    def build_env(
        self,
        *,
        passphrase: str | None = DEFAULT_PASSPHRASE,
        extra_env: dict[str, str | None] | None = None,
    ) -> dict[str, str]:
        env = self._base_env()
        passphrase_key = "LH_SECRETS_PASSPHRASE" if self.is_native else "LIGHTHOUSE_SECRETS_PASSPHRASE"
        if passphrase is not None:
            env[passphrase_key] = passphrase
        else:
            env.pop(passphrase_key, None)
        for key, value in (extra_env or {}).items():
            if value is None:
                env.pop(key, None)
            else:
                env[key] = value
        return env

    def command(self, args: list[str], *, override: bool = False) -> list[str]:
        if self.is_native:
            assert self.target.native_bin is not None
            return [str(self.target.native_bin), *args]
        code = REF_OVERRIDE_CODE if override else REF_CLI_CODE
        return [sys.executable, "-c", code, *args]

    def _clean_input(self, stdin: bytes | str | None) -> bytes:
        if stdin is None:
            return b""
        if isinstance(stdin, str):
            return stdin.encode("utf-8")
        return stdin

    def run(
        self,
        args: list[str],
        *,
        stdin: bytes | str | None = b"",
        passphrase: str | None = DEFAULT_PASSPHRASE,
        extra_env: dict[str, str | None] | None = None,
        override_origin: str | None = None,
        override_cookie_dir: Path | None = None,
        timeout: float = 30.0,
    ) -> Result:
        override = override_origin is not None or override_cookie_dir is not None
        if override and self.is_native:
            raise ValueError("override connection is reference-only")
        env = self.build_env(passphrase=passphrase, extra_env=extra_env)
        argv = self.command(args, override=override)
        if override:
            assert override_origin is not None and override_cookie_dir is not None
            env["LH_TEST_OVERRIDE_ORIGIN"] = override_origin
            env["LH_TEST_OVERRIDE_COOKIE_DIR"] = str(override_cookie_dir)
        mark = self.fixture.state.snapshot()
        started = time.monotonic()
        try:
            completed = subprocess.run(
                argv,
                input=self._clean_input(stdin),
                capture_output=True,
                cwd=str(self.cwd),
                env=env,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            raise AssertionError(f"CLI timed out after {timeout:.0f}s: {' '.join(args[:3])}") from None
        elapsed = time.monotonic() - started
        requests = self.fixture.state.since(mark)
        return Result(
            target=self.kind,
            exit_code=completed.returncode,
            stdout=completed.stdout.decode("utf-8", errors="replace"),
            stderr=completed.stderr.decode("utf-8", errors="replace"),
            duration=elapsed,
            requests=requests,
            argv=args,
        )

    def run_tty(
        self,
        args: list[str],
        *,
        passphrase: str | None = DEFAULT_PASSPHRASE,
        extra_env: dict[str, str | None] | None = None,
        timeout: float = 10.0,
    ) -> Result:
        env = self.build_env(passphrase=passphrase, extra_env=extra_env)
        argv = self.command(args)
        master_fd, slave_fd = pty.openpty()
        mark = self.fixture.state.snapshot()
        started = time.monotonic()
        proc = subprocess.Popen(
            argv,
            stdin=slave_fd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=str(self.cwd),
            env=env,
        )
        os.close(slave_fd)
        try:
            try:
                stdout_b, stderr_b = proc.communicate(timeout=timeout)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.communicate()
                raise AssertionError("CLI with TTY stdin hung instead of rejecting input") from None
        finally:
            os.close(master_fd)
        elapsed = time.monotonic() - started
        requests = self.fixture.state.since(mark)
        return Result(
            target=self.kind,
            exit_code=proc.returncode,
            stdout=stdout_b.decode("utf-8", errors="replace"),
            stderr=stderr_b.decode("utf-8", errors="replace"),
            duration=elapsed,
            requests=requests,
            argv=args,
        )

    def start_import_waiting(
        self,
        args: list[str],
        stdin_path: Path,
        *,
        passphrase: str | None = DEFAULT_PASSPHRASE,
        extra_env: dict[str, str | None] | None = None,
    ) -> tuple[subprocess.Popen[bytes], int, float]:
        """Start a CLI process with stdin from a regular file (no pipe blocking)."""
        env = self.build_env(passphrase=passphrase, extra_env=extra_env)
        argv = self.command(args)
        mark = self.fixture.state.snapshot()
        started = time.monotonic()
        with open(stdin_path, "rb") as input_file:
            proc = subprocess.Popen(
                argv,
                stdin=input_file,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(self.cwd),
                env=env,
            )
        return proc, mark, started

    def finish_waiting(
        self, proc: subprocess.Popen[bytes], mark: int, started: float, args: list[str]
    ) -> Result:
        try:
            stdout_b, stderr_b = proc.communicate(timeout=20)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.communicate()
            raise AssertionError("waiting CLI process did not finish after lock release") from None
        elapsed = time.monotonic() - started
        requests = self.fixture.state.since(mark)
        return Result(
            target=self.kind,
            exit_code=proc.returncode,
            stdout=stdout_b.decode("utf-8", errors="replace"),
            stderr=stderr_b.decode("utf-8", errors="replace"),
            duration=elapsed,
            requests=requests,
            argv=args,
        )


@contextlib.contextmanager
def hold_flock(path: Path) -> Iterator[None]:
    """Hold an exclusive flock on *path* from the test harness process."""
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    descriptor = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield
    finally:
        with contextlib.suppress(OSError):
            fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


# ---------------------------------------------------------------------------
# Shared assertions
# ---------------------------------------------------------------------------

def parse_json_document(text: str) -> Any:
    """Parse exactly one JSON document from stdout (no extra trailing data)."""
    if not text.strip():
        raise AssertionError("expected one JSON document on stdout, got empty output")
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        raise AssertionError("stdout is not a single valid JSON document") from None


def read_json_file(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError, UnicodeDecodeError):
        raise AssertionError(f"expected readable JSON file {path.name}") from None


def assert_modes(path: Path, expected: int) -> None:
    mode = path.stat().st_mode & 0o777
    if mode != expected:
        raise AssertionError(f"{path.name} mode is {oct(mode)}, expected {oct(expected)}")


def tree_files(root: Path) -> list[str]:
    if not root.exists():
        return []
    return sorted(
        path.relative_to(root).as_posix()
        for path in root.rglob("*")
        if path.is_file() or path.is_symlink()
    )


def assert_no_tmp_files(root: Path) -> None:
    if not root.exists():
        return
    for path in root.rglob("*.tmp"):
        raise AssertionError(f"temporary file was left behind: {path.name}")


def synthetic_secret_map(cookies: dict[str, str], extra: dict[str, str] | None = None) -> dict[str, str]:
    secrets = {f"cookie:{name}": value for name, value in cookies.items()}
    if extra:
        secrets.update(extra)
    return secrets
