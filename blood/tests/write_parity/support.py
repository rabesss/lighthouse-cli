"""Shared offline helpers for write-command reference comparisons.

This package reuses the isolated sandbox, synthetic HTTPS listener, CLI
adapters and cookie-seeding helpers from ``auth_parity.harness`` and
``read_parity.support`` without modifying any shared harness module.  The
failure parser and canonical message normalizer are local copies extended for
the assignment-submit command's D-06 error codes, native opt-in flag and
``lh assignments`` recovery-command rename.
"""
from __future__ import annotations

import contextlib
import json
import os
import pty
import re
import select
import subprocess
import sys
import termios
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

_TESTS_DIR = Path(__file__).resolve().parents[1]
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))

from auth_parity.harness import (  # noqa: E402
    COOKIE_NAMES,
    DEFAULT_PASSPHRASE,
    Reply,
    RecordedRequest,
    Result,
    TargetCase,
    parse_json_document,
    synthetic_cookies,
)
from read_parity.support import (  # noqa: E402
    API_LE,
    ENROLLMENTS_PATH,
    ORIGIN,
    assert_no_secrets_in_config,
    assert_no_secrets_in_result,
    enrollment,
    enrollment_page,
    expect_exit,
    expect_no_stderr,
    install_routes,
    json_reply,
    objects_page,
    seed_cookies,
    stderr_error_line,
    text_reply,
)

D06_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
API_LE_PATH = "/d2l/api/le/1.93"
DROPBOX_LIST = f"{API_LE_PATH}/{{course_id}}/dropbox/folders/"
DROPBOX_DETAIL = f"{API_LE_PATH}/{{course_id}}/dropbox/folders/{{folder_id}}"
SUBMIT_ENDPOINT = (
    f"{API_LE_PATH}/{{course_id}}/dropbox/folders/{{folder_id}}/submissions/mysubmissions/"
)
USAGE_MESSAGE = "Invalid command arguments. See --help."
NEEDS_YES_MESSAGE = (
    "Refusing to submit without --yes in non-interactive mode. Use --yes flag to confirm."
)
NEEDS_OPT_IN_MESSAGE = (
    "Refusing to submit without --allow-real-submission. Pass --allow-real-submission "
    "to confirm this remote write."
)
DRY_RUN_WARNING = (
    "The folder name could not be read; check the folder ID. No submission was sent."
)


@dataclass
class Case:
    id: str
    title: str
    rows: tuple[str, ...]
    fn: Callable[[TargetCase], dict[str, Any]]
    native_fixture_sha256: str | None = None


def case_registry() -> tuple[
    list[Case],
    Callable[..., Callable[[Callable[[TargetCase], dict[str, Any]]], Callable[[TargetCase], dict[str, Any]]]],
]:
    cases: list[Case] = []

    def case(
        case_id: str,
        title: str,
        *rows: str,
        native_fixture_sha256: str | None = None,
    ):
        def decorate(
            fn: Callable[[TargetCase], dict[str, Any]],
        ) -> Callable[[TargetCase], dict[str, Any]]:
            cases.append(
                Case(
                    id=case_id,
                    title=title,
                    rows=tuple(rows),
                    fn=fn,
                    native_fixture_sha256=native_fixture_sha256,
                )
            )
            return fn

        return decorate

    return cases, case


def dropbox_list_path(course_id: int | str) -> str:
    return DROPBOX_LIST.format(course_id=course_id)


def dropbox_detail_path(course_id: int | str, folder_id: int | str) -> str:
    return DROPBOX_DETAIL.format(course_id=course_id, folder_id=folder_id)


def submit_endpoint(course_id: int | str = 8001, folder_id: int | str = 801) -> str:
    return SUBMIT_ENDPOINT.format(course_id=course_id, folder_id=folder_id)


def standard_routes(
    *,
    course_id: int = 8001,
    course_name: str = "Signals & Systems",
    folder_id: int = 801,
    folder_name: str = "Assignment 1",
    submission_type: Any = 0,
    enrollment_reply: Any = None,
    folder_list_reply: Any = None,
    detail_reply: Any = None,
    post_reply: Any = None,
) -> dict[tuple[str, str], Any]:
    return {
        ("GET", ENROLLMENTS_PATH): enrollment_reply
        if enrollment_reply is not None
        else json_reply(enrollment_page([enrollment(course_id, course_name, "SS101")])),
        ("GET", dropbox_list_path(course_id)): folder_list_reply
        if folder_list_reply is not None
        else json_reply(
            objects_page(
                [{"Id": folder_id, "Name": folder_name, "SubmissionType": submission_type}]
            )
        ),
        ("GET", dropbox_detail_path(course_id, folder_id)): detail_reply
        if detail_reply is not None
        else json_reply(
            {"Id": folder_id, "Name": folder_name, "SubmissionType": submission_type}
        ),
        ("POST", submit_endpoint(course_id, folder_id)): post_reply
        if post_reply is not None
        else json_reply(
            {"submissionId": 9001, "submittedAt": "2026-05-10T14:30:00Z"}
        ),
    }


# ---------------------------------------------------------------------------
# CLI invocation
# ---------------------------------------------------------------------------

def submit_argv(
    tc: TargetCase,
    course: str,
    folder: str,
    file_path: str | Path,
    *,
    json_output: bool = False,
    yes: bool = False,
    dry_run: bool = False,
    native_opt_in: bool = False,
    allow_real_flag: bool = False,
    extra: list[str] | tuple[str, ...] = (),
) -> list[str]:
    """Build reference/native argv.

    ``--allow-real-submission`` exists only in the native CLI, so it is added
    only to native argv and only when the caller explicitly asks for it.
    """
    argv = (
        ["assignment", "submit", course, folder, "--file", str(file_path)]
        if tc.is_native
        else ["submit", course, folder, "--file", str(file_path)]
    )
    if json_output:
        argv.append("--json")
    if yes:
        argv.append("--yes")
    if dry_run:
        argv.append("--dry-run")
    if tc.is_native and (native_opt_in or allow_real_flag):
        argv.append("--allow-real-submission")
    argv.extend(extra)
    return argv


def run_submit(
    tc: TargetCase,
    course: str,
    folder: str,
    file_path: str | Path,
    **kwargs: Any,
) -> Result:
    argv_keys = {"json_output", "yes", "dry_run", "native_opt_in", "allow_real_flag", "extra"}
    argv_kwargs = {key: value for key, value in kwargs.items() if key in argv_keys}
    run_kwargs = {
        key: value
        for key, value in kwargs.items()
        if key in {"stdin", "passphrase", "extra_env", "timeout", "override_origin", "override_cookie_dir"}
    }
    argv = submit_argv(tc, course, folder, file_path, **argv_kwargs)
    return tc.run(argv, **run_kwargs)


def make_file(
    tc: TargetCase,
    name: str | Path,
    data: bytes,
    *,
    mode: int = 0o600,
) -> Path:
    path = Path(name) if Path(name).is_absolute() else tc.cwd / name
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    path.write_bytes(data)
    path.chmod(mode)
    return path


def file_state(path: Path) -> tuple[bytes, int] | None:
    if not path.exists() or not path.is_file():
        return None
    return path.read_bytes(), path.stat().st_mode & 0o777


def tree_state(root: Path) -> dict[str, tuple[Any, ...]]:
    state: dict[str, tuple[Any, ...]] = {}
    if not root.exists():
        return state
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        if path.is_symlink():
            state[rel] = ("link", os.readlink(path))
        elif path.is_dir():
            state[rel] = ("dir", path.stat().st_mode & 0o777)
        elif path.is_file():
            state[rel] = (
                "file",
                path.read_bytes(),
                path.stat().st_mode & 0o777,
            )
    return state


# ---------------------------------------------------------------------------
# Messages and failure envelopes
# ---------------------------------------------------------------------------

def canonical_message(message: str) -> str:
    """Normalize approved D-04/D-05/D-06 interface renames locally."""
    text = message
    for old, new in (
        ("LIGHTHOUSE_CONFIG_DIR", "LH_CONFIG_DIR"),
        ("LIGHTHOUSE_SECRETS_PASSPHRASE", "LH_SECRETS_PASSPHRASE"),
        ("LIGHTHOUSE_USERNAME", "LH_USERNAME"),
        ("LIGHTHOUSE_PASSWORD", "LH_PASSWORD"),
        ("LIGHTHOUSE_MFA_METHOD", "LH_MFA_METHOD"),
        ("LIGHTHOUSE_CDP_PORT", "LH_CDP_PORT"),
        ("lighthouse auth totp-setup", "lh auth totp setup"),
        ("lighthouse auth totp-remove", "lh auth totp remove"),
        ("lighthouse auth ", "lh auth "),
        ("lighthouse ", "lh "),
    ):
        text = text.replace(old, new)
    for old, new in (
        ("lh config courses (without flags) to set up.", "lh config course setup"),
        ("lh config courses --list", "lh config course list"),
        ("lh config courses", "lh config course setup"),
        ("lh courses", "lh course list"),
        ("lh semesters", "lh semester list"),
        ("lh assignments", "lh assignment list"),
    ):
        text = text.replace(old, new)
    return text


def parse_success(
    tc: TargetCase,
    result: Result,
    label: str,
    *,
    exit_code: int = 0,
) -> Any:
    expect_exit(result, exit_code, label)
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        if not isinstance(doc, dict) or set(doc) != {"ok", "data"} or doc.get("ok") is not True:
            raise AssertionError(f"{label}: native success lacks the D-06 ok=true envelope: {doc!r}")
        return doc["data"]
    return doc


def parse_failure(
    tc: TargetCase,
    result: Result,
    label: str,
    *,
    exit_code: int = 1,
    expected_code: str | tuple[str, ...] | None = None,
) -> tuple[Any, str]:
    expect_exit(result, exit_code, label)
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        if not isinstance(doc, dict) or doc.get("ok") is not False:
            raise AssertionError(f"{label}: native failure lacks the D-06 ok=false envelope: {doc!r}")
        if set(doc) != {"ok", "error"}:
            raise AssertionError(f"{label}: native failure envelope keys mismatch: {sorted(doc)!r}")
        err = doc.get("error")
        if not isinstance(err, dict) or set(err) != {"code", "message"}:
            raise AssertionError(f"{label}: native failure error object keys mismatch: {err!r}")
        code = err.get("code")
        message = err.get("message")
        if not isinstance(code, str) or not D06_CODE_RE.fullmatch(code):
            raise AssertionError(f"{label}: native failure lacks a stable error code: {code!r}")
        if not isinstance(message, str) or not message:
            raise AssertionError(f"{label}: native failure lacks an error message")
        if expected_code is not None:
            allowed = (expected_code,) if isinstance(expected_code, str) else expected_code
            if code not in allowed:
                raise AssertionError(
                    f"{label}: native failure code {code!r} not in {allowed!r} for message {message!r}"
                )
        return doc, canonical_message(message)
    if not isinstance(doc, dict) or set(doc) != {"error"}:
        raise AssertionError(f"{label}: reference failure JSON shape mismatch: {doc!r}")
    message = doc.get("error")
    if not isinstance(message, str) or not message:
        raise AssertionError(f"{label}: reference failure JSON lacks a message")
    return doc, canonical_message(message)


def assert_failure_json(
    tc: TargetCase,
    result: Result,
    label: str,
    expected_message: str,
    *,
    expected_code: str | tuple[str, ...] | None = None,
    exit_code: int = 1,
) -> Any:
    raw_doc, message = parse_failure(
        tc, result, label, exit_code=exit_code, expected_code=expected_code
    )
    wanted = canonical_message(expected_message)
    if message != wanted:
        raise AssertionError(f"{label}: failure message mismatch: {message!r} != {wanted!r}")
    stderr_wanted = canonical_message(f"Error: {expected_message}")
    stderr_actual = canonical_message(stderr_error_line(result))
    if stderr_actual != stderr_wanted:
        raise AssertionError(
            f"{label}: stderr error line mismatch: {stderr_actual!r} != {stderr_wanted!r}"
        )
    return raw_doc


def assert_human_failure(
    result: Result,
    label: str,
    expected_message: str,
    *,
    exit_code: int = 1,
) -> None:
    expect_exit(result, exit_code, label)
    if result.stdout != "":
        raise AssertionError(f"{label}: expected empty human stdout, got {result.stdout[:800]!r}")
    wanted = canonical_message(f"Error: {expected_message}")
    actual = canonical_message(stderr_error_line(result))
    if actual != wanted:
        raise AssertionError(f"{label}: stderr error line mismatch: {actual!r} != {wanted!r}")


def assert_no_markers(result: Result, markers: list[str], label: str) -> None:
    for marker in markers:
        if marker in result.stdout or marker in result.stderr:
            raise AssertionError(f"{label}: output unexpectedly contained {marker!r}")


# ---------------------------------------------------------------------------
# Loopback request assertions and multipart parsing
# ---------------------------------------------------------------------------

def assert_requests(
    result: Result,
    expected: list[tuple[str, str]],
    label: str = "",
    *,
    cookies: dict[str, str] | None = None,
) -> None:
    """Assert exact request sequence, canonical origin, loopback listener and cookies."""
    actual: list[tuple[str, str]] = []
    for request in result.requests:
        if request.canonical_origin != ORIGIN:
            raise AssertionError(
                f"{label}: request used unexpected canonical origin {request.canonical_origin!r}"
            )
        if result.target == "native":
            if request.listener_origin != "https://127.0.0.1":
                raise AssertionError(
                    f"{label}: native request was not routed to the loopback listener: "
                    f"{request.listener_origin!r}"
                )
        elif request.listener_origin != ORIGIN:
            raise AssertionError(
                f"{label}: reference request carried unexpected listener origin "
                f"{request.listener_origin!r}"
            )
        target = f"{request.path}{('?' + request.query) if request.query else ''}"
        actual.append((request.method, target))
        if cookies is not None:
            if request.cookies != cookies:
                raise AssertionError(
                    f"{label}: request cookies mismatch: {sorted(request.cookies)!r}"
                )
        elif set(request.cookies) != set(COOKIE_NAMES):
            raise AssertionError(
                f"{label}: request cookie names changed: {sorted(request.cookies)}"
            )
    if actual != expected:
        raise AssertionError(f"{label}: request sequence mismatch: {actual!r} != {expected!r}")


def request_targets(result: Result) -> list[str]:
    return [
        f"{request.method} {request.path}{('?' + request.query) if request.query else ''}"
        for request in result.requests
    ]


def assert_dry_run_requests(
    result: Result,
    cookies: dict[str, str],
    label: str,
    *,
    course_id: int = 8001,
    folder_id: int = 801,
    include_detail: bool = True,
) -> None:
    paths: list[tuple[str, str]] = [
        ("GET", ENROLLMENTS_PATH),
        ("GET", dropbox_list_path(course_id)),
    ]
    if include_detail:
        paths.append(("GET", dropbox_detail_path(course_id, folder_id)))
    assert_requests(result, paths, label, cookies=cookies)
    if any(request.method != "GET" for request in result.requests):
        raise AssertionError(f"{label}: dry-run issued a non-GET request")


def _header(request: RecordedRequest, name: str) -> str:
    return request.headers.get(name.lower(), "")


def parse_multipart(
    request: RecordedRequest,
    label: str,
) -> dict[str, Any]:
    """Parse one recorded POST's multipart/mixed body and validate its headers."""
    content_type = _header(request, "content-type")
    match = re.fullmatch(
        r"multipart/mixed; boundary=(----lighthouseFormBoundary[0-9a-f]{32})",
        content_type,
    )
    if match is None:
        raise AssertionError(f"{label}: unexpected multipart Content-Type {content_type!r}")
    boundary = match.group(1)
    if _header(request, "x-csrf-token"):
        raise AssertionError(f"{label}: POST unexpectedly carried X-Csrf-Token")
    content_length = _header(request, "content-length")
    if content_length != str(len(request.body)):
        raise AssertionError(
            f"{label}: Content-Length {content_length!r} does not match body size {len(request.body)}"
        )

    body = request.body
    first_prefix = f"--{boundary}\r\n".encode("ascii")
    if not body.startswith(first_prefix):
        raise AssertionError(f"{label}: multipart body does not start with the boundary")
    rest = body[len(first_prefix):]
    first_head_end = rest.find(b"\r\n\r\n")
    if first_head_end < 0:
        raise AssertionError(f"{label}: multipart part 1 headers are unterminated")
    part1_headers = rest[:first_head_end].decode("utf-8")
    if part1_headers.strip() != "Content-Type: application/json":
        raise AssertionError(f"{label}: unexpected part 1 headers {part1_headers!r}")
    part1_rest = rest[first_head_end + 4:]

    separator = f"\r\n--{boundary}\r\n".encode("ascii")
    sep_at = part1_rest.find(separator)
    if sep_at < 0:
        raise AssertionError(f"{label}: missing boundary between multipart parts")
    rich_raw = part1_rest[:sep_at]
    part2 = part1_rest[sep_at + len(separator):]
    second_head_end = part2.find(b"\r\n\r\n")
    if second_head_end < 0:
        raise AssertionError(f"{label}: multipart part 2 headers are unterminated")
    part2_headers = part2[:second_head_end].decode("utf-8")
    data_rest = part2[second_head_end + 4:]
    footer = f"\r\n--{boundary}--\r\n".encode("ascii")
    if not data_rest.endswith(footer):
        raise AssertionError(f"{label}: multipart body lacks the closing boundary")
    file_bytes = data_rest[:-len(footer)]

    lines = part2_headers.split("\r\n")
    if len(lines) != 2 or not lines[0].startswith("Content-Type: "):
        raise AssertionError(f"{label}: unexpected part 2 headers {part2_headers!r}")
    mime = lines[0][len("Content-Type: "):]
    disposition = lines[1]
    disp_match = re.fullmatch(
        r'Content-Disposition: form-data; name=""; filename="(.*)"',
        disposition,
    )
    if disp_match is None:
        raise AssertionError(f"{label}: unexpected Content-Disposition {disposition!r}")

    try:
        rich = json.loads(rich_raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise AssertionError(f"{label}: rich text part is not valid JSON") from None
    if not isinstance(rich, dict):
        raise AssertionError(f"{label}: rich text part is not a JSON object")

    return {
        "boundary": boundary,
        "rich": rich,
        "rich_raw": rich_raw.decode("utf-8"),
        "mime": mime,
        "filename_header": disp_match.group(1),
        "file_bytes": file_bytes,
    }


# ---------------------------------------------------------------------------
# Scripted PTY runner for interactive confirmation
# ---------------------------------------------------------------------------

@dataclass
class TtyAction:
    trigger: str | bytes | Callable[[], bool]
    send: bytes | str | Callable[[subprocess.Popen[bytes]], None]
    stream: str = "stderr"
    occurrence: int = 0


def run_scripted_tty(
    tc: TargetCase,
    args: list[str],
    *,
    initial: bytes | str = b"",
    actions: list[TtyAction] | tuple[TtyAction, ...] = (),
    passphrase: str | None = DEFAULT_PASSPHRASE,
    extra_env: dict[str, str | None] | None = None,
    timeout: float = 30.0,
    literal_control_chars: bool = False,
) -> Result:
    """Run the CLI with a real PTY as stdin and pipes for stdout/stderr."""
    env = tc.build_env(passphrase=passphrase, extra_env=extra_env)
    argv = tc.command(args)
    master_fd, slave_fd = pty.openpty()
    if literal_control_chars:
        # Keep the cooked PTY but stop ^\\ (VQUIT) from signalling the child
        # so C0 control-whitespace reaches the CLI as literal input bytes.
        attrs = termios.tcgetattr(slave_fd)
        attrs[3] &= ~termios.ISIG
        termios.tcsetattr(slave_fd, termios.TCSANOW, attrs)
    mark = tc.fixture.state.snapshot()
    started = time.monotonic()
    proc = subprocess.Popen(
        argv,
        stdin=slave_fd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        cwd=str(tc.cwd),
        env=env,
        start_new_session=True,
    )
    os.close(slave_fd)
    stdout_fd = proc.stdout.fileno() if proc.stdout is not None else -1
    stderr_fd = proc.stderr.fileno() if proc.stderr is not None else -1
    for fd in (master_fd, stdout_fd, stderr_fd):
        if fd >= 0:
            os.set_blocking(fd, False)
    stdout = bytearray()
    stderr = bytearray()
    active = {fd for fd in (master_fd, stdout_fd, stderr_fd) if fd >= 0}
    fired = [False] * len(actions)
    sent_initial = False

    def _read_fd(fd: int) -> None:
        try:
            chunk = os.read(fd, 65536)
        except BlockingIOError:
            return
        except OSError:
            chunk = b""
        if not chunk:
            active.discard(fd)
            return
        if fd == stdout_fd:
            stdout.extend(chunk)
        elif fd == stderr_fd:
            stderr.extend(chunk)

    try:
        while True:
            if not sent_initial and initial:
                data = initial.encode("utf-8") if isinstance(initial, str) else initial
                os.write(master_fd, data)
            sent_initial = True

            for index, action in enumerate(actions):
                if fired[index]:
                    continue
                trigger = action.trigger
                fire = False
                if callable(trigger):
                    fire = bool(trigger())
                else:
                    needle = trigger.encode("utf-8") if isinstance(trigger, str) else trigger
                    if action.stream == "stdout":
                        haystack = bytes(stdout)
                    elif action.stream == "stderr":
                        haystack = bytes(stderr)
                    else:
                        raise AssertionError(f"unknown TTY action stream: {action.stream}")
                    fire = haystack.count(needle) > action.occurrence
                if not fire:
                    continue
                fired[index] = True
                response = action.send
                if callable(response):
                    response(proc)
                else:
                    payload = response.encode("utf-8") if isinstance(response, str) else response
                    with contextlib.suppress(OSError):
                        os.write(master_fd, payload)

            if time.monotonic() - started > timeout:
                with contextlib.suppress(Exception):
                    proc.kill()
                with contextlib.suppress(Exception):
                    proc.wait(timeout=2)
                raise AssertionError(
                    f"CLI TTY timed out after {timeout:.0f}s: {' '.join(args[:3])}"
                )

            if proc.poll() is not None:
                deadline = time.monotonic() + 1.0
                while any(fd in active for fd in (stdout_fd, stderr_fd)) and time.monotonic() < deadline:
                    readable, _, _ = select.select(
                        [fd for fd in active if fd in (stdout_fd, stderr_fd)], [], [], 0.02
                    )
                    if not readable:
                        break
                    for fd in readable:
                        _read_fd(fd)
                break

            readable, _, _ = select.select(list(active), [], [], 0.03)
            for fd in readable:
                _read_fd(fd)
    finally:
        with contextlib.suppress(OSError):
            os.close(master_fd)
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                with contextlib.suppress(OSError):
                    stream.close()
        if proc.poll() is None:
            with contextlib.suppress(Exception):
                proc.kill()
            with contextlib.suppress(Exception):
                proc.wait(timeout=2)

    elapsed = time.monotonic() - started
    requests = tc.fixture.state.since(mark)
    return Result(
        target=tc.kind,
        exit_code=proc.returncode if proc.returncode is not None else -1,
        stdout=stdout.decode("utf-8", errors="replace"),
        stderr=stderr.decode("utf-8", errors="replace"),
        duration=elapsed,
        requests=requests,
        argv=args,
    )


# ---------------------------------------------------------------------------
# Synthetic connection drop support
# ---------------------------------------------------------------------------

class DropConnection(Exception):
    """Raised by a fixture route to close the socket without an HTTP reply."""


@contextlib.contextmanager
def mute_fixture_errors(fixture: Any) -> Any:
    """Silence expected server-thread tracebacks while testing a dropped socket."""
    servers = list(getattr(fixture, "_servers", []))
    saved: list[tuple[Any, bool, Any]] = []
    for server in servers:
        had = "handle_error" in server.__dict__
        old = server.__dict__.get("handle_error")
        saved.append((server, had, old))

        def _ignore(*_args: Any, **_kwargs: Any) -> None:
            return None

        server.handle_error = _ignore
    try:
        yield
    finally:
        for server, had, old in saved:
            if had:
                server.handle_error = old
            else:
                server.__dict__.pop("handle_error", None)


__all__ = [
    "API_LE",
    "COOKIE_NAMES",
    "D06_CODE_RE",
    "DEFAULT_PASSPHRASE",
    "DRY_RUN_WARNING",
    "DROPBOX_DETAIL",
    "DROPBOX_LIST",
    "DropConnection",
    "ENROLLMENTS_PATH",
    "NEEDS_OPT_IN_MESSAGE",
    "NEEDS_YES_MESSAGE",
    "ORIGIN",
    "Reply",
    "Result",
    "SUBMIT_ENDPOINT",
    "TargetCase",
    "TtyAction",
    "USAGE_MESSAGE",
    "assert_dry_run_requests",
    "assert_failure_json",
    "assert_human_failure",
    "assert_no_markers",
    "assert_no_secrets_in_config",
    "assert_no_secrets_in_result",
    "assert_requests",
    "canonical_message",
    "case_registry",
    "dropbox_detail_path",
    "dropbox_list_path",
    "enrollment",
    "enrollment_page",
    "expect_exit",
    "expect_no_stderr",
    "file_state",
    "install_routes",
    "json_reply",
    "make_file",
    "mute_fixture_errors",
    "objects_page",
    "parse_failure",
    "parse_json_document",
    "parse_multipart",
    "parse_success",
    "request_targets",
    "run_scripted_tty",
    "run_submit",
    "seed_cookies",
    "standard_routes",
    "stderr_error_line",
    "submit_argv",
    "submit_endpoint",
    "synthetic_cookies",
    "text_reply",
    "tree_state",
]
