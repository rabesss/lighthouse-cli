"""Shared helpers for cross-cutting AUTH/NET/CLI comparison cases.

The isolated sandbox, TLS fixture, SSO wire fixture and read CLI adapters are
reused by import only.  This module adds:

* a scripted PTY runner that feeds terminal prompts and can send signals or
  EOF after a prompt appears;
* auth artifact/cookie setup helpers copied from the stable auth suite (the
  case modules themselves are never imported);
* small result/sequence assertions shared by the new cases.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import os
import pty
import select
import shutil
import signal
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
    CANONICAL_ORIGINS,
    COOKIE_NAMES,
    DEFAULT_PASSPHRASE,
    WHOAMI_PATH,
    Reply,
    RecordedRequest,
    Result,
    TargetCase,
    assert_modes,
    assert_no_secret_text,
    assert_no_secret_tree,
    assert_no_tmp_files,
    assert_private_tree,
    hold_flock,
    parse_json_document,
    synthetic_cookies,
    synthetic_secret_map,
)
from auth_parity.sso_fixture import (  # noqa: E402
    ACS_PATH,
    AUTOLOGON,
    D2L,
    LIVE,
    LOGIN_PATH,
    MS,
    SsoFlow,
    build_sso_scenario,
    parse_form,
    parse_json_body,
    request_form,
    request_json,
)
from auth_parity.store_helpers import (  # noqa: E402
    matches_rfc6238_window,
    native_decrypt_artifact,
    native_rewrite_artifact,
    native_rewrite_session,
    reference_decrypt_artifact,
    reference_rewrite_secret,
    rfc6238_code,
)
from read_parity import support as read_support  # noqa: E402
from read_parity.support import (  # noqa: E402
    API_LE,
    ENROLLMENTS_PATH,
    ORIGIN,
    SEMESTERS_PATH,
    assert_config_saved,
    assert_error_line,
    assert_error_stdout_empty,
    assert_failure_payload,
    assert_human_canonical_contains,
    assert_human_contains,
    assert_human_omits,
    assert_json_doc_equals,
    assert_no_secrets_in_config,
    assert_no_secrets_in_result,
    assert_private_config,
    assert_requests,
    assert_requests_unordered,
    canonical_message,
    config_argv,
    config_path,
    enrollment,
    enrollment_page,
    ensure_private_config_dir,
    expect_exit,
    expect_no_stderr,
    expect_stdout_empty,
    install_routes,
    json_reply,
    objects_page,
    parse_failure,
    parse_success,
    parse_usage_failure,
    read_course_config,
    request_targets,
    routes_handler,
    run_announcement_list,
    run_assignment_list,
    run_calendar_list,
    run_config,
    run_content,
    run_course_list,
    run_grade_list,
    run_quiz_list,
    run_quiz_show,
    run_raw,
    run_semester_list,
    seed_cookies,
    stderr_error_line,
    text_reply,
    write_course_config,
    write_raw_config,
)

SYNTH_OTP = "482913"
# 20 decoded bytes of synthetic base32 material; valid per the TOTP bounds.
TEST_SECRET = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP"  # pragma: allowlist secret
USER = "student@manipal.edu"
PASSWORD = "SYNTHPW-SHARED-90!x"  # pragma: allowlist secret
OTHER_USER = "other@manipal.edu"

RENEWAL_NOTICE = (
    "Session expired. Signing in again with the stored authenticator..."
)
USING_STORED = "Using the stored authenticator for verification."
REF_SIGN_IN_BUSY = "Another sign-in is in progress. Run the command again."
REF_USAGE = "Invalid command arguments. See --help."

FULL_LOGIN_SEQUENCE: list[tuple[str, str, str]] = [
    ("GET", D2L, LOGIN_PATH),
    ("GET", MS, "/common/oauth2/authorize"),
    ("POST", MS, "/common/login"),
    ("POST", MS, "/common/SAS/BeginAuth"),
    ("POST", MS, "/common/SAS/EndAuth"),
    ("POST", MS, "/common/SAS/ProcessAuth"),
    ("POST", D2L, ACS_PATH),
    ("GET", D2L, f"{ACS_PATH}/1"),
    ("GET", D2L, f"{ACS_PATH}/2"),
    ("GET", D2L, f"{ACS_PATH}/3"),
    ("GET", D2L, WHOAMI_PATH),
]

Route = Reply | Callable[[RecordedRequest], Reply]
Routes = dict[tuple[str, str], Route]


@dataclass
class Case:
    id: str
    title: str
    rows: tuple[str, ...]
    fn: Callable[[TargetCase], dict[str, Any]]


def case_registry() -> tuple[list[Case], Callable[..., Callable[[Callable[[TargetCase], dict[str, Any]]], Callable[[TargetCase], dict[str, Any]]]]]:
    cases: list[Case] = []

    def case(case_id: str, title: str, *rows: str):
        def decorate(fn: Callable[[TargetCase], dict[str, Any]]) -> Callable[[TargetCase], dict[str, Any]]:
            cases.append(Case(id=case_id, title=title, rows=tuple(rows), fn=fn))
            return fn

        return decorate

    return cases, case


# ---------------------------------------------------------------------------
# Scripted PTY runner
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TtyAction:
    """One scripted response to a prompt, EOF, or predicate.

    ``trigger`` is either text to wait for on ``stream`` (``"stdout"`` or
    ``"stderr"``), or a zero-argument predicate polled while the process
    runs.  ``occurrence`` distinguishes repeated identical prompts.  ``send``
    is bytes/str written to the PTY master, or a callable receiving the child
    process (used to deliver SIGINT).
    """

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
) -> Result:
    """Run the CLI with a real PTY as stdin, pipes for stdout/stderr.

    The child starts in a new session so Python ``getpass`` falls back to the
    PTY slave instead of an unrelated controlling terminal.  Only stdout and
    stderr pipes are captured; echoed terminal input on the master is drained
    and discarded so synthetic passwords never appear in test output.
    """
    env = tc.build_env(passphrase=passphrase, extra_env=extra_env)
    argv = tc.command(args)
    master_fd, slave_fd = pty.openpty()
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
        # Master output (terminal echo) is deliberately discarded.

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
                # Drain whatever pipes still hold, then wait briefly for EOF.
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


@dataclass
class DelayedTtyObservation:
    """Sanitized telemetry for a hidden prompt under a delayed flush transition.

    Raw PTY master output is counted and discarded, never retained or reported.
    """

    result: Result
    prompt_seen: bool
    echo_disabled_at_prompt: bool | None
    delay_started: bool
    delay_completed: bool
    delay_completed_before_prompt: bool
    echo_output_bytes: int
    input_writes: int
    prompt_occurrences: int
    terminal_restored: bool | None


def _compile_tty_delay_shim(tc: TargetCase) -> Path:
    source = Path(__file__).with_name("tty_delay_shim.c")
    if not source.is_file():
        raise AssertionError("TTY delay shim source is missing")
    compiler = shutil.which("cc") or shutil.which("gcc")
    if compiler is None:
        raise AssertionError("TTY delay regression requires a C compiler (cc or gcc)")
    output = tc.tmp / "lh-tty-delay-shim.so"
    completed = subprocess.run(
        [compiler, "-shared", "-fPIC", "-O2", "-o", str(output), str(source), "-ldl"],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        check=False,
    )
    if completed.returncode != 0 or not output.is_file():
        raise AssertionError(
            f"TTY delay shim compile failed with status {completed.returncode}"
        )
    return output


def _delay_trace_state(trace_path: Path) -> tuple[bool, bool]:
    try:
        lines = trace_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return False, False
    return "delay-start" in lines, "delay-end" in lines


def _signal_delay_trace_state(trace_path: Path) -> tuple[bool, bool]:
    try:
        lines = trace_path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return False, False
    return "signal-delay-start" in lines, "signal-delay-end" in lines


def run_tty_with_signal_delay(
    tc: TargetCase,
    args: list[str],
    *,
    actions: list[TtyAction] | tuple[TtyAction, ...] = (),
    passphrase: str | None = DEFAULT_PASSPHRASE,
    extra_env: dict[str, str | None] | None = None,
    timeout: float = 15.0,
    delay_ms: int = 600,
) -> tuple[Result, bool, bool]:
    """Run a scripted TTY while delaying the native SIGINT watcher setup.

    The shim delays the first sigprocmask call that includes SIGINT. The
    returned booleans report whether the delay started and completed.
    """
    shim = _compile_tty_delay_shim(tc)
    trace_path = tc.tmp / "lh-signal-delay-trace.log"
    with contextlib.suppress(FileNotFoundError):
        trace_path.unlink()
    merged_extra: dict[str, str | None] = dict(extra_env or {})
    merged_extra.update(
        {
            "LD_PRELOAD": str(shim),
            "LH_TEST_SIGNAL_DELAY_MS": str(delay_ms),
            "LH_TEST_SIGNAL_DELAY_TRACE": str(trace_path),
        }
    )
    result = run_scripted_tty(
        tc,
        args,
        actions=actions,
        passphrase=passphrase,
        extra_env=merged_extra,
        timeout=timeout,
    )
    delay_started, delay_completed = _signal_delay_trace_state(trace_path)
    return result, delay_started, delay_completed


def run_tty_delayed_hidden_prompt(
    tc: TargetCase,
    args: list[str],
    *,
    prompt: str,
    response: str | bytes,
    extra_env: dict[str, str | None] | None = None,
    passphrase: str | None = DEFAULT_PASSPHRASE,
    timeout: float = 8.0,
    delay_ms: int = 700,
) -> DelayedTtyObservation:
    """Run one hidden TTY prompt while delaying its first flush transition.

    The PTY master echo is only counted, never kept or logged, so synthetic
    secrets cannot leak through failure diagnostics.
    """
    payload = response.encode("utf-8") if isinstance(response, str) else response
    prompt_bytes = prompt.encode("utf-8")
    shim = _compile_tty_delay_shim(tc)
    trace_path = tc.tmp / "lh-tty-delay-trace.log"
    with contextlib.suppress(FileNotFoundError):
        trace_path.unlink()
    merged_extra: dict[str, str | None] = dict(extra_env or {})
    merged_extra.update(
        {
            "LD_PRELOAD": str(shim),
            "LH_TEST_TTY_DELAY_MS": str(delay_ms),
            "LH_TEST_TTY_DELAY_TRACE": str(trace_path),
        }
    )
    env = tc.build_env(passphrase=passphrase, extra_env=merged_extra)
    argv = tc.command(args)
    master_fd, slave_fd = pty.openpty()
    try:
        initial_termios = termios.tcgetattr(master_fd)
    except (OSError, termios.error):
        initial_termios = None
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
    echo_output_bytes = 0
    prompt_seen = False
    echo_disabled_at_prompt: bool | None = None
    delay_completed_before_prompt = False
    input_writes = 0
    terminal_restored: bool | None = None

    def _read_fd(fd: int) -> None:
        nonlocal echo_output_bytes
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
        elif fd == master_fd:
            # Count and discard terminal echo; never retain raw PTY bytes.
            echo_output_bytes += len(chunk)

    def _send_response() -> None:
        nonlocal input_writes
        with contextlib.suppress(OSError):
            os.write(master_fd, payload)
        input_writes += 1

    try:
        while True:
            if not prompt_seen and prompt_bytes in bytes(stderr):
                prompt_seen = True
                try:
                    attrs = termios.tcgetattr(master_fd)
                    echo_disabled_at_prompt = not bool(attrs[3] & termios.ECHO)
                except (OSError, termios.error):
                    echo_disabled_at_prompt = None
                _, delay_completed_before_prompt = _delay_trace_state(trace_path)
                _send_response()

            if proc.poll() is not None:
                deadline = time.monotonic() + 0.25
                while time.monotonic() < deadline and active:
                    readable, _, _ = select.select(list(active), [], [], 0.02)
                    if not readable:
                        break
                    for fd in readable:
                        _read_fd(fd)
                if initial_termios is not None:
                    try:
                        terminal_restored = termios.tcgetattr(master_fd) == initial_termios
                    except (OSError, termios.error):
                        terminal_restored = None
                if not prompt_seen and prompt_bytes in bytes(stderr):
                    prompt_seen = True
                    _, delay_completed_before_prompt = _delay_trace_state(trace_path)
                break

            elapsed = time.monotonic() - started
            if elapsed > timeout:
                with contextlib.suppress(Exception):
                    proc.kill()
                with contextlib.suppress(Exception):
                    proc.wait(timeout=2)
                delay_started, delay_completed = _delay_trace_state(trace_path)
                raise AssertionError(
                    f"CLI TTY prompt timed out after {timeout:.0f}s: {' '.join(args[:3])} "
                    f"(prompt_seen={prompt_seen}, "
                    f"echo_disabled_at_prompt={echo_disabled_at_prompt}, "
                    f"delay_started={delay_started}, delay_completed={delay_completed}, "
                    f"delay_completed_before_prompt={delay_completed_before_prompt}, "
                    f"echo_output_bytes={echo_output_bytes}, input_writes={input_writes})"
                )

            if active:
                readable, _, _ = select.select(list(active), [], [], 0.005)
                for fd in readable:
                    _read_fd(fd)
            else:
                time.sleep(0.005)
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

    delay_started, delay_completed = _delay_trace_state(trace_path)
    elapsed = time.monotonic() - started
    requests = tc.fixture.state.since(mark)
    result = Result(
        target=tc.kind,
        exit_code=proc.returncode if proc.returncode is not None else -1,
        stdout=stdout.decode("utf-8", errors="replace"),
        stderr=stderr.decode("utf-8", errors="replace"),
        duration=elapsed,
        requests=requests,
        argv=args,
    )
    return DelayedTtyObservation(
        result=result,
        prompt_seen=prompt_seen,
        echo_disabled_at_prompt=echo_disabled_at_prompt,
        delay_started=delay_started,
        delay_completed=delay_completed,
        delay_completed_before_prompt=delay_completed_before_prompt,
        echo_output_bytes=echo_output_bytes,
        input_writes=input_writes,
        prompt_occurrences=bytes(stderr).count(prompt_bytes),
        terminal_restored=terminal_restored,
    )


# ---------------------------------------------------------------------------
# Auth helpers (copied minimal setup; case modules are not imported)
# ---------------------------------------------------------------------------

def make_flow(tag: str = "A", **overrides: Any) -> SsoFlow:
    overrides.setdefault("username", USER)
    overrides.setdefault("password", PASSWORD)
    return SsoFlow(tag=tag, **overrides)


def flow_env(
    tc: TargetCase,
    flow: SsoFlow,
    *,
    username: str | None = None,
    password: str | None = None,
) -> dict[str, str | None]:
    return {
        tc.env_name("USERNAME"): flow.username if username is None else username,
        tc.env_name("PASSWORD"): flow.password if password is None else password,
    }


def cleared_auth_env(tc: TargetCase) -> dict[str, str | None]:
    return {tc.env_name("USERNAME"): None, tc.env_name("PASSWORD"): None}


def flow_secrets(flow: SsoFlow, extra: dict[str, str] | None = None) -> dict[str, str]:
    secrets = flow.sensitive()
    secrets["username"] = flow.username
    if extra:
        secrets.update(extra)
    return secrets


def totp_args(tc: TargetCase, action: str, *, json_output: bool = True) -> list[str]:
    if tc.is_native:
        args = ["auth", "totp", action]
    else:
        args = ["auth", f"totp-{action}"]
    if json_output:
        args.append("--json")
    return args


def decrypt_artifact(tc: TargetCase, path: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    if tc.is_native:
        return native_decrypt_artifact(path, DEFAULT_PASSPHRASE)
    return reference_decrypt_artifact(path, DEFAULT_PASSPHRASE)


def setup_saved_credentials(
    tc: TargetCase,
    *,
    tag: str = "A",
    username: str = USER,
    password: str = PASSWORD,
) -> SsoFlow:
    flow = make_flow(tag, username=username, password=password)
    tc.fixture.reset(build_sso_scenario(flow))
    result = tc.run(
        [
            "auth",
            "login",
            "--mfa-method",
            "app",
            "--totp",
            SYNTH_OTP,
            "--save-credentials",
            "--json",
        ],
        extra_env=flow_env(tc, flow),
        timeout=30.0,
    )
    if result.exit_code != 0:
        raise AssertionError(
            f"saved-credentials setup exited {result.exit_code}: "
            f"stdout={result.stdout[:400]!r} stderr={result.stderr[:400]!r}"
        )
    if len(result.requests) != 11:
        raise AssertionError(
            f"saved-credentials setup made {len(result.requests)} requests, expected 11"
        )
    if not (tc.config / "credentials.json").is_file():
        raise AssertionError("saved-credentials setup did not write credentials.json")
    return flow


def setup_authenticator(tc: TargetCase, username: str = USER, *, secret: str = TEST_SECRET) -> None:
    result = tc.run(totp_args(tc, "setup"), stdin=secret + "\n")
    if result.exit_code != 0:
        raise AssertionError(
            f"totp-setup setup exited {result.exit_code}: "
            f"stdout={result.stdout[:400]!r} stderr={result.stderr[:400]!r}"
        )
    if result.requests:
        raise AssertionError("totp-setup setup contacted the network")
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        if doc != {"ok": True, "data": {"configured": True}}:
            raise AssertionError(f"native totp-setup JSON shape mismatch: {doc!r}")
    elif doc != {"success": True, "configured": True}:
        raise AssertionError(f"reference totp-setup JSON mismatch: {doc!r}")
    metadata, payload = decrypt_artifact(tc, tc.config / "authenticator.json")
    if tc.is_native and metadata.get("purpose") != "authenticator":
        raise AssertionError("native authenticator purpose mismatch")
    if payload.get("username") != username:
        raise AssertionError("totp-setup stored a different username binding")
    if type(payload.get("last_step")) is not int:
        raise AssertionError("totp-setup did not store integer last_step")


def setup_unattended(tc: TargetCase, *, tag: str = "U") -> SsoFlow:
    flow = setup_saved_credentials(tc, tag=tag)
    setup_authenticator(tc)
    set_auth_step(tc, 0)
    return flow


def set_auth_step(tc: TargetCase, step: int, *, passphrase: str = DEFAULT_PASSPHRASE) -> None:
    path = tc.config / "authenticator.json"

    def mutate(secret: dict[str, Any]) -> None:
        secret["last_step"] = step

    if tc.is_native:
        native_rewrite_artifact(path, passphrase, mutate)
    else:
        reference_rewrite_secret(path, passphrase, mutate)


def set_auth_username(tc: TargetCase, username: str, *, passphrase: str = DEFAULT_PASSPHRASE) -> None:
    path = tc.config / "authenticator.json"

    def mutate(secret: dict[str, Any]) -> None:
        secret["username"] = username

    if tc.is_native:
        native_rewrite_artifact(path, passphrase, mutate)
    else:
        reference_rewrite_secret(path, passphrase, mutate)


def auth_step(tc: TargetCase) -> int:
    _metadata, payload = decrypt_artifact(tc, tc.config / "authenticator.json")
    step = payload.get("last_step")
    if type(step) is not int:
        raise AssertionError("stored authenticator lacks integer last_step")
    return step


def write_session_cookies(
    tc: TargetCase,
    cookies: dict[str, str],
    *,
    passphrase: str = DEFAULT_PASSPHRASE,
) -> None:
    if tc.is_native:
        native_rewrite_session(tc.cookie_file, passphrase, cookies=cookies)
    else:
        def mutate(secret: dict[str, Any]) -> None:
            secret["cookies"] = cookies

        reference_rewrite_secret(tc.cookie_file, passphrase, mutate)


def auth_cookie_names(doc: Any, is_native: bool) -> Any:
    if is_native:
        if not isinstance(doc, dict) or set(doc) != {"ok", "data"} or doc.get("ok") is not True:
            raise AssertionError("native auth success lacks ok=true envelope")
        data = doc.get("data")
        if not isinstance(data, dict) or set(data) != {"cookies"}:
            raise AssertionError("native login success data keys mismatch")
        return data.get("cookies")
    if not isinstance(doc, dict) or set(doc) != {"success", "cookies"} or doc.get("success") is not True:
        raise AssertionError("reference login success JSON shape mismatch")
    return doc.get("cookies")


def assert_cookie_name_list(names: Any, label: str) -> None:
    if (
        not isinstance(names, list)
        or len(names) != 4
        or set(names) != set(COOKIE_NAMES)
        or len(set(names)) != 4
    ):
        raise AssertionError(f"{label}: cookie name list mismatch")


# ---------------------------------------------------------------------------
# Request sequence helpers
# ---------------------------------------------------------------------------

def request_sigs(result: Result) -> list[tuple[str, str, str]]:
    return [(req.method, req.canonical_origin, req.path) for req in result.requests]


def assert_sequence(
    result: Result,
    expected: list[tuple[str, str, str]],
    label: str = "",
) -> None:
    actual = request_sigs(result)
    if actual != expected:
        raise AssertionError(f"{label}: request sequence mismatch: {actual!r} != {expected!r}")


def find_requests(
    result: Result,
    method: str,
    path: str,
    *,
    origin: str | None = None,
) -> list[RecordedRequest]:
    return [
        request
        for request in result.requests
        if request.method == method
        and request.path == path
        and (origin is None or request.canonical_origin == origin)
    ]


def assert_clean(result: Result, secrets: dict[str, str], label: str = "") -> None:
    assert_no_secret_text(result.stdout, secrets, f"{label} stdout")
    assert_no_secret_text(result.stderr, secrets, f"{label} stderr")
    if "Traceback" in result.stdout or "Traceback" in result.stderr:
        raise AssertionError(f"{label}: output leaked a traceback")


def assert_no_secrets_tree(tc: TargetCase, secrets: dict[str, str]) -> None:
    assert_no_secret_tree(tc.config, secrets)


def assert_config_private(tc: TargetCase) -> None:
    if not tc.config.exists():
        return
    assert_private_tree(tc.config)
    assert_no_tmp_files(tc.config)


def config_private(tc: TargetCase) -> bool:
    if not tc.config.exists():
        return True
    try:
        assert_private_tree(tc.config)
        assert_no_tmp_files(tc.config)
    except AssertionError:
        return False
    return True


def wait_until(
    predicate: Callable[[], bool],
    *,
    timeout: float = 10.0,
    description: str = "condition",
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.02)
    raise AssertionError(f"timed out waiting for {description}")


__all__ = [name for name in globals() if not name.startswith("_")]
