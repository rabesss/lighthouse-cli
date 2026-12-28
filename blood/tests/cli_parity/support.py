"""Shared catalog, registry, helpers and PTY runner for CLI-parity cases.

The suite intentionally reuses the isolated sandbox, TLS fixture and CLI
adapters from ``auth_parity.harness``.  It imports the import-safe helper
layer from ``read_parity.support`` only; no staged case module (auth, read,
role, shared, download) is imported.  The command catalog is data derived
from ``coverage-inventory.json`` and the D-04 mapping so help/usage sweeps
iterate data instead of duplicating hand-written invocations.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import math
import os
import pty
import select
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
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
    assert_modes,
    assert_no_secret_text,
    assert_no_secret_tree,
    assert_no_tmp_files,
    assert_private_tree,
    parse_json_document,
    synthetic_cookies,
    synthetic_secret_map,
)
from read_parity.support import (  # noqa: E402
    API_LE,
    ENROLLMENTS_PATH,
    ORIGIN,
    SEMESTERS_PATH,
    WHOAMI_PATH,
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

USAGE_MESSAGE = "Invalid command arguments. See --help."
DEFAULT_REFERENCE_CONFIG_DIR = ".config/lighthouse-cli"
DEFAULT_NATIVE_CONFIG_DIR = ".config/lh"
DEFAULT_REFERENCE_DOWNLOAD_DIR = "Downloads/lighthouse"
DEFAULT_NATIVE_DOWNLOAD_DIR = "Downloads/lh"


@dataclass
class Case:
    id: str
    title: str
    rows: tuple[str, ...]
    fn: Callable[[TargetCase], dict[str, Any]]


def case_registry() -> tuple[list[Case], Callable[..., Callable[[TargetCase], dict[str, Any]]]]:
    cases: list[Case] = []

    def case(case_id: str, title: str, *rows: str):
        def decorate(fn: Callable[[TargetCase], dict[str, Any]]) -> Callable[[TargetCase], dict[str, Any]]:
            cases.append(Case(id=case_id, title=title, rows=tuple(rows), fn=fn))
            return fn

        return decorate

    return cases, case


# ---------------------------------------------------------------------------
# Command catalog (data)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class Leaf:
    key: str
    group: str
    old_argv: tuple[str, ...]
    new_argv: tuple[str, ...]
    required_args: tuple[str, ...]
    options: tuple[tuple[str, ...], ...] = ()
    json_flag: bool = True
    native_wired: bool = True
    operation: str = "read"
    old_missing_argv: tuple[str, ...] | None = None
    new_missing_argv: tuple[str, ...] | None = None
    old_help_argv: tuple[str, ...] | None = None

    @property
    def old_base(self) -> list[str]:
        return list(self.old_argv)

    @property
    def new_base(self) -> list[str]:
        return list(self.new_argv)


_INVENTORY_PATH = Path(__file__).resolve().parents[1] / "coverage-inventory.json"

# D-04 old-leaf -> new command base.  Shared role reads collapse to the
# role-neutral leaves; role-only records stay under explicit role groups.
_TOP_LEVEL = {
    "announcements": ("announcement", "list"),
    "assignments": ("assignment", "list"),
    "calendar": ("calendar", "list"),
    "content": ("content", "show"),
    "courses": ("course", "list"),
    "download": ("content", "download"),
    "grades": ("grade", "list"),
    "quiz": ("quiz", "show"),
    "quizzes": ("quiz", "list"),
    "semesters": ("semester", "list"),
    "submit": ("assignment", "submit"),
    "sync": ("content", "sync"),
}

_AUTH = {
    "auth.import-session": ("auth", "import-session"),
    "auth.login": ("auth", "login"),
    "auth.mfa-methods": ("auth", "mfa-methods"),
    "auth.refresh": ("auth", "refresh"),
    "auth.status": ("auth", "status"),
    "auth.totp-remove": ("auth", "totp", "remove"),
    "auth.totp-setup": ("auth", "totp", "setup"),
    "auth.verify": ("auth", "verify"),
}

# Shared role-read collapses (both instructor.* and student.* old leaves).
_SHARED_ROLE_READS = {
    "quiz": ("assessment", "quiz", "show"),
    "quizzes": ("assessment", "quiz", "list"),
    "assignment": ("assessment", "assignment", "show"),
    "assignments": ("assessment", "assignment", "list"),
    "my-sections": ("course", "sections"),
    "group-categories": ("course", "group-categories"),
    "groups": ("course", "groups"),
    "surveys": ("survey", "list"),
    "survey": ("survey", "show"),
    "checklists": ("checklist", "list"),
    "checklist": ("checklist", "show"),
    "checklist-items": ("checklist", "items"),
    "forums": ("discussion", "forums"),
    "topics": ("discussion", "topics"),
    "posts": ("discussion", "posts"),
    "post": ("discussion", "post"),
    "classlist": ("classlist",),
}

_ROLE_ONLY = {
    "instructor.quiz-questions": ("instructor", "quiz", "questions"),
    "instructor.quiz-attempts": ("instructor", "quiz", "attempts"),
    "instructor.quiz-create": ("instructor", "quiz", "create"),
    "instructor.submissions": ("instructor", "assignment", "submissions"),
    "instructor.assignment-create": ("instructor", "assignment", "create"),
    "instructor.assignment-feedback": ("instructor", "assignment", "feedback", "draft"),
    "student.assignment-history": ("student", "assignment", "history"),
}

_UNWIRED_PREFIXES = (
    ("content", "download"),
    ("content", "sync"),
    ("assignment", "submit"),
    ("instructor", "quiz", "create"),
    ("instructor", "assignment", "create"),
    ("instructor", "assignment", "feedback"),
    ("instructor", "preview"),
    ("student", "attempt"),
)

_LOCAL_WRITE_PREFIXES = (("content", "download"), ("content", "sync"))
_REMOTE_WRITE_PREFIXES = (
    ("assignment", "submit"),
    ("instructor", "quiz", "create"),
    ("instructor", "assignment", "create"),
    ("instructor", "assignment", "feedback"),
    ("instructor", "preview"),
    ("student", "attempt"),
)


def _starts_with(argv: tuple[str, ...], prefixes: tuple[tuple[str, ...], ...]) -> bool:
    return any(argv[: len(prefix)] == prefix for prefix in prefixes)


def _operation_for(new_argv: tuple[str, ...]) -> str:
    if _starts_with(new_argv, _LOCAL_WRITE_PREFIXES):
        return "local_write"
    if _starts_with(new_argv, _REMOTE_WRITE_PREFIXES):
        return "remote_write"
    if new_argv[:2] == ("config", "course"):
        return "read" if new_argv[2:3] == ("list",) else "local_write"
    return "read"


def _native_wired_for(new_argv: tuple[str, ...]) -> bool:
    return not _starts_with(new_argv, _UNWIRED_PREFIXES)


def _required_from_inventory(arguments: list[dict[str, Any]]) -> tuple[str, ...]:
    return tuple(str(arg.get("name", "arg")) for arg in arguments if arg.get("required"))


def _build_catalog() -> tuple[Leaf, ...]:
    inventory = json.loads(_INVENTORY_PATH.read_text(encoding="utf-8"))
    leaves_data: dict[str, dict[str, Any]] = inventory["leaves"]
    leaves: list[Leaf] = []
    for key, record in leaves_data.items():
        if key == "config.courses":
            variants = (
                ("setup", ("config", "courses"), ("config", "course", "setup"), ()),
                ("list", ("config", "courses", "--list"), ("config", "course", "list"), ()),
                ("add", ("config", "courses", "--add"), ("config", "course", "add"), ("course",)),
                ("remove", ("config", "courses", "--remove"), ("config", "course", "remove"), ("course",)),
                ("reset", ("config", "courses", "--reset"), ("config", "course", "reset"), ()),
            )
            for variant, old_argv, new_argv, required in variants:
                leaves.append(
                    Leaf(
                        key=f"config.courses.{variant}",
                        group="config",
                        old_argv=old_argv,
                        new_argv=new_argv,
                        required_args=required,
                        options=tuple(tuple(opt) for opt in record.get("options", [])),
                        json_flag=True,
                        native_wired=True,
                        operation=_operation_for(new_argv),
                        # The old leaf uses option values, not a required
                        # positional; its missing-value usage path is probed
                        # separately with an option-shaped invocation.
                        old_missing_argv=None if variant in ("add", "remove") else old_argv,
                        old_help_argv=("config", "courses"),
                    )
                )
            continue
        old_argv = tuple(key.split("."))
        if key in _TOP_LEVEL:
            new_argv = _TOP_LEVEL[key]
        elif key in _AUTH:
            new_argv = _AUTH[key]
        elif key in _ROLE_ONLY:
            new_argv = _ROLE_ONLY[key]
        elif key.startswith("instructor.preview."):
            new_argv = ("instructor", "preview", key.rsplit(".", 1)[1])
        elif key.startswith("student.attempt."):
            new_argv = ("student", "attempt", key.rsplit(".", 1)[1])
        elif key.startswith(("instructor.", "student.")):
            suffix = key.split(".", 1)[1]
            if suffix not in _SHARED_ROLE_READS:
                raise RuntimeError(f"unmapped role inventory leaf: {key}")
            new_argv = _SHARED_ROLE_READS[suffix]
        else:
            raise RuntimeError(f"unmapped inventory leaf: {key}")
        required = _required_from_inventory(list(record.get("arguments", [])))
        # Old config/course selectors were text; role IDs are integer-typed.
        leaves.append(
            Leaf(
                key=key,
                group=key.split(".", 1)[0],
                old_argv=old_argv,
                new_argv=tuple(new_argv),
                required_args=required,
                options=tuple(tuple(opt) for opt in record.get("options", [])),
                json_flag=True,
                native_wired=_native_wired_for(tuple(new_argv)),
                operation=_operation_for(tuple(new_argv)),
            )
        )
    seen: set[str] = set()
    for leaf in leaves:
        if leaf.key in seen:
            raise RuntimeError(f"duplicate catalog leaf: {leaf.key}")
        seen.add(leaf.key)
    return tuple(leaves)


CATALOG: tuple[Leaf, ...] = _build_catalog()
# Invocation-compatible subsets for the catalog-driven sweeps.
HELP_CORE_LEAVES = tuple(
    leaf for leaf in CATALOG
    if leaf.group in {"auth", "config", "semesters", "courses", "content", "download",
                      "sync", "grades", "announcements", "calendar", "quiz", "quizzes",
                      "assignments", "submit"}
)
HELP_ROLE_LEAVES = tuple(leaf for leaf in CATALOG if leaf not in HELP_CORE_LEAVES)
REQUIRED_ARG_LEAVES = tuple(leaf for leaf in CATALOG if leaf.required_args)


# ---------------------------------------------------------------------------
# Result and JSON helpers
# ---------------------------------------------------------------------------

def canonical_help(text: str) -> str:
    """Canonicalize only approved D-04 executable/command spellings."""
    out = canonical_message(text)
    out = out.replace("Usage: -c ", "Usage: lh ")
    out = out.replace("Try '-c ", "Try 'lh ")
    out = out.replace("Usage: lighthouse-cli ", "Usage: lh ")
    out = out.replace("Try 'lighthouse-cli ", "Try 'lh ")
    return out


def _reject_non_finite(_value: str) -> Any:
    raise ValueError("non-standard JSON constant")


def parse_strict_json_document(text: str) -> Any:
    """Parse one JSON document while rejecting NaN/Infinity extensions."""
    try:
        document, index = json.JSONDecoder(
            parse_constant=_reject_non_finite,
            parse_float=lambda raw: _finite_float(raw),
        ).raw_decode(text.lstrip())
    except ValueError as exc:
        raise AssertionError(f"invalid strict JSON document: {exc}; text={text[:400]!r}") from None
    if text.lstrip()[index:].strip():
        raise AssertionError(f"stdout contained trailing content after JSON: {text[index:index+200]!r}")
    return document


def _finite_float(raw: str) -> float:
    value = float(raw)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON float")
    return value


def assert_one_strict_json(tc: TargetCase, result: Result, label: str) -> Any:
    try:
        doc = parse_strict_json_document(result.stdout)
    except AssertionError as exc:
        raise AssertionError(f"{label}: {exc}") from None
    if tc.is_native:
        if not isinstance(doc, dict) or doc.get("ok") not in (True, False):
            raise AssertionError(f"{label}: native JSON envelope shape mismatch: {doc!r}")
        if doc["ok"] is True:
            if set(doc) != {"ok", "data"}:
                raise AssertionError(f"{label}: native success envelope shape mismatch: {doc!r}")
        elif not ({"ok", "error"} <= set(doc) <= {"ok", "error", "details"}):
            raise AssertionError(f"{label}: native failure envelope shape mismatch: {doc!r}")
    return doc


def assert_usage_json(tc: TargetCase, result: Result, label: str, rejected: tuple[str, ...] = ()) -> None:
    """Assert the generic sanitized JSON usage failure for a leaf."""
    raw_doc = parse_usage_failure(tc, result, label)
    assert_failure_payload(tc, raw_doc, {}, label)
    # JSON usage diagnostics still carry the fixed sentence on stderr.
    if USAGE_MESSAGE not in canonical_message(result.stderr):
        raise AssertionError(f"{label}: stderr missing usage sentence: {result.stderr[:400]!r}")
    if "Usage:" not in result.stderr and "Try " not in result.stderr:
        raise AssertionError(f"{label}: stderr lacks usage guidance: {result.stderr[:400]!r}")
    for token in rejected:
        if token and (token in result.stdout or token in result.stderr):
            raise AssertionError(f"{label}: rejected value echoed: {token!r}")
    if "Traceback" in result.stderr or "Traceback" in result.stdout:
        raise AssertionError(f"{label}: usage failure leaked traceback")


def assert_usage_human(tc: TargetCase, result: Result, label: str, rejected: tuple[str, ...] = ()) -> None:
    """Assert human usage diagnostics: exit 2, empty stdout, stderr sentence."""
    expect_exit(result, 2, label)
    expect_stdout_empty(result, label)
    if USAGE_MESSAGE not in canonical_message(result.stderr):
        raise AssertionError(f"{label}: human usage stderr mismatch: {result.stderr[:400]!r}")
    for token in rejected:
        if token and (token in result.stdout or token in result.stderr):
            raise AssertionError(f"{label}: rejected value echoed: {token!r}")


def assert_leaf_help(tc: TargetCase, result: Result, label: str, leaf: Leaf) -> None:
    expect_exit(result, 0, label)
    if not result.stdout.strip():
        raise AssertionError(f"{label}: empty help output")
    if result.stderr.strip():
        raise AssertionError(f"{label}: help wrote stderr: {result.stderr[:400]!r}")
    text = canonical_help(result.stdout)
    if "--help" not in text:
        raise AssertionError(f"{label}: leaf help lacks --help option: {result.stdout[:300]!r}")
    if leaf.json_flag and "--json" not in text:
        raise AssertionError(f"{label}: leaf help lacks --json option: {result.stdout[:300]!r}")
    if "Command not available in this build yet" in text:
        raise AssertionError(f"{label}: unwired command reported as unavailable help")


def run_leaf(
    tc: TargetCase,
    leaf: Leaf,
    args: list[str] | tuple[str, ...] = (),
    *,
    json_output: bool = False,
    old_argv: list[str] | tuple[str, ...] | None = None,
    new_argv: list[str] | tuple[str, ...] | None = None,
    **kwargs: Any,
) -> Result:
    opts = ["--json"] if json_output else []
    base = list(old_argv if old_argv is not None else leaf.old_argv) if not tc.is_native else list(
        new_argv if new_argv is not None else leaf.new_argv
    )
    return tc.run([*base, *args, *opts], **kwargs)


def leaf_from_key(key: str) -> Leaf:
    for leaf in CATALOG:
        if leaf.key == key:
            return leaf
    raise KeyError(key)


# ---------------------------------------------------------------------------
# Paths, state and atomic-write helpers
# ---------------------------------------------------------------------------

def default_config_dir(tc: TargetCase) -> Path:
    """The target's documented default config directory under isolated HOME."""
    return tc.home / (DEFAULT_NATIVE_CONFIG_DIR if tc.is_native else DEFAULT_REFERENCE_CONFIG_DIR)


def default_download_dir(tc: TargetCase) -> Path:
    return tc.home / (DEFAULT_NATIVE_DOWNLOAD_DIR if tc.is_native else DEFAULT_REFERENCE_DOWNLOAD_DIR)


def manifest_filename(tc: TargetCase) -> str:
    return ".lh-manifest.json" if tc.is_native else ".lighthouse.json"


def config_file_at(directory: Path) -> Path:
    return directory / "course-config.json"


def write_private(path: Path, content: str | bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")
    path.chmod(0o600)


def seed_config_dir(directory: Path, tracked: dict[str, Any]) -> Path:
    path = config_file_at(directory)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    directory.chmod(0o700)
    write_private(path, json.dumps({"tracked_courses": tracked}, indent=2))
    return path


def list_tree(root: Path) -> list[str]:
    if not root.exists():
        return []
    return sorted(str(path.relative_to(root)) for path in root.rglob("*"))


def assert_no_path_temps(directory: Path, label: str) -> None:
    if not directory.exists():
        return
    leftovers = [p.name for p in directory.iterdir() if p.name.endswith(".tmp")]
    if leftovers:
        raise AssertionError(f"{label}: temporary files left behind: {leftovers!r}")


def run_with_umask(
    tc: TargetCase,
    args: list[str],
    mask: int,
    *,
    stdin: bytes | str = b"",
    extra_env: dict[str, str | None] | None = None,
    timeout: float = 30.0,
) -> Result:
    """Run the CLI through sh with a specific process umask (isolated env)."""
    env = tc.build_env(extra_env=extra_env)
    argv = tc.command(args)
    script = f"umask {mask:03o}; exec \"$@\""
    mark = tc.fixture.state.snapshot()
    started = time.monotonic()
    completed = subprocess.run(
        ["sh", "-c", script, "sh", *argv],
        input=stdin.encode("utf-8") if isinstance(stdin, str) else stdin,
        capture_output=True,
        cwd=str(tc.cwd),
        env=env,
        timeout=timeout,
    )
    return Result(
        target=tc.kind,
        exit_code=completed.returncode,
        stdout=completed.stdout.decode("utf-8", errors="replace"),
        stderr=completed.stderr.decode("utf-8", errors="replace"),
        duration=time.monotonic() - started,
        requests=tc.fixture.state.since(mark),
        argv=args,
    )


def run_process_pair(
    tc: TargetCase,
    invocations: list[tuple[list[str], dict[str, str] | None]],
) -> list[Result]:
    """Run CLI subprocesses concurrently and return their results in order."""
    env = tc.build_env()
    mark = tc.fixture.state.snapshot()
    procs: list[tuple[subprocess.Popen[bytes], list[str], float]] = []
    for args, extra_env in invocations:
        child_env = dict(env)
        if extra_env:
            child_env.update(extra_env)
        argv = tc.command(args)
        procs.append((
            subprocess.Popen(
                argv,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                cwd=str(tc.cwd),
                env=child_env,
            ),
            args,
            time.monotonic(),
        ))
    outputs: list[tuple[bytes, bytes, int, list[str], float]] = []
    try:
        for proc, args, started in procs:
            stdout, stderr = proc.communicate(timeout=30)
            outputs.append((stdout, stderr, proc.returncode, args, started))
    finally:
        for proc, _args, _started in procs:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    requests = tc.fixture.state.since(mark)
    results: list[Result] = []
    for index, (stdout, stderr, code, args, started) in enumerate(outputs):
        results.append(
            Result(
                target=tc.kind,
                exit_code=code,
                stdout=stdout.decode("utf-8", errors="replace"),
                stderr=stderr.decode("utf-8", errors="replace"),
                duration=time.monotonic() - started,
                # All requests belong to the concurrent group; attribute only to
                # the first result to preserve request assertions when needed.
                requests=requests if index == 0 else [],
                argv=args,
            )
        )
    return results


def assert_strict_json_text(text: str, label: str) -> Any:
    try:
        return parse_strict_json_document(text)
    except AssertionError as exc:
        raise AssertionError(f"{label}: {exc}") from None


# ---------------------------------------------------------------------------
# Scripted PTY runner (copied from shared_parity.support; not imported)
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class TtyAction:
    """One scripted response to a prompt, EOF, or predicate."""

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
    """Run the CLI with a real PTY as stdin, pipes for stdout/stderr."""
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


__all__ = [
    "API_LE", "CATALOG", "COOKIE_NAMES", "Case", "DEFAULT_PASSPHRASE",
    "ENROLLMENTS_PATH", "HELP_CORE_LEAVES", "HELP_ROLE_LEAVES", "Leaf", "ORIGIN",
    "REQUIRED_ARG_LEAVES", "Reply", "RecordedRequest", "Result", "SEMESTERS_PATH",
    "TargetCase", "TtyAction", "USAGE_MESSAGE", "WHOAMI_PATH", "assert_config_saved",
    "assert_error_line", "assert_error_stdout_empty", "assert_failure_payload",
    "assert_human_canonical_contains", "assert_human_contains", "assert_human_omits",
    "assert_json_doc_equals", "assert_leaf_help", "assert_modes", "assert_no_path_temps",
    "assert_no_secret_text", "assert_no_secret_tree", "assert_no_secrets_in_config",
    "assert_no_secrets_in_result", "assert_no_tmp_files", "assert_one_strict_json",
    "assert_private_config", "assert_private_tree", "assert_requests",
    "assert_requests_unordered", "assert_strict_json_text", "assert_usage_human",
    "assert_usage_json", "canonical_help", "canonical_message", "case_registry",
    "config_argv", "config_file_at", "config_path", "default_config_dir",
    "default_download_dir", "enrollment", "enrollment_page", "ensure_private_config_dir",
    "expect_exit", "expect_no_stderr", "expect_stdout_empty", "fcntl", "install_routes",
    "json_reply", "leaf_from_key", "list_tree", "manifest_filename", "objects_page",
    "parse_failure", "parse_json_document", "parse_strict_json_document", "parse_success",
    "parse_usage_failure", "read_course_config", "request_targets", "routes_handler",
    "run_announcement_list", "run_assignment_list", "run_calendar_list", "run_config",
    "run_content", "run_course_list", "run_grade_list", "run_leaf", "run_process_pair",
    "run_quiz_list", "run_quiz_show", "run_raw", "run_scripted_tty", "run_semester_list",
    "run_with_umask", "seed_config_dir", "seed_cookies", "stderr_error_line",
    "text_reply", "write_course_config", "write_private", "write_raw_config",
]
