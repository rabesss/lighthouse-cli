"""Shared offline fixture helpers for download/sync reference comparisons.

The reference Python CLI exposes top-level ``download`` and ``sync`` commands.
The planned native CLI moves them under ``lh content download|sync`` (D-04);
that native argv mapping is recorded explicitly but remains unconfirmed until
the lead ships a fixture with those commands.  Assertions check command
documents, on-disk bytes/modes, request sequences, cookies, exit codes and
secret absence.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

# Allow importing the sibling auth_parity package whether this module is
# imported through the download_parity package or executed from a script.
_TESTS_DIR = Path(__file__).resolve().parents[1]
if str(_TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(_TESTS_DIR))

from auth_parity.harness import (  # noqa: E402
    CANONICAL_ORIGINS,
    COOKIE_NAMES,
    DEFAULT_PASSPHRASE,
    Reply,
    RecordedRequest,
    Result,
    TargetCase,
    assert_modes,
    assert_no_secret_bytes,
    assert_no_secret_text,
    assert_no_secret_tree,
    assert_no_tmp_files,
    assert_private_tree,
    parse_json_document,
    read_json_file,
    synthetic_cookies,
    synthetic_secret_map,
)

ORIGIN = "https://lighthouse.manipal.edu"
API_LE = f"{ORIGIN}/d2l/api/le/1.93"
ENROLLMENTS_PATH = "/d2l/api/lp/1.47/enrollments/myenrollments/"
SEMESTERS_PATH = "/d2l/le/manageCourses/api/mysemesters"
WHOAMI_PATH = "/d2l/api/lp/1.47/users/whoami"

MANIFEST_FILENAME_REFERENCE = ".lighthouse.json"
# Approved D-05 rename for the native CLI.  The reference CLI always uses
# ``.lighthouse.json``; native download/sync is not wired or confirmed yet.
MANIFEST_FILENAME_NATIVE = ".lh-manifest.json"

# D-04 planned native spellings.  UNCONFIRMED: the shipped fixture still
# advertises top-level ``download``/``sync``.  Recorded here so a future
# differential run cannot silently fall back to the reference command names.
NATIVE_DOWNLOAD_PREFIX = ("content", "download")
NATIVE_SYNC_PREFIX = ("content", "sync")

D06_CODE_RE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")
SYNCED_AT_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{6})?Z$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")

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
# Synthetic fixture routes
# ---------------------------------------------------------------------------

def routes_handler(routes: Routes, *, fallback: Reply | None = None) -> Callable[[RecordedRequest], Reply]:
    default = fallback or Reply.json(404, {"Message": "unexpected fixture request"})

    def handler(request: RecordedRequest) -> Reply:
        route = routes.get((request.method, request.path))
        if route is None:
            return default
        if callable(route):
            return route(request)
        return route

    return handler


def install_routes(tc: TargetCase, routes: Routes, *, fallback: Reply | None = None) -> None:
    tc.fixture.reset(routes_handler(routes, fallback=fallback))


def json_reply(data: Any, status: int = 200, headers: dict[str, str] | None = None) -> Reply:
    return Reply.json(status, data, headers=headers)


def text_reply(body: str, status: int = 200, content_type: str = "text/plain; charset=utf-8") -> Reply:
    return Reply(status=status, headers={"Content-Type": content_type}, body=body.encode("utf-8"))


def file_reply(
    body: bytes | str,
    *,
    filename: str | None = None,
    disposition: str | None = None,
    status: int = 200,
    content_type: str = "application/octet-stream",
    headers: dict[str, str] | None = None,
) -> Reply:
    """Binary response, optionally with an explicit Content-Disposition."""
    raw = body.encode("utf-8") if isinstance(body, str) else body
    sent: dict[str, str] = {"Content-Type": content_type}
    if disposition is not None:
        sent["Content-Disposition"] = disposition
    elif filename is not None:
        sent["Content-Disposition"] = f'attachment; filename="{filename}"'
    if headers:
        sent.update(headers)
    return Reply(status=status, headers=sent, body=raw)


def enrollment(
    course_id: Any,
    name: Any = "",
    code: Any = "",
    *,
    active: Any = True,
    type_code: Any = "Course Offering",
    include_access: bool = True,
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "OrgUnit": {
            "Id": course_id,
            "Name": name,
            "Code": code,
            "Type": {"Code": type_code, "Id": 3},
        }
    }
    if include_access:
        record["Access"] = {"IsActive": active}
    return record


def enrollment_page(items: list[Any], next_url: str | None = None) -> dict[str, Any]:
    page: dict[str, Any] = {"Items": items}
    if next_url is not None:
        page["Next"] = next_url
    return page


def objects_page(items: list[Any], next_url: str | None = None) -> dict[str, Any]:
    page: dict[str, Any] = {"Objects": items}
    if next_url is not None:
        page["Next"] = next_url
    return page


# ---------------------------------------------------------------------------
# Route paths and TOC / dropbox payload builders
# ---------------------------------------------------------------------------

def toc_path(course_id: Any) -> str:
    return f"/d2l/api/le/1.93/{course_id}/content/toc"


def topic_file_path(course_id: Any, topic_id: Any) -> str:
    return f"/d2l/api/le/1.93/{course_id}/content/topics/{topic_id}/file"


def topic_html_path(course_id: Any, topic_id: Any) -> str:
    return f"/d2l/api/le/1.93/{course_id}/content/topics/{topic_id}"


def dropbox_list_path(course_id: Any) -> str:
    return f"/d2l/api/le/1.93/{course_id}/dropbox/folders/"


def dropbox_detail_path(course_id: Any, folder_id: Any) -> str:
    return f"/d2l/api/le/1.93/{course_id}/dropbox/folders/{folder_id}"


def attachment_path(course_id: Any, folder_id: Any, file_id: Any) -> str:
    return (
        f"/d2l/api/le/1.93/{course_id}/dropbox/folders/{folder_id}"
        f"/attachments/{file_id}"
    )


def topic_record(
    topic_id: Any,
    title: Any,
    *,
    type_identifier: str = "File",
    last_modified: Any = "2026-01-01T00:00:00Z",
    url: str = "",
) -> dict[str, Any]:
    record: dict[str, Any] = {
        "TopicId": topic_id,
        "Title": title,
        "TypeIdentifier": type_identifier,
        "Url": url,
    }
    if last_modified is not ...:
        record["LastModifiedDate"] = last_modified
    return record


def module_record(
    title: Any,
    *,
    module_id: Any = 1,
    topics: list[Any] | None = None,
    modules: list[Any] | None = None,
) -> dict[str, Any]:
    return {
        "ModuleId": module_id,
        "Title": title,
        "Modules": [] if modules is None else modules,
        "Topics": [] if topics is None else topics,
    }


def toc_reply(modules: list[Any]) -> Reply:
    return json_reply({"Modules": modules})


def attachment_record(
    attachment_id: Any,
    filename: str = "",
    size: Any = 0,
    *,
    type_code: Any = "File",
) -> dict[str, Any]:
    return {
        "Id": attachment_id,
        "FileName": filename,
        "Size": size,
        "Type": type_code,
    }


def folder_record(
    folder_id: Any,
    name: Any,
    attachments: Any = ...,
    *,
    include_attachments: bool = True,
) -> dict[str, Any]:
    record: dict[str, Any] = {"Id": folder_id, "Name": name}
    if include_attachments and attachments is not ...:
        record["Attachments"] = [] if attachments is None else attachments
    return record


def semesters_reply(semesters: list[Any]) -> Reply:
    return json_reply(semesters)


# ---------------------------------------------------------------------------
# CLI invocation with reference/native command-name translation
# ---------------------------------------------------------------------------

def run_raw(
    tc: TargetCase,
    reference_argv: list[str],
    native_argv: list[str] | None = None,
    **kwargs: Any,
) -> Result:
    if tc.is_native:
        if native_argv is None:
            raise AssertionError("native argv mapping is missing for this invocation")
        argv = native_argv
    else:
        argv = reference_argv
    return tc.run(argv, **kwargs)


def run_download(tc: TargetCase, args: list[str], **kwargs: Any) -> Result:
    """Run ``download`` with the planned native ``content download`` mapping."""
    return run_raw(
        tc,
        ["download", *args],
        [*NATIVE_DOWNLOAD_PREFIX, *args],
        **kwargs,
    )


def run_sync(tc: TargetCase, args: list[str], **kwargs: Any) -> Result:
    """Run ``sync`` with the planned native ``content sync`` mapping."""
    return run_raw(
        tc,
        ["sync", *args],
        [*NATIVE_SYNC_PREFIX, *args],
        **kwargs,
    )


def default_download_root(tc: TargetCase) -> Path:
    """Reference default is ``~/Downloads/lighthouse``; D-05 native is ``~/Downloads/lh``."""
    return tc.home / "Downloads" / ("lh" if tc.is_native else "lighthouse")


def manifest_filename(tc: TargetCase) -> str:
    return MANIFEST_FILENAME_NATIVE if tc.is_native else MANIFEST_FILENAME_REFERENCE


# ---------------------------------------------------------------------------
# Cookie seeding and config state
# ---------------------------------------------------------------------------

def seed_cookies(
    tc: TargetCase,
    cookies: dict[str, str] | None = None,
    *,
    passphrase: str | None = DEFAULT_PASSPHRASE,
) -> tuple[dict[str, str], dict[str, str]]:
    """Seal four synthetic cookies through the target's import-session command."""
    selected = dict(cookies or synthetic_cookies("DP"))
    result = tc.run(
        ["auth", "import-session", "--json"],
        stdin=json.dumps({"origin": ORIGIN, "cookies": selected}),
        passphrase=passphrase,
        timeout=30.0,
    )
    if result.exit_code != 0:
        raise AssertionError(
            f"cookie import exited {result.exit_code}: {result.stderr[:400]!r} {result.stdout[:400]!r}"
        )
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        if doc != {"ok": True, "data": {"imported": True, "verified": False}}:
            raise AssertionError(f"native import-session JSON shape mismatch: {doc!r}")
    elif doc != {"imported": True, "verified": False}:
        raise AssertionError(f"reference import-session JSON shape mismatch: {doc!r}")
    if result.stderr.strip():
        raise AssertionError(f"cookie import wrote unexpected stderr: {result.stderr[:400]!r}")
    if result.requests:
        raise AssertionError("cookie import unexpectedly contacted the fixture")
    secrets = synthetic_secret_map(selected)
    assert_no_secret_text(result.stdout, secrets, "import stdout")
    assert_no_secret_text(result.stderr, secrets, "import stderr")
    return selected, secrets


def config_path(tc: TargetCase) -> Path:
    return tc.config / "course-config.json"


def ensure_private_config_dir(tc: TargetCase) -> Path:
    tc.config.mkdir(parents=True, exist_ok=True, mode=0o700)
    tc.config.chmod(0o700)
    return tc.config


def write_course_config(tc: TargetCase, tracked: Any) -> Path:
    path = config_path(tc)
    ensure_private_config_dir(tc)
    path.write_text(json.dumps({"tracked_courses": tracked}, indent=2, ensure_ascii=False), encoding="utf-8")
    path.chmod(0o600)
    return path


def write_raw_config(tc: TargetCase, text: str | bytes) -> Path:
    path = config_path(tc)
    ensure_private_config_dir(tc)
    if isinstance(text, bytes):
        path.write_bytes(text)
    else:
        path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    return path


def read_course_config(tc: TargetCase) -> Any:
    return read_json_file(config_path(tc))


# ---------------------------------------------------------------------------
# Local files, manifests and directory snapshots
# ---------------------------------------------------------------------------

def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_tree_file(root: Path, relative: str, data: bytes | str, *, mode: int = 0o600) -> Path:
    path = root / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(data, str):
        path.write_text(data, encoding="utf-8")
    else:
        path.write_bytes(data)
    path.chmod(mode)
    return path


def manifest_entry(
    filename: str,
    content: bytes | None = None,
    *,
    sha256: str | None = None,
    size: int | None = None,
    last_modified: str = "2026-01-01T00:00:00Z",
    downloaded_at: str = "2026-01-01T00:00:00Z",
    path: str | None = None,
) -> dict[str, Any]:
    """Build one manifest entry; content defaults sha256/size, overrides allowed."""
    if content is None and (sha256 is None or size is None):
        raise ValueError("manifest_entry needs content or explicit sha256 and size")
    entry: dict[str, Any] = {
        "sha256": sha256_hex(content) if sha256 is None else sha256,
        "filename": filename,
        "size": len(content) if size is None and content is not None else size,
        "downloaded_at": downloaded_at,
        "last_modified": last_modified,
    }
    if path is not None:
        entry["path"] = path
    return entry


def write_manifest_text(course_dir: Path, text: str, *, filename: str = MANIFEST_FILENAME_REFERENCE) -> Path:
    course_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = course_dir / filename
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    return path


def write_manifest(course_dir: Path, entries: Any, *, filename: str = MANIFEST_FILENAME_REFERENCE) -> Path:
    return write_manifest_text(course_dir, json.dumps(entries, indent=2), filename=filename)


def read_manifest(path: Path) -> Any:
    return read_json_file(path)


def tree_signature(root: Path) -> list[tuple[str, str, int, str]]:
    """Snapshot relative entries with kind, mode and content digest."""
    if not root.exists():
        return []
    entries: list[tuple[str, str, int, str]] = []
    for path in sorted(root.rglob("*")):
        rel = path.relative_to(root).as_posix()
        stat = path.lstat()
        mode = stat.st_mode & 0o777
        if path.is_symlink():
            entries.append((rel, "l", mode, os.readlink(path)))
        elif path.is_dir():
            entries.append((rel, "d", mode, ""))
        elif path.is_file():
            entries.append((rel, "f", mode, file_sha256(path)))
        else:
            entries.append((rel, "o", mode, ""))
    return entries


def assert_tree_unchanged(root: Path, before: list[tuple[str, str, int, str]], label: str) -> None:
    after = tree_signature(root)
    if after != before:
        raise AssertionError(f"{label}: filesystem changed: {before!r} -> {after!r}")


def assert_tree_files(root: Path, expected: set[str], label: str) -> None:
    if not root.exists():
        actual: set[str] = set()
    else:
        actual = {
            path.relative_to(root).as_posix()
            for path in root.rglob("*")
            if path.is_file() or path.is_symlink()
        }
    if actual != expected:
        raise AssertionError(f"{label}: tree files mismatch: {sorted(actual)!r} != {sorted(expected)!r}")


def assert_file_bytes(path: Path, expected: bytes, label: str) -> None:
    if not path.is_file():
        raise AssertionError(f"{label}: expected file {path.name} is missing")
    actual = path.read_bytes()
    if actual != expected:
        raise AssertionError(f"{label}: file bytes mismatch for {path.name}: {actual!r} != {expected!r}")


def assert_manifest_0600(course_dir: Path, *, filename: str = MANIFEST_FILENAME_REFERENCE) -> Path:
    path = course_dir / filename
    if not path.is_file():
        raise AssertionError(f"{filename} was not written")
    assert_modes(path, 0o600)
    assert_no_tmp_files(course_dir)
    return path


def assert_downloaded_modes(root: Path, label: str) -> None:
    """Downloaded files and the manifest are owner-only regular files."""
    if not root.exists():
        raise AssertionError(f"{label}: output root does not exist")
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise AssertionError(f"{label}: {path.name} is a symlink, not a downloaded file")
        if path.is_file():
            mode = path.stat().st_mode & 0o777
            if mode != 0o600:
                raise AssertionError(
                    f"{label}: file {path.name} mode is {oct(mode)}, expected 0o600"
                )


# ---------------------------------------------------------------------------
# Result assertions
# ---------------------------------------------------------------------------

def canonical_message(message: str) -> str:
    """Normalize the approved D-04/D-05 interface renames in fixed messages."""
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
    # D-04 maps old Click recovery commands to the planned `lh` command names.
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


_DOCUMENTED_CODES = frozenset({
    "usage",
    "validation",
    "storage",
    "auth_failed",
    "session_expired",
    "permission",
    "permission_denied",
    "network",
    "network_error",
    "not_found",
    "rate_limited",
    "invalid_response",
    "refused",
    "cancelled",
    "unknown_outcome",
})


def _allowed_native_codes(message: str) -> tuple[str, ...]:
    """Return the D-06 stable-code categories allowed for a fixed message."""
    if message.startswith("Invalid command arguments."):
        return ("usage",)
    if message.startswith(("Session expired.", "No cookies found.")):
        return ("session_expired",)
    if message.startswith("Permission denied (HTTP 403)"):
        return ("permission", "permission_denied")
    if message.startswith(
        (
            "Remote server error",
            "Rate limited (HTTP",
            "Network error.",
            "The server returned an unexpected redirect.",
            "Binary download",
        )
    ):
        return ("network", "network_error", "rate_limited", "validation", "storage")
    if message.startswith("Not found (HTTP"):
        return ("network", "network_error", "not_found")
    if message.endswith("has an invalid shape."):
        return ("validation", "network", "network_error", "invalid_response")
    if message.startswith(
        (
            "Course not found",
            "Ambiguous course",
            "Course is not in your tracked courses",
            "No course config",
            "No tracked courses",
            "No matching semester",
            "No semesters found",
            "No trustworthy local semester",
            "No courses available",
            "Output directory",
            "COURSE_ID is required",
            "--",
            "Assignment folder not found",
            "Assignment record has an invalid identifier",
            "Command failed. Run:",
        )
    ):
        return ("validation",)
    if message == "Command failed.":
        return ("storage", "validation", "network", "invalid_response")
    if message == "Assignment attachment download failed.":
        return ("storage", "validation", "network")
    return tuple(sorted(_DOCUMENTED_CODES))


def assert_failure_payload(
    tc: TargetCase,
    raw_doc: Any,
    expected_fields: dict[str, Any],
    label: str,
) -> None:
    """Check the preserved non-secret failure payload on both targets.

    The reference puts structured fields beside the raw ``error`` string; the
    native D-06 envelope preserves those same fields under ``details``.
    """
    if tc.is_native:
        actual = raw_doc.get("details")
        if expected_fields:
            if actual != expected_fields:
                raise AssertionError(
                    f"{label}: native failure details mismatch: {actual!r} != {expected_fields!r}"
                )
        elif actual not in (None, {}):
            raise AssertionError(
                f"{label}: native failure unexpectedly carried details: {actual!r}"
            )
        return
    actual = {key: value for key, value in raw_doc.items() if key != "error"}
    if actual != expected_fields:
        raise AssertionError(f"{label}: failure payload mismatch: {actual!r} != {expected_fields!r}")


def parse_usage_failure(tc: TargetCase, result: Result, label: str) -> Any:
    """Parse the one-document usage failure for reference and native."""
    raw_doc, message = parse_failure(tc, result, label)
    if message != "Invalid command arguments. See --help.":
        raise AssertionError(f"{label}: usage message mismatch: {message!r}")
    assert_failure_payload(tc, raw_doc, {}, label)
    return raw_doc


def debug_result(result: Result) -> str:
    return (
        f"exit={result.exit_code} requests={request_targets(result)} "
        f"stdout={result.stdout[:1500]!r} stderr={result.stderr[:1500]!r}"
    )


def expect_exit(result: Result, code: int, label: str) -> None:
    if result.exit_code != code:
        raise AssertionError(f"{label}: expected exit {code}, got {debug_result(result)}")


def expect_no_stderr(result: Result, label: str) -> None:
    if result.stderr.strip():
        raise AssertionError(f"{label}: expected empty stderr, got {result.stderr[:1000]!r}")


def expect_stdout_empty(result: Result, label: str) -> None:
    if result.stdout != "":
        raise AssertionError(f"{label}: expected empty stdout, got {result.stdout[:1000]!r}")


def parse_success(tc: TargetCase, result: Result, label: str, *, exit_code: int = 0) -> Any:
    expect_exit(result, exit_code, label)
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        if not isinstance(doc, dict) or set(doc) != {"ok", "data"} or doc.get("ok") is not True:
            raise AssertionError(f"{label}: native success lacks the D-06 ok=true envelope")
        return doc["data"]
    return doc


def parse_failure(tc: TargetCase, result: Result, label: str, *, exit_code: int = 1) -> tuple[Any, str]:
    """Parse a failure JSON document; return (raw_doc, canonical_message)."""
    expect_exit(result, exit_code, label)
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        if not isinstance(doc, dict) or doc.get("ok") is not False:
            raise AssertionError(f"{label}: native failure lacks the D-06 ok=false envelope")
        keys = set(doc)
        if not {"ok", "error"} <= keys <= {"ok", "error", "details"}:
            raise AssertionError(f"{label}: native failure envelope keys mismatch")
        err = doc.get("error")
        if not isinstance(err, dict) or set(err) != {"code", "message"}:
            raise AssertionError(f"{label}: native failure error object keys mismatch")
        code = err.get("code")
        message = err.get("message")
        if not isinstance(code, str) or not D06_CODE_RE.fullmatch(code):
            raise AssertionError(f"{label}: native failure lacks a stable error code")
        if not isinstance(message, str) or not message:
            raise AssertionError(f"{label}: native failure lacks an error message")
        if "details" in doc and not isinstance(doc["details"], dict):
            raise AssertionError(f"{label}: native failure details is not an object")
        canonical = canonical_message(message)
        allowed = _allowed_native_codes(canonical)
        if code not in allowed:
            raise AssertionError(
                f"{label}: native failure code {code!r} is not in the expected "
                f"category {allowed!r} for message {canonical!r}"
            )
        return doc, canonical
    if not isinstance(doc, dict) or "error" not in doc:
        raise AssertionError(f"{label}: reference failure JSON lacks an error field")
    message = doc.get("error")
    if not isinstance(message, str) or not message:
        raise AssertionError(f"{label}: reference failure JSON lacks a message")
    return doc, canonical_message(message)


def assert_no_secrets_in_result(result: Result, secrets: dict[str, str], label: str) -> None:
    assert_no_secret_text(result.stdout, secrets, f"{label} stdout")
    assert_no_secret_text(result.stderr, secrets, f"{label} stderr")
    if "Traceback" in result.stdout or "Traceback" in result.stderr:
        raise AssertionError(f"{label}: output leaked a traceback")


def assert_no_secrets_in_tree(root: Path, secrets: dict[str, str], label: str) -> None:
    try:
        assert_no_secret_tree(root, secrets)
    except AssertionError as exc:
        raise AssertionError(f"{label}: {exc}") from None


def assert_no_secret_bytes_in_file(path: Path, secrets: dict[str, str], label: str) -> None:
    assert_no_secret_bytes(path.read_bytes(), secrets, label)


def request_targets(result: Result) -> list[str]:
    return [
        f"{request.path}{('?' + request.query) if request.query else ''}"
        for request in result.requests
    ]


def assert_requests(
    result: Result,
    expected: list[tuple[str, str]],
    label: str = "",
    *,
    cookies: dict[str, str] | None = None,
) -> None:
    """Assert exact (method, path[?query]) sequence and authenticated origin."""
    actual: list[tuple[str, str]] = []
    for request in result.requests:
        if request.canonical_origin != ORIGIN:
            raise AssertionError(
                f"{label}: request used unexpected origin {request.canonical_origin!r}"
            )
        target = f"{request.path}{('?' + request.query) if request.query else ''}"
        actual.append((request.method, target))
        if cookies is not None:
            if request.cookies != cookies:
                raise AssertionError(f"{label}: request did not carry the imported cookies")
        elif set(request.cookies) != set(COOKIE_NAMES):
            raise AssertionError(
                f"{label}: request cookie names changed: {sorted(request.cookies)}"
            )
    if actual != expected:
        raise AssertionError(f"{label}: request sequence mismatch: {actual!r} != {expected!r}")


def assert_requests_unordered(
    result: Result,
    expected: list[tuple[str, str]],
    label: str = "",
    *,
    cookies: dict[str, str] | None = None,
) -> None:
    """Assert exact request multiset for operations with parallel fanout."""
    actual: Counter[tuple[str, str]] = Counter()
    for request in result.requests:
        if request.canonical_origin != ORIGIN:
            raise AssertionError(
                f"{label}: request used unexpected origin {request.canonical_origin!r}"
            )
        if cookies is not None:
            if request.cookies != cookies:
                raise AssertionError(f"{label}: request did not carry the imported cookies")
        elif set(request.cookies) != set(COOKIE_NAMES):
            raise AssertionError(
                f"{label}: request cookie names changed: {sorted(request.cookies)}"
            )
        target = f"{request.path}{('?' + request.query) if request.query else ''}"
        actual[(request.method, target)] += 1
    wanted = Counter(expected)
    if actual != wanted:
        raise AssertionError(f"{label}: request multiset mismatch: {actual!r} != {wanted!r}")


def assert_human_contains(
    result: Result, fragments: list[str], label: str, *, exit_code: int = 0
) -> None:
    expect_exit(result, exit_code, label)
    for fragment in fragments:
        if fragment not in result.stdout:
            raise AssertionError(
                f"{label}: stdout missing {fragment!r}; got {result.stdout[:1000]!r}"
            )
    if result.stdout == "":
        raise AssertionError(f"{label}: expected human output, got empty stdout")


def assert_human_canonical_contains(
    result: Result, fragments: list[str], label: str, *, exit_code: int = 0
) -> None:
    """Like assert_human_contains but applies only the approved D-04 renames."""
    expect_exit(result, exit_code, label)
    text = canonical_message(result.stdout)
    for fragment in fragments:
        if canonical_message(fragment) not in text:
            raise AssertionError(f"{label}: stdout missing {fragment!r}; got {result.stdout[:1000]!r}")
    if result.stdout == "":
        raise AssertionError(f"{label}: expected human output, got empty stdout")


def assert_human_omits(result: Result, fragments: list[str], label: str) -> None:
    for fragment in fragments:
        if fragment and (fragment in result.stdout or fragment in result.stderr):
            raise AssertionError(f"{label}: output unexpectedly contained {fragment!r}")


def stderr_error_line(result: Result) -> str:
    lines = [line for line in result.stderr.splitlines() if line.strip()]
    if not lines:
        return ""
    return lines[-1]


def assert_error_line(result: Result, expected: str, label: str) -> None:
    actual = canonical_message(stderr_error_line(result))
    wanted = canonical_message(expected)
    if actual != wanted:
        raise AssertionError(
            f"{label}: stderr error line mismatch: {actual!r} != {wanted!r}; "
            f"stderr={result.stderr[:1200]!r}"
        )


def assert_error_stdout_empty(result: Result, label: str) -> None:
    if result.stdout != "":
        raise AssertionError(f"{label}: expected empty stdout on human failure, got {result.stdout[:1000]!r}")


def parse_result_doc(tc: TargetCase, result: Result, label: str, *, exit_code: int = 0) -> Any:
    """Parse a command result document that may report per-item errors with exit 1.

    The reference prints the bare document even when one item failed.  The
    native D-06 envelope is not confirmed for partial-failure documents yet;
    accept either an ok=true data payload or an ok=false envelope preserving
    the same document under ``details``.
    """
    expect_exit(result, exit_code, label)
    doc = parse_json_document(result.stdout)
    if tc.is_native:
        if not isinstance(doc, dict) or not isinstance(doc.get("ok"), bool):
            raise AssertionError(f"{label}: native result lacks the D-06 envelope")
        if doc["ok"] is True:
            if set(doc) != {"ok", "data"}:
                raise AssertionError(f"{label}: native success envelope keys mismatch")
            return doc["data"]
        if exit_code == 0:
            raise AssertionError(f"{label}: native exit 0 with a failure envelope")
        if set(doc) - {"ok", "error", "details"} or not isinstance(doc.get("details"), dict):
            raise AssertionError(f"{label}: native failure envelope lacks details")
        err = doc.get("error")
        if not isinstance(err, dict) or set(err) != {"code", "message"}:
            raise AssertionError(f"{label}: native failure error object keys mismatch")
        if not isinstance(err.get("code"), str) or not D06_CODE_RE.fullmatch(err["code"]):
            raise AssertionError(f"{label}: native failure lacks a stable error code")
        if not isinstance(err.get("message"), str) or not err["message"]:
            raise AssertionError(f"{label}: native failure lacks a message")
        return doc["details"]
    return doc


def _canonicalize_error_fields(value: Any) -> Any:
    if isinstance(value, dict):
        converted: dict[str, Any] = {}
        for key, item in value.items():
            if key == "error" and isinstance(item, str):
                converted[key] = canonical_message(item)
            elif key == "also_errors" and isinstance(item, list):
                converted[key] = [
                    canonical_message(part) if isinstance(part, str) else _canonicalize_error_fields(part)
                    for part in item
                ]
            else:
                converted[key] = _canonicalize_error_fields(item)
        return converted
    if isinstance(value, list):
        return [_canonicalize_error_fields(item) for item in value]
    return value


def _assert_result_side_conditions(
    tc: TargetCase,
    result: Result,
    doc: Any,
    *,
    label: str,
    cookies: dict[str, str] | None,
    secrets: dict[str, str] | None,
    requests: list[tuple[str, str]] | None,
    forbidden: list[str] | tuple[str, ...],
    stderr_empty: bool,
    stderr_fragments: list[str] | tuple[str, ...],
) -> None:
    if not tc.is_native:
        pretty = json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
        if result.stdout != pretty:
            raise AssertionError(f"{label}: stdout is not pretty-printed JSON with one trailing newline")
    if stderr_empty and stderr_fragments:
        raise AssertionError(f"{label}: stderr assertions are ambiguous")
    if stderr_empty:
        expect_no_stderr(result, label)
    for fragment in stderr_fragments:
        if canonical_message(fragment) not in canonical_message(result.stderr):
            raise AssertionError(
                f"{label}: stderr missing {fragment!r}; got {result.stderr[:1000]!r}"
            )
    if requests is not None:
        assert_requests(result, requests, label, cookies=cookies)
    if secrets is not None:
        assert_no_secrets_in_result(result, secrets, label)
    for token in forbidden:
        if token and (token in result.stdout or token in result.stderr):
            raise AssertionError(f"{label}: leaked forbidden token {token!r}")


def assert_result_doc(
    tc: TargetCase,
    result: Result,
    expected: Any,
    *,
    label: str,
    exit_code: int = 0,
    cookies: dict[str, str] | None = None,
    secrets: dict[str, str] | None = None,
    requests: list[tuple[str, str]] | None = None,
    forbidden: list[str] | tuple[str, ...] = (),
    stderr_empty: bool = True,
    stderr_fragments: list[str] | tuple[str, ...] = (),
    canonicalize_errors: bool = False,
) -> Any:
    """Assert a structured command document with an explicit exit code."""
    doc = parse_result_doc(tc, result, label, exit_code=exit_code)
    actual = _canonicalize_error_fields(doc) if canonicalize_errors else doc
    wanted = _canonicalize_error_fields(expected) if canonicalize_errors else expected
    if actual != wanted:
        raise AssertionError(
            f"{label}: document mismatch:\nactual={json.dumps(actual, indent=2, sort_keys=True)}"
            f"\nexpected={json.dumps(wanted, indent=2, sort_keys=True)}"
        )
    _assert_result_side_conditions(
        tc, result, doc, label=label, cookies=cookies, secrets=secrets,
        requests=requests, forbidden=forbidden, stderr_empty=stderr_empty,
        stderr_fragments=stderr_fragments,
    )
    return doc


def assert_multi_result(
    tc: TargetCase,
    result: Result,
    expected: dict[str, Any],
    *,
    label: str,
    exit_code: int = 0,
    cookies: dict[str, str] | None = None,
    secrets: dict[str, str] | None = None,
    requests: list[tuple[str, str]] | None = None,
    forbidden: list[str] | tuple[str, ...] = (),
    stderr_empty: bool = True,
    stderr_fragments: list[str] | tuple[str, ...] = (),
    canonicalize_errors: bool = False,
) -> Any:
    """Assert a multi-course envelope whose ``synced_at`` is runtime UTC."""
    doc = parse_result_doc(tc, result, label, exit_code=exit_code)
    if not isinstance(doc, dict):
        raise AssertionError(f"{label}: multi document is not an object")
    assert_synced_at_shape(doc.get("synced_at"), label)
    actual = dict(doc)
    actual["synced_at"] = "SYNCED_AT"
    wanted = dict(expected)
    wanted["synced_at"] = "SYNCED_AT"
    if canonicalize_errors:
        actual = _canonicalize_error_fields(actual)
        wanted = _canonicalize_error_fields(wanted)
    if actual != wanted:
        raise AssertionError(
            f"{label}: multi document mismatch:\nactual={json.dumps(actual, indent=2, sort_keys=True)}"
            f"\nexpected={json.dumps(wanted, indent=2, sort_keys=True)}"
        )
    _assert_result_side_conditions(
        tc, result, doc, label=label, cookies=cookies, secrets=secrets,
        requests=requests, forbidden=forbidden, stderr_empty=stderr_empty,
        stderr_fragments=stderr_fragments,
    )
    return doc


def assert_json_doc_equals(tc: TargetCase, result: Result, expected: Any, label: str) -> Any:
    doc = parse_success(tc, result, label)
    if doc != expected:
        raise AssertionError(
            f"{label}: JSON document mismatch:\nactual={json.dumps(doc, indent=2, sort_keys=True)}"
            f"\nexpected={json.dumps(expected, indent=2, sort_keys=True)}"
        )
    if not tc.is_native:
        pretty = json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
        if result.stdout != pretty:
            raise AssertionError(f"{label}: stdout is not pretty-printed JSON with one trailing newline")
    return doc


def assert_json_result(
    tc: TargetCase,
    result: Result,
    expected: Any,
    *,
    label: str,
    exit_code: int = 0,
    cookies: dict[str, str] | None = None,
    secrets: dict[str, str] | None = None,
    requests: list[tuple[str, str]] | None = None,
    forbidden: list[str] | tuple[str, ...] = (),
    stderr_empty: bool = True,
) -> Any:
    doc = assert_json_doc_equals(tc, result, expected, label)
    if stderr_empty:
        expect_no_stderr(result, label)
    if requests is not None:
        assert_requests(result, requests, label, cookies=cookies)
    if secrets is not None:
        assert_no_secrets_in_result(result, secrets, label)
    for token in forbidden:
        if token and (token in result.stdout or token in result.stderr):
            raise AssertionError(f"{label}: leaked forbidden token {token!r}")
    if result.exit_code != exit_code:
        raise AssertionError(
            f"{label}: expected exit {exit_code}, got {debug_result(result)}"
        )
    return doc


def assert_command_failure(
    tc: TargetCase,
    result: Result,
    *,
    message: str,
    payload: dict[str, Any],
    label: str,
    human: bool = False,
    requests: list[tuple[str, str]] | None = None,
    cookies: dict[str, str] | None = None,
    secrets: dict[str, str] | None = None,
    forbidden: list[str] | tuple[str, ...] = (),
) -> None:
    """Assert a display.error-style failure (JSON envelope or human exit 1)."""
    if human:
        expect_exit(result, 1, label)
        expect_stdout_empty(result, label)
    else:
        raw_doc, actual_message = parse_failure(tc, result, label)
        wanted = canonical_message(message)
        if actual_message != wanted:
            raise AssertionError(
                f"{label}: failure message mismatch: {actual_message!r} != {wanted!r}"
            )
        assert_failure_payload(tc, raw_doc, payload, label)
    assert_error_line(result, f"Error: {message}", label)
    if requests is not None:
        assert_requests(result, requests, label, cookies=cookies)
    if secrets is not None:
        assert_no_secrets_in_result(result, secrets, label)
    for token in forbidden:
        if token and (token in result.stdout or token in result.stderr):
            raise AssertionError(f"{label}: leaked forbidden token {token!r}")


def assert_usage_json(
    tc: TargetCase,
    result: Result,
    *,
    label: str,
    forbidden: list[str] | tuple[str, ...] = (),
    secrets: dict[str, str] | None = None,
    requests: list[tuple[str, str]] | None = None,
    cookies: dict[str, str] | None = None,
) -> None:
    parse_usage_failure(tc, result, label)
    assert_error_line(result, "Error: Invalid command arguments. See --help.", label)
    if requests is not None:
        assert_requests(result, requests, label, cookies=cookies)
    if secrets is not None:
        assert_no_secrets_in_result(result, secrets, label)
    for token in forbidden:
        if token and (token in result.stdout or token in result.stderr):
            raise AssertionError(f"{label}: leaked forbidden token {token!r}")


def assert_usage_human(
    tc: TargetCase,
    result: Result,
    *,
    label: str,
    forbidden: list[str] | tuple[str, ...] = (),
) -> None:
    expect_exit(result, 2, label)
    expect_stdout_empty(result, label)
    assert_error_line(result, "Error: Invalid command arguments. See --help.", label)
    assert_requests(result, [], label)
    for token in forbidden:
        if token and (token in result.stdout or token in result.stderr):
            raise AssertionError(f"{label}: leaked forbidden token {token!r}")


def assert_synced_at_shape(value: Any, label: str) -> None:
    if not isinstance(value, str) or not SYNCED_AT_RE.fullmatch(value):
        raise AssertionError(f"{label}: synced_at has unexpected shape: {value!r}")


__all__ = [
    "API_LE",
    "CANONICAL_ORIGINS",
    "COOKIE_NAMES",
    "DEFAULT_PASSPHRASE",
    "ENROLLMENTS_PATH",
    "MANIFEST_FILENAME_NATIVE",
    "MANIFEST_FILENAME_REFERENCE",
    "NATIVE_DOWNLOAD_PREFIX",
    "NATIVE_SYNC_PREFIX",
    "ORIGIN",
    "SEMESTERS_PATH",
    "SHA256_RE",
    "SYNCED_AT_RE",
    "WHOAMI_PATH",
    "Case",
    "Reply",
    "RecordedRequest",
    "Result",
    "Routes",
    "TargetCase",
    "assert_command_failure",
    "assert_downloaded_modes",
    "assert_error_line",
    "assert_error_stdout_empty",
    "assert_failure_payload",
    "assert_file_bytes",
    "assert_human_canonical_contains",
    "assert_human_contains",
    "assert_human_omits",
    "assert_json_doc_equals",
    "assert_json_result",
    "assert_manifest_0600",
    "assert_result_doc",
    "assert_multi_result",
    "parse_result_doc",
    "assert_no_secret_bytes_in_file",
    "assert_no_secrets_in_result",
    "assert_no_secrets_in_tree",
    "assert_private_tree",
    "assert_requests",
    "assert_requests_unordered",
    "assert_synced_at_shape",
    "assert_tree_files",
    "assert_tree_unchanged",
    "assert_usage_human",
    "assert_usage_json",
    "attachment_path",
    "attachment_record",
    "canonical_message",
    "case_registry",
    "config_path",
    "debug_result",
    "default_download_root",
    "dropbox_detail_path",
    "dropbox_list_path",
    "enrollment",
    "enrollment_page",
    "ensure_private_config_dir",
    "expect_exit",
    "expect_no_stderr",
    "expect_stdout_empty",
    "file_reply",
    "file_sha256",
    "folder_record",
    "install_routes",
    "json_reply",
    "manifest_entry",
    "manifest_filename",
    "module_record",
    "objects_page",
    "parse_failure",
    "parse_json_document",
    "parse_success",
    "parse_usage_failure",
    "read_course_config",
    "read_json_file",
    "read_manifest",
    "request_targets",
    "routes_handler",
    "run_download",
    "run_raw",
    "run_sync",
    "seed_cookies",
    "semesters_reply",
    "sha256_hex",
    "stderr_error_line",
    "text_reply",
    "toc_path",
    "toc_reply",
    "topic_file_path",
    "topic_html_path",
    "topic_record",
    "tree_signature",
    "write_course_config",
    "write_manifest",
    "write_manifest_text",
    "write_raw_config",
    "write_tree_file",
]
