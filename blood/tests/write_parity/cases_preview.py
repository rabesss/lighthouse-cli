"""Two-sided instructor preview checks (PRV-01 .. PRV-12)."""
from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

from auth_parity.harness import DEFAULT_PASSPHRASE, Reply, parse_json_document
from auth_parity.store_helpers import (
    native_decrypt_artifact,
    reference_decrypt_artifact,
)
from write_parity.support import (
    assert_no_secrets_in_config,
    assert_no_secrets_in_result,
    canonical_message,
    case_registry,
    expect_exit,
    install_routes,
    parse_success,
    seed_cookies,
    stderr_error_line,
    tree_state,
)

CASES, case = case_registry()

COURSE_ID = 10
QUIZ_ID = 20
ATTEMPT_ID = 30
WHOAMI_PATH = "/d2l/api/lp/1.47/users/whoami"
QUIZ_DETAIL_PATH = "/d2l/api/le/1.93/10/quizzes/20"
ATTEMPTS_PATH = "/d2l/api/le/1.93/10/quizzes/20/attempts/"
ATTEMPT_RECORD_PATH = "/d2l/api/le/1.93/10/quizzes/20/attempts/30"
HOME_PATH = "/d2l/home"
SUMMARY_PATH = "/d2l/lms/quizzing/user/quiz_summary.d2l"
START_POST_PATH = (
    f"{SUMMARY_PATH}?bp=0&isprv=1&qi=20&ou=10&cfql=0&inProgress=0"
)
START_OUTER = (
    "/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l"
    "?ou=10&qi=20&isprv=1&fromQB=0&inProgress=0"
)
START_INNER = (
    "/d2l/lms/quizzing/user/attempt/quiz_start_iframe_2_auto.d2l"
    "?ou=10&qi=20&isprv=1&fromQB=0&inProgress=0"
)
START_PROCESS = (
    "/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l"
    "?ou=10&qi=20&isprv=1&fromQB=0&inProgress=0"
)
PAGE_PATH_1 = (
    "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l"
    "?ou=10&qi=20&ai=30&pg=1&isprv=1&d2l_body_type=3&fromQB=0"
)
PAGE_PATH_2 = (
    "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l"
    "?ou=10&qi=20&ai=30&pg=2&isprv=1&d2l_body_type=3&fromQB=0"
)
ANSWER_POST_PATH = (
    "/d2l/lms/quizzing/user/attempt/quiz_attempt_save_auto.d2l"
    "?d2l_body_type=3&ou=10&fromQB=0"
)
NEXT_POST_PATH = (
    "/d2l/lms/quizzing/user/attempt/quiz_attempt_save_auto.d2l"
    "?cfql=0&fromQB=0&d2l_body_type=3&ou=10"
)
CONFIRM_PATH = (
    "/d2l/lms/quizzing/user/attempt/quiz_confirm_submit_auto.d2l"
    "?qi=20&ai=30&isprv=1&btlp=1&ou=10&d2l_body_type=3"
)
RECEIPT_PATH = (
    "/d2l/lms/quizzing/user/quiz_submissions_attempt.d2l"
    "?qi=20&ai=30&isprv=1&ou=10&d2l_body_type=1"
)
CONTEXT_QUERY = (
    "qi=20&ai=30&isprv=1&dnb=0&drc=&pg=1&cfql=0&rldbsv=1&fromQB=0"
    "&cft=&d2l_body_type=1&ou=10"
)
RPC_PATH = (
    "/d2l/lms/quizzing/user/attempt/quiz_attempt_iframe_auto.d2lfile?"
    f"{CONTEXT_QUERY}&d2l_rh=rpc&d2l_rt=call"
)
ATTEMPT_FRAME_REFERER = (
    "https://lighthouse.manipal.edu/d2l/lms/quizzing/user/attempt/"
    f"quiz_attempt_iframe_auto.d2l?{CONTEXT_QUERY}"
)

PREVIEW_CURSOR_NAME = "preview-10-20.json"
PREVIEW_LOCK_NAME = "preview-10-20.lock"
NEEDS_YES = "Operation cancelled. Use --yes for non-interactive preview changes."
GENERIC_ERROR = "Command failed."
UNRESOLVED_START_MESSAGE = (
    "A previous start may have created a remote preview. Run preview reconcile to resolve it "
    "before starting again."
)
NO_SAVED_MESSAGE = "No saved preview exists for this quiz."
NO_ACTIVE_MESSAGE = "No active preview exists for this quiz."
RECONCILE_SCOPE_MESSAGE = "Preview reconciliation applies only to an unresolved start."
INVALID_CHECKPOINT_MESSAGE = "The saved preview checkpoint is invalid."
DIFFERENT_ACCOUNT_MESSAGE = "The saved preview belongs to a different signed-in account."
BUSY_LOCK_MESSAGE = "Another operation is using this quiz preview."
LOCK_REGULAR_MESSAGE = "Preview lock is not a regular file."
START_UNAVAILABLE_MESSAGE = (
    "Preview start is not available to this account or under the current quiz restrictions. "
    "For a hidden or unavailable quiz, retry with --bypass-availability."
)
START_UNKNOWN_MESSAGE = (
    "Preview start could not be verified. Inspect quiz attempts before starting again."
)
SAVE_UNKNOWN_MESSAGE = (
    "Answer save could not be verified. Inspect the preview before retrying."
)
ADVANCE_UNKNOWN_MESSAGE = (
    "Preview navigation could not be verified. Inspect the browser before continuing."
)
SUBMIT_UNKNOWN_MESSAGE = (
    "Preview submission could not be verified. Inspect the result before retrying."
)
PAGE_INVALID_MESSAGE = "The response is not a supported current quiz preview page."
UNSUPPORTED_LAYOUT_MESSAGE = (
    "This prototype supports untimed all-at-once or one-question/no-backtracking previews "
    "without single-session locking."
)
REFUSE_UNSUPPORTED_MESSAGE = "This page has a question type the preview driver does not support."
REFUSE_NOT_ON_PAGE_MESSAGE = "That question is not on the current preview page. Run preview page to see it."
REFUSE_NOT_CHOICE_MESSAGE = "That choice is not an option for this question."
REFUSE_UNANSWERED_MESSAGE = "Answer and save every question on this page first."
REFUSE_LAST_PAGE_MESSAGE = "This is the last page. Use preview submit."
REFUSE_NOT_LAST_PAGE_MESSAGE = "Move to the last page with preview next before submitting."
REFUSE_SUBMITTED_MESSAGE = (
    "This preview has already been submitted; no answer or navigation request was sent."
)
NAV_UNCERTAIN_MESSAGE = (
    "Navigation outcome is uncertain. Inspect the browser before abandoning or continuing."
)
ANSWER_NOT_CONFIRMED_MESSAGE = (
    "The intended answer is not confirmed saved; the checkpoint remains uncertain."
)
LISTING_INVALID_MESSAGE = "The quiz attempt listing could not be verified."
NOT_VERIFIED_MESSAGE = (
    "That attempt could not be verified for this start; the checkpoint was not changed."
)
CANDIDATES_EXIST_MESSAGE = "Candidate attempts exist; bind one with --attempt-id instead."
ACCOUNT_FORBIDDEN_MESSAGE = (
    "Brightspace could not verify the signed-in account (HTTP 403). The session may have ended. "
    "Run: lh auth login. If that does not help, the account may not have API access."
)
QUIZ_SETTINGS = {
    "PagingTypeId": 1,
    "PreventMovingBackwards": True,
    "IsSingleSession": False,
    "SubmissionTimeLimit": {"IsEnforced": False},
}


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _bootstrap() -> bytes:
    record = json.dumps(
        {
            "_type": "func",
            "N": "D2L.LP.Web.Authentication.Xsrf.Init",
            "P": ["d2l_referrer", "SESSION_SENTINEL", 1234567890],
        }
    )
    return f'<script>const graph={{"1":{json.dumps(record)}}};</script>'.encode()


def _cursor_state(**changes: Any) -> dict[str, Any]:
    state: dict[str, Any] = {
        "version": 1,
        "origin": "https://lighthouse.manipal.edu",
        "mode": "preview",
        "actor_id": 4242,
        "course_id": COURSE_ID,
        "quiz_id": QUIZ_ID,
        "status": "uncertain",
        "operation": "start",
        "attempt_id": None,
        "page": None,
    }
    state.update(changes)
    return state


ACTIVE_CURSOR = _cursor_state(
    status="active",
    operation=None,
    attempt_id=ATTEMPT_ID,
    page=1,
    baseline_attempt_ids=[],
    start_intent_at="2026-09-23T11:50:31+00:00",
    unresolved_start=False,
)
UNCERTAIN_CURSOR = _cursor_state(
    baseline_attempt_ids=[5],
    start_intent_at="2026-09-23T11:50:31+00:00",
)
BOUND_UNCERTAIN_CURSOR = _cursor_state(
    baseline_attempt_ids=[],
    start_intent_at="2026-09-23T11:50:31+00:00",
    attempt_id=ATTEMPT_ID,
    page=1,
)
LEGACY_ABANDONED_CURSOR = {
    "version": 1,
    "origin": "https://lighthouse.manipal.edu",
    "mode": "preview",
    "actor_id": 4242,
    "course_id": COURSE_ID,
    "quiz_id": QUIZ_ID,
    "status": "abandoned",
    "operation": None,
    "attempt_id": None,
    "page": None,
}


def _ensure_private_config(tc: Any) -> Path:
    tc.config.mkdir(parents=True, exist_ok=True, mode=0o700)
    tc.config.chmod(0o700)
    return tc.config


def write_preview_cursor(
    tc: Any,
    state: dict[str, Any],
    *,
    passphrase: str = DEFAULT_PASSPHRASE,
    path: Path | None = None,
) -> Path:
    """Seal a version-1 preview checkpoint in the target's own envelope."""
    target = path if path is not None else tc.config / PREVIEW_CURSOR_NAME
    _ensure_private_config(tc)
    salt = os.urandom(16)
    plaintext = json.dumps(state).encode("utf-8")
    if tc.is_native:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM

        nonce = os.urandom(12)
        key = hashlib.pbkdf2_hmac("sha256", passphrase.encode("utf-8"), salt, 600000, dklen=32)
        aad = f"lh-v1|preview|https://lighthouse.manipal.edu".encode("utf-8")
        sealed = AESGCM(key).encrypt(nonce, plaintext, aad)
        envelope = {
            "version": 1,
            "purpose": "preview",
            "origin": "https://lighthouse.manipal.edu",
            "key_source": "passphrase",
            "kdf": "pbkdf2-sha256",
            "iterations": 600000,
            "salt": _b64(salt),
            "nonce": _b64(nonce),
            "ciphertext": _b64(sealed),
        }
        text = json.dumps(envelope, separators=(",", ":"))
    else:
        from cryptography.fernet import Fernet
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

        kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=600000)
        key = base64.urlsafe_b64encode(kdf.derive(passphrase.encode("utf-8")))
        envelope = {
            "v": 2,
            "key_source": "passphrase",
            "kdf_salt": _b64(salt),
            "kdf_iterations": 600000,
            "ciphertext": Fernet(key).encrypt(plaintext).decode("ascii"),
        }
        text = json.dumps(envelope, indent=2)
    target.write_text(text, encoding="utf-8")
    target.chmod(0o600)
    return target


def read_preview_cursor(tc: Any, *, passphrase: str = DEFAULT_PASSPHRASE) -> dict[str, Any]:
    path = tc.config / PREVIEW_CURSOR_NAME
    if tc.is_native:
        _envelope, state = native_decrypt_artifact(path, passphrase)
        return state
    _meta, state = reference_decrypt_artifact(path, passphrase)
    return state


def preview_argv(
    operation: str,
    *extra: str,
    course: str = str(COURSE_ID),
    quiz: str = str(QUIZ_ID),
    json_output: bool = False,
    yes: bool = False,
    dry_run: bool = False,
    bypass: bool = False,
    retain: bool = False,
) -> list[str]:
    argv = ["instructor", "preview", operation, course, quiz]
    if operation == "answer":
        argv.extend(extra[:2])
    if bypass:
        argv.append("--bypass-availability")
    if retain:
        argv.append("--retain")
    if yes:
        argv.append("--yes")
    if dry_run:
        argv.append("--dry-run")
    if json_output:
        argv.append("--json")
    argv.extend(extra[2:] if operation == "answer" else extra)
    return argv


def _assert_lock_file(tc: Any, label: str) -> None:
    path = tc.config / PREVIEW_LOCK_NAME
    if not path.is_file() or path.is_symlink():
        raise AssertionError(f"{label}: preview lock was not created")
    if path.stat().st_mode & 0o777 != 0o600:
        raise AssertionError(f"{label}: preview lock mode is not 0600")
    if tc.config.stat().st_mode & 0o777 != 0o700:
        raise AssertionError(f"{label}: config dir mode is not 0700")


def assert_preview_failure(
    tc: Any,
    result: Any,
    label: str,
    message: str,
    *,
    codes: tuple[str, ...] | str = ("refused", "validation", "storage", "unknown_outcome", "network", "permission", "session_expired"),
) -> dict[str, Any]:
    side = "native" if tc.is_native else "reference"
    tagged = f"{label}[{side}]"
    expect_exit(result, 1, tagged)
    doc = parse_json_document(result.stdout)
    wanted = canonical_message(message)
    if tc.is_native:
        if not isinstance(doc, dict) or doc.get("ok") is not False:
            raise AssertionError(f"{tagged}: native failure envelope mismatch: {doc!r}")
        err = doc.get("error")
        if not isinstance(err, dict) or not isinstance(err.get("message"), str):
            raise AssertionError(f"{tagged}: native error shape mismatch: {doc!r}")
        if canonical_message(err["message"]) != wanted:
            raise AssertionError(
                f"{tagged}: native message mismatch: {err['message']!r} != {message!r}"
            )
        allowed = (codes,) if isinstance(codes, str) else codes
        if err.get("code") not in allowed:
            raise AssertionError(f"{tagged}: native code {err.get('code')!r} not in {allowed!r}")
    else:
        if (
            not isinstance(doc, dict)
            or set(doc) != {"mode", "course_id", "quiz_id", "error"}
            or doc.get("mode") != "preview"
            or doc.get("course_id") != COURSE_ID
            or doc.get("quiz_id") != QUIZ_ID
            or not isinstance(doc.get("error"), str)
            or canonical_message(doc["error"]) != wanted
        ):
            raise AssertionError(f"{tagged}: reference failure mismatch: {doc!r} wanted {message!r}")
    stderr_expected = canonical_message(message)
    if canonical_message(stderr_error_line(result)) != stderr_expected:
        raise AssertionError(
            f"{tagged}: stderr mismatch: {result.stderr!r} wanted {message!r}"
        )
    return doc


def _assert_cancelled(tc: Any, result: Any, label: str, *, json_output: bool) -> None:
    side = "native" if tc.is_native else "reference"
    tagged = f"{label}[{side}]"
    expect_exit(result, 1, tagged)
    if json_output:
        doc = parse_json_document(result.stdout)
        if tc.is_native:
            expected = {
                "ok": False,
                "error": {"code": "cancelled", "message": NEEDS_YES},
                "details": {"cancelled": True},
            }
        else:
            expected = {"cancelled": True}
        if doc != expected:
            raise AssertionError(f"{tagged}: cancel document mismatch: {doc!r} != {expected!r}")
    elif result.stdout != "":
        raise AssertionError(f"{tagged}: human cancel wrote stdout: {result.stdout[:300]!r}")
    if result.stderr != NEEDS_YES + "\n":
        raise AssertionError(f"{tagged}: stderr mismatch: {result.stderr[:400]!r}")
    if result.requests:
        raise AssertionError(f"{tagged}: cancel contacted the fixture")


def _assert_usage(tc: Any, result: Any, label: str, *, json_output: bool) -> None:
    side = "native" if tc.is_native else "reference"
    tagged = f"{label}[{side}]"
    generic = "Invalid command arguments. See --help."
    if json_output:
        expect_exit(result, 1, tagged)
        doc = parse_json_document(result.stdout)
        if tc.is_native:
            expected = {"ok": False, "error": {"code": "usage", "message": generic}}
            if doc != expected:
                raise AssertionError(f"{tagged}: native usage mismatch: {doc!r}")
        else:
            if doc != {"error": generic}:
                raise AssertionError(f"{tagged}: reference usage mismatch: {doc!r}")
    else:
        expect_exit(result, 2, tagged)
        if result.stdout != "":
            raise AssertionError(f"{tagged}: usage wrote stdout")
    if "Usage:" not in result.stderr or generic not in result.stderr:
        raise AssertionError(f"{tagged}: missing usage diagnostics: {result.stderr[:400]!r}")
    if result.requests:
        raise AssertionError(f"{tagged}: usage contacted the fixture")


@case("PRV-12-cli-help-dry-run-cancel-usage", "preview help, dry-run, cancel and usage contracts", "PRV-12")
def prv_12_cli_contracts(tc: Any) -> dict[str, Any]:
    checks = 0
    # Help paths, no config or network.
    for argv in (
        ["instructor", "preview"],
        ["instructor", "preview", "--help"],
        ["instructor", "preview", "start", "--help"],
        ["instructor", "preview", "page", "--help"],
        ["instructor", "preview", "reconcile", "--help"],
        ["instructor", "preview", "status", "--help"],
        ["instructor", "preview", "answer", "--help"],
        ["instructor", "preview", "next", "--help"],
        ["instructor", "preview", "submit", "--help"],
        ["instructor", "preview", "abandon", "--help"],
    ):
        result = tc.run(argv)
        expect_exit(result, 0, f"help:{argv}")
        if "Usage:" not in result.stdout or result.stderr != "":
            raise AssertionError(f"help:{argv}: unexpected output {result.stdout[:200]!r}")
        if result.requests:
            raise AssertionError(f"help:{argv}: contacted fixture")
        checks += 1

    # Dry-run plans (and human plan formatting), no key required, no config touched.
    plans = [
        (["instructor", "preview", "start", "10", "20", "--dry-run", "--json"], {
            "mode": "preview", "operation": "start", "course_id": 10, "quiz_id": 20,
            "dry_run": True, "options": {"bypass_availability": False},
        }),
        (["instructor", "preview", "start", "10", "20", "--dry-run", "--bypass-availability", "--json"], {
            "mode": "preview", "operation": "start", "course_id": 10, "quiz_id": 20,
            "dry_run": True, "options": {"bypass_availability": True},
        }),
        (["instructor", "preview", "answer", "10", "20", "101", "401", "--dry-run", "--json"], {
            "mode": "preview", "operation": "answer", "course_id": 10, "quiz_id": 20,
            "dry_run": True, "options": {"question_id": 101, "choice_id": 401},
        }),
        (["instructor", "preview", "next", "10", "20", "--dry-run", "--json"], {
            "mode": "preview", "operation": "next", "course_id": 10, "quiz_id": 20,
            "dry_run": True, "options": {},
        }),
        (["instructor", "preview", "submit", "10", "20", "--dry-run", "--retain", "--json"], {
            "mode": "preview", "operation": "submit", "course_id": 10, "quiz_id": 20,
            "dry_run": True, "options": {"retain": True},
        }),
    ]
    for argv, expected in plans:
        result = tc.run(argv, passphrase=None)
        data = parse_success(tc, result, f"dry-run:{argv[2]}")
        if data != expected:
            raise AssertionError(f"dry-run:{argv[2]}: plan mismatch: {data!r} != {expected!r}")
        if result.stderr != "" or result.requests:
            raise AssertionError(f"dry-run:{argv[2]}: unexpected side effect")
        human = tc.run([arg for arg in argv if arg != "--json"], passphrase=None)
        expect_exit(human, 0, f"human-dry-run:{argv[2]}")
        if json.loads(human.stdout) != expected or human.stderr != "" or human.requests:
            raise AssertionError(f"human-dry-run:{argv[2]}: mismatch {human.stdout[:300]!r}")
        checks += 2
    if tc.config.exists():
        raise AssertionError("dry-run created config state")

    # Cancellation for every write without --yes on non-TTY stdin.
    for operation, extra in (
        ("start", ()),
        ("answer", ("101", "401")),
        ("next", ()),
        ("submit", ("--retain",)),
        ("abandon", ()),
    ):
        argv = preview_argv(operation, *extra, json_output=True)
        result = tc.run(argv, passphrase=None)
        _assert_cancelled(tc, result, f"cancel-{operation}-json", json_output=True)
        human = tc.run(preview_argv(operation, *extra), passphrase=None)
        _assert_cancelled(tc, human, f"cancel-{operation}-human", json_output=False)
        checks += 2
    if tc.config.exists():
        raise AssertionError("cancelled preview writes created config state")

    # Usage errors: malformed IDs, bad options, missing positionals, abandon --dry-run.
    usage_cases = [
        ["instructor", "preview", "bogus", "--json"],
        ["instructor", "preview", "start", "0", "20", "--json"],
        ["instructor", "preview", "start", "10", "-2", "--json"],
        ["instructor", "preview", "start", "10"],
        ["instructor", "preview", "start", "10", "20", "--bad", "--json"],
        ["instructor", "preview", "page", "10", "20", "--yes", "--json"],
        ["instructor", "preview", "answer", "10", "20", "1", "--json"],
        ["instructor", "preview", "answer", "10", "20", "0", "2", "--json"],
        ["instructor", "preview", "abandon", "10", "20", "--dry-run", "--json"],
        ["instructor", "preview", "reconcile", "10", "20", "--attempt-id", "0", "--json"],
        ["instructor", "preview", "reconcile", "10", "20", "--attempt-id", "--json"],
    ]
    for argv in usage_cases:
        result = tc.run(argv)
        _assert_usage(tc, result, f"usage:{' '.join(argv[2:])}", json_output="--json" in argv)
        human = tc.run([arg for arg in argv if arg != "--json"])
        _assert_usage(tc, human, f"usage-human:{' '.join(argv[2:])}", json_output=False)
        checks += 2

    # Secret-safe JSON failure: read command with no cursor refuses locally, no credentials.
    result = tc.run(preview_argv("page", json_output=True))
    assert_preview_failure(tc, result, "page-no-active", NO_ACTIVE_MESSAGE, codes="refused")
    if result.requests:
        raise AssertionError("page refusal contacted the fixture")
    recon = tc.run(preview_argv("reconcile", json_output=True))
    assert_preview_failure(tc, recon, "reconcile-unresolved-only", RECONCILE_SCOPE_MESSAGE, codes="refused")
    if recon.requests:
        raise AssertionError("reconcile refusal contacted the fixture")
    checks += 2
    return {"assertion_classification": "assert-parity", "parity": True, "checks": checks}


@case("PRV-05-status-local-cursors", "preview status is local-only and validates sealed cursors", "PRV-05")
def prv_05_status_local(tc: Any) -> dict[str, Any]:
    checks = 0
    # Absent status creates private config and lock, makes no requests.
    result = tc.run(preview_argv("status", json_output=True))
    data = parse_success(tc, result, "status-absent")
    if data != {"mode": "preview", "status": "absent", "course_id": 10, "quiz_id": 20}:
        raise AssertionError(f"status-absent: mismatch {data!r}")
    if result.requests:
        raise AssertionError("status-absent contacted fixture")
    _assert_lock_file(tc, "status-absent")
    human = tc.run(preview_argv("status"))
    expect_exit(human, 0, "status-absent-human")
    if json.loads(human.stdout) != data or human.requests:
        raise AssertionError("status-absent-human mismatch")
    checks += 2

    # Active cursor reports identity/page and stays byte-identical.
    write_preview_cursor(tc, ACTIVE_CURSOR)
    cursor = tc.config / PREVIEW_CURSOR_NAME
    before_bytes = cursor.read_bytes()
    result = tc.run(preview_argv("status", json_output=True))
    data = parse_success(tc, result, "status-active")
    expected_active = {
        "mode": "preview",
        "status": "active",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "page": 1,
        "operation": None,
        "unresolved_start": False,
    }
    if data != expected_active:
        raise AssertionError(f"status-active: mismatch {data!r}")
    if result.requests or cursor.read_bytes() != before_bytes:
        raise AssertionError("status-active: unexpected request or cursor rewrite")
    checks += 1

    # Uncertain and legacy abandoned checkpoints report the unresolved-start guard.
    write_preview_cursor(tc, UNCERTAIN_CURSOR)
    data = parse_success(tc, tc.run(preview_argv("status", json_output=True)), "status-uncertain")
    if (data["status"], data["attempt_id"], data["page"], data["operation"], data["unresolved_start"]) != (
        "uncertain", None, None, "start", True,
    ):
        raise AssertionError(f"status-uncertain: mismatch {data!r}")
    write_preview_cursor(tc, BOUND_UNCERTAIN_CURSOR)
    data = parse_success(tc, tc.run(preview_argv("status", json_output=True)), "status-bound")
    if (data["attempt_id"], data["page"], data["unresolved_start"]) != (30, 1, True):
        raise AssertionError(f"status-bound: mismatch {data!r}")
    write_preview_cursor(tc, LEGACY_ABANDONED_CURSOR)
    data = parse_success(tc, tc.run(preview_argv("status", json_output=True)), "status-legacy")
    if (data["status"], data["unresolved_start"]) != ("abandoned", True):
        raise AssertionError(f"status-legacy: mismatch {data!r}")
    legacy_with_baseline = _cursor_state(status="abandoned", operation=None, baseline_attempt_ids=[])
    write_preview_cursor(tc, legacy_with_baseline)
    data = parse_success(tc, tc.run(preview_argv("status", json_output=True)), "status-baseline-abandoned")
    if data["unresolved_start"] is not False:
        raise AssertionError(f"status-baseline-abandoned: mismatch {data!r}")
    explicit_false = _cursor_state(
        status="uncertain", operation="answer", unresolved_start=False,
        baseline_attempt_ids=[], start_intent_at="2026-09-23T11:50:31+00:00",
    )
    write_preview_cursor(tc, explicit_false)
    data = parse_success(tc, tc.run(preview_argv("status", json_output=True)), "status-explicit-false")
    if data["unresolved_start"] is not False:
        raise AssertionError(f"status-explicit-false: mismatch {data!r}")
    explicit_true = _cursor_state(
        status="uncertain", operation="answer", unresolved_start=True,
        baseline_attempt_ids=[], start_intent_at="2026-09-23T11:50:31+00:00",
    )
    write_preview_cursor(tc, explicit_true)
    data = parse_success(tc, tc.run(preview_argv("status", json_output=True)), "status-explicit-true")
    if data["unresolved_start"] is not True:
        raise AssertionError(f"status-explicit-true: mismatch {data!r}")
    checks += 6

    # Invalid identities and optional fields fail closed without network.
    invalid_states = [
        {"origin": "https://sandbox.example"},
        {"mode": "learner"},
        {"course_id": 99},
        {"quiz_id": 99},
        {"version": 2},
        {"actor_id": 0},
        {"status": "running"},
        {"operation": "destroy"},
        {"unresolved_start": "yes"},
        {"unresolved_start": 1},
        {"disposition": "whatever"},
        {"baseline_attempt_ids": [0]},
        {"baseline_attempt_ids": "5"},
        {"start_intent_at": "yesterday"},
    ]
    for index, mutation in enumerate(invalid_states):
        state = _cursor_state(**mutation)
        if mutation.get("status") in {"active", "submitted"} or mutation.get("attempt_id") is not None:
            state.setdefault("attempt_id", 30)
            state.setdefault("page", 1)
        path = write_preview_cursor(tc, state)
        result = tc.run(preview_argv("status", json_output=True))
        assert_preview_failure(
            tc, result, f"invalid-cursor-{index}", INVALID_CHECKPOINT_MESSAGE,
            codes=("validation", "refused"),
        )
        if result.requests:
            raise AssertionError(f"invalid-cursor-{index}: contacted fixture")
        checks += 1

    # Corrupt / tampered bytes fail closed.
    path = tc.config / PREVIEW_CURSOR_NAME
    valid_bytes = write_preview_cursor(tc, ACTIVE_CURSOR).read_bytes()
    path.write_bytes(b"not a sealed document")
    path.chmod(0o600)
    result = tc.run(preview_argv("status", json_output=True))
    assert_preview_failure(tc, result, "corrupt-cursor", GENERIC_ERROR, codes="storage")
    if path.read_bytes() != b"not a sealed document" or result.requests:
        raise AssertionError("corrupt-cursor: bytes changed or fixture contacted")
    tampered = bytearray(valid_bytes)
    tampered[-8] = ord("A") if tampered[-8] != ord("A") else ord("B")
    path.write_bytes(bytes(tampered))
    result = tc.run(preview_argv("status", json_output=True))
    assert_preview_failure(tc, result, "tampered-cursor", GENERIC_ERROR, codes=("storage", "validation"))
    checks += 2

    # Wrong passphrase fails closed and preserves bytes.
    write_preview_cursor(tc, ACTIVE_CURSOR)
    saved = path.read_bytes()
    result = tc.run(preview_argv("status", json_output=True), passphrase="different-passphrase")
    assert_preview_failure(tc, result, "wrong-passphrase", GENERIC_ERROR, codes="storage")
    if path.read_bytes() != saved:
        raise AssertionError("wrong-passphrase: cursor bytes changed")
    checks += 1

    # No key source fails before creating state.
    write_preview_cursor(tc, ACTIVE_CURSOR)
    result = tc.run(preview_argv("status", json_output=True), passphrase=None)
    assert_preview_failure(tc, result, "no-key", GENERIC_ERROR, codes="storage")
    checks += 1

    # Lock contention fails fast; lock is respected and left in place.
    lock_path = tc.config / PREVIEW_LOCK_NAME
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = tc.run(preview_argv("status", json_output=True))
        assert_preview_failure(tc, result, "busy-lock", BUSY_LOCK_MESSAGE, codes="refused")
        if result.requests:
            raise AssertionError("busy-lock contacted fixture")
    finally:
        os.close(fd)
    checks += 1
    # A free lock works again.
    data = parse_success(tc, tc.run(preview_argv("status", json_output=True)), "after-lock")
    if data["status"] != "active":
        raise AssertionError("after-lock: status mismatch")
    checks += 1

    # FIFO lock is refused as non-regular; directory lock and symlinks fail closed.
    lock_path.unlink()
    os.mkfifo(lock_path, 0o600)
    result = tc.run(preview_argv("status", json_output=True))
    assert_preview_failure(tc, result, "fifo-lock", LOCK_REGULAR_MESSAGE, codes="refused")
    lock_path.unlink()
    lock_path.mkdir(mode=0o700)
    result = tc.run(preview_argv("status", json_output=True))
    assert_preview_failure(tc, result, "dir-lock", GENERIC_ERROR, codes="storage")
    lock_path.rmdir()
    lock_path.symlink_to(tc.config / "elsewhere")
    result = tc.run(preview_argv("status", json_output=True))
    assert_preview_failure(tc, result, "symlink-lock", GENERIC_ERROR, codes="storage")
    if (tc.config / "elsewhere").exists():
        raise AssertionError("symlink-lock: target was created")
    lock_path.unlink()
    checks += 3

    # Symlinked config directory fails closed without writing.
    alt_root = tc.root / "linkroot"
    alt_root.mkdir(mode=0o700)
    target_dir = alt_root / "real"
    target_dir.mkdir(mode=0o700)
    link_dir = alt_root / "linked"
    link_dir.symlink_to(target_dir)
    env_key = "LH_CONFIG_DIR" if tc.is_native else "LIGHTHOUSE_CONFIG_DIR"
    result = tc.run(preview_argv("status", json_output=True), extra_env={env_key: str(link_dir)})
    assert_preview_failure(tc, result, "symlink-config", GENERIC_ERROR, codes="storage")
    if tree_state(target_dir):
        raise AssertionError("symlink-config: target dir was modified")
    checks += 1
    assert_no_secrets_in_config(tc, {"SESSION_SENTINEL": "SESSION_SENTINEL"})
    return {"assertion_classification": "assert-parity", "parity": True, "checks": checks}


@case("PRV-09-abandon-local-only", "preview abandon is local-only and keeps unresolved-start guard", "PRV-09")
def prv_09_abandon_local(tc: Any) -> dict[str, Any]:
    checks = 0
    result = tc.run(preview_argv("abandon", yes=True, json_output=True))
    assert_preview_failure(tc, result, "abandon-absent", NO_SAVED_MESSAGE, codes="refused")
    if result.requests:
        raise AssertionError("abandon-absent contacted fixture")
    checks += 1
    for record in (ACTIVE_CURSOR, UNCERTAIN_CURSOR, LEGACY_ABANDONED_CURSOR):
        write_preview_cursor(tc, record)
        before = (tc.config / PREVIEW_CURSOR_NAME).read_bytes()
        # Confirmation is required without --yes on non-TTY; cursor unchanged.
        cancel = tc.run(preview_argv("abandon", json_output=True))
        _assert_cancelled(tc, cancel, "abandon-cancel", json_output=True)
        if (tc.config / PREVIEW_CURSOR_NAME).read_bytes() != before:
            raise AssertionError("abandon-cancel changed cursor")
        result = tc.run(preview_argv("abandon", yes=True, json_output=True))
        data = parse_success(tc, result, "abandon-local")
        expected_unresolved = record is not ACTIVE_CURSOR
        if data != {
            "mode": "preview",
            "abandoned_locally": True,
            "remote_attempt_deleted": False,
            "unresolved_start": expected_unresolved,
        }:
            raise AssertionError(f"abandon-local: mismatch {data!r} expected unresolved={expected_unresolved}")
        if result.requests:
            raise AssertionError("abandon-local contacted fixture")
        state = read_preview_cursor(tc)
        if state.get("status") != "abandoned" or state.get("operation") is not None:
            raise AssertionError(f"abandon-local: saved state mismatch {state!r}")
        if state.get("unresolved_start") is not expected_unresolved:
            raise AssertionError("abandon-local: unresolved_start marker mismatch")
        if record.get("attempt_id") is not None and state.get("attempt_id") != record["attempt_id"]:
            raise AssertionError("abandon-local: lost attempt binding")
        status_data = parse_success(tc, tc.run(preview_argv("status", json_output=True)), "status-after-abandon")
        if status_data["status"] != "abandoned" or status_data["unresolved_start"] is not expected_unresolved:
            raise AssertionError(f"status-after-abandon: mismatch {status_data!r}")
        # Repeating abandonment is local and keeps the guard.
        repeat = parse_success(tc, tc.run(preview_argv("abandon", yes=True, json_output=True)), "abandon-repeat")
        if repeat["unresolved_start"] is not expected_unresolved:
            raise AssertionError("abandon-repeat changed guard")
        checks += 3

    # Busy lock refuses abandon before any mutation.
    write_preview_cursor(tc, ACTIVE_CURSOR)
    before = (tc.config / PREVIEW_CURSOR_NAME).read_bytes()
    lock_path = tc.config / PREVIEW_LOCK_NAME
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = tc.run(preview_argv("abandon", yes=True, json_output=True))
        assert_preview_failure(tc, result, "abandon-busy-lock", BUSY_LOCK_MESSAGE, codes="refused")
        if (tc.config / PREVIEW_CURSOR_NAME).read_bytes() != before:
            raise AssertionError("abandon-busy-lock changed cursor")
    finally:
        os.close(fd)
    checks += 1

    # Human output is the same pretty object and --yes suppresses prompts.
    result = tc.run(preview_argv("abandon", yes=True))
    expect_exit(result, 0, "abandon-human")
    if json.loads(result.stdout) != {
        "mode": "preview", "abandoned_locally": True,
        "remote_attempt_deleted": False, "unresolved_start": False,
    } or result.stderr != "":
        raise AssertionError("abandon-human output mismatch")
    checks += 1
    return {"assertion_classification": "assert-parity", "parity": True, "checks": checks}


# ---------------------------------------------------------------------------
# Synthetic preview server and HTML pages
# ---------------------------------------------------------------------------

def _metadata(number: int, page: int, saved: str = "True", qid: int | None = None) -> str:
    values = {
        "object-id": str(100 + number if qid is None else qid),
        "autosave-question-num": str(number),
        "autosave-page": str(page),
        "autosave-tid": str(200 + number),
        "autosave-tvid": "300",
        "autosave-is-saved": saved,
    }
    return "".join(
        f'<div class="d2l-quiz-question-{key}"><input type="hidden" value="{value}"></div>'
        for key, value in values.items()
    )


def _preview_question(
    number: int,
    page: int = 1,
    *,
    saved: str = "True",
    selected: bool = True,
    prompt: str | None = None,
    selected_choice: int | None = None,
    qid: int | None = None,
) -> str:
    checked = selected or selected_choice is not None
    choice = 401 if selected_choice is None else selected_choice
    prompt_text = f"Question {number}: choose true." if prompt is None else prompt
    return f'''<div class="d2l-quiz-question-autosave-container">{_metadata(number, page, saved, qid)}
    <div id="d2l_read_element_{number}">{prompt_text}
    <fieldset><legend>Options</legend><table>
    <tr><td><input type="radio" name="tAtom{200 + number}_300" id="q{number}a" value="401" {"checked" if checked and choice == 401 else ""}></td><td><label for="q{number}a">True</label></td></tr>
    <tr><td><input type="radio" name="tAtom{200 + number}_300" id="q{number}b" value="402" {"checked" if checked and choice == 402 else ""}></td><td><label for="q{number}b">False</label></td></tr>
    </table></fieldset></div></div>'''


def _preview_page(
    questions: str,
    *,
    page: int = 1,
    extra: str = "",
    attempt_id: int = 30,
    isprv: str = "1",
    referrer: str = "SESSION_SENTINEL",
    control_map: Any = None,
) -> bytes:
    identity: dict[str, str] = {
        "ou": "10",
        "qi": "20",
        "ai": str(attempt_id),
        "pg": str(page),
        "isprv": isprv,
        "d2l_referrer": referrer,
        "d2l_controlMap": json.dumps(
            control_map
            if control_map is not None
            else [{"hdn_resp_101": ["z_r1"], "hdn_resp_102": ["z_r2"]}, {}]
        ),
        "z_r1": "0",
        "z_r2": "0",
    }
    from html import escape

    fields = "".join(
        f'<input name="{key}" type="hidden" value="{escape(str(value), quote=True)}">'
        for key, value in identity.items()
    )
    return f"<form>{fields}{questions}{extra}</form>".encode("utf-8")


def _home_page() -> bytes:
    return _bootstrap()


def _summary_page(*, button: bool = True, disabled: bool = False, password: bool = False, hps: str = "") -> bytes:
    fields = {
        "d2l_referrer": "SESSION_SENTINEL",
        "d2l_action": "",
        "d2l_actionparam": "",
        "d2l_hitCode": "",
        "hps": hps,
    }
    hidden = "".join(
        f'<input type="hidden" name="{key}" value="{value}">' for key, value in fields.items()
    )
    password_input = '<input type="password" name="pw">' if password else ""
    action = (
        f'<button type="button" {"disabled" if disabled else ""}>Start Quiz!</button>'
        if button else ""
    )
    return (
        f"<h1>Quiz Summary</h1><form>{hidden}{password_input}{action}</form>"
    ).encode("utf-8") + _bootstrap()


def _confirmation_page(*, using_rldb: str = "0", rldb_use: str = "False", checkbox: bool = True, button: bool = True, disabled_button: bool = False, referrer: str = "SESSION_SENTINEL") -> bytes:
    hidden = (
        f'<input type="hidden" name="d2l_referrer" value="{referrer}">'
        f'<input type="hidden" name="HDN_isRldbUse" value="{rldb_use}">'
        f'<input type="hidden" name="HDN_isUsingRldb" value="{using_rldb}">'
    )
    box = '<input type="checkbox" name="attemptCanBeGraded">' if checkbox else ""
    action = (
        f'<button {"disabled" if disabled_button else ""}>Submit Quiz</button>'
        if button else ""
    )
    return f"<form>{hidden}{box}{action}</form>".encode("utf-8")


def _multipart_fields(request: Any) -> dict[str, str]:
    headers = {key.lower(): value for key, value in request.headers.items()}
    content_type = headers.get("content-type", "")
    if not content_type.startswith("multipart/form-data; boundary="):
        raise AssertionError(f"unexpected multipart content type: {content_type!r}")
    boundary = content_type.split("boundary=", 1)[1].encode("ascii")
    delimiter = b"--" + boundary
    fields: dict[str, str] = {}
    for part in request.body.split(delimiter):
        if not part or part in (b"--\r\n", b"--"):
            continue
        if part.startswith(b"\r\n"):
            part = part[2:]
        if part.endswith(b"\r\n"):
            part = part[:-2]
        head_end = part.find(b"\r\n\r\n")
        if head_end < 0:
            raise AssertionError("multipart part lacks header terminator")
        head = part[:head_end].decode("utf-8")
        value = part[head_end + 4:].decode("utf-8")
        marker = 'name="'
        at = head.find(marker)
        if at < 0:
            raise AssertionError(f"multipart part lacks name: {head!r}")
        end = head.find('"', at + len(marker))
        name = head[at + len(marker):end]
        if name in fields:
            raise AssertionError(f"duplicate multipart field {name!r}")
        fields[name] = value
    return fields


def _urlencoded_fields(request: Any) -> dict[str, str]:
    from urllib.parse import parse_qs

    parsed = parse_qs(request.body.decode("utf-8"), keep_blank_values=True)
    out: dict[str, str] = {}
    for key, values in parsed.items():
        if len(values) != 1:
            raise AssertionError(f"urlencoded field {key!r} repeated: {values!r}")
        out[key] = values[0]
    return out


def _request_target(request: Any) -> str:
    return f"{request.method} {request.path}" + (f"?{request.query}" if request.query else "")


class PreviewServer:
    """Mutable synthetic Brightspace endpoints for instructor preview flows."""

    def __init__(self, *, actor: int = 4242, settings: dict[str, Any] | None = None) -> None:
        self.actor = actor
        self.settings = dict(QUIZ_SETTINGS if settings is None else settings)
        self.summary_body = _summary_page()
        self.summary_status = 200
        self.listing_items: list[Any] = []
        self.listing_next: str | None = None
        self.listing_override: Any = None
        self.listing_status = 200
        self.records: dict[int, dict[str, Any]] = {
            30: {
                "AttemptId": 30,
                "QuizId": 20,
                "UserId": 4242,
                "Completed": None,
                "Started": "2026-09-23T11:50:31.650Z",
            }
        }
        self.completed: str | None = None
        self.score: Any = 1
        self.page_overrides: dict[int, bytes] = {}
        self.page1_extra = ""
        self.page2_extra = ""
        self.page_get_hook: Any = None
        self.start_posts = 0
        self.answer_posts = 0
        self.save_attempts = 0
        self.next_posts = 0
        self.submit_posts = 0
        self.rpc_posts = 0
        self.selected: dict[int, int] = {}
        self.saved: dict[int, str] = {}
        self.current_page = 1
        self.confirmation_body = _confirmation_page()
        self.rpc_result = "parent.QuizDone(20,30,'1','0','0','gotoSv','')"
        self.rpc_reply_override: Reply | None = None
        self.receipt_body = b"<h2>Your work has been saved and submitted</h2>"
        self.receipt_status = 200
        self.home_status = 200
        self.record_status = 200
        self.start_post_status = 302
        self.start_location = START_OUTER
        self.frame_outer_body = f'<iframe src="{START_INNER}"></iframe>'.encode()
        self.frame_inner_body = f'<iframe name="hiddenFrame" src="{START_PROCESS}"></iframe>'.encode()
        self.process_body = b"<script>\nparent.GoToAttemptQuizAuto( 30,1,0 );\n</script>"
        self.summary_posts: list[dict[str, str]] = []
        self.summary_post_hook: Any = None
        self.home_body = _home_page()
        self.answer_fields: list[dict[str, str]] = []
        self.next_fields: list[dict[str, str]] = []
        self.confirm_submit_fields: list[dict[str, str]] = []
        self.rpc_fields: list[dict[str, str]] = []

    page1_selected = True
    page1_saved = "True"
    page1_two_questions = False
    answer_persist = True
    save_status = 200
    whoami_status = 200
    whoami_payload: Any = None

    def page_html(self, page: int) -> bytes:
        if page in self.page_overrides:
            return self.page_overrides[page]
        if page == 2:
            selected = self.selected.get(2)
            saved = self.saved.get(2, "False" if selected is None else "True")
            body = _preview_question(
                2, page=2, saved=saved,
                selected=selected is not None, selected_choice=selected,
            )
            return _preview_page(body, page=2, extra=self.page2_extra)
        if page == 1:
            selected1 = self.selected.get(1)
            if 1 in self.saved:
                saved1 = self.saved[1]
            elif selected1 is not None:
                saved1 = "True"
            else:
                saved1 = self.page1_saved
            body = _preview_question(
                1, page=1, saved=saved1,
                selected=(selected1 is not None) or self.page1_selected,
                selected_choice=selected1,
            )
            if self.page1_two_questions:
                selected2 = self.selected.get(2)
                saved2 = self.saved.get(2, "False" if selected2 is None else "True")
                body = body + _preview_question(
                    2, page=1, saved=saved2,
                    selected=selected2 is not None, selected_choice=selected2,
                )
            return _preview_page(body, page=1, extra=self.page1_extra)
        return b"<html>unexpected page</html>"

    def routes(self) -> dict[tuple[str, str], Any]:
        return {
            ("GET", WHOAMI_PATH): self._whoami,
            ("GET", QUIZ_DETAIL_PATH): self._quiz_detail,
            ("GET", ATTEMPTS_PATH): self._attempts,
            ("GET", ATTEMPT_RECORD_PATH): self._record,
            ("GET", SUMMARY_PATH): self._summary_get,
            ("POST", SUMMARY_PATH): self._summary_post,
            ("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l"): lambda _r: Reply(
                status=200, headers={"Content-Type": "text/html"}, body=self.frame_outer_body
            ),
            ("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_iframe_2_auto.d2l"): lambda _r: Reply(
                status=200, headers={"Content-Type": "text/html"}, body=self.frame_inner_body
            ),
            ("GET", "/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l"): lambda _r: Reply(
                status=200, headers={"Content-Type": "text/html"}, body=self.process_body
            ),
            ("GET", HOME_PATH): self._home,
            ("GET", "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l"): self._page_get,
            ("POST", "/d2l/lms/quizzing/user/attempt/quiz_attempt_save_auto.d2l"): self._save_post,
            ("GET", "/d2l/lms/quizzing/user/attempt/quiz_confirm_submit_auto.d2l"): lambda _r: Reply(
                status=200, headers={"Content-Type": "text/html"}, body=self.confirmation_body
            ),
            ("POST", "/d2l/lms/quizzing/user/attempt/quiz_attempt_iframe_auto.d2lfile"): self._rpc_post,
            ("GET", "/d2l/lms/quizzing/user/quiz_submissions_attempt.d2l"): self._receipt_get,
        }

    def install(self, tc: Any) -> None:
        routes = self.routes()

        def handler(req: Any) -> Reply:
            route = routes.get((req.method, req.path))
            if route is not None:
                return route(req) if callable(route) else route
            return self._fallback(req)

        tc.fixture.reset(handler)

    def _fallback(self, req: Any) -> Reply:
        prefix = "/d2l/api/le/1.93/10/quizzes/20/attempts/"
        if req.method == "GET" and req.path.startswith(prefix):
            suffix = req.path[len(prefix):]
            if suffix.isdigit():
                return self._record(req)
        return Reply.json(404, {"Message": "unexpected fixture request"})

    def _whoami(self, _req: Any) -> Reply:
        if self.whoami_status != 200:
            return Reply.json(self.whoami_status, {"Message": "whoami failed"})
        if self.whoami_payload is not None:
            return Reply.json(200, self.whoami_payload)
        if self.actor is None:
            return Reply.json(403, {"Message": "signed out"})
        return Reply.json(200, {"Identifier": self.actor})

    def _quiz_detail(self, _req: Any) -> Reply:
        return Reply.json(200, self.settings)

    def _attempts(self, req: Any) -> Reply:
        if self.listing_override is not None:
            return self.listing_override(req)
        if self.listing_status != 200:
            return Reply.json(self.listing_status, {"Message": "listing failed"})
        payload: dict[str, Any] = {"Objects": list(self.listing_items)}
        if self.listing_next is not None:
            payload["Next"] = self.listing_next
        return Reply.json(200, payload)

    def _record(self, req: Any) -> Reply:
        if self.record_status != 200:
            return Reply.json(self.record_status, {"Message": "record failed"})
        attempt_id = int(req.path.rsplit("/", 1)[1])
        record = self.records.get(attempt_id)
        if record is None:
            return Reply.json(404, {"Message": "not found"})
        return Reply.json(200, record)

    def _summary_get(self, req: Any) -> Reply:
        if self.summary_status != 200:
            return Reply.json(self.summary_status, {"Message": "summary failed"})
        return Reply(
            status=200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            body=self.summary_body,
        )

    def _summary_post(self, req: Any) -> Reply:
        fields = _multipart_fields(req)
        self.summary_posts.append(fields)
        self.start_posts += 1
        if self.summary_post_hook is not None:
            self.summary_post_hook(fields)
        if self.start_post_status == 200:
            return Reply(status=200, headers={"Content-Type": "text/html"}, body=b"started")
        return Reply(status=self.start_post_status, headers={"Location": self.start_location}, body=b"")

    def _home(self, _req: Any) -> Reply:
        if self.home_status != 200:
            return Reply.json(self.home_status, {"Message": "home failed"})
        return Reply(status=200, headers={"Content-Type": "text/html"}, body=self.home_body)

    def _page_get(self, req: Any) -> Reply:
        if self.page_get_hook is not None:
            reply = self.page_get_hook(req)
            if reply is not None:
                return reply
        from urllib.parse import parse_qs

        query = parse_qs(req.query, keep_blank_values=True)
        page = int(query.get("pg", ["1"])[0])
        body = self.page_html(page)
        return Reply(status=200, headers={"Content-Type": "text/html; charset=utf-8"}, body=body)

    def _save_post(self, req: Any) -> Reply:
        self.save_attempts += 1
        if self.save_status != 200:
            return Reply.json(self.save_status, {"Message": "save failed"})
        fields = _multipart_fields(req)
        actionparam = fields.get("d2l_actionparam", "")
        if actionparam.startswith("5,"):
            self.submit_posts += 1
            self.confirm_submit_fields.append(fields)
        elif actionparam.startswith("2,"):
            self.next_posts += 1
            self.next_fields.append(fields)
            parts = actionparam.split(",")
            if len(parts) == 3:
                self.current_page = int(parts[1])
        elif actionparam.startswith("3,"):
            self.answer_posts += 1
            self.answer_fields.append(fields)
            parts = actionparam.split(",")
            if len(parts) == 5 and self.answer_persist:
                number = int(parts[4])
                group = f"tAtom{200 + number}_300"
                if group in fields:
                    self.selected[number] = int(fields[group])
                    self.saved[number] = "True"
        return Reply(status=200, headers={"Content-Type": "text/html"}, body=b"ok")

    def _rpc_post(self, req: Any) -> Reply:
        self.rpc_posts += 1
        fields = _urlencoded_fields(req)
        self.rpc_fields.append(fields)
        if self.rpc_reply_override is not None:
            return self.rpc_reply_override
        expected = "parent.QuizDone(20,30,'1','0','0','gotoSv','')"
        if self.rpc_result == expected:
            self.completed = "2026-09-17T15:00:00Z"
            record = self.records[30]
            record["Completed"] = self.completed
            record["Score"] = self.score
        payload = {
            "ResponseType": 0,
            "IsResultMin": False,
            "Result": self.rpc_result,
            "RedirectUrl": "",
            "MessageArea": {},
        }
        body = ("while(true){}" + json.dumps(payload)).encode("utf-8")
        return Reply(status=200, headers={"Content-Type": "application/json"}, body=body)

    def _receipt_get(self, _req: Any) -> Reply:
        if self.receipt_status != 200:
            return Reply.json(self.receipt_status, {"Message": "receipt failed"})
        return Reply(status=200, headers={"Content-Type": "text/html"}, body=self.receipt_body)


@case("PRV-01-start-fresh-and-guard", "preview start seals a fresh active preview and blocks a second start", "PRV-01", "PRV-02")
def prv_01_start_fresh(tc: Any) -> dict[str, Any]:
    cookies, _secrets = seed_cookies(tc)
    server = PreviewServer()
    server.install(tc)
    result = tc.run(preview_argv("start", yes=True, json_output=True))
    data = parse_success(tc, result, "start-fresh")
    expected = {
        "mode": "preview",
        "course_id": COURSE_ID,
        "quiz_id": QUIZ_ID,
        "attempt_id": ATTEMPT_ID,
        "page": 1,
        "questions": [
            {
                "question_id": 101,
                "number": 1,
                "text": "Question 1: choose true.",
                "kind": "single-choice",
                "supported": True,
                "choices": [
                    {"choice_id": 401, "text": "True"},
                    {"choice_id": 402, "text": "False"},
                ],
                "selected_choice_ids": [401],
                "saved": True,
            }
        ],
        "has_next_control": False,
        "has_previous_control": False,
    }
    if data != expected:
        raise AssertionError(f"start-fresh: result mismatch: {data!r} != {expected!r}")
    targets = [
        "GET /d2l/api/lp/1.47/users/whoami",
        f"GET /d2l/api/le/1.93/10/quizzes/20",
        "GET /d2l/api/le/1.93/10/quizzes/20/attempts/",
        f"GET {SUMMARY_PATH}?bp=0&isprv=1&qi=20&ou=10",
        f"POST {START_POST_PATH}",
        f"GET {START_OUTER}",
        f"GET {START_INNER}",
        f"GET {START_PROCESS}",
        f"GET {PAGE_PATH_1}",
    ]
    actual = [_request_target(request) for request in result.requests]
    if actual != targets:
        raise AssertionError(f"start-fresh: request sequence mismatch: {actual!r} != {targets!r}")
    # All requests carry the synthetic cookies and exact loopback/canonical origins.
    for request in result.requests:
        if request.cookies != cookies:
            raise AssertionError("start-fresh: cookie mismatch")
        if request.canonical_origin != "https://lighthouse.manipal.edu":
            raise AssertionError("start-fresh: canonical origin mismatch")
    summary_post = server.summary_posts[0]
    if summary_post.get("d2l_action") != "Custom" or summary_post.get("d2l_actionparam") != "1":
        raise AssertionError(f"start-fresh: summary post fields mismatch: {summary_post!r}")
    if summary_post.get("d2l_referrer") != "SESSION_SENTINEL":
        raise AssertionError("start-fresh: summary post lost referrer")
    if not summary_post.get("d2l_hitCode", "").startswith("1234567890") or not summary_post["d2l_hitCode"].endswith("2"):
        raise AssertionError(f"start-fresh: hit code mismatch: {summary_post.get('d2l_hitCode')!r}")
    if "bypass" in summary_post:
        raise AssertionError("start-fresh: unexpected bypass field")
    outer = result.requests[5]
    inner = result.requests[6]
    process = result.requests[7]
    page = result.requests[8]
    if inner.headers.get("referer") != "https://lighthouse.manipal.edu" + START_OUTER:
        raise AssertionError(f"start-fresh: inner referer mismatch: {inner.headers.get('referer')!r}")
    if process.headers.get("referer") != "https://lighthouse.manipal.edu" + START_INNER:
        raise AssertionError(f"start-fresh: process referer mismatch: {process.headers.get('referer')!r}")
    if outer.headers.get("referer"):
        raise AssertionError("start-fresh: outer frame should not carry a referer")
    if page.headers.get("cache-control") != "no-cache":
        raise AssertionError(f"start-fresh: page cache-control mismatch: {page.headers.get('cache-control')!r}")

    cursor_path = tc.config / PREVIEW_CURSOR_NAME
    if not cursor_path.is_file() or cursor_path.stat().st_mode & 0o777 != 0o600:
        raise AssertionError("start-fresh: cursor missing or not 0600")
    raw_plain = cursor_path.read_bytes()
    if b"SESSION_SENTINEL" in raw_plain:
        raise AssertionError("start-fresh: cursor contains plaintext secrets")
    state = read_preview_cursor(tc)
    if state.get("version") != 1 or state.get("mode") != "preview" or state.get("origin") != "https://lighthouse.manipal.edu":
        raise AssertionError(f"start-fresh: cursor header mismatch: {state!r}")
    if state.get("actor_id") != 4242 or state.get("course_id") != 10 or state.get("quiz_id") != 20:
        raise AssertionError(f"start-fresh: cursor identity mismatch: {state!r}")
    if state.get("status") != "active" or state.get("operation") is not None:
        raise AssertionError(f"start-fresh: cursor status mismatch: {state!r}")
    if state.get("attempt_id") != 30 or state.get("page") != 1:
        raise AssertionError(f"start-fresh: cursor attempt/page mismatch: {state!r}")
    if state.get("baseline_attempt_ids") != [] or not isinstance(state.get("start_intent_at"), str):
        raise AssertionError(f"start-fresh: cursor baseline/intent mismatch: {state!r}")
    if state.get("question_id") is not None or state.get("choice_id") is not None or state.get("retain") is not False:
        raise AssertionError(f"start-fresh: cursor operation fields mismatch: {state!r}")
    assert_no_secrets_in_config(tc, _secrets)
    assert_no_secrets_in_result(result, _secrets, "start-fresh")

    # A second start is refused locally by the active preview, with no requests.
    before = cursor_path.read_bytes()
    again = tc.run(preview_argv("start", yes=True, json_output=True))
    assert_preview_failure(
        tc, again, "start-already-exists",
        "A preview already exists. Inspect it with preview page or reconcile; starting again is blocked while the outcome is unresolved.",
        codes="refused",
    )
    if again.requests or cursor_path.read_bytes() != before:
        raise AssertionError("start-already-exists: unexpected request or cursor change")
    # Human output prints the same pretty page object.
    human = tc.run(preview_argv("start", yes=True))
    expect_exit(human, 1, "start-human-blocked")
    if human.stdout != "":
        raise AssertionError("start-human-blocked: wrote stdout")
    return {"assertion_classification": "assert-parity", "parity": True, "checks": 9}


def _targets(result: Any) -> list[str]:
    return [_request_target(request) for request in result.requests]


def _assert_targets(result: Any, expected: list[str], label: str) -> None:
    actual = _targets(result)
    if actual != expected:
        raise AssertionError(f"{label}: request sequence mismatch: {actual!r} != {expected!r}")


def _question_data(
    number: int,
    *,
    saved: bool | None = True,
    selected: list[int] | None = None,
    prompt: str | None = None,
    kind: str = "single-choice",
    supported: bool = True,
    choices: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    if choices is None:
        choices = [
            {"choice_id": 401, "text": "True"},
            {"choice_id": 402, "text": "False"},
        ]
    return {
        "question_id": 100 + number,
        "number": number,
        "text": f"Question {number}: choose true." if prompt is None else prompt,
        "kind": kind,
        "supported": supported,
        "choices": choices,
        "selected_choice_ids": [401] if selected is None else selected,
        "saved": saved,
    }


def _page_data(
    questions: list[dict[str, Any]],
    *,
    attempt_id: int = ATTEMPT_ID,
    page: int = 1,
    has_next: bool = False,
    has_prev: bool = False,
) -> dict[str, Any]:
    return {
        "mode": "preview",
        "course_id": COURSE_ID,
        "quiz_id": QUIZ_ID,
        "attempt_id": attempt_id,
        "page": page,
        "questions": questions,
        "has_next_control": has_next,
        "has_previous_control": has_prev,
    }


@case("PRV-01-start-preflight-refusals", "preview start validates settings, listing, form and bypass", "PRV-01")
def prv_01_start_preflight(tc: Any) -> dict[str, Any]:
    checks = 0

    def fresh_server(**kwargs: Any) -> PreviewServer:
        seed_cookies(tc)
        server = PreviewServer(**kwargs)
        server.install(tc)
        return server

    base_first = [
        "GET /d2l/api/lp/1.47/users/whoami",
        "GET /d2l/api/le/1.93/10/quizzes/20",
    ]
    listing_prefix = base_first + ["GET /d2l/api/le/1.93/10/quizzes/20/attempts/"]
    summary_get = f"GET {SUMMARY_PATH}?bp=0&isprv=1&qi=20&ou=10"
    post_summary = f"POST {START_POST_PATH}"

    # Unsupported layout refuses before summary/listing and creates no cursor.
    server = fresh_server(settings={**QUIZ_SETTINGS, "PreventMovingBackwards": False})
    result = tc.run(preview_argv("start", yes=True, json_output=True))
    assert_preview_failure(tc, result, "unsupported-layout", UNSUPPORTED_LAYOUT_MESSAGE, codes="refused")
    _assert_targets(result, base_first, "unsupported-layout")
    if (tc.config / PREVIEW_CURSOR_NAME).exists():
        raise AssertionError("unsupported-layout: cursor was created")
    checks += 1

    # Missing Start Quiz button refuses after listing/summary with no POST.
    server = fresh_server()
    server.summary_body = _summary_page(button=False)
    result = tc.run(preview_argv("start", yes=True, json_output=True))
    assert_preview_failure(tc, result, "no-start-button", START_UNAVAILABLE_MESSAGE, codes="refused")
    _assert_targets(result, listing_prefix + [summary_get], "no-start-button")
    if server.start_posts != 0:
        raise AssertionError("no-start-button: sent summary POST")
    state = read_preview_cursor(tc)
    if state.get("status") != "abandoned" or state.get("operation") is not None or state.get("attempt_id") is not None:
        raise AssertionError(f"no-start-button: cursor state mismatch {state!r}")
    checks += 1

    # Password/hps browser steps and form-protection mismatch refuse before POST.
    for label, body, message in (
        ("password", _summary_page(password=True), "This preview requires an additional browser authorization step."),
        ("hps", _summary_page(hps="1"), "This preview requires an additional browser authorization step."),
        (
            "protection",
            _summary_page().replace(
                b'name="d2l_referrer" value="SESSION_SENTINEL"',
                b'name="d2l_referrer" value="OTHER_TOKEN"',
            ),
            "Preview form protection could not be verified. Nothing was started.",
        ),
    ):
        server = fresh_server()
        server.summary_body = body
        result = tc.run(preview_argv("start", yes=True, json_output=True))
        assert_preview_failure(tc, result, label, message, codes="refused")
        _assert_targets(result, listing_prefix + [summary_get], label)
        if server.start_posts != 0:
            raise AssertionError(f"{label}: sent summary POST")
        checks += 1

    # Malformed and oversized attempt listings refuse before the summary request.
    server = fresh_server()
    server.listing_items = "not-a-list"
    result = tc.run(preview_argv("start", yes=True, json_output=True))
    assert_preview_failure(tc, result, "listing-invalid", LISTING_INVALID_MESSAGE, codes=("validation", "refused"))
    _assert_targets(result, listing_prefix, "listing-invalid")
    server = fresh_server()
    server.listing_status = 500
    result = tc.run(preview_argv("start", yes=True, json_output=True))
    assert_preview_failure(
        tc, result, "listing-failure",
        "Existing quiz attempts could not be listed, so nothing was started.", codes="refused",
    )
    _assert_targets(result, listing_prefix, "listing-failure")
    server = fresh_server()
    server.listing_items = [
        {"AttemptId": i, "UserId": 4242, "Completed": None} for i in range(1, 10002)
    ]
    result = tc.run(preview_argv("start", yes=True, json_output=True))
    assert_preview_failure(
        tc, result, "listing-oversized",
        "Too many attempts to reconcile safely.", codes=("validation", "refused"),
    )
    _assert_targets(result, listing_prefix, "listing-oversized")
    checks += 3

    # Next links never leave the attempts route and never trigger extra requests.
    for label, next_link, message, codes in (
        (
            "next-extra-query",
            "/d2l/api/le/1.93/10/quizzes/20/attempts/?bookmark=x&extra=1",
            LISTING_INVALID_MESSAGE,
            ("validation", "refused"),
        ),
        (
            "next-other-quiz",
            "/d2l/api/le/1.93/10/quizzes/99/attempts/?bookmark=x",
            LISTING_INVALID_MESSAGE,
            ("validation", "refused"),
        ),
        (
            "next-bad-scheme",
            "/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l?bookmark=x",
            LISTING_INVALID_MESSAGE,
            ("validation", "refused"),
        ),
        (
            "next-foreign-host",
            "https://evil.test/d2l/api/le/1.93/10/quizzes/20/attempts/?bookmark=x",
            "Existing quiz attempts could not be listed, so nothing was started.",
            "refused",
        ),
    ):
        server = fresh_server()
        server.listing_next = next_link
        result = tc.run(preview_argv("start", yes=True, json_output=True))
        assert_preview_failure(tc, result, label, message, codes=codes)
        _assert_targets(result, listing_prefix, label)
        if server.start_posts != 0:
            raise AssertionError(f"{label}: sent summary POST")
        checks += 1

    # Explicit bypass changes the summary query and adds the bypass field.
    server = fresh_server()
    result = tc.run(preview_argv("start", bypass=True, yes=True, json_output=True))
    parse_success(tc, result, "bypass-start")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            "GET /d2l/api/le/1.93/10/quizzes/20",
            "GET /d2l/api/le/1.93/10/quizzes/20/attempts/",
            f"GET {SUMMARY_PATH}?bp=1&isprv=1&qi=20&ou=10",
            f"POST {SUMMARY_PATH}?bp=1&isprv=1&qi=20&ou=10&cfql=0&inProgress=0",
            f"GET {START_OUTER}",
            f"GET {START_INNER}",
            f"GET {START_PROCESS}",
            f"GET {PAGE_PATH_1}",
        ],
        "bypass-start",
    )
    if server.summary_posts[0].get("bypass") != "1":
        raise AssertionError(f"bypass-start: missing bypass field: {server.summary_posts[0]!r}")
    if post_summary not in []:
        pass
    checks += 1
    return {"assertion_classification": "assert-parity", "parity": True, "checks": checks}


@case("PRV-03-page-read-and-receipt", "preview page reads current pages, validates identity and detects completed receipts", "PRV-03")
def prv_03_page_read(tc: Any) -> dict[str, Any]:
    checks = 0
    seed_cookies(tc)
    server = PreviewServer()
    server.page1_two_questions = True
    server.install(tc)
    write_preview_cursor(tc, ACTIVE_CURSOR)
    cursor_path = tc.config / PREVIEW_CURSOR_NAME
    before = cursor_path.read_bytes()
    result = tc.run(preview_argv("page", json_output=True))
    data = parse_success(tc, result, "page-two-questions")
    expected = _page_data(
        [
            _question_data(1, saved=True, selected=[401]),
            _question_data(2, saved=False, selected=[], prompt="Question 2: choose true."),
        ]
    )
    if data != expected:
        raise AssertionError(f"page-two-questions: data mismatch {data!r} != {expected!r}")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            f"GET {PAGE_PATH_1}",
        ],
        "page-two-questions",
    )
    if result.requests[2].headers.get("cache-control") != "no-cache":
        raise AssertionError("page-two-questions: missing no-cache header")
    if cursor_path.read_bytes() != before:
        raise AssertionError("page-two-questions: page rewrote the cursor")
    checks += 1

    # A remote completed attempt on an active cursor verifies the receipt.
    server.records[30]["Completed"] = "2026-09-17T15:00:00Z"
    server.records[30]["Score"] = 1
    result = tc.run(preview_argv("page", json_output=True))
    receipt = parse_success(tc, result, "page-completed")
    expected_receipt = {
        "mode": "preview",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "submitted": True,
        "receipt_verified": True,
        "receipt_heading_verified": True,
        "completed_at": "2026-09-17T15:00:00+00:00",
        "score": 1,
        "retained_for_grading": False,
    }
    if receipt != expected_receipt:
        raise AssertionError(f"page-completed: receipt mismatch {receipt!r} != {expected_receipt!r}")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            f"GET {RECEIPT_PATH}",
            f"GET {ATTEMPT_RECORD_PATH}",
        ],
        "page-completed",
    )
    state = read_preview_cursor(tc)
    if state.get("status") != "submitted" or state.get("operation") is not None:
        raise AssertionError(f"page-completed: cursor status mismatch {state!r}")
    if state.get("receipt") != expected_receipt:
        raise AssertionError(f"page-completed: stored receipt mismatch {state.get('receipt')!r}")
    checks += 1

    # Refusals keep the cursor and use fixed safe errors.
    write_preview_cursor(tc, ACTIVE_CURSOR)
    server.records[30]["Completed"] = None
    server.records[30]["Score"] = None
    server.records[30]["UserId"] = 9999
    result = tc.run(preview_argv("page", json_output=True))
    assert_preview_failure(
        tc, result, "record-other-account",
        "The remote attempt identity could not be verified.", codes=("validation", "refused"),
    )
    if read_preview_cursor(tc) != ACTIVE_CURSOR:
        raise AssertionError("record-other-account: cursor changed")
    checks += 1

    server.records[30]["UserId"] = 4242
    server.record_status = 404
    result = tc.run(preview_argv("page", json_output=True))
    assert_preview_failure(tc, result, "record-404", "Not found (HTTP 404).", codes=("not_found", "network", "validation"))
    if read_preview_cursor(tc) != ACTIVE_CURSOR:
        raise AssertionError("record-404: cursor changed")
    _assert_targets(
        result,
        ["GET /d2l/api/lp/1.47/users/whoami", f"GET {ATTEMPT_RECORD_PATH}"],
        "record-404",
    )
    checks += 1

    server.record_status = 200
    server.page_get_hook = lambda _req: Reply.json(401, {"Message": "expired"})
    result = tc.run(preview_argv("page", json_output=True))
    assert_preview_failure(
        tc, result, "page-session-expired",
        "Session expired. Run: lh auth login", codes="session_expired",
    )
    if read_preview_cursor(tc) != ACTIVE_CURSOR:
        raise AssertionError("page-session-expired: cursor changed")
    checks += 1

    server.page_get_hook = lambda _req: Reply(
        status=200, headers={"Content-Type": "text/html"},
        body=b"<html>not a preview page</html>",
    )
    result = tc.run(preview_argv("page", json_output=True))
    assert_preview_failure(
        tc, result, "page-invalid", PAGE_INVALID_MESSAGE, codes=("validation", "refused"),
    )
    if read_preview_cursor(tc) != ACTIVE_CURSOR:
        raise AssertionError("page-invalid: cursor changed")
    checks += 1
    return {"assertion_classification": "assert-parity", "parity": True, "checks": checks}


@case("PRV-06-answer-save-and-readback", "preview answer saves one radio choice once and verifies readback", "PRV-06")
def prv_06_answer(tc: Any) -> dict[str, Any]:
    checks = 0
    seed_cookies(tc)

    def fresh() -> PreviewServer:
        server = PreviewServer()
        server.page1_two_questions = True
        server.install(tc)
        write_preview_cursor(tc, ACTIVE_CURSOR)
        return server

    server = fresh()
    result = tc.run(preview_argv("answer", "102", "402", yes=True, json_output=True))
    data = parse_success(tc, result, "answer-102-402")
    expected = _page_data(
        [
            _question_data(1, saved=True, selected=[401]),
            _question_data(2, saved=True, selected=[402], prompt="Question 2: choose true."),
        ]
    )
    if data != expected:
        raise AssertionError(f"answer-102-402: data mismatch {data!r} != {expected!r}")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            "GET /d2l/home",
            f"GET {PAGE_PATH_1}",
            f"POST {ANSWER_POST_PATH}",
            f"GET {PAGE_PATH_1}",
        ],
        "answer-102-402",
    )
    fields = server.answer_fields[0]
    if fields.get("tAtom201_300") != "401" or fields.get("tAtom202_300") != "402":
        raise AssertionError(f"answer-102-402: answer groups mismatch {fields!r}")
    if fields.get("z_r2") != "1" or fields.get("z_r1") != "0":
        raise AssertionError(f"answer-102-402: response flags mismatch {fields!r}")
    if fields.get("d2l_action") != "Update" or fields.get("d2l_actionparam") != "3,1,202,300,2":
        raise AssertionError(f"answer-102-402: action fields mismatch {fields!r}")
    if not fields.get("d2l_hitCode", "").startswith("1234567890") or not fields["d2l_hitCode"].endswith("2"):
        raise AssertionError(f"answer-102-402: hit code mismatch {fields.get('d2l_hitCode')!r}")
    post_req = result.requests[4]
    if post_req.headers.get("referer") != "https://lighthouse.manipal.edu" + PAGE_PATH_1:
        raise AssertionError(f"answer-102-402: referer mismatch {post_req.headers.get('referer')!r}")
    state = read_preview_cursor(tc)
    if (
        state.get("status") != "active" or state.get("operation") is not None
        or state.get("attempt_id") != 30 or state.get("page") != 1
        or state.get("question_id") != 102 or state.get("choice_id") != 402
        or state.get("retain") is not False
    ):
        raise AssertionError(f"answer-102-402: cursor state mismatch {state!r}")
    checks += 1

    # Refusals send no POST and restore the previous checkpoint.
    for label, question, choice, message in (
        ("answer-unknown-question", "999", "402", REFUSE_NOT_ON_PAGE_MESSAGE),
        ("answer-unknown-choice", "102", "999", REFUSE_NOT_CHOICE_MESSAGE),
    ):
        fresh()
        result = tc.run(preview_argv("answer", question, choice, yes=True, json_output=True))
        assert_preview_failure(tc, result, label, message, codes="refused")
        _assert_targets(
            result,
            [
                "GET /d2l/api/lp/1.47/users/whoami",
                f"GET {ATTEMPT_RECORD_PATH}",
                "GET /d2l/home",
                f"GET {PAGE_PATH_1}",
            ],
            label,
        )
        if read_preview_cursor(tc) != ACTIVE_CURSOR:
            raise AssertionError(f"{label}: cursor changed")
        checks += 1

    # Unsupported question refuses before any save.
    server = fresh()
    bad_page = _preview_page(
        _preview_question(1).replace("choose true.", '<img alt="diagram">'),
    )
    server.page_overrides[1] = bad_page
    result = tc.run(preview_argv("answer", "101", "401", yes=True, json_output=True))
    assert_preview_failure(tc, result, "answer-unsupported", REFUSE_UNSUPPORTED_MESSAGE, codes="refused")
    if server.answer_posts != 0:
        raise AssertionError("answer-unsupported: posted an answer")
    checks += 1

    # Uncertain save keeps the checkpoint uncertain and blocks writes until page readback.
    server = fresh()
    server.answer_persist = False
    result = tc.run(preview_argv("answer", "102", "402", yes=True, json_output=True))
    assert_preview_failure(tc, result, "answer-unknown", SAVE_UNKNOWN_MESSAGE, codes="unknown_outcome")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            "GET /d2l/home",
            f"GET {PAGE_PATH_1}",
            f"POST {ANSWER_POST_PATH}",
            f"GET {PAGE_PATH_1}",
        ],
        "answer-unknown",
    )
    state = read_preview_cursor(tc)
    if (
        state.get("status") != "uncertain" or state.get("operation") != "answer"
        or state.get("question_id") != 102 or state.get("choice_id") != 402
        or state.get("attempt_id") != 30 or state.get("page") != 1
    ):
        raise AssertionError(f"answer-unknown: cursor mismatch {state!r}")
    blocked = tc.run(preview_argv("answer", "102", "402", yes=True, json_output=True))
    assert_preview_failure(
        tc, blocked, "answer-unknown-blocked",
        "The last operation is uncertain. Inspect the browser before another write or abandon the preview.",
        codes="refused",
    )
    if blocked.requests:
        raise AssertionError("answer-unknown-blocked: contacted fixture")
    # Page readback still unsaved: recovery is refused as not confirmed.
    unconfirmed = tc.run(preview_argv("page", json_output=True))
    assert_preview_failure(
        tc, unconfirmed, "answer-recover-unconfirmed", ANSWER_NOT_CONFIRMED_MESSAGE, codes="refused",
    )
    if read_preview_cursor(tc).get("status") != "uncertain":
        raise AssertionError("answer-recover-unconfirmed: cleared uncertainty")
    # Selection without the saved flag is not confirmation either.
    server.selected[2] = 402
    server.saved[2] = "False"
    still_unconfirmed = tc.run(preview_argv("page", json_output=True))
    assert_preview_failure(
        tc, still_unconfirmed, "answer-recover-selected-unsaved",
        ANSWER_NOT_CONFIRMED_MESSAGE, codes="refused",
    )
    if read_preview_cursor(tc).get("status") != "uncertain":
        raise AssertionError("answer-recover-selected-unsaved: cleared uncertainty")
    # Server eventually persisted the answer: page readback resolves it.
    server.saved[2] = "True"
    recovered = tc.run(preview_argv("page", json_output=True))
    data = parse_success(tc, recovered, "answer-recover-confirmed")
    if data["questions"][1]["selected_choice_ids"] != [402] or data["questions"][1]["saved"] is not True:
        raise AssertionError(f"answer-recover-confirmed: page mismatch {data!r}")
    state = read_preview_cursor(tc)
    if state.get("status") != "active" or state.get("operation") is not None or state.get("page") != 1:
        raise AssertionError(f"answer-recover-confirmed: cursor mismatch {state!r}")
    checks += 1

    # A stale page session (different form protection token) refuses before POST.
    server = fresh()
    server.page_overrides[1] = _preview_page(
        _preview_question(1), referrer="STALE_SESSION_TOKEN"
    )
    result = tc.run(preview_argv("answer", "101", "401", yes=True, json_output=True))
    assert_preview_failure(
        tc, result, "answer-stale-session", PAGE_INVALID_MESSAGE, codes=("validation", "refused"),
    )
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            "GET /d2l/home",
            f"GET {PAGE_PATH_1}",
        ],
        "answer-stale-session",
    )
    if server.answer_posts != 0 or read_preview_cursor(tc) != ACTIVE_CURSOR:
        raise AssertionError("answer-stale-session: unexpected POST or cursor change")
    checks += 1

    # A non-200 save response is an unknown outcome and never replayed.
    server = fresh()
    server.save_status = 500
    result = tc.run(preview_argv("answer", "102", "402", yes=True, json_output=True))
    assert_preview_failure(tc, result, "answer-500", SAVE_UNKNOWN_MESSAGE, codes="unknown_outcome")
    if server.answer_posts != 0 or server.save_attempts != 1:
        raise AssertionError("answer-500: server count changed unexpectedly")
    if read_preview_cursor(tc).get("status") != "uncertain":
        raise AssertionError("answer-500: cursor not uncertain")
    checks += 1
    return {"assertion_classification": "assert-parity", "parity": True, "checks": checks}


@case("PRV-07-next-forward-only", "preview next advances once after all answers are saved", "PRV-07")
def prv_07_next(tc: Any) -> dict[str, Any]:
    checks = 0
    seed_cookies(tc)

    def fresh() -> PreviewServer:
        server = PreviewServer()
        server.settings = {**QUIZ_SETTINGS, "PagingTypeId": 1, "PreventMovingBackwards": True}
        server.page1_extra = "<button>Next Page</button>"
        server.install(tc)
        write_preview_cursor(tc, ACTIVE_CURSOR)
        return server

    server = fresh()
    result = tc.run(preview_argv("next", yes=True, json_output=True))
    data = parse_success(tc, result, "next-page2")
    expected = _page_data(
        [_question_data(2, saved=False, selected=[], prompt="Question 2: choose true.")],
        page=2,
    )
    if data != expected:
        raise AssertionError(f"next-page2: data mismatch {data!r} != {expected!r}")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            "GET /d2l/home",
            f"GET {PAGE_PATH_1}",
            f"POST {NEXT_POST_PATH}",
            f"GET {PAGE_PATH_2}",
        ],
        "next-page2",
    )
    fields = server.next_fields[0]
    if fields.get("d2l_action") != "Update" or fields.get("d2l_actionparam") != "2,2,1":
        raise AssertionError(f"next-page2: action fields mismatch {fields!r}")
    if fields.get("tAtom201_300") != "401" or fields.get("z_r1") != "1":
        raise AssertionError(f"next-page2: answer fields mismatch {fields!r}")
    if not fields.get("d2l_hitCode", "").startswith("1234567890") or not fields["d2l_hitCode"].endswith("2"):
        raise AssertionError(f"next-page2: hit code mismatch {fields.get('d2l_hitCode')!r}")
    post_req = result.requests[4]
    if post_req.headers.get("referer") != "https://lighthouse.manipal.edu" + PAGE_PATH_1:
        raise AssertionError(f"next-page2: referer mismatch {post_req.headers.get('referer')!r}")
    state = read_preview_cursor(tc)
    if (
        state.get("status") != "active" or state.get("operation") is not None
        or state.get("attempt_id") != 30 or state.get("page") != 2
    ):
        raise AssertionError(f"next-page2: cursor mismatch {state!r}")
    checks += 1

    # Last page refusal before any POST.
    server = fresh()
    server.page1_extra = ""
    result = tc.run(preview_argv("next", yes=True, json_output=True))
    assert_preview_failure(tc, result, "next-last-page", REFUSE_LAST_PAGE_MESSAGE, codes="refused")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            "GET /d2l/home",
            f"GET {PAGE_PATH_1}",
        ],
        "next-last-page",
    )
    if server.next_posts != 0 or read_preview_cursor(tc) != ACTIVE_CURSOR:
        raise AssertionError("next-last-page: unexpected POST or cursor change")
    checks += 1

    # Unanswered page refusal before any POST.
    server = fresh()
    server.page1_selected = False
    server.page1_saved = "False"
    result = tc.run(preview_argv("next", yes=True, json_output=True))
    assert_preview_failure(tc, result, "next-unanswered", REFUSE_UNANSWERED_MESSAGE, codes="refused")
    if server.next_posts != 0 or read_preview_cursor(tc) != ACTIVE_CURSOR:
        raise AssertionError("next-unanswered: unexpected POST or cursor change")
    checks += 1

    # Ambiguous readback after advance stays blocked and is never retried.
    server = fresh()
    server.page_get_hook = lambda req: (
        Reply(
            status=200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            body=server.page_html(1),
        )
        if "pg=2" in req.query
        else None
    )
    result = tc.run(preview_argv("next", yes=True, json_output=True))
    assert_preview_failure(tc, result, "next-unknown", ADVANCE_UNKNOWN_MESSAGE, codes="unknown_outcome")
    if server.next_posts != 1:
        raise AssertionError("next-unknown: wrong POST count")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            "GET /d2l/home",
            f"GET {PAGE_PATH_1}",
            f"POST {NEXT_POST_PATH}",
            f"GET {PAGE_PATH_2}",
        ],
        "next-unknown",
    )
    state = read_preview_cursor(tc)
    if (
        state.get("status") != "uncertain" or state.get("operation") != "next"
        or state.get("attempt_id") != 30 or state.get("page") != 1
    ):
        raise AssertionError(f"next-unknown: cursor mismatch {state!r}")
    # Page cannot resolve an ambiguous navigation; no page GET is even attempted.
    result = tc.run(preview_argv("page", json_output=True))
    assert_preview_failure(tc, result, "next-unknown-page", NAV_UNCERTAIN_MESSAGE, codes=("refused", "unknown_outcome"))
    _assert_targets(
        result,
        ["GET /d2l/api/lp/1.47/users/whoami", f"GET {ATTEMPT_RECORD_PATH}"],
        "next-unknown-page",
    )
    # A commit failure after a successful advance never restores the old active cursor.
    server = fresh()
    backup = tc.root / "config-backup"
    blocked_path = tc.config

    def fail_commit(req: Any) -> Any:
        if "pg=2" in req.query and blocked_path.exists() and not backup.exists():
            os.rename(blocked_path, backup)
            blocked_path.write_text("blocked", encoding="utf-8")
        return None

    server.page_get_hook = fail_commit
    try:
        result = tc.run(preview_argv("next", yes=True, json_output=True))
    finally:
        server.page_get_hook = None
        if blocked_path.exists() and not blocked_path.is_dir():
            blocked_path.unlink()
        if backup.exists():
            os.rename(backup, blocked_path)
    assert_preview_failure(
        tc, result, "next-commit-failure", GENERIC_ERROR, codes=("storage", "validation"),
    )
    if server.next_posts != 1:
        raise AssertionError("next-commit-failure: advance was not sent once")
    state = read_preview_cursor(tc)
    if (
        state.get("status") != "uncertain" or state.get("operation") != "next"
        or state.get("page") != 1
    ):
        raise AssertionError(f"next-commit-failure: cursor did not keep uncertain intent {state!r}")
    after_commit = tc.run(preview_argv("page", json_output=True))
    assert_preview_failure(
        tc, after_commit, "next-commit-failure-page",
        NAV_UNCERTAIN_MESSAGE, codes=("refused", "unknown_outcome"),
    )
    checks += 1

    # Further writes are blocked locally before auth/network.
    server = fresh()
    write_preview_cursor(tc, state)
    blocked = tc.run(preview_argv("next", yes=True, json_output=True))
    assert_preview_failure(
        tc, blocked, "next-unknown-blocked",
        "The last operation is uncertain. Inspect the browser before another write or abandon the preview.",
        codes="refused",
    )
    if blocked.requests:
        raise AssertionError("next-unknown-blocked: contacted fixture")
    if read_preview_cursor(tc) != state:
        raise AssertionError("next-unknown-blocked: cursor changed")
    checks += 1
    return {"assertion_classification": "assert-parity", "parity": True, "checks": checks}


@case("PRV-08-submit-and-receipt", "preview submit sends one RPC and verifies the receipt", "PRV-08")
def prv_08_submit(tc: Any) -> dict[str, Any]:
    checks = 0
    seed_cookies(tc)

    def fresh() -> PreviewServer:
        server = PreviewServer()
        server.install(tc)
        write_preview_cursor(tc, ACTIVE_CURSOR)
        return server

    expected_receipt = {
        "mode": "preview",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "submitted": True,
        "receipt_verified": True,
        "receipt_heading_verified": True,
        "completed_at": "2026-09-17T15:00:00+00:00",
        "score": 1,
        "retained_for_grading": True,
    }
    server = fresh()
    result = tc.run(preview_argv("submit", retain=True, yes=True, json_output=True))
    receipt = parse_success(tc, result, "submit-retain")
    if receipt != expected_receipt:
        raise AssertionError(f"submit-retain: receipt mismatch {receipt!r} != {expected_receipt!r}")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            f"GET {PAGE_PATH_1}",
            "GET /d2l/home",
            f"POST {NEXT_POST_PATH}",
            f"GET {CONFIRM_PATH}",
            f"POST {RPC_PATH}",
            f"GET {RECEIPT_PATH}",
            f"GET {ATTEMPT_RECORD_PATH}",
        ],
        "submit-retain",
    )
    prep_fields = server.confirm_submit_fields[0]
    if (
        prep_fields.get("d2l_action") != "Update"
        or prep_fields.get("d2l_actionparam") != "5,1"
        or prep_fields.get("tAtom201_300") != "401"
        or prep_fields.get("z_r1") != "1"
    ):
        raise AssertionError(f"submit-retain: prep fields mismatch {prep_fields!r}")
    if not prep_fields.get("d2l_hitCode", "").startswith("1234567890") or not prep_fields["d2l_hitCode"].endswith("2"):
        raise AssertionError(f"submit-retain: prep hit code mismatch {prep_fields.get('d2l_hitCode')!r}")
    prep_req = result.requests[4]
    if prep_req.headers.get("referer") != "https://lighthouse.manipal.edu" + PAGE_PATH_1:
        raise AssertionError(f"submit-retain: prep referer mismatch {prep_req.headers.get('referer')!r}")
    rpc_fields = server.rpc_fields[0]
    expected_params = (
        '{"param1":"20","param2":"30","param3":true,"param4":true,'
        '"param5":true,"param6":false,"param7":""}'
    )
    if rpc_fields.get("d2l_rf") != "ProcessQuizSubmission" or rpc_fields.get("d2l_action") != "rpc":
        raise AssertionError(f"submit-retain: rpc fields mismatch {rpc_fields!r}")
    if rpc_fields.get("params") != expected_params:
        raise AssertionError(
            f"submit-retain: rpc params mismatch {rpc_fields.get('params')!r} != {expected_params!r}"
        )
    if rpc_fields.get("d2l_referrer") != "SESSION_SENTINEL":
        raise AssertionError(f"submit-retain: rpc referrer mismatch {rpc_fields!r}")
    if not rpc_fields.get("d2l_hitcode", "").startswith("1234567890") or not rpc_fields["d2l_hitcode"].endswith("2"):
        raise AssertionError(f"submit-retain: rpc hit code mismatch {rpc_fields.get('d2l_hitcode')!r}")
    rpc_req = result.requests[6]
    if rpc_req.headers.get("referer") != ATTEMPT_FRAME_REFERER:
        raise AssertionError(f"submit-retain: rpc referer mismatch {rpc_req.headers.get('referer')!r}")
    if not rpc_req.headers.get("content-type", "").startswith("application/x-www-form-urlencoded"):
        raise AssertionError(f"submit-retain: rpc content type mismatch {rpc_req.headers.get('content-type')!r}")
    if server.rpc_posts != 1 or server.submit_posts != 1:
        raise AssertionError("submit-retain: wrong POST counts")
    state = read_preview_cursor(tc)
    if (
        state.get("status") != "submitted" or state.get("operation") is not None
        or state.get("attempt_id") != 30 or state.get("page") != 1
        or state.get("receipt") != expected_receipt or state.get("retain") is not True
    ):
        raise AssertionError(f"submit-retain: cursor mismatch {state!r}")
    after = tc.run(preview_argv("page", json_output=True))
    assert_preview_failure(tc, after, "submitted-page-refused", NO_ACTIVE_MESSAGE, codes="refused")
    if after.requests:
        raise AssertionError("submitted-page-refused: contacted fixture")
    checks += 1

    # A completed remote attempt is not submitted again.
    server = fresh()
    server.records[30]["Completed"] = "2026-09-17T15:00:00Z"
    server.records[30]["Score"] = 5
    result = tc.run(preview_argv("submit", yes=True, json_output=True))
    receipt = parse_success(tc, result, "submit-completed-remote")
    expected_remote = {**expected_receipt, "score": 5, "retained_for_grading": False}
    if receipt != expected_remote:
        raise AssertionError(f"submit-completed-remote: receipt mismatch {receipt!r}")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            f"GET {RECEIPT_PATH}",
            f"GET {ATTEMPT_RECORD_PATH}",
        ],
        "submit-completed-remote",
    )
    if server.rpc_posts or server.submit_posts:
        raise AssertionError("submit-completed-remote: sent a write")
    if read_preview_cursor(tc).get("status") != "submitted":
        raise AssertionError("submit-completed-remote: cursor not submitted")
    checks += 1

    # Refusals before any write.
    server = fresh()
    server.page1_extra = "<button>Next Page</button>"
    result = tc.run(preview_argv("submit", yes=True, json_output=True))
    assert_preview_failure(tc, result, "submit-not-last", REFUSE_NOT_LAST_PAGE_MESSAGE, codes="refused")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            f"GET {PAGE_PATH_1}",
        ],
        "submit-not-last",
    )
    if server.submit_posts or read_preview_cursor(tc) != ACTIVE_CURSOR:
        raise AssertionError("submit-not-last: unexpected write or cursor change")
    server = fresh()
    server.page1_selected = False
    server.page1_saved = "False"
    result = tc.run(preview_argv("submit", yes=True, json_output=True))
    assert_preview_failure(tc, result, "submit-unanswered", REFUSE_UNANSWERED_MESSAGE, codes="refused")
    if server.submit_posts or read_preview_cursor(tc) != ACTIVE_CURSOR:
        raise AssertionError("submit-unanswered: unexpected write or cursor change")
    checks += 2

    # Secure-browser confirmation and malformed confirmation refuse before RPC.
    for label, body in (
        ("secure-browser", _confirmation_page(using_rldb="1")),
        ("missing-checkbox", _confirmation_page(checkbox=False)),
        ("disabled-button", _confirmation_page(disabled_button=True)),
        ("wrong-token", _confirmation_page(referrer="OTHER_TOKEN")),
    ):
        server = fresh()
        server.confirmation_body = body
        result = tc.run(preview_argv("submit", yes=True, json_output=True))
        assert_preview_failure(tc, result, label, SUBMIT_UNKNOWN_MESSAGE, codes="unknown_outcome")
        if server.rpc_posts != 0:
            raise AssertionError(f"{label}: sent RPC")
        if server.submit_posts != 1:
            raise AssertionError(f"{label}: expected one preparatory save")
        state = read_preview_cursor(tc)
        if state.get("status") != "uncertain" or state.get("operation") != "submit" or state.get("retain") is not False:
            raise AssertionError(f"{label}: cursor mismatch {state!r}")
        checks += 1

    # Wrong RPC callback is unknown and never accepted; recovery verifies the receipt.
    server = fresh()
    server.rpc_result = "parent.QuizDone(20,999,'1','0','0','gotoSv','')"
    result = tc.run(preview_argv("submit", yes=True, json_output=True))
    assert_preview_failure(tc, result, "submit-wrong-rpc", SUBMIT_UNKNOWN_MESSAGE, codes="unknown_outcome")
    if server.rpc_posts != 1:
        raise AssertionError("submit-wrong-rpc: wrong RPC count")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            f"GET {PAGE_PATH_1}",
            "GET /d2l/home",
            f"POST {NEXT_POST_PATH}",
            f"GET {CONFIRM_PATH}",
            f"POST {RPC_PATH}",
        ],
        "submit-wrong-rpc",
    )
    state = read_preview_cursor(tc)
    if state.get("status") != "uncertain" or state.get("operation") != "submit" or state.get("page") != 1:
        raise AssertionError(f"submit-wrong-rpc: cursor mismatch {state!r}")
    server.records[30]["Completed"] = "2026-09-17T15:00:00Z"
    server.records[30]["Score"] = 1
    recovered = tc.run(preview_argv("page", json_output=True))
    receipt = parse_success(tc, recovered, "submit-wrong-rpc-recover")
    if receipt != {**expected_receipt, "retained_for_grading": False}:
        raise AssertionError(f"submit-wrong-rpc-recover: receipt mismatch {receipt!r}")
    if read_preview_cursor(tc).get("status") != "submitted":
        raise AssertionError("submit-wrong-rpc-recover: cursor not submitted")
    checks += 1

    # An RPC reply with extra trailing script is never accepted.
    server = fresh()
    server.rpc_result = "parent.QuizDone(20,30,'1','0','0','gotoSv','');evil()"
    result = tc.run(preview_argv("submit", yes=True, json_output=True))
    assert_preview_failure(tc, result, "submit-extra-rpc-script", SUBMIT_UNKNOWN_MESSAGE, codes="unknown_outcome")
    if server.rpc_posts != 1:
        raise AssertionError("submit-extra-rpc-script: wrong RPC count")
    checks += 1

    # Human submit success prints the same receipt object as pretty JSON.
    server = fresh()
    human = tc.run(preview_argv("submit", retain=True, yes=True))
    expect_exit(human, 0, "submit-human")
    if json.loads(human.stdout) != expected_receipt or human.stderr != "":
        raise AssertionError(f"submit-human: output mismatch {human.stdout[:300]!r} {human.stderr!r}")
    if server.rpc_posts != 1:
        raise AssertionError("submit-human: wrong RPC count")
    checks += 1

    # Localized receipt heading is reported without blocking completion.
    server = fresh()
    server.receipt_body = b"<h2>Arbeit gespeichert</h2>"
    result = tc.run(preview_argv("submit", yes=True, json_output=True))
    receipt = parse_success(tc, result, "submit-localized-heading")
    if receipt != {**expected_receipt, "receipt_heading_verified": False, "retained_for_grading": False}:
        raise AssertionError(f"submit-localized-heading: receipt mismatch {receipt!r}")
    checks += 1

    # Receipt auth expiry after dispatch is unknown, not a clean refusal.
    server = fresh()
    server.receipt_status = 401
    result = tc.run(preview_argv("submit", yes=True, json_output=True))
    assert_preview_failure(tc, result, "submit-receipt-expired", SUBMIT_UNKNOWN_MESSAGE, codes="unknown_outcome")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            f"GET {PAGE_PATH_1}",
            "GET /d2l/home",
            f"POST {NEXT_POST_PATH}",
            f"GET {CONFIRM_PATH}",
            f"POST {RPC_PATH}",
            f"GET {RECEIPT_PATH}",
        ],
        "submit-receipt-expired",
    )
    if read_preview_cursor(tc).get("operation") != "submit":
        raise AssertionError("submit-receipt-expired: cursor lost uncertain submit")
    # A later recovery sees the expiry as a session error, not unknown submission.
    recover = tc.run(preview_argv("page", json_output=True))
    assert_preview_failure(
        tc, recover, "submit-receipt-expired-recover",
        "Session expired. Run: lh auth login", codes="session_expired",
    )
    _assert_targets(
        recover,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            f"GET {RECEIPT_PATH}",
        ],
        "submit-receipt-expired-recover",
    )
    checks += 1

    # Session expiry on the initial page read restores the active checkpoint.
    server = fresh()
    server.page_get_hook = lambda _req: Reply.json(401, {"Message": "expired"})
    result = tc.run(preview_argv("submit", yes=True, json_output=True))
    assert_preview_failure(
        tc, result, "submit-page-expired",
        "Session expired. Run: lh auth login", codes="session_expired",
    )
    if read_preview_cursor(tc) != ACTIVE_CURSOR:
        raise AssertionError("submit-page-expired: cursor changed")
    checks += 1
    return {"assertion_classification": "assert-parity", "parity": True, "checks": checks}


RECONCILE_CHOICE_MESSAGE = "Choose either --attempt-id or --confirm-no-remote-attempt."
RECONCILE_BOUND_MESSAGE = "This start is bound to a known attempt; reconcile it instead."
RECONCILE_DIFFERENT_MESSAGE = (
    "This start is already bound to a different attempt; the checkpoint was not changed."
)
NO_REMOTE_DISPOSITION = "operator_confirmed_no_remote_attempt"
TOO_MANY_ATTEMPTS_MESSAGE = "Too many attempts to reconcile safely."
TOO_MANY_PAGES_MESSAGE = "Too many attempt pages to reconcile safely."


def _item(
    attempt_id: int,
    *,
    user: int = 4242,
    completed: Any = None,
    started: Any = "2026-09-23T11:50:31.650Z",
    include_started: bool = True,
    include_completed: bool = True,
    quiz_id: int | None = 20,
) -> dict[str, Any]:
    item: dict[str, Any] = {"AttemptId": attempt_id, "UserId": user}
    if quiz_id is not None:
        item["QuizId"] = quiz_id
    if include_completed:
        item["Completed"] = completed
    if include_started:
        item["Started"] = started
    return item


@case("PRV-04-reconcile-listing-and-bind", "preview reconcile lists candidates read-only and binds verified attempts", "PRV-04")
def prv_04_reconcile_listing(tc: Any) -> dict[str, Any]:
    checks = 0
    seed_cookies(tc)

    def server_for() -> PreviewServer:
        server = PreviewServer()
        server.install(tc)
        return server

    # Listing candidates filters baseline, completed, other-account and stale attempts.
    server = server_for()
    server.listing_items = [
        _item(5),
        _item(31, started="2026-09-23T11:52:00Z"),
        _item(32, completed="2999-01-01T00:05:00Z"),
        _item(33, user=8),
        _item(29, started="2000-01-01T00:00:00Z"),
    ]
    write_preview_cursor(tc, UNCERTAIN_CURSOR)
    before = (tc.config / PREVIEW_CURSOR_NAME).read_bytes()
    result = tc.run(preview_argv("reconcile", json_output=True))
    data = parse_success(tc, result, "reconcile-list")
    expected = {
        "mode": "preview",
        "status": "uncertain",
        "course_id": 10,
        "quiz_id": 20,
        "reconciled": False,
        "candidates": [{"attempt_id": 31, "started": "2026-09-23T11:52:00+00:00"}],
        "baseline_available": True,
    }
    if data != expected:
        raise AssertionError(f"reconcile-list: data mismatch {data!r} != {expected!r}")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            "GET /d2l/api/le/1.93/10/quizzes/20/attempts/",
        ],
        "reconcile-list",
    )
    if any(request.method != "GET" for request in result.requests):
        raise AssertionError("reconcile-list: issued a non-GET request")
    if (tc.config / PREVIEW_CURSOR_NAME).read_bytes() != before:
        raise AssertionError("reconcile-list: checkpoint was rewritten")
    checks += 1

    # Empty listing stays uncertain; legacy checkpoint without baseline sanitizes server text.
    server = server_for()
    server.listing_items = []
    data = parse_success(tc, tc.run(preview_argv("reconcile", json_output=True)), "reconcile-empty")
    if data["candidates"] != [] or data["baseline_available"] is not True or data["status"] != "uncertain":
        raise AssertionError(f"reconcile-empty: mismatch {data!r}")
    checks += 1

    legacy = _cursor_state()
    server = server_for()
    server.listing_items = [
        _item(5, started="2000-01-01T00:00:00Z"),
        _item(31, started='<a href="https://x.test/?token=CAND_SENTINEL">t</a>'),
        _item(32, started="2026-09-23T11:50:31.650Z"),
    ]
    write_preview_cursor(tc, legacy)
    result = tc.run(preview_argv("reconcile", json_output=True))
    data = parse_success(tc, result, "reconcile-legacy")
    expected_legacy = {
        "mode": "preview",
        "status": "uncertain",
        "course_id": 10,
        "quiz_id": 20,
        "reconciled": False,
        "candidates": [
            {"attempt_id": 5, "started": "2000-01-01T00:00:00+00:00"},
            {"attempt_id": 31, "started": None},
            {"attempt_id": 32, "started": "2026-09-23T11:50:31.650000+00:00"},
        ],
        "baseline_available": False,
    }
    if data != expected_legacy:
        raise AssertionError(f"reconcile-legacy: mismatch {data!r} != {expected_legacy!r}")
    if "CAND_SENTINEL" in result.stdout + result.stderr:
        raise AssertionError("reconcile-legacy: echoed server text")
    checks += 1

    # Same-route bookmark pagination follows Next links.
    server = server_for()
    page_calls: list[str] = []

    def paged_listing(req: Any) -> Reply:
        page_calls.append(req.query)
        if "bookmark" not in req.query:
            return Reply.json(200, {
                "Objects": [_item(31)],
                "Next": "https://lighthouse.manipal.edu/d2l/api/le/1.93/10/quizzes/20/attempts/?bookmark=abc",
            })
        return Reply.json(200, {"Objects": [_item(32)], "Next": None})

    server.listing_override = paged_listing
    write_preview_cursor(tc, UNCERTAIN_CURSOR)
    result = tc.run(preview_argv("reconcile", json_output=True))
    data = parse_success(tc, result, "reconcile-paged")
    if [c["attempt_id"] for c in data["candidates"]] != [31, 32]:
        raise AssertionError(f"reconcile-paged: candidates mismatch {data!r}")
    if len(page_calls) != 2 or "bookmark=abc" not in page_calls[1]:
        raise AssertionError(f"reconcile-paged: listing calls mismatch {page_calls!r}")
    checks += 1

    # Confirmed no remote attempt releases the guard only without candidates.
    server = server_for()
    server.listing_items = [_item(31)]
    write_preview_cursor(tc, UNCERTAIN_CURSOR)
    result = tc.run(preview_argv("reconcile", "--confirm-no-remote-attempt", json_output=True))
    assert_preview_failure(tc, result, "confirm-candidates-exist", CANDIDATES_EXIST_MESSAGE, codes="refused")
    if read_preview_cursor(tc) != UNCERTAIN_CURSOR:
        raise AssertionError("confirm-candidates-exist: cursor changed")
    server.listing_items = []
    result = tc.run(preview_argv("reconcile", "--confirm-no-remote-attempt", json_output=True))
    data = parse_success(tc, result, "confirm-no-remote")
    expected_confirm = {
        "mode": "preview",
        "status": "abandoned",
        "course_id": 10,
        "quiz_id": 20,
        "reconciled": True,
        "disposition": NO_REMOTE_DISPOSITION,
    }
    if data != expected_confirm:
        raise AssertionError(f"confirm-no-remote: mismatch {data!r}")
    state = read_preview_cursor(tc)
    if (
        state.get("status") != "abandoned" or state.get("operation") is not None
        or state.get("unresolved_start") is not False
        or state.get("disposition") != NO_REMOTE_DISPOSITION
    ):
        raise AssertionError(f"confirm-no-remote: cursor mismatch {state!r}")
    after = parse_success(tc, tc.run(preview_argv("status", json_output=True)), "confirm-no-remote-status")
    if after["unresolved_start"] is not False:
        raise AssertionError("confirm-no-remote-status: guard still set")
    checks += 1

    # Bound start resumes on a strict current page read.
    server = server_for()
    write_preview_cursor(tc, BOUND_UNCERTAIN_CURSOR)
    result = tc.run(preview_argv("reconcile", json_output=True))
    data = parse_success(tc, result, "reconcile-bound")
    expected_page = {**_page_data([_question_data(1)]), "reconciled": True}
    if data != expected_page:
        raise AssertionError(f"reconcile-bound: mismatch {data!r} != {expected_page!r}")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            f"GET {PAGE_PATH_1}",
        ],
        "reconcile-bound",
    )
    state = read_preview_cursor(tc)
    if (
        state.get("status") != "active" or state.get("operation") is not None
        or state.get("attempt_id") != 30 or state.get("page") != 1
        or state.get("unresolved_start") is not False
    ):
        raise AssertionError(f"reconcile-bound: cursor mismatch {state!r}")
    checks += 1

    # Bound start advanced elsewhere falls back to the server-reported page on supported layouts.
    server = server_for()
    write_preview_cursor(tc, BOUND_UNCERTAIN_CURSOR)
    server.page_get_hook = lambda _req: Reply(
        status=200, headers={"Content-Type": "text/html; charset=utf-8"}, body=server.page_html(2)
    )
    result = tc.run(preview_argv("reconcile", json_output=True))
    data = parse_success(tc, result, "reconcile-bound-advanced")
    expected_advanced = {
        **_page_data(
            [_question_data(2, saved=False, selected=[], prompt="Question 2: choose true.")],
            page=2,
        ),
        "reconciled": True,
    }
    if data != expected_advanced:
        raise AssertionError(f"reconcile-bound-advanced: mismatch {data!r} != {expected_advanced!r}")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            f"GET {PAGE_PATH_1}",
            "GET /d2l/api/le/1.93/10/quizzes/20",
            f"GET {PAGE_PATH_1}",
        ],
        "reconcile-bound-advanced",
    )
    state = read_preview_cursor(tc)
    if state.get("status") != "active" or state.get("page") != 2:
        raise AssertionError(f"reconcile-bound-advanced: cursor mismatch {state!r}")
    checks += 1

    # Unbound candidate binds only after verified record, layout and server page.
    server = server_for()
    server.listing_items = [_item(31)]
    server.records[31] = {
        "AttemptId": 31,
        "QuizId": 20,
        "UserId": 4242,
        "Completed": None,
        "Started": "2026-09-23T11:52:00Z",
    }
    path_31 = "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l?ou=10&qi=20&ai=31&pg=1&isprv=1&d2l_body_type=3&fromQB=0"
    server.page_get_hook = lambda _req: Reply(
        status=200,
        headers={"Content-Type": "text/html; charset=utf-8"},
        body=_preview_page(_preview_question(2, page=2, selected=False, saved="False"), page=2, attempt_id=31),
    )
    write_preview_cursor(tc, UNCERTAIN_CURSOR)
    result = tc.run(preview_argv("reconcile", "--attempt-id", "31", json_output=True))
    data = parse_success(tc, result, "reconcile-bind-candidate")
    expected_bind = {
        **_page_data(
            [_question_data(2, saved=False, selected=[], prompt="Question 2: choose true.")],
            attempt_id=31,
            page=2,
        ),
        "reconciled": True,
    }
    if data != expected_bind:
        raise AssertionError(f"reconcile-bind-candidate: mismatch {data!r} != {expected_bind!r}")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            "GET /d2l/api/le/1.93/10/quizzes/20/attempts/",
            "GET /d2l/api/le/1.93/10/quizzes/20/attempts/31",
            "GET /d2l/api/le/1.93/10/quizzes/20",
            f"GET {path_31}",
        ],
        "reconcile-bind-candidate",
    )
    state = read_preview_cursor(tc)
    if (
        state.get("status") != "active" or state.get("attempt_id") != 31
        or state.get("page") != 2 or state.get("unresolved_start") is not False
    ):
        raise AssertionError(f"reconcile-bind-candidate: cursor mismatch {state!r}")
    checks += 1

    # A completed bound attempt verifies its receipt and becomes submitted.
    server = server_for()
    server.records[30]["Completed"] = "2026-09-17T15:00:00Z"
    server.records[30]["Score"] = 2
    write_preview_cursor(tc, BOUND_UNCERTAIN_CURSOR)
    result = tc.run(preview_argv("reconcile", json_output=True))
    receipt = parse_success(tc, result, "reconcile-completed")
    expected_completed = {
        "mode": "preview",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": 30,
        "submitted": True,
        "receipt_verified": True,
        "receipt_heading_verified": True,
        "completed_at": "2026-09-17T15:00:00+00:00",
        "score": 2,
        "retained_for_grading": False,
        "reconciled": True,
    }
    if receipt != expected_completed:
        raise AssertionError(f"reconcile-completed: mismatch {receipt!r}")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            f"GET {RECEIPT_PATH}",
            f"GET {ATTEMPT_RECORD_PATH}",
        ],
        "reconcile-completed",
    )
    state = read_preview_cursor(tc)
    if state.get("status") != "submitted" or state.get("operation") is not None:
        raise AssertionError(f"reconcile-completed: cursor mismatch {state!r}")
    checks += 1
    return {"assertion_classification": "assert-parity", "parity": True, "checks": checks}


@case("PRV-04-reconcile-refusals-and-bounds", "preview reconcile refuses unsafe, mismatched or unbounded starts", "PRV-04", "PRV-10")
def prv_04_reconcile_refusals(tc: Any) -> dict[str, Any]:
    checks = 0
    # Choice conflict is rejected before any key/network/lock work.
    result = tc.run(
        preview_argv("reconcile", "--attempt-id", "30", "--confirm-no-remote-attempt", json_output=True),
        passphrase=None,
    )
    assert_preview_failure(tc, result, "choice-conflict", RECONCILE_CHOICE_MESSAGE, codes="refused")
    if result.requests or tc.config.exists():
        raise AssertionError("choice-conflict: unexpected side effect")
    checks += 1
    seed_cookies(tc)

    def server_for() -> PreviewServer:
        server = PreviewServer()
        server.install(tc)
        return server

    # Resolved or absent checkpoints refuse reconcile locally.
    write_preview_cursor(tc, ACTIVE_CURSOR)
    result = tc.run(preview_argv("reconcile", json_output=True))
    assert_preview_failure(tc, result, "resolved-checkpoint", RECONCILE_SCOPE_MESSAGE, codes="refused")
    if result.requests:
        raise AssertionError("resolved-checkpoint: contacted fixture")
    (tc.config / PREVIEW_CURSOR_NAME).unlink()
    result = tc.run(preview_argv("reconcile", json_output=True))
    assert_preview_failure(tc, result, "absent-checkpoint", RECONCILE_SCOPE_MESSAGE, codes="refused")
    if result.requests:
        raise AssertionError("absent-checkpoint: contacted fixture")
    checks += 2

    # Invalid/foreign cursor fails closed before authentication.
    write_preview_cursor(tc, _cursor_state(origin="https://sandbox.example"))
    result = tc.run(preview_argv("reconcile", json_output=True))
    assert_preview_failure(tc, result, "reconcile-foreign-origin", INVALID_CHECKPOINT_MESSAGE, codes="validation")
    if result.requests:
        raise AssertionError("reconcile-foreign-origin: contacted fixture")
    checks += 1

    # Bound start refuses confirm-no-remote and a different attempt id.
    server = server_for()
    write_preview_cursor(tc, BOUND_UNCERTAIN_CURSOR)
    result = tc.run(preview_argv("reconcile", "--confirm-no-remote-attempt", json_output=True))
    assert_preview_failure(tc, result, "bound-confirm", RECONCILE_BOUND_MESSAGE, codes="refused")
    _assert_targets(result, ["GET /d2l/api/lp/1.47/users/whoami"], "bound-confirm")
    if read_preview_cursor(tc) != BOUND_UNCERTAIN_CURSOR:
        raise AssertionError("bound-confirm: cursor changed")
    result = tc.run(preview_argv("reconcile", "--attempt-id", "99", json_output=True))
    assert_preview_failure(tc, result, "bound-different", RECONCILE_DIFFERENT_MESSAGE, codes="refused")
    _assert_targets(result, ["GET /d2l/api/lp/1.47/users/whoami"], "bound-different")
    if read_preview_cursor(tc) != BOUND_UNCERTAIN_CURSOR:
        raise AssertionError("bound-different: cursor changed")
    checks += 2

    # Bound fallback refuses on an unsupported layout and leaves the checkpoint unchanged.
    server = server_for()
    server.settings = {**QUIZ_SETTINGS, "PreventMovingBackwards": False}
    server.page_get_hook = lambda _req: Reply(
        status=200, headers={"Content-Type": "text/html"}, body=b"<html>bad page</html>"
    )
    write_preview_cursor(tc, BOUND_UNCERTAIN_CURSOR)
    result = tc.run(preview_argv("reconcile", json_output=True))
    assert_preview_failure(tc, result, "bound-fallback-unsupported", NOT_VERIFIED_MESSAGE, codes="refused")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            f"GET {PAGE_PATH_1}",
            "GET /d2l/api/le/1.93/10/quizzes/20",
        ],
        "bound-fallback-unsupported",
    )
    if read_preview_cursor(tc) != BOUND_UNCERTAIN_CURSOR:
        raise AssertionError("bound-fallback-unsupported: cursor changed")
    checks += 1

    # Non-candidate and baseline attempts are refused without record/page reads.
    server = server_for()
    server.listing_items = [_item(31)]
    server.records[31] = {
        "AttemptId": 31, "QuizId": 20, "UserId": 4242,
        "Completed": None, "Started": "2026-09-23T11:52:00Z",
    }
    write_preview_cursor(tc, UNCERTAIN_CURSOR)
    result = tc.run(preview_argv("reconcile", "--attempt-id", "32", json_output=True))
    assert_preview_failure(tc, result, "not-a-candidate", NOT_VERIFIED_MESSAGE, codes="refused")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            "GET /d2l/api/le/1.93/10/quizzes/20/attempts/",
        ],
        "not-a-candidate",
    )
    if read_preview_cursor(tc) != UNCERTAIN_CURSOR:
        raise AssertionError("not-a-candidate: cursor changed")
    server.listing_items = [_item(5)]
    baseline_state = _cursor_state(
        baseline_attempt_ids=[5],
        start_intent_at="2026-09-23T11:50:31+00:00",
    )
    write_preview_cursor(tc, baseline_state)
    result = tc.run(preview_argv("reconcile", "--attempt-id", "5", json_output=True))
    assert_preview_failure(tc, result, "baseline-attempt", NOT_VERIFIED_MESSAGE, codes="refused")
    if read_preview_cursor(tc) != baseline_state:
        raise AssertionError("baseline-attempt: cursor changed")
    checks += 2

    # Candidate records that disagree with account, quiz or listing state are refused.
    for label, record, message in (
        (
            "record-other-account",
            {"AttemptId": 31, "QuizId": 20, "UserId": 8, "Completed": None, "Started": "2026-09-23T11:52:00Z"},
            "The remote attempt identity could not be verified.",
        ),
        (
            "record-other-quiz",
            {"AttemptId": 31, "QuizId": 99, "UserId": 4242, "Completed": None, "Started": "2026-09-23T11:52:00Z"},
            "The remote attempt identity could not be verified.",
        ),
        (
            "record-completed-now",
            {"AttemptId": 31, "QuizId": 20, "UserId": 4242, "Completed": "2026-09-23T12:00:00Z", "Started": "2026-09-23T11:52:00Z"},
            NOT_VERIFIED_MESSAGE,
        ),
    ):
        server = server_for()
        server.listing_items = [_item(31)]
        server.records[31] = record
        write_preview_cursor(tc, UNCERTAIN_CURSOR)
        result = tc.run(preview_argv("reconcile", "--attempt-id", "31", json_output=True))
        assert_preview_failure(tc, result, label, message, codes=("validation", "refused"))
        _assert_targets(
            result,
            [
                "GET /d2l/api/lp/1.47/users/whoami",
                "GET /d2l/api/le/1.93/10/quizzes/20/attempts/",
                "GET /d2l/api/le/1.93/10/quizzes/20/attempts/31",
            ],
            label,
        )
        if read_preview_cursor(tc) != UNCERTAIN_CURSOR:
            raise AssertionError(f"{label}: cursor changed")
        checks += 1

    # Unverifiable page for an unbound candidate leaves the checkpoint unchanged.
    server = server_for()
    server.listing_items = [_item(31)]
    server.records[31] = {
        "AttemptId": 31, "QuizId": 20, "UserId": 4242,
        "Completed": None, "Started": "2026-09-23T11:52:00Z",
    }
    path_31 = "/d2l/lms/quizzing/user/attempt/quiz_attempt_page_auto.d2l?ou=10&qi=20&ai=31&pg=1&isprv=1&d2l_body_type=3&fromQB=0"
    server.page_get_hook = lambda _req: Reply(
        status=200, headers={"Content-Type": "text/html"}, body=b"<html>bad page</html>"
    )
    write_preview_cursor(tc, UNCERTAIN_CURSOR)
    result = tc.run(preview_argv("reconcile", "--attempt-id", "31", json_output=True))
    assert_preview_failure(tc, result, "unverified-page", NOT_VERIFIED_MESSAGE, codes="refused")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            "GET /d2l/api/le/1.93/10/quizzes/20/attempts/",
            "GET /d2l/api/le/1.93/10/quizzes/20/attempts/31",
            "GET /d2l/api/le/1.93/10/quizzes/20",
            f"GET {path_31}",
        ],
        "unverified-page",
    )
    if read_preview_cursor(tc) != UNCERTAIN_CURSOR:
        raise AssertionError("unverified-page: cursor changed")
    checks += 1

    # Listing shape/failure, unsafe Next links, cycles, page/attempt bounds.
    server = server_for()
    server.listing_items = "not-a-list"
    write_preview_cursor(tc, UNCERTAIN_CURSOR)
    result = tc.run(preview_argv("reconcile", json_output=True))
    assert_preview_failure(tc, result, "listing-shape", LISTING_INVALID_MESSAGE, codes=("validation", "refused"))
    if read_preview_cursor(tc) != UNCERTAIN_CURSOR:
        raise AssertionError("listing-shape: cursor changed")
    checks += 1

    server = server_for()
    server.listing_status = 500
    write_preview_cursor(tc, UNCERTAIN_CURSOR)
    result = tc.run(preview_argv("reconcile", json_output=True))
    assert_preview_failure(tc, result, "listing-500", "Remote server error (HTTP 500).", codes="network")
    if read_preview_cursor(tc) != UNCERTAIN_CURSOR:
        raise AssertionError("listing-500: cursor changed")
    checks += 1

    for label, next_link, message, codes in (
        (
            "next-extra-query",
            "/d2l/api/le/1.93/10/quizzes/20/attempts/?bookmark=x&extra=1",
            LISTING_INVALID_MESSAGE,
            ("validation", "refused"),
        ),
        (
            "next-wrong-route",
            "/d2l/lms/quizzing/user/attempt/quiz_start_process_auto.d2l?bookmark=x",
            LISTING_INVALID_MESSAGE,
            ("validation", "refused"),
        ),
        (
            "next-relative-page",
            "?page=2",
            LISTING_INVALID_MESSAGE,
            ("validation", "refused"),
        ),
        (
            "next-foreign-host",
            "https://evil.test/d2l/api/le/1.93/10/quizzes/20/attempts/?bookmark=x",
            "Network error. Check your connection and try again.",
            "network",
        ),
    ):
        server = server_for()
        server.listing_override = lambda _req, link=next_link: Reply.json(200, {"Objects": [], "Next": link})
        write_preview_cursor(tc, UNCERTAIN_CURSOR)
        result = tc.run(preview_argv("reconcile", json_output=True))
        assert_preview_failure(tc, result, label, message, codes=codes)
        _assert_targets(
            result,
            [
                "GET /d2l/api/lp/1.47/users/whoami",
                "GET /d2l/api/le/1.93/10/quizzes/20/attempts/",
            ],
            label,
        )
        if read_preview_cursor(tc) != UNCERTAIN_CURSOR:
            raise AssertionError(f"{label}: cursor changed")
        checks += 1

    server = server_for()
    cycle_next = "https://lighthouse.manipal.edu/d2l/api/le/1.93/10/quizzes/20/attempts/?bookmark=loop"
    server.listing_override = lambda _req: Reply.json(200, {"Objects": [], "Next": cycle_next})
    write_preview_cursor(tc, UNCERTAIN_CURSOR)
    result = tc.run(preview_argv("reconcile", json_output=True))
    assert_preview_failure(tc, result, "listing-cycle", LISTING_INVALID_MESSAGE, codes=("validation", "refused"))
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            "GET /d2l/api/le/1.93/10/quizzes/20/attempts/",
            "GET /d2l/api/le/1.93/10/quizzes/20/attempts/?bookmark=loop",
        ],
        "listing-cycle",
    )
    checks += 1

    server = server_for()
    counter = {"n": 0}

    def endless_pages(_req: Any) -> Reply:
        counter["n"] += 1
        return Reply.json(200, {
            "Objects": [],
            "Next": f"https://lighthouse.manipal.edu/d2l/api/le/1.93/10/quizzes/20/attempts/?bookmark=p{counter['n']}",
        })

    server.listing_override = endless_pages
    write_preview_cursor(tc, UNCERTAIN_CURSOR)
    result = tc.run(preview_argv("reconcile", json_output=True))
    assert_preview_failure(tc, result, "listing-pages-bound", TOO_MANY_PAGES_MESSAGE, codes=("validation", "refused"))
    if counter["n"] != 50:
        raise AssertionError(f"listing-pages-bound: fetched {counter['n']} pages")
    checks += 1

    server = server_for()
    server.listing_items = [
        {"AttemptId": i, "UserId": 4242, "Completed": None} for i in range(1, 10002)
    ]
    write_preview_cursor(tc, UNCERTAIN_CURSOR)
    result = tc.run(preview_argv("reconcile", json_output=True))
    assert_preview_failure(tc, result, "listing-attempts-bound", TOO_MANY_ATTEMPTS_MESSAGE, codes=("validation", "refused"))
    if read_preview_cursor(tc) != UNCERTAIN_CURSOR:
        raise AssertionError("listing-attempts-bound: cursor changed")
    checks += 1

    # Account mismatch/403, invalid account payload and lock contention.
    server = server_for()
    server.actor = 9999
    write_preview_cursor(tc, UNCERTAIN_CURSOR)
    result = tc.run(preview_argv("reconcile", json_output=True))
    assert_preview_failure(tc, result, "reconcile-other-account", DIFFERENT_ACCOUNT_MESSAGE, codes="refused")
    _assert_targets(result, ["GET /d2l/api/lp/1.47/users/whoami"], "reconcile-other-account")
    if read_preview_cursor(tc) != UNCERTAIN_CURSOR:
        raise AssertionError("reconcile-other-account: cursor changed")
    server = server_for()
    server.actor = None
    result = tc.run(preview_argv("reconcile", json_output=True))
    assert_preview_failure(tc, result, "reconcile-account-403", ACCOUNT_FORBIDDEN_MESSAGE, codes="permission")
    _assert_targets(result, ["GET /d2l/api/lp/1.47/users/whoami"], "reconcile-account-403")
    checks += 3

    server = server_for()
    server.whoami_payload = []
    result = tc.run(preview_argv("reconcile", json_output=True))
    assert_preview_failure(
        tc, result, "reconcile-account-shape",
        "The signed-in account could not be verified.", codes=("validation", "refused"),
    )
    server.whoami_payload = {"Identifier": 0}
    result = tc.run(preview_argv("reconcile", json_output=True))
    assert_preview_failure(tc, result, "reconcile-account-id", GENERIC_ERROR, codes="storage")
    checks += 2

    server = server_for()
    write_preview_cursor(tc, UNCERTAIN_CURSOR)
    lock_path = tc.config / PREVIEW_LOCK_NAME
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = tc.run(preview_argv("reconcile", json_output=True))
        assert_preview_failure(tc, result, "reconcile-busy-lock", BUSY_LOCK_MESSAGE, codes="refused")
        if result.requests:
            raise AssertionError("reconcile-busy-lock: contacted fixture")
    finally:
        os.close(fd)
    checks += 1
    return {"assertion_classification": "assert-parity", "parity": True, "checks": checks}


@case("PRV-10-state-integrity-and-account", "preview state integrity, account binding and local refusals", "PRV-10")
def prv_10_state_integrity(tc: Any) -> dict[str, Any]:
    checks = 0
    seed_cookies(tc)

    def server_for() -> PreviewServer:
        server = PreviewServer()
        server.install(tc)
        return server

    # A changed account cannot mutate an active preview; no record/page request is sent.
    server = server_for()
    write_preview_cursor(tc, ACTIVE_CURSOR)
    server.actor = 9999
    result = tc.run(preview_argv("next", yes=True, json_output=True))
    assert_preview_failure(tc, result, "changed-account", DIFFERENT_ACCOUNT_MESSAGE, codes="refused")
    _assert_targets(result, ["GET /d2l/api/lp/1.47/users/whoami"], "changed-account")
    if read_preview_cursor(tc) != ACTIVE_CURSOR:
        raise AssertionError("changed-account: cursor changed")
    checks += 1

    # A 403 account check maps to the fixed allowlisted message and keeps state.
    server = server_for()
    server.actor = None
    result = tc.run(preview_argv("next", yes=True, json_output=True))
    assert_preview_failure(tc, result, "account-403", ACCOUNT_FORBIDDEN_MESSAGE, codes="permission")
    _assert_targets(result, ["GET /d2l/api/lp/1.47/users/whoami"], "account-403")
    if read_preview_cursor(tc) != ACTIVE_CURSOR:
        raise AssertionError("account-403: cursor changed")
    checks += 1

    # Server 500 and invalid account payloads keep the cursor and leak nothing.
    server = server_for()
    server.whoami_status = 500
    result = tc.run(preview_argv("next", yes=True, json_output=True))
    assert_preview_failure(tc, result, "account-500", "Remote server error (HTTP 500).", codes="network")
    if read_preview_cursor(tc) != ACTIVE_CURSOR:
        raise AssertionError("account-500: cursor changed")
    server = server_for()
    server.whoami_payload = []
    result = tc.run(preview_argv("next", yes=True, json_output=True))
    assert_preview_failure(
        tc, result, "account-nondict",
        "The signed-in account could not be verified.", codes=("validation", "refused"),
    )
    server = server_for()
    server.whoami_payload = {"Identifier": "<cookie SESSION_SENTINEL>"}
    result = tc.run(preview_argv("next", yes=True, json_output=True))
    assert_preview_failure(tc, result, "account-invalid-id", GENERIC_ERROR, codes="storage")
    if "SESSION_SENTINEL" in result.stdout + result.stderr:
        raise AssertionError("account-invalid-id: echoed payload")
    checks += 3

    # Cursor origin/mode/course mismatches fail closed before authentication.
    for label, mutation in (
        ("origin", {"origin": "https://sandbox.example"}),
        ("mode", {"mode": "learner"}),
        ("course", {"course_id": 99}),
        ("quiz", {"quiz_id": 99}),
        ("optional", {"unresolved_start": "yes"}),
    ):
        state = _cursor_state(**mutation)
        write_preview_cursor(tc, state)
        result = tc.run(preview_argv("page", json_output=True))
        assert_preview_failure(
            tc, result, f"cursor-{label}", INVALID_CHECKPOINT_MESSAGE,
            codes=("validation", "refused"),
        )
        if result.requests:
            raise AssertionError(f"cursor-{label}: contacted fixture")
        checks += 1

    # Busy lock refuses writes before authentication; corrupt bytes stay unchanged.
    write_preview_cursor(tc, ACTIVE_CURSOR)
    lock_path = tc.config / PREVIEW_LOCK_NAME
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        result = tc.run(preview_argv("page", json_output=True))
        assert_preview_failure(tc, result, "page-busy-lock", BUSY_LOCK_MESSAGE, codes="refused")
        if result.requests:
            raise AssertionError("page-busy-lock: contacted fixture")
    finally:
        os.close(fd)
    checks += 1

    cursor_path = tc.config / PREVIEW_CURSOR_NAME
    cursor_path.write_bytes(b"corrupt-preview-state")
    cursor_path.chmod(0o600)
    result = tc.run(preview_argv("page", json_output=True))
    assert_preview_failure(tc, result, "page-corrupt-state", GENERIC_ERROR, codes="storage")
    if cursor_path.read_bytes() != b"corrupt-preview-state" or result.requests:
        raise AssertionError("page-corrupt-state: changed bytes or contacted fixture")
    checks += 1

    # Local refusals occur before authentication even when cookies are absent.
    (tc.config / PREVIEW_CURSOR_NAME).unlink()
    tc.cookie_file.unlink()
    result = tc.run(preview_argv("page", json_output=True))
    assert_preview_failure(tc, result, "local-before-auth", NO_ACTIVE_MESSAGE, codes="refused")
    if result.requests:
        raise AssertionError("local-before-auth: contacted fixture")
    checks += 1
    assert_no_secrets_in_config(tc, {"SESSION_SENTINEL": "SESSION_SENTINEL"})
    return {"assertion_classification": "assert-parity", "parity": True, "checks": checks}


@case("PRV-12-tty-confirmation-and-read-commands", "preview TTY confirmation streams and confirmation-free reads", "PRV-12", "PRV-10")
def prv_12_tty_and_reads(tc: Any) -> dict[str, Any]:
    from write_parity.support import TtyAction, run_scripted_tty

    checks = 0
    seed_cookies(tc)
    server = PreviewServer()
    server.install(tc)
    prompt_with_space = "Run preview start for course 10, quiz 20? [y/N]: "
    prompt_no_space = "Run preview start for course 10, quiz 20? [y/N]:"
    trigger = "Run preview start for course 10, quiz 20?"

    def _assert_tty_cancel(result: Any, label: str, *, json_output: bool) -> None:
        expect_exit(result, 1, f"{label}[{'native' if tc.is_native else 'reference'}]")
        if json_output:
            doc = parse_json_document(result.stdout)
            if tc.is_native:
                expected = {
                    "ok": False,
                    "error": {"code": "cancelled", "message": NEEDS_YES},
                    "details": {"cancelled": True},
                }
            else:
                expected = {"cancelled": True}
            if doc != expected:
                raise AssertionError(f"{label}: JSON cancel mismatch {doc!r}")
            if tc.is_native and not result.stdout.startswith("{"):
                raise AssertionError(f"{label}: native JSON stdout does not start with brace")
            if not tc.is_native and result.stdout != " " + json.dumps({"cancelled": True}, indent=2) + "\n":
                raise AssertionError(f"{label}: reference JSON stdout quirk mismatch {result.stdout!r}")
        elif tc.is_native and result.stdout != "":
            raise AssertionError(f"{label}: human cancel wrote stdout {result.stdout[:200]!r}")
        elif not tc.is_native and result.stdout != " ":
            raise AssertionError(f"{label}: reference human prompt-space quirk mismatch {result.stdout!r}")
        prompt_bytes = prompt_with_space if tc.is_native else prompt_no_space
        expected_stderr = prompt_bytes + NEEDS_YES + "\n"
        if result.stderr != expected_stderr:
            raise AssertionError(
                f"{label}: TTY stderr mismatch {result.stderr!r} != {expected_stderr!r}"
            )
        if result.requests:
            raise AssertionError(f"{label}: declined write contacted fixture")

    for label, answer in (("tty-decline-n", "n\n"), ("tty-decline-empty", "\n")):
        result = run_scripted_tty(
            tc,
            preview_argv("start", json_output=True),
            actions=[TtyAction(trigger, answer, stream="stderr")],
            timeout=20.0,
        )
        _assert_tty_cancel(result, label, json_output=True)
        checks += 1
    human = run_scripted_tty(
        tc,
        preview_argv("start"),
        actions=[TtyAction(trigger, "no\n", stream="stderr")],
        timeout=20.0,
    )
    _assert_tty_cancel(human, "tty-decline-human", json_output=False)
    checks += 1

    retry = run_scripted_tty(
        tc,
        preview_argv("start", json_output=True),
        initial=b"x\n",
        actions=[TtyAction("Error: invalid input", "n\n", stream="stderr")],
        timeout=20.0,
    )
    expect_exit(retry, 1, "tty-invalid-retry")
    expected_retry = (
        {"ok": False, "error": {"code": "cancelled", "message": NEEDS_YES}, "details": {"cancelled": True}}
        if tc.is_native else {"cancelled": True}
    )
    if retry.requests or parse_json_document(retry.stdout) != expected_retry:
        raise AssertionError(f"tty-invalid-retry: mismatch {retry.stdout!r} {retry.stderr!r}")
    checks += 1

    accept = run_scripted_tty(
        tc,
        preview_argv("start", json_output=True),
        actions=[TtyAction(trigger, "y\n", stream="stderr")],
        timeout=30.0,
    )
    data = parse_success(tc, accept, "tty-accept")
    if data["attempt_id"] != 30 or data["page"] != 1:
        raise AssertionError(f"tty-accept: data mismatch {data!r}")
    accept_prompt = prompt_with_space if tc.is_native else prompt_no_space
    if accept.stderr != accept_prompt:
        raise AssertionError(f"tty-accept: stderr mismatch {accept.stderr!r} != {accept_prompt!r}")
    if trigger in accept.stdout or "[y/N]" in accept.stdout:
        raise AssertionError("tty-accept: prompt leaked into stdout")
    if len(accept.requests) != 9 or server.start_posts != 1:
        raise AssertionError(f"tty-accept: wrong requests {len(accept.requests)}")
    checks += 1

    server = PreviewServer()
    server.install(tc)
    (tc.config / PREVIEW_CURSOR_NAME).unlink()
    page_accept = run_scripted_tty(
        tc,
        ["instructor", "preview", "start", "10", "20", "--yes", "--json"],
        timeout=30.0,
    )
    expect_exit(page_accept, 0, "tty-yes-start")
    if page_accept.stderr != "" or server.start_posts != 1:
        raise AssertionError(f"tty-yes-start: stderr/count mismatch {page_accept.stderr!r}")
    checks += 1

    server = PreviewServer()
    server.install(tc)
    write_preview_cursor(tc, ACTIVE_CURSOR)
    page_read = run_scripted_tty(
        tc,
        preview_argv("page", json_output=True),
        timeout=30.0,
    )
    data = parse_success(tc, page_read, "tty-page")
    if data["page"] != 1 or page_read.stderr != "" or len(page_read.requests) != 3:
        raise AssertionError(f"tty-page: mismatch stderr={page_read.stderr!r}")
    checks += 1

    (tc.config / PREVIEW_CURSOR_NAME).unlink()
    status_read = run_scripted_tty(
        tc,
        preview_argv("status", json_output=True),
        timeout=30.0,
    )
    data = parse_success(tc, status_read, "tty-status")
    if data["status"] != "absent" or status_read.stderr != "" or status_read.requests:
        raise AssertionError("tty-status: mismatch")
    checks += 1

    server = PreviewServer()
    server.install(tc)
    write_preview_cursor(tc, UNCERTAIN_CURSOR)
    reconcile = run_scripted_tty(
        tc,
        preview_argv("reconcile", json_output=True),
        timeout=30.0,
    )
    data = parse_success(tc, reconcile, "tty-reconcile")
    if data["reconciled"] is not False or reconcile.stderr != "" or len(reconcile.requests) != 2:
        raise AssertionError("tty-reconcile: mismatch")
    checks += 1
    return {"assertion_classification": "assert-parity", "parity": True, "checks": checks}


@case("PRV-02-start-uncertain-state-and-recovery", "preview start seals identity before readback and guards ambiguous starts", "PRV-02", "PRV-03", "PRV-10")
def prv_02_start_uncertain(tc: Any) -> dict[str, Any]:
    checks = 0
    seed_cookies(tc)
    start_targets = [
        "GET /d2l/api/lp/1.47/users/whoami",
        "GET /d2l/api/le/1.93/10/quizzes/20",
        "GET /d2l/api/le/1.93/10/quizzes/20/attempts/",
        f"GET {SUMMARY_PATH}?bp=0&isprv=1&qi=20&ou=10",
        f"POST {START_POST_PATH}",
        f"GET {START_OUTER}",
        f"GET {START_INNER}",
        f"GET {START_PROCESS}",
    ]

    # Baseline and start intent are sealed before dispatch; identity before page readback.
    server = PreviewServer()
    server.listing_items = [
        _item(5),
        _item(6, completed="2026-09-01T00:00:00Z"),
        _item(9, user=8),
    ]
    observed: dict[str, Any] = {}
    def observe_dispatch(fields: dict[str, str]) -> None:
        observed["dispatch"] = read_preview_cursor(tc)
    def observe_page(req: Any) -> Any:
        if "page" not in observed:
            observed["page"] = read_preview_cursor(tc)
        return None
    server.summary_post_hook = observe_dispatch
    server.page_get_hook = observe_page
    server.install(tc)
    first = parse_success(tc, tc.run(preview_argv("start", yes=True, json_output=True)), "start-pre-dispatch-seal")
    if first != _page_data([_question_data(1)]):
        raise AssertionError("start-pre-dispatch-seal: result mismatch")
    dispatch_state = observed.get("dispatch", {})
    if (
        dispatch_state.get("status") != "uncertain"
        or dispatch_state.get("operation") != "start"
        or dispatch_state.get("attempt_id") is not None
        or dispatch_state.get("page") is not None
        or dispatch_state.get("baseline_attempt_ids") != [5, 6]
        or not isinstance(dispatch_state.get("start_intent_at"), str)
    ):
        raise AssertionError(f"start-pre-dispatch-seal: dispatch checkpoint mismatch {dispatch_state!r}")
    page_state = observed.get("page", {})
    if (
        page_state.get("status") != "uncertain"
        or page_state.get("operation") != "start"
        or page_state.get("attempt_id") != 30
        or page_state.get("page") != 1
        or page_state.get("baseline_attempt_ids") != [5, 6]
    ):
        raise AssertionError(f"start-pre-dispatch-seal: page checkpoint mismatch {page_state!r}")
    final_state = read_preview_cursor(tc)
    if final_state.get("status") != "active" or final_state.get("baseline_attempt_ids") != [5, 6]:
        raise AssertionError(f"start-pre-dispatch-seal: final cursor mismatch {final_state!r}")
    checks += 1
    (tc.config / PREVIEW_CURSOR_NAME).unlink()

    # Page readback failure after identity is revealed leaves a sealed uncertain identity.
    server = PreviewServer()
    server.install(tc)
    server.page_get_hook = lambda _req: Reply(
        status=200, headers={"Content-Type": "text/html"}, body=b"<html>bad page</html>"
    )
    result = tc.run(preview_argv("start", yes=True, json_output=True))
    assert_preview_failure(tc, result, "start-readback-invalid", START_UNKNOWN_MESSAGE, codes="unknown_outcome")
    _assert_targets(result, start_targets + [f"GET {PAGE_PATH_1}"], "start-readback-invalid")
    state = read_preview_cursor(tc)
    if (
        state.get("status") != "uncertain" or state.get("operation") != "start"
        or state.get("attempt_id") != 30 or state.get("page") != 1
        or state.get("baseline_attempt_ids") != []
    ):
        raise AssertionError(f"start-readback-invalid: cursor mismatch {state!r}")
    if is_unresolved_start_state(state) is not True:
        raise AssertionError("start-readback-invalid: unresolved_start flag missing")
    # A fresh start is blocked locally while that outcome is unresolved.
    blocked = tc.run(preview_argv("start", yes=True, json_output=True))
    assert_preview_failure(tc, blocked, "start-readback-guard", UNRESOLVED_START_MESSAGE, codes="refused")
    if blocked.requests:
        raise AssertionError("start-readback-guard: contacted fixture")
    # Page recovery verifies the carried identity and makes the preview active.
    server.page_get_hook = None
    recovered = tc.run(preview_argv("page", json_output=True))
    data = parse_success(tc, recovered, "start-readback-recover")
    if data != _page_data([_question_data(1)]):
        raise AssertionError(f"start-readback-recover: mismatch {data!r}")
    _assert_targets(
        recovered,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            f"GET {ATTEMPT_RECORD_PATH}",
            f"GET {PAGE_PATH_1}",
        ],
        "start-readback-recover",
    )
    state = read_preview_cursor(tc)
    if state.get("status") != "active" or state.get("operation") is not None or state.get("page") != 1:
        raise AssertionError(f"start-readback-recover: cursor mismatch {state!r}")
    checks += 1

    # Readback auth expiry is also unknown with the carried identity sealed.
    server = PreviewServer()
    server.install(tc)
    write_preview_cursor(tc, ACTIVE_CURSOR)
    (tc.config / PREVIEW_CURSOR_NAME).unlink()
    server.page_get_hook = lambda _req: Reply.json(401, {"Message": "expired"})
    result = tc.run(preview_argv("start", yes=True, json_output=True))
    assert_preview_failure(tc, result, "start-readback-401", START_UNKNOWN_MESSAGE, codes="unknown_outcome")
    state = read_preview_cursor(tc)
    if (
        state.get("status") != "uncertain" or state.get("attempt_id") != 30
        or state.get("page") != 1
    ):
        raise AssertionError(f"start-readback-401: cursor mismatch {state!r}")
    # Page recovery surfaces the session expiry without clearing uncertainty.
    recover_expired = tc.run(preview_argv("page", json_output=True))
    assert_preview_failure(
        tc, recover_expired, "start-readback-401-recover",
        "Session expired. Run: lh auth login", codes="session_expired",
    )
    if read_preview_cursor(tc).get("status") != "uncertain":
        raise AssertionError("start-readback-401-recover: cleared uncertainty")
    checks += 1

    # Process callback failure yields an identity-less uncertain start with a full guard cycle.
    server = PreviewServer()
    server.install(tc)
    (tc.config / PREVIEW_CURSOR_NAME).unlink()
    server.process_body = b"<script>parent.OtherCallback(30,1);</script>"
    result = tc.run(preview_argv("start", yes=True, json_output=True))
    assert_preview_failure(tc, result, "start-no-identity", START_UNKNOWN_MESSAGE, codes="unknown_outcome")
    _assert_targets(result, start_targets, "start-no-identity")
    state = read_preview_cursor(tc)
    if (
        state.get("status") != "uncertain" or state.get("operation") != "start"
        or state.get("attempt_id") is not None or state.get("page") is not None
    ):
        raise AssertionError(f"start-no-identity: cursor mismatch {state!r}")
    # Page cannot settle an identity-less start, reconcile lists none and confirm-no-remote releases it.
    page_blocked = tc.run(preview_argv("page", json_output=True))
    assert_preview_failure(
        tc, page_blocked, "start-no-identity-page",
        "The start outcome is unknown. Inspect the browser before abandoning or starting again.",
        codes="refused",
    )
    _assert_targets(page_blocked, ["GET /d2l/api/lp/1.47/users/whoami"], "start-no-identity-page")
    abandoned = parse_success(tc, tc.run(preview_argv("abandon", yes=True, json_output=True)), "start-no-identity-abandon")
    if abandoned["unresolved_start"] is not True:
        raise AssertionError("start-no-identity-abandon: lost guard")
    still_blocked = tc.run(preview_argv("start", yes=True, json_output=True))
    assert_preview_failure(tc, still_blocked, "start-no-identity-abandon-guard", UNRESOLVED_START_MESSAGE, codes="refused")
    if still_blocked.requests:
        raise AssertionError("start-no-identity-abandon-guard: contacted fixture")
    server.process_body = b"<script>\nparent.GoToAttemptQuizAuto( 30,1,0 );\n</script>"
    confirm = parse_success(
        tc,
        tc.run(preview_argv("reconcile", "--confirm-no-remote-attempt", json_output=True)),
        "start-no-identity-confirm",
    )
    if confirm["disposition"] != NO_REMOTE_DISPOSITION or confirm["status"] != "abandoned":
        raise AssertionError(f"start-no-identity-confirm: mismatch {confirm!r}")
    restarted = parse_success(tc, tc.run(preview_argv("start", yes=True, json_output=True)), "start-no-identity-restart")
    if restarted != _page_data([_question_data(1)]):
        raise AssertionError(f"start-no-identity-restart: mismatch {restarted!r}")
    checks += 1

    # Summary POST non-302 and malformed start-frame identity are unknown without identity.
    server = PreviewServer()
    server.install(tc)
    (tc.config / PREVIEW_CURSOR_NAME).unlink()
    server.start_post_status = 200
    result = tc.run(preview_argv("start", yes=True, json_output=True))
    assert_preview_failure(tc, result, "start-post-not-302", START_UNKNOWN_MESSAGE, codes="unknown_outcome")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            "GET /d2l/api/le/1.93/10/quizzes/20",
            "GET /d2l/api/le/1.93/10/quizzes/20/attempts/",
            f"GET {SUMMARY_PATH}?bp=0&isprv=1&qi=20&ou=10",
            f"POST {START_POST_PATH}",
        ],
        "start-post-not-302",
    )
    state = read_preview_cursor(tc)
    if state.get("attempt_id") is not None or state.get("page") is not None:
        raise AssertionError("start-post-not-302: unexpected identity sealed")
    server = PreviewServer()
    server.install(tc)
    (tc.config / PREVIEW_CURSOR_NAME).unlink()
    server.start_location = (
        "/d2l/lms/quizzing/user/attempt/quiz_start_frame_auto.d2l"
        "?ou=10&qi=20&isprv=0&fromQB=0&inProgress=0"
    )
    result = tc.run(preview_argv("start", yes=True, json_output=True))
    assert_preview_failure(tc, result, "start-bad-location", START_UNKNOWN_MESSAGE, codes="unknown_outcome")
    _assert_targets(
        result,
        [
            "GET /d2l/api/lp/1.47/users/whoami",
            "GET /d2l/api/le/1.93/10/quizzes/20",
            "GET /d2l/api/le/1.93/10/quizzes/20/attempts/",
            f"GET {SUMMARY_PATH}?bp=0&isprv=1&qi=20&ou=10",
            f"POST {START_POST_PATH}",
        ],
        "start-bad-location",
    )
    checks += 2
    return {"assertion_classification": "assert-parity", "parity": True, "checks": checks}


def is_unresolved_start_state(state: dict[str, Any]) -> bool:
    if state.get("status") == "uncertain" and state.get("operation") == "start":
        return True
    if "unresolved_start" in state:
        return state["unresolved_start"] is True
    return (
        state.get("status") == "abandoned" and state.get("attempt_id") is None
        and "baseline_attempt_ids" not in state
    )


@case("PRV-09-start-after-abandon-and-guards", "preview abandon guard allows verified restart and releases on confirm", "PRV-09", "PRV-02")
def prv_09_start_after_abandon(tc: Any) -> dict[str, Any]:
    checks = 0
    seed_cookies(tc)
    server = PreviewServer()
    server.install(tc)
    first = parse_success(tc, tc.run(preview_argv("start", yes=True, json_output=True)), "restart-first")
    if first["page"] != 1:
        raise AssertionError("restart-first: unexpected result")
    abandoned = parse_success(tc, tc.run(preview_argv("abandon", yes=True, json_output=True)), "restart-abandon")
    if abandoned["unresolved_start"] is not False:
        raise AssertionError("restart-abandon: verified abandon set guard")
    # Abandoning a verified preview allows a new start.
    second = parse_success(tc, tc.run(preview_argv("start", yes=True, json_output=True)), "restart-second")
    if second != _page_data([_question_data(1)]):
        raise AssertionError(f"restart-second: mismatch {second!r}")
    state = read_preview_cursor(tc)
    if state.get("status") != "active" or state.get("attempt_id") != 30 or state.get("page") != 1:
        raise AssertionError(f"restart-second: cursor mismatch {state!r}")
    checks += 1

    # Legacy abandoned start without identity stays guarded until reconciled as absent.
    (tc.config / PREVIEW_CURSOR_NAME).unlink()
    write_preview_cursor(tc, LEGACY_ABANDONED_CURSOR)
    blocked = tc.run(preview_argv("start", yes=True, json_output=True))
    assert_preview_failure(tc, blocked, "legacy-abandoned-guard", UNRESOLVED_START_MESSAGE, codes="refused")
    if blocked.requests:
        raise AssertionError("legacy-abandoned-guard: contacted fixture")
    confirm = parse_success(
        tc,
        tc.run(preview_argv("reconcile", "--confirm-no-remote-attempt", json_output=True)),
        "legacy-abandoned-confirm",
    )
    if confirm["disposition"] != NO_REMOTE_DISPOSITION:
        raise AssertionError(f"legacy-abandoned-confirm: mismatch {confirm!r}")
    restarted = parse_success(tc, tc.run(preview_argv("start", yes=True, json_output=True)), "legacy-abandoned-restart")
    if restarted != _page_data([_question_data(1)]):
        raise AssertionError(f"legacy-abandoned-restart: mismatch {restarted!r}")
    checks += 1

    # Busy lock refuses start before any network request or cursor write.
    before = (tc.config / PREVIEW_CURSOR_NAME).read_bytes()
    lock_path = tc.config / PREVIEW_LOCK_NAME
    fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        busy = tc.run(preview_argv("start", yes=True, json_output=True))
        assert_preview_failure(tc, busy, "start-busy-lock", BUSY_LOCK_MESSAGE, codes="refused")
        if busy.requests or (tc.config / PREVIEW_CURSOR_NAME).read_bytes() != before:
            raise AssertionError("start-busy-lock: side effect")
    finally:
        os.close(fd)
    checks += 1
    return {"assertion_classification": "assert-parity", "parity": True, "checks": checks}


@case("PRV-11-preview-page-parser-contract", "preview page parser accepts supported preview markup and refuses unsafe pages", "PRV-11", "PRV-03")
def prv_11_page_parser(tc: Any) -> dict[str, Any]:
    checks = 0
    seed_cookies(tc)
    server = PreviewServer()
    server.install(tc)

    def read_page(
        body: bytes,
        label: str,
        *,
        cursor: dict[str, Any] = ACTIVE_CURSOR,
        expect: dict[str, Any] | None = None,
        error: str | None = None,
        codes: tuple[str, ...] | str = ("validation", "refused"),
    ) -> Any:
        nonlocal checks
        page = cursor["page"]
        server.page_overrides[page] = body
        data: Any = None
        write_preview_cursor(tc, cursor)
        cursor_path = tc.config / PREVIEW_CURSOR_NAME
        before = cursor_path.read_bytes()
        result = tc.run(preview_argv("page", json_output=True))
        page_path = PAGE_PATH_2 if page == 2 else PAGE_PATH_1
        if error is not None:
            assert_preview_failure(tc, result, label, error, codes=codes)
            _assert_targets(
                result,
                [
                    "GET /d2l/api/lp/1.47/users/whoami",
                    f"GET {ATTEMPT_RECORD_PATH}",
                    f"GET {page_path}",
                ],
                label,
            )
            if cursor_path.read_bytes() != before:
                raise AssertionError(f"{label}: page failure rewrote cursor")
        else:
            data = parse_success(tc, result, label)
            if data != expect:
                raise AssertionError(f"{label}: data mismatch {data!r} != {expect!r}")
            _assert_targets(
                result,
                [
                    "GET /d2l/api/lp/1.47/users/whoami",
                    f"GET {ATTEMPT_RECORD_PATH}",
                    f"GET {page_path}",
                ],
                label,
            )
            if cursor_path.read_bytes() != before:
                raise AssertionError(f"{label}: page read rewrote cursor")
        checks += 1
        return data

    base_q = _preview_question(1)

    custom_q = base_q.replace(
        '<div id="d2l_read_element_1">Question 1: choose true.',
        '<d2l-html-block html="&lt;p&gt;Synthetic prompt&lt;/p&gt;"></d2l-html-block>',
    ).replace(
        '<label for="q1a">True</label>', "<span>True</span>",
    ).replace(
        '<label for="q1b">False</label>', "<span>False</span>",
    )
    read_page(
        _preview_page(custom_q), "custom-block-prompt",
        expect=_page_data([
            _question_data(1, prompt="Synthetic prompt", choices=[
                {"choice_id": 401, "text": "True"},
                {"choice_id": 402, "text": "False"},
            ]),
        ]),
    )

    rich_choice = base_q.replace(
        '<div id="d2l_read_element_1">Question 1: choose true.', "<div>",
    ).replace(
        '<label for="q1a">True</label>',
        '<label for="q1a"><d2l-html-block html="True"></d2l-html-block></label>',
    )
    read_page(_preview_page(rich_choice), "rich-choice-not-prompt", error=PAGE_INVALID_MESSAGE)
    rich_ok = rich_choice.replace(
        "<fieldset>",
        '<d2l-html-block html="&lt;p&gt;Two plus two equals four.&lt;/p&gt;"></d2l-html-block><fieldset>',
        1,
    )
    read_page(
        _preview_page(rich_ok), "rich-choice-with-prompt",
        expect=_page_data([_question_data(1, prompt="Two plus two equals four.")]),
    )

    read_page(
        _preview_page(base_q, extra="<button>Next Page</button>"),
        "next-without-previous",
        expect=_page_data([_question_data(1)], has_next=True),
    )
    read_page(
        _preview_page(base_q, extra="<button disabled>Next Page</button>"),
        "disabled-next",
        expect=_page_data([_question_data(1)], has_next=False),
    )
    page2_cursor = {**ACTIVE_CURSOR, "page": 2}
    page2_body = _preview_page(
        _preview_question(2, page=2, selected=False, saved="False"),
        page=2,
        extra="<button disabled>Next Page</button><button>Previous Page</button>",
    )
    read_page(
        page2_body,
        "page2-previous",
        cursor=page2_cursor,
        expect=_page_data(
            [_question_data(2, saved=False, selected=[], prompt="Question 2: choose true.")],
            page=2,
            has_next=False,
            has_prev=True,
        ),
    )

    idless = base_q.replace(' id="q1a"', "").replace(' id="q1b"', "").replace(
        "<fieldset>", "<label>Stray instructions</label><fieldset>", 1
    )
    read_page(
        _preview_page(idless), "idless-radio-row",
        expect=_page_data([
            _question_data(
                1, prompt="Question 1: choose true. Stray instructions",
                choices=[
                    {"choice_id": 401, "text": "True"},
                    {"choice_id": 402, "text": "False"},
                ],
            ),
        ]),
    )
    stray = '<label>Stray instructions</label><input type="radio" name="tAtom201_300" value="403">'
    read_page(
        _preview_page(base_q.replace("<fieldset>", stray + "<fieldset>", 1)),
        "idless-radio-outside-row",
        error=PAGE_INVALID_MESSAGE,
    )
    unlabeled = base_q.replace(
        "</fieldset></div></div>",
        '</fieldset><div><input type="radio" name="tAtom201_300" value="403" id="q1c"></div></div></div>',
    )
    read_page(_preview_page(unlabeled), "radio-without-label-or-row", error=PAGE_INVALID_MESSAGE)

    read_page(
        _preview_page(_preview_question(1, saved="False", selected=True)),
        "selected-unsaved",
        expect=_page_data([_question_data(1, saved=False, selected=[401])]),
    )
    read_page(
        _preview_page(_preview_question(1, saved="True", selected=False)),
        "saved-unselected",
        expect=_page_data([_question_data(1, saved=True, selected=[])]),
    )
    read_page(
        _preview_page(_preview_question(1, saved="unknown", selected=True)),
        "unknown-saved-flag",
        expect=_page_data([_question_data(1, saved=None, selected=[401])]),
    )

    for field, original, replacement in (
        ("ou", "10", "999"),
        ("qi", "20", "999"),
        ("ai", "30", "999"),
        ("pg", "1", "2"),
        ("isprv", "1", "0"),
        ("isprv", "1", ""),
    ):
        body = _preview_page(base_q).replace(
            f'name="{field}" type="hidden" value="{original}"'.encode(),
            f'name="{field}" type="hidden" value="{replacement}"'.encode(),
        )
        read_page(body, f"identity-{field}-{replacement}", error=PAGE_INVALID_MESSAGE)

    read_page(
        _preview_page(base_q) + b"<script>x</script>", "one-form-with-script",
        expect=_page_data([_question_data(1)]),
    )
    read_page(b"<html><body>Login</body></html>", "no-form", error=PAGE_INVALID_MESSAGE)
    read_page(_preview_page(base_q + base_q), "duplicate-question", error=PAGE_INVALID_MESSAGE)
    dup_hidden = _preview_page(base_q).replace(
        b"<form>", b'<form><input name="ai" type="hidden" value="30">', 1
    )
    read_page(dup_hidden, "duplicate-hidden", error=PAGE_INVALID_MESSAGE)
    two_forms = _preview_page(base_q).replace(b"</form>", b"</form><form></form>", 1)
    read_page(two_forms, "two-forms", error=PAGE_INVALID_MESSAGE)
    read_page(_preview_page(base_q, isprv=""), "learner-markup", error=PAGE_INVALID_MESSAGE)
    no_questions = _preview_page("", extra="<button>Next Page</button>")
    read_page(no_questions, "no-questions", error=PAGE_INVALID_MESSAGE)
    missing_prompt = base_q.replace('<div id="d2l_read_element_1">', "<div>")
    read_page(_preview_page(missing_prompt), "missing-prompt", error=PAGE_INVALID_MESSAGE)
    missing_metadata = base_q.replace(
        '<div class="d2l-quiz-question-autosave-question-num"><input type="hidden" value="1"></div>',
        "",
    )
    read_page(_preview_page(missing_metadata), "missing-metadata", error=PAGE_INVALID_MESSAGE)
    wrong_meta_page = _preview_page(_preview_question(1, page=2, saved="True", selected=False))
    read_page(wrong_meta_page, "wrong-metadata-page", error=PAGE_INVALID_MESSAGE)

    bad_variants = [
        ("radio-wrong-name", base_q.replace('name="tAtom201_300"', 'name="tAtom999_300"', 1)),
        ("radio-value-zero", base_q.replace('value="401"', 'value="0"', 1)),
        ("radio-value-alpha", base_q.replace('value="401"', 'value="x1"', 1)),
        ("radio-value-opaque", base_q.replace('value="401"', 'value="o1"', 1)),
        ("radio-value-duplicate", base_q.replace('value="402"', 'value="401"', 1)),
        ("two-checked-radios", base_q.replace('value="402"', 'value="402" checked', 1)),
        ("duplicate-control-id", base_q.replace('id="q1b"', 'id="q1a"', 1)),
    ]
    for label, q in bad_variants:
        read_page(_preview_page(q), label, error=PAGE_INVALID_MESSAGE)
    q2 = _preview_question(2, page=1, selected=False, saved="False")
    shared_q2 = (
        q2.replace(
            '<div class="d2l-quiz-question-autosave-tid"><input type="hidden" value="202"></div>',
            '<div class="d2l-quiz-question-autosave-tid"><input type="hidden" value="201"></div>',
        )
        .replace("tAtom202_300", "tAtom201_300")
        .replace('id="q2a"', 'id="q1a"')
        .replace('id="q2b"', 'id="q1b"')
    )
    read_page(_preview_page(base_q + shared_q2), "shared-answer-group", error=PAGE_INVALID_MESSAGE)

    template_q2 = f"<template>{_preview_question(2, page=1, selected=False, saved='False')}</template>"
    read_page(
        _preview_page(base_q + template_q2 + "<template><button>Next Page</button></template>"),
        "template-content-ignored",
        expect=_page_data([_question_data(1)], has_next=False),
    )

    button_variants = [
        ("button-enabled", "<button>Next Page</button>", True),
        ("button-disabled", "<button disabled>Next Page</button>", False),
        ("button-aria", '<button aria-disabled="true">Next Page</button>', False),
        ("button-inert", "<div inert><button>Next Page</button></div>", False),
        ("button-fieldset", "<fieldset disabled><button>Next Page</button></fieldset>", False),
        ("button-template", "<template><button>Next Page</button></template>", False),
    ]
    for label, extra, has_next in button_variants:
        read_page(
            _preview_page(base_q, extra=extra), label,
            expect=_page_data([_question_data(1)], has_next=has_next),
        )
    question_with_button = base_q.replace(
        "<fieldset>", "<div><button>Next Page</button></div><fieldset>", 1
    )
    read_page(
        _preview_page(question_with_button), "button-inside-question",
        expect=_page_data([_question_data(1)], has_next=False),
    )

    img_q = base_q.replace("Question 1: choose true.", 'Question 1: <img alt="diagram">')
    read_page(
        _preview_page(img_q), "img-prompt",
        expect=_page_data([
            _question_data(
                1, prompt="Question 1: [image 1: diagram]",
                kind="unsupported", supported=False,
            ),
        ]),
    )
    html_img_q = base_q.replace(
        "Question 1: choose true.",
        '<d2l-html-block html="&lt;p&gt;Identify:&lt;img src=&quot;diagram.png&quot;&gt;&lt;/p&gt;"></d2l-html-block>',
    )
    read_page(
        _preview_page(html_img_q), "html-block-media",
        expect=_page_data([
            _question_data(
                1, prompt="Identify:[image 1]", kind="unsupported", supported=False,
            ),
        ]),
    )
    empty_block_q = base_q.replace(
        "Question 1: choose true.", "<d2l-html-block></d2l-html-block>"
    )
    read_page(
        _preview_page(empty_block_q), "empty-html-block",
        expect=_page_data([
            _question_data(1, prompt="", kind="unsupported", supported=False),
        ]),
    )
    custom_block_q = base_q.replace(
        "Question 1: choose true.",
        '<d2l-html-block html="&lt;p&gt;Two plus two equals four.&lt;/p&gt;"></d2l-html-block>',
    )
    read_page(
        _preview_page(custom_block_q), "custom-block-text",
        expect=_page_data([_question_data(1, prompt="Two plus two equals four.")]),
    )
    math_q = base_q.replace(
        "Question 1: choose true.",
        "Solve <math><mi>x</mi><mo>+</mo><mn>1</mn></math>",
    )
    read_page(
        _preview_page(math_q), "math-prompt",
        expect=_page_data([
            _question_data(
                1, prompt="Solve \\( x+1 \\)", kind="unsupported", supported=False,
            ),
        ]),
    )
    composite_math_q = base_q.replace(
        "Question 1: choose true.",
        "Fraction <math><mfrac><mi>a</mi><mi>b</mi></mfrac></math> and "
        "<math><msqrt><mn>2</mn></msqrt></math> and "
        "<math><msup><mi>x</mi><mn>2</mn></msup></math>",
    )
    read_page(
        _preview_page(composite_math_q), "composite-math-prompt",
        expect=_page_data([
            _question_data(
                1,
                prompt="Fraction \\( \\frac{a}{b} \\) and \\( \\sqrt{2} \\) and \\( x^{2} \\)",
                kind="unsupported", supported=False,
            ),
        ]),
    )
    annotation_math_q = base_q.replace(
        "Question 1: choose true.",
        'Use <math><semantics><mi>y</mi><annotation encoding="application/x-tex">y^2</annotation></semantics></math>',
    )
    read_page(
        _preview_page(annotation_math_q), "annotation-math-prompt",
        expect=_page_data([
            _question_data(
                1,
                prompt="Use \\( y^2 \\)",
                kind="unsupported", supported=False,
            ),
        ]),
    )
    bad_math_q = base_q.replace(
        "Question 1: choose true.",
        "Solve <math><unknownpiece/></math>",
    )
    read_page(
        _preview_page(bad_math_q), "bad-math-prompt",
        expect=_page_data([
            _question_data(1, prompt="Solve", kind="unsupported", supported=False),
        ]),
    )
    choice_img_q = base_q.replace(
        '<label for="q1a">True</label>',
        '<label for="q1a"><img alt="diagram"></label>',
    )
    read_page(
        _preview_page(choice_img_q), "img-choice",
        expect=_page_data([
            _question_data(
                1, kind="unsupported", supported=False,
                choices=[
                    {"choice_id": 401, "text": "[image 1: diagram]"},
                    {"choice_id": 402, "text": "False"},
                ],
            ),
        ]),
    )

    authored_q = base_q.replace(
        "Question 1: choose true.", "Question 1: choose a password manager."
    ).replace(
        '<label for="q1a">True</label>', '<label for="q1a">Two&nbsp;plus two</label>'
    )
    read_page(
        _preview_page(authored_q), "authored-text",
        expect=_page_data([
            _question_data(
                1, prompt="Question 1: choose a password manager.",
                choices=[
                    {"choice_id": 401, "text": "Two plus two"},
                    {"choice_id": 402, "text": "False"},
                ],
            ),
        ]),
    )
    private_q = base_q.replace(
        "Question 1: choose true.",
        'Question 1: choose true.<script>var t="PARSER_SENTINEL";</script>'
        '<input type="hidden" name="z_private" value="PARSER_SENTINEL">',
    )
    private_result = read_page(
        _preview_page(private_q), "excluded-private-content",
        expect=_page_data([_question_data(1)]),
    )
    control_q = base_q.replace("Question 1: choose true.", "bad\x1bthing")
    read_page(
        _preview_page(control_q), "control-characters",
        expect=_page_data([
            _question_data(1, prompt="", kind="unsupported", supported=False),
        ]),
    )
    _ = private_result

    write_preview_cursor(tc, ACTIVE_CURSOR)
    server.page_get_hook = lambda _req: Reply(
        status=200,
        headers={"Content-Type": "text/html"},
        body=b"x" * (2 * 1024 * 1024 + 1),
    )
    oversized = tc.run(preview_argv("page", json_output=True))
    assert_preview_failure(
        tc, oversized, "oversized-response",
        "Binary download exceeds the configured size limit.", codes=("network", "validation"),
    )
    if read_preview_cursor(tc) != ACTIVE_CURSOR:
        raise AssertionError("oversized-response: cursor changed")
    checks += 1
    server.page_get_hook = None
    return {"assertion_classification": "assert-parity", "parity": True, "checks": checks}

