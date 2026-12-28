"""Two-sided learner attempt image download cases (ATT-10)."""
from __future__ import annotations

import fcntl
import json
import os
import stat
import time
from pathlib import Path
from typing import Any

from auth_parity.harness import parse_json_document
from auth_parity.harness import Reply
from read_parity.support import expect_exit
from write_parity.cases_attempt import (
    ASSERT_PARITY,
    ASSERT_PARITY_MESSAGE_MAPPING,
    WHOAMI_PATH,
    _assert_start_error,
    _assertion_label,
    _attempt_frame_route,
    _decrypt_cursor,
    _page_route,
)
from write_parity.cases_attempt_page import (
    NATIVE_SESSION_EXPIRED,
    NOT_CURRENT_MESSAGE,
    NOT_OPEN_MESSAGE,
    OTHER_ACCOUNT_MESSAGE,
    PAGE_PATH,
    REFERENCE_SESSION_EXPIRED,
    REOPEN_MESSAGE,
    SUBMITTED_MESSAGE,
    SUBMIT_UNVERIFIED_MESSAGE,
    _assert_page_get_headers,
    _learner_question,
    _page_body,
    _radios,
    _rewrite_cursor,
    _rich_body,
    _rich_expected,
    _start_cursor,
)
from write_parity.cases_attempt_timed import TIME_UP_MESSAGE
from write_parity.support import (
    assert_no_secrets_in_result,
    assert_requests,
    case_registry,
    install_routes,
    json_reply,
    parse_success,
    text_reply,
)

CASES, case = case_registry()

USAGE_MESSAGE = "Invalid command arguments. See --help."
PNG = b"\x89PNG\r\n\x1a\n" + b"\0" * 16
JPEG = b"\xff\xd8\xff\xe0" + b"\0" * 16
GIF = b"GIF89a" + b"\0" * 16
WEBP = b"RIFF\x10\0\0\0WEBPVP8 " + b"\0" * 16
BMP = b"BM" + b"\0" * 16
REFUSE_IMAGE_SOURCE = (
    "This image is not stored on Brightspace, so the CLI does not download it."
)
REFUSE_IMAGE_ROUTE = (
    "This image address is a Brightspace page, not a file, so the CLI does not request it."
)
IMAGE_FAILED = "The image could not be downloaded."
IMAGE_NOT_SAVED = "The image could not be saved."
NOT_ON_PAGE_MESSAGE = "That question is not on the current page."
SAVE_UNVERIFIED_MESSAGE = (
    "The last answer save could not be verified. Run attempt page to read what Brightspace stored."
)
BUSY_LOCK_MESSAGE = "Another operation is using this quiz attempt."


def _images_args(
    *,
    course: str = "10",
    quiz: str = "20",
    question: int | None = None,
    directory: Path | str | None = None,
    json_output: bool = False,
) -> list[str]:
    argv = ["student", "attempt", "images", course, quiz]
    if question is not None:
        argv += ["--question", str(question)]
    if directory is not None:
        argv += ["--dir", str(directory)]
    if json_output:
        argv.append("--json")
    return argv


def _image_reply(
    body: bytes,
    content_type: str = "image/png",
    *,
    status: int = 200,
    headers: dict[str, str] | None = None,
) -> Reply:
    merged = {"Content-Type": content_type}
    if headers:
        merged.update(headers)
    return Reply(status=status, headers=merged, body=body)


def _install_image_routes(
    tc: Any,
    body: bytes,
    images: dict[str, Any] | None = None,
    *,
    whoami: int = 4242,
    page_reply: Any = None,
) -> None:
    routes: dict[tuple[str, str], Any] = {
        ("GET", WHOAMI_PATH): json_reply({"Identifier": whoami}),
        ("GET", PAGE_PATH): page_reply
        if page_reply is not None
        else text_reply(body.decode("utf-8"), content_type="text/html; charset=utf-8"),
    }
    for path, reply in (images or {}).items():
        routes[("GET", path)] = reply
    install_routes(tc, routes)


def _expected_entry(
    question_id: int,
    image: int,
    alt: str,
    *,
    path: str | None = None,
    media_type: str | None = None,
    error: str | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {"question_id": question_id, "image": image, "alt": alt}
    if error is not None:
        entry["error"] = error
    else:
        entry["path"] = path
        entry["media_type"] = media_type
    return entry


def _expected_images(
    directory: Path | str,
    images: list[dict[str, Any]],
    *,
    attempt_id: int = 30,
    page: int = 1,
    timer: Any = None,
) -> dict[str, Any]:
    return {
        "mode": "learner",
        "course_id": 10,
        "quiz_id": 20,
        "attempt_id": attempt_id,
        "page": page,
        "directory": str(directory),
        "images": images,
        "timer": timer,
    }


def _assert_mode(path: Path, expected: int, label: str) -> None:
    actual = stat.S_IMODE(path.stat().st_mode)
    if actual != expected:
        raise AssertionError(f"{label}: mode mismatch {oct(actual)} != {oct(expected)} for {path.name}")


def _assert_usage(tc: Any, result: Any, label: str, *, json_mode: bool) -> None:
    doc = parse_json_document(result.stdout) if json_mode else None
    if tc.is_native:
        if json_mode:
            expect_exit(result, 1, label)
            expected = {"ok": False, "error": {"code": "usage", "message": USAGE_MESSAGE}}
            if doc != expected:
                raise AssertionError(f"{label}: native usage JSON mismatch: {doc!r}")
        else:
            expect_exit(result, 2, label)
            if result.stdout != "":
                raise AssertionError(f"{label}: native usage wrote stdout: {result.stdout[:200]!r}")
    else:
        if json_mode:
            expect_exit(result, 1, label)
            if doc != {"error": USAGE_MESSAGE}:
                raise AssertionError(f"{label}: reference usage JSON mismatch: {doc!r}")
        else:
            expect_exit(result, 2, label)
            if result.stdout != "":
                raise AssertionError(f"{label}: reference usage wrote stdout: {result.stdout[:200]!r}")
    if USAGE_MESSAGE not in result.stderr:
        raise AssertionError(f"{label}: stderr missing usage sentence: {result.stderr[:300]!r}")
    if "Traceback" in result.stderr or "Traceback" in result.stdout:
        raise AssertionError(f"{label}: usage error leaked a traceback")


@case(
    "ATT-10-attempt-images-cli-contract",
    "images help, option parsing and directory validation are offline and sanitized",
    "ATT-10",
)
def att_10_images_cli_contract(tc: Any) -> dict[str, Any]:
    help_result = tc.run(["student", "attempt", "images", "--help"])
    expect_exit(help_result, 0, "images help")
    if help_result.stderr != "":
        raise AssertionError(f"images help wrote stderr: {help_result.stderr[:300]!r}")
    for fragment in (
        "Usage:",
        "--question",
        "--dir",
        "--json",
        "--help",
        "Download the current page's question images",
    ):
        if fragment not in help_result.stdout:
            raise AssertionError(f"images help missing {fragment!r}: {help_result.stdout[:500]!r}")
    if help_result.requests:
        raise AssertionError("images help contacted the fixture")

    usage_cases = [
        _images_args(question=0, json_output=True),
        _images_args(question=-1, json_output=True),
        ["student", "attempt", "images", "10", "20", "--question", "abc", "--json"],
        ["student", "attempt", "images", "10", "20", "--bogus", "--json"],
        ["student", "attempt", "images", "10", "--json"],
        ["student", "attempt", "images", "0", "20", "--json"],
    ]
    cursor = tc.config / "learner-10-20.json"
    lock = tc.config / "learner-10-20.lock"
    for index, argv in enumerate(usage_cases):
        result = tc.run(argv)
        _assert_usage(tc, result, f"images usage {index}", json_mode=True)
        if result.requests:
            raise AssertionError(f"images usage {index} contacted the fixture")
        if cursor.exists() or lock.exists():
            raise AssertionError(f"images usage {index} created cursor/lock state")

    human_usage = tc.run(["student", "attempt", "images", "10", "20", "--question", "0"])
    _assert_usage(tc, human_usage, "images human usage", json_mode=False)
    if human_usage.requests:
        raise AssertionError("images human usage contacted the fixture")

    blocker = tc.root / "not-a-directory.txt"
    blocker.write_text("KEEP_BLOCKER", encoding="utf-8")
    dir_usage = tc.run(_images_args(directory=blocker, json_output=True))
    _assert_usage(tc, dir_usage, "images dir-file usage", json_mode=True)
    if dir_usage.requests:
        raise AssertionError("images dir-file usage contacted the fixture")
    if blocker.read_text(encoding="utf-8") != "KEEP_BLOCKER":
        raise AssertionError("images dir-file usage modified the file")
    if cursor.exists() or lock.exists():
        raise AssertionError("images dir-file usage created cursor/lock state")

    dashed = tc.run(["student", "attempt", "images", "10", "20", "--dir", "--json"])
    expect_exit(dashed, 1, "images dir consumes dash token")
    if dashed.stdout != "":
        raise AssertionError(
            "images dir consumes dash token: expected human output, got "
            f"{dashed.stdout[:300]!r}"
        )
    if dashed.stderr.strip() != NOT_OPEN_MESSAGE:
        raise AssertionError(
            f"images dir consumes dash token: stderr mismatch {dashed.stderr[:300]!r}"
        )
    if dashed.requests:
        raise AssertionError("images missing-cursor run contacted the fixture")

    bare = tc.run(["student", "attempt", "images", "10", "20", "--", "--json"])
    _assert_usage(tc, bare, "images bare double-dash", json_mode=False)
    return {"usage_cases": len(usage_cases) + 3}


@case(
    "ATT-10-attempt-images-rich-json-human",
    "current-page images download to a private chosen directory in JSON and human modes",
    "ATT-10",
)
def att_10_images_rich_json_human(tc: Any) -> dict[str, Any]:
    cursor_path, cookies, secrets, _ = _start_cursor(tc)
    before_raw = cursor_path.read_bytes()
    before_state = _decrypt_cursor(tc, cursor_path)
    images_routes = {
        "/content/attached.png": _image_reply(PNG, "IMAGE/PNG; charset=binary"),
        "/content/prompt.png": _image_reply(JPEG, "application/octet-stream"),
        "/content/choice.png": _image_reply(GIF, "image/png"),
    }
    out_json = tc.root / "images-json"
    _install_image_routes(tc, _rich_body(), images_routes)
    json_result = tc.run(_images_args(directory=out_json, json_output=True))
    tag = _assertion_label(tc, "images-rich-json", ASSERT_PARITY)
    data = parse_success(tc, json_result, tag)
    expected = _expected_images(
        out_json,
        [
            _expected_entry(101, 1, "attached", path=str(out_json / "question-1-image-1.png"), media_type="image/png"),
            _expected_entry(101, 2, "graph", path=str(out_json / "question-1-image-2.jpg"), media_type="image/jpeg"),
            _expected_entry(101, 3, "choice", path=str(out_json / "question-1-image-3.gif"), media_type="image/gif"),
        ],
    )
    if data != expected:
        raise AssertionError(f"{tag}: data mismatch: {data!r} != {expected!r}")
    if json_result.stderr != "":
        raise AssertionError(f"{tag}: unexpected stderr: {json_result.stderr[:400]!r}")
    expected_requests = [
        ("GET", WHOAMI_PATH),
        ("GET", _page_route(1)),
        ("GET", "/content/attached.png"),
        ("GET", "/content/prompt.png"),
        ("GET", "/content/choice.png"),
    ]
    assert_requests(json_result, expected_requests, tag, cookies=cookies)
    _assert_page_get_headers(tc, json_result, tag, _attempt_frame_route(1, 30))
    _assert_mode(out_json, 0o700, tag)
    for name, body in (
        ("question-1-image-1.png", PNG),
        ("question-1-image-2.jpg", JPEG),
        ("question-1-image-3.gif", GIF),
    ):
        path = out_json / name
        if path.read_bytes() != body:
            raise AssertionError(f"{tag}: {name} bytes mismatch")
        _assert_mode(path, 0o600, tag)
    if cursor_path.read_bytes() != before_raw or _decrypt_cursor(tc, cursor_path) != before_state:
        raise AssertionError(f"{tag}: images command changed the cursor")
    assert_no_secrets_in_result(json_result, secrets, tag)

    out_human = tc.root / "images-human"
    _install_image_routes(tc, _rich_body(), images_routes)
    human_result = tc.run(_images_args(directory=out_human))
    human_tag = "images-rich-human"
    expect_exit(human_result, 0, human_tag)
    if human_result.stderr != "":
        raise AssertionError(f"{human_tag}: unexpected stderr: {human_result.stderr[:400]!r}")
    human_data = parse_json_document(human_result.stdout)
    expected_human = _expected_images(
        out_human,
        [
            _expected_entry(101, 1, "attached", path=str(out_human / "question-1-image-1.png"), media_type="image/png"),
            _expected_entry(101, 2, "graph", path=str(out_human / "question-1-image-2.jpg"), media_type="image/jpeg"),
            _expected_entry(101, 3, "choice", path=str(out_human / "question-1-image-3.gif"), media_type="image/gif"),
        ],
    )
    if human_data != expected_human:
        raise AssertionError(f"{human_tag}: data mismatch: {human_data!r} != {expected_human!r}")
    assert_requests(human_result, expected_requests, human_tag, cookies=cookies)
    if cursor_path.read_bytes() != before_raw or _decrypt_cursor(tc, cursor_path) != before_state:
        raise AssertionError(f"{human_tag}: images command changed the cursor")
    return {"images": 3, "requests": len(expected_requests)}


@case(
    "ATT-10-attempt-images-question-filter-temp-dir",
    "question filter, empty selection refusal, zero-image success and default private temp directory",
    "ATT-10",
)
def att_10_images_question_filter_temp_dir(tc: Any) -> dict[str, Any]:
    cursor_path, cookies, secrets, _ = _start_cursor(tc)
    before_raw = cursor_path.read_bytes()
    before_state = _decrypt_cursor(tc, cursor_path)
    body = _page_body(
        _learner_question(1, _radios(1, ["o1", "o2"]))
        + _learner_question(
            2,
            _radios(2, ["o3", "o4"]),
            prompt='<p>Graph <img src="/content/b.png" alt="graph"></p>',
        )
        + _learner_question(
            3,
            _radios(3, ["o5", "o6"]),
            prompt='<p>Second <img src="/content/c.png" alt="second"></p>',
        )
    )
    images_routes = {
        "/content/b.png": _image_reply(PNG, "image/png"),
        "/content/c.png": _image_reply(PNG, "image/png"),
    }
    _install_image_routes(tc, body, images_routes)
    first = tc.run(_images_args(question=102, json_output=True))
    tag = _assertion_label(tc, "images-filter-temp", ASSERT_PARITY)
    data = parse_success(tc, first, tag)
    directory = Path(data["directory"])
    expected = _expected_images(
        directory,
        [
            _expected_entry(
                102,
                1,
                "graph",
                path=str(directory / "question-2-image-1.png"),
                media_type="image/png",
            )
        ],
    )
    if data != expected:
        raise AssertionError(f"{tag}: filtered data mismatch: {data!r} != {expected!r}")
    if directory.parent != tc.tmp or not directory.name.startswith("lighthouse-quiz-images-"):
        raise AssertionError(f"{tag}: temp directory mismatch: {directory!r}")
    _assert_mode(directory, 0o700, tag)
    image_path = directory / "question-2-image-1.png"
    if image_path.read_bytes() != PNG:
        raise AssertionError(f"{tag}: saved bytes mismatch")
    _assert_mode(image_path, 0o600, tag)
    assert_requests(
        first,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1)), ("GET", "/content/b.png")],
        tag,
        cookies=cookies,
    )
    assert_no_secrets_in_result(first, secrets, tag)

    _install_image_routes(tc, body, images_routes)
    second = tc.run(_images_args(json_output=True))
    second_tag = _assertion_label(tc, "images-all-temp", ASSERT_PARITY)
    second_data = parse_success(tc, second, second_tag)
    second_dir = Path(second_data["directory"])
    if second_dir == directory or not second_dir.name.startswith("lighthouse-quiz-images-"):
        raise AssertionError(f"{second_tag}: expected a new temp directory, got {second_dir!r}")
    expected_second = _expected_images(
        second_dir,
        [
            _expected_entry(
                102,
                1,
                "graph",
                path=str(second_dir / "question-2-image-1.png"),
                media_type="image/png",
            ),
            _expected_entry(
                103,
                1,
                "second",
                path=str(second_dir / "question-3-image-1.png"),
                media_type="image/png",
            ),
        ],
    )
    if second_data != expected_second:
        raise AssertionError(f"{second_tag}: all-page images mismatch: {second_data!r}")
    assert_requests(
        second,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1)),
            ("GET", "/content/b.png"),
            ("GET", "/content/c.png"),
        ],
        second_tag,
        cookies=cookies,
    )

    missing_dir = tc.root / "should-not-exist"
    _install_image_routes(tc, body, images_routes)
    missing = tc.run(_images_args(question=999, directory=missing_dir, json_output=True))
    _assert_start_error(
        tc,
        missing,
        "images-question-missing",
        classification=ASSERT_PARITY,
        native_code="validation",
        native_message=NOT_ON_PAGE_MESSAGE,
        reference_message=NOT_ON_PAGE_MESSAGE,
    )
    assert_requests(
        missing,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1))],
        "images-question-missing",
        cookies=cookies,
    )
    if missing_dir.exists():
        raise AssertionError("images-question-missing created the output directory")

    empty_dir = tc.root / "zero-images"
    _install_image_routes(tc, body, images_routes)
    empty = tc.run(_images_args(question=101, directory=empty_dir, json_output=True))
    empty_tag = _assertion_label(tc, "images-empty-question", ASSERT_PARITY)
    empty_data = parse_success(tc, empty, empty_tag)
    if empty_data != _expected_images(empty_dir, []):
        raise AssertionError(f"{empty_tag}: data mismatch: {empty_data!r}")
    _assert_mode(empty_dir, 0o700, empty_tag)
    if list(empty_dir.iterdir()):
        raise AssertionError(f"{empty_tag}: empty question wrote files")
    assert_requests(
        empty,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1))],
        empty_tag,
        cookies=cookies,
    )
    nested = tc.root / "nested" / "deep" / "pictures"
    _install_image_routes(tc, body, images_routes)
    nested_result = tc.run(
        _images_args(question=102, directory=f"{nested}/", json_output=True)
    )
    nested_tag = _assertion_label(tc, "images-nested-dir", ASSERT_PARITY)
    nested_data = parse_success(tc, nested_result, nested_tag)
    nested_expected = _expected_images(
        nested,
        [
            _expected_entry(
                102,
                1,
                "graph",
                path=str(nested / "question-2-image-1.png"),
                media_type="image/png",
            )
        ],
    )
    if nested_data != nested_expected:
        raise AssertionError(f"{nested_tag}: data mismatch: {nested_data!r}")
    _assert_mode(nested, 0o700, nested_tag)
    _assert_mode(nested / "question-2-image-1.png", 0o600, nested_tag)
    if cursor_path.read_bytes() != before_raw or _decrypt_cursor(tc, cursor_path) != before_state:
        raise AssertionError("images filter/temp tests changed the cursor")
    return {"default_dirs": 2, "empty_images": 0, "nested_dir": True}


@case(
    "ATT-10-attempt-images-url-rules-and-per-image-failures",
    "same-origin URL filtering, fragments/queries and per-image media failures keep valid downloads",
    "ATT-10",
)
def att_10_images_url_rules(tc: Any) -> dict[str, Any]:
    cursor_path, cookies, secrets, _ = _start_cursor(tc)
    before_raw = cursor_path.read_bytes()
    prompt_parts = [
        '<img src="https://cdn.example/tri.png" alt="ext">',
        '<img src="http://lighthouse.manipal.edu/content/http.png" alt="http">',
        '<img src="https://user:pass@lighthouse.manipal.edu/content/cred.png" alt="cred">',  # pragma: allowlist secret
        '<img src="https://lighthouse.manipal.edu:8443/content/port.png" alt="port">',
        '<img src="/d2l/lms/quizzing/user/attempt/x.png" alt="action">',
        '<img src="/D2L/LMS/Quizzing/user/x.png" alt="case-action">',
        '<img src="/d2l/lms/%71uizzing/x.png" alt="encoded-action">',
        '<img src="/d2l/logout" alt="logout">',
        '<img src="/d2l/x.d2l/y.png" alt="dot-d2l">',
        '<img src="/content/../fig.png" alt="dots">',
        '<img src="/content/ok.png#zoom" alt="ok">',
        '<img src="https://lighthouse.manipal.edu/content/abs.png?x=1#frag" alt="abs">',
        '<img src="https://LIGHTHOUSE.MANIPAL.EDU/content/upper.png?q=a&amp;b=2" alt="upper">',
        '<img src="/content/html.png" alt="html">',
        '<img src="/content/bmp.png" alt="bmp">',
        '<img src="/content/bad.png" alt="bad">',
        '<img src="https://lighthouse.manipal.edu:443/content/port443.png" alt="port443">',
        '<img src="https://lighthouse.manipal.edu:bad/content/badport.png" alt="badport">',
        '<img src="//cdn.example/proto.png" alt="proto">',
        '<img src="data:image/png;base64,iVBORw0KGgo=" alt="data">',
    ]
    prompt = "<p>" + "".join(prompt_parts) + "</p>"
    body = _page_body(_learner_question(1, _radios(1, ["o1", "o2"]), prompt=prompt))
    images_routes = {
        "/content/ok.png": _image_reply(PNG, "image/png"),
        "/content/abs.png": _image_reply(JPEG, "application/octet-stream"),
        "/content/upper.png": _image_reply(WEBP, "image/webp"),
        "/content/html.png": _image_reply(b"<html>not an image</html>", "text/html; charset=utf-8"),
        "/content/bmp.png": _image_reply(BMP, "image/png"),
        "/content/bad.png": _image_reply(b"not an image", "image/png"),
        "/content/port443.png": _image_reply(PNG, "image/png"),
    }
    out_dir = tc.root / "rule-images"
    _install_image_routes(tc, body, images_routes)
    result = tc.run(_images_args(directory=out_dir, json_output=True))
    tag = _assertion_label(tc, "images-url-rules", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    expected_entries = [
        _expected_entry(101, 1, "ext", error=REFUSE_IMAGE_SOURCE),
        _expected_entry(101, 2, "http", error=REFUSE_IMAGE_SOURCE),
        _expected_entry(101, 3, "cred", error=REFUSE_IMAGE_SOURCE),
        _expected_entry(101, 4, "port", error=REFUSE_IMAGE_SOURCE),
        _expected_entry(101, 5, "action", error=REFUSE_IMAGE_ROUTE),
        _expected_entry(101, 6, "case-action", error=REFUSE_IMAGE_ROUTE),
        _expected_entry(101, 7, "encoded-action", error=REFUSE_IMAGE_ROUTE),
        _expected_entry(101, 8, "logout", error=REFUSE_IMAGE_ROUTE),
        _expected_entry(101, 9, "dot-d2l", error=REFUSE_IMAGE_ROUTE),
        _expected_entry(101, 10, "dots", error=REFUSE_IMAGE_SOURCE),
        _expected_entry(
            101,
            11,
            "ok",
            path=str(out_dir / "question-1-image-11.png"),
            media_type="image/png",
        ),
        _expected_entry(
            101,
            12,
            "abs",
            path=str(out_dir / "question-1-image-12.jpg"),
            media_type="image/jpeg",
        ),
        _expected_entry(
            101,
            13,
            "upper",
            path=str(out_dir / "question-1-image-13.webp"),
            media_type="image/webp",
        ),
        _expected_entry(101, 14, "html", error=IMAGE_FAILED),
        _expected_entry(101, 15, "bmp", error=IMAGE_FAILED),
        _expected_entry(101, 16, "bad", error=IMAGE_FAILED),
        _expected_entry(
            101,
            17,
            "port443",
            path=str(out_dir / "question-1-image-17.png"),
            media_type="image/png",
        ),
        _expected_entry(101, 18, "badport", error=REFUSE_IMAGE_SOURCE),
        _expected_entry(101, 19, "proto", error=REFUSE_IMAGE_SOURCE),
        _expected_entry(101, 20, "data", error=REFUSE_IMAGE_SOURCE),
    ]
    expected = _expected_images(out_dir, expected_entries)
    if data != expected:
        raise AssertionError(f"{tag}: data mismatch: {data!r} != {expected!r}")
    expected_requests = [
        ("GET", WHOAMI_PATH),
        ("GET", _page_route(1)),
        ("GET", "/content/ok.png"),
        ("GET", "/content/abs.png?x=1"),
        ("GET", "/content/upper.png?q=a&b=2"),
        ("GET", "/content/html.png"),
        ("GET", "/content/bmp.png"),
        ("GET", "/content/bad.png"),
        ("GET", "/content/port443.png"),
    ]
    assert_requests(result, expected_requests, tag, cookies=cookies)
    for name, body_bytes in (
        ("question-1-image-11.png", PNG),
        ("question-1-image-12.jpg", JPEG),
        ("question-1-image-13.webp", WEBP),
        ("question-1-image-17.png", PNG),
    ):
        path = out_dir / name
        if path.read_bytes() != body_bytes:
            raise AssertionError(f"{tag}: {name} bytes mismatch")
        _assert_mode(path, 0o600, tag)
    if cursor_path.read_bytes() != before_raw:
        raise AssertionError(f"{tag}: images command changed the cursor")
    assert_no_secrets_in_result(result, secrets, tag)
    return {"images": len(expected_entries), "saved": 4}


@case(
    "ATT-10-attempt-images-private-files-symlink-fifo",
    "symlinked and FIFO image targets are refused without blocking while replaced files become private",
    "ATT-10",
)
def att_10_images_private_files(tc: Any) -> dict[str, Any]:
    cursor_path, cookies, secrets, _ = _start_cursor(tc)
    before_raw = cursor_path.read_bytes()
    prompt = (
        '<p><img src="/content/a.png" alt="a">'
        '<img src="/content/b.png" alt="b">'
        '<img src="/content/c.png" alt="c"></p>'
    )
    body = _page_body(_learner_question(1, _radios(1, ["o1", "o2"]), prompt=prompt))
    images_routes = {
        "/content/a.png": _image_reply(PNG, "image/png"),
        "/content/b.png": _image_reply(PNG, "image/png"),
        "/content/c.png": _image_reply(PNG, "image/png"),
    }
    out_dir = tc.root / "private-images"
    out_dir.mkdir()
    outside = tc.root / "outside-keep.txt"
    outside.write_bytes(b"KEEP_OUTSIDE")
    link = out_dir / "question-1-image-1.png"
    link.symlink_to(outside)
    fifo = out_dir / "question-1-image-2.png"
    os.mkfifo(fifo)
    replaced = out_dir / "question-1-image-3.png"
    replaced.write_bytes(b"OLD_CONTENT")
    replaced.chmod(0o644)
    _install_image_routes(tc, body, images_routes)
    result = tc.run(_images_args(directory=out_dir, json_output=True), timeout=15.0)
    tag = _assertion_label(tc, "images-private-files", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    expected = _expected_images(
        out_dir,
        [
            _expected_entry(101, 1, "a", error=IMAGE_NOT_SAVED),
            _expected_entry(101, 2, "b", error=IMAGE_NOT_SAVED),
            _expected_entry(
                101,
                3,
                "c",
                path=str(replaced),
                media_type="image/png",
            ),
        ],
    )
    if data != expected:
        raise AssertionError(f"{tag}: data mismatch: {data!r} != {expected!r}")
    if not link.is_symlink() or os.readlink(link) != str(outside):
        raise AssertionError(f"{tag}: symlink target was replaced")
    if outside.read_bytes() != b"KEEP_OUTSIDE":
        raise AssertionError(f"{tag}: symlink target was modified")
    if not stat.S_ISFIFO(os.lstat(fifo).st_mode):
        raise AssertionError(f"{tag}: FIFO was replaced")
    if replaced.read_bytes() != PNG:
        raise AssertionError(f"{tag}: replaced regular file bytes mismatch")
    _assert_mode(replaced, 0o600, tag)
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1)),
            ("GET", "/content/a.png"),
            ("GET", "/content/b.png"),
            ("GET", "/content/c.png"),
        ],
        tag,
        cookies=cookies,
    )
    if cursor_path.read_bytes() != before_raw:
        raise AssertionError(f"{tag}: images command changed the cursor")
    assert_no_secrets_in_result(result, secrets, tag)
    return {"symlink_refused": True, "fifo_refused": True, "replaced_mode": "0600"}


@case(
    "ATT-10-attempt-images-gates-and-errors",
    "cursor, account, lock, time-up, page and human refusal gates for images",
    "ATT-10",
)
def att_10_images_gates(tc: Any) -> dict[str, Any]:
    absent_path = tc.config / "learner-10-20.json"
    absent_lock = tc.config / "learner-10-20.lock"
    absent = tc.run(_images_args(json_output=True))
    _assert_start_error(
        tc,
        absent,
        "images-absent",
        classification=ASSERT_PARITY,
        native_code="refused",
        native_message=NOT_OPEN_MESSAGE,
        reference_message=NOT_OPEN_MESSAGE,
    )
    if absent.requests:
        raise AssertionError("images-absent contacted the fixture")
    if absent_path.exists():
        raise AssertionError("images-absent created a cursor")
    if not absent_lock.is_file():
        raise AssertionError("images-absent did not create the lock file")
    _assert_mode(absent_lock, 0o600, "images-absent")

    cursor_path, cookies, _secrets, _ = _start_cursor(tc)
    body = _page_body(_learner_question(1, _radios(1, ["o1", "o2"])))

    def _state(status: str, operation: str | None) -> Any:
        def mutate(state: dict[str, Any]) -> None:
            state["status"] = status
            state["operation"] = operation

        return mutate

    _install_image_routes(tc, body, None, whoami=9999)
    before_raw = cursor_path.read_bytes()
    before_state = _decrypt_cursor(tc, cursor_path)
    other = tc.run(_images_args(json_output=True))
    _assert_start_error(
        tc,
        other,
        "images-other-account",
        classification=ASSERT_PARITY,
        native_code="refused",
        native_message=OTHER_ACCOUNT_MESSAGE,
        reference_message=OTHER_ACCOUNT_MESSAGE,
    )
    assert_requests(other, [("GET", WHOAMI_PATH)], "images-other-account", cookies=cookies)
    if cursor_path.read_bytes() != before_raw:
        raise AssertionError("images-other-account changed the cursor")

    for label, status, operation, expected_message, message_class in (
        ("submitted", "submitted", None, SUBMITTED_MESSAGE, ASSERT_PARITY),
        ("uncertain-answer", "uncertain", "answer", SAVE_UNVERIFIED_MESSAGE, ASSERT_PARITY),
        (
            "uncertain-submit",
            "uncertain",
            "submit",
            SUBMIT_UNVERIFIED_MESSAGE,
            ASSERT_PARITY,
        ),
        ("uncertain-next", "uncertain", "next", REOPEN_MESSAGE, ASSERT_PARITY),
    ):
        _rewrite_cursor(tc, cursor_path, _state(status, operation))
        state_raw = cursor_path.read_bytes()
        _install_image_routes(tc, body, None)
        result = tc.run(_images_args(json_output=True))
        _assert_start_error(
            tc,
            result,
            f"images-{label}",
            classification=message_class,
            native_code="refused",
            native_message=expected_message,
            reference_message=expected_message,
        )
        assert_requests(
            result,
            [("GET", WHOAMI_PATH)],
            f"images-{label}",
            cookies=cookies,
        )
        if cursor_path.read_bytes() != state_raw:
            raise AssertionError(f"images-{label} changed the cursor")

    _rewrite_cursor(tc, cursor_path, _state("active", None))
    _install_image_routes(tc, body, None)
    lock_fd = os.open(
        tc.config / "learner-10-20.lock",
        os.O_RDWR | os.O_CREAT,
        0o600,
    )
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        busy = tc.run(_images_args(json_output=True))
        _assert_start_error(
            tc,
            busy,
            "images-busy-lock",
            classification=ASSERT_PARITY,
            native_code="refused",
            native_message=BUSY_LOCK_MESSAGE,
            reference_message=BUSY_LOCK_MESSAGE,
        )
        if busy.requests:
            raise AssertionError("images-busy-lock contacted the fixture")
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)

    def _expired_timer(state: dict[str, Any]) -> None:
        state["status"] = "active"
        state["operation"] = None
        state["timer"] = {
            "limit_seconds": 240,
            "ends_at": time.time() - 5.0,
            "clock_offset": 0.0,
            "auto_submit": True,
        }

    def _active_untimed(state: dict[str, Any]) -> None:
        state["status"] = "active"
        state["operation"] = None
        state["timer"] = None

    _rewrite_cursor(tc, cursor_path, _expired_timer)
    expired_raw = cursor_path.read_bytes()
    _install_image_routes(tc, body, None)
    timeup = tc.run(_images_args(json_output=True))
    _assert_start_error(
        tc,
        timeup,
        "images-time-up",
        classification=ASSERT_PARITY,
        native_code="validation",
        native_message=TIME_UP_MESSAGE,
        reference_message=TIME_UP_MESSAGE,
    )
    if timeup.requests:
        raise AssertionError("images-time-up contacted the fixture")
    if cursor_path.read_bytes() != expired_raw:
        raise AssertionError("images-time-up changed the cursor")

    _rewrite_cursor(tc, cursor_path, _active_untimed)
    active_raw = cursor_path.read_bytes()
    _install_image_routes(
        tc,
        body,
        None,
        page_reply=Reply(
            status=401,
            headers={"Content-Type": "text/html; charset=utf-8"},
            body=b"<html>sign in</html>",
        ),
    )
    expired_dir = tc.root / "page-expired-dir"
    page_expired = tc.run(_images_args(directory=expired_dir, json_output=True))
    _assert_start_error(
        tc,
        page_expired,
        "images-page-expired",
        classification=ASSERT_PARITY_MESSAGE_MAPPING,
        native_code="session_expired",
        native_message=NATIVE_SESSION_EXPIRED,
        reference_message=REFERENCE_SESSION_EXPIRED,
    )
    assert_requests(
        page_expired,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1))],
        "images-page-expired",
        cookies=cookies,
    )
    if expired_dir.exists():
        raise AssertionError("images-page-expired created the output directory")
    if cursor_path.read_bytes() != active_raw:
        raise AssertionError("images-page-expired changed the cursor")

    _install_image_routes(tc, b"<html><body>not a quiz page</body></html>", None)
    malformed = tc.run(_images_args(json_output=True))
    _assert_start_error(
        tc,
        malformed,
        "images-malformed-page",
        classification=ASSERT_PARITY,
        native_code="validation",
        native_message=NOT_CURRENT_MESSAGE,
        reference_message=NOT_CURRENT_MESSAGE,
    )
    assert_requests(
        malformed,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1))],
        "images-malformed-page",
        cookies=cookies,
    )
    if cursor_path.read_bytes() != active_raw:
        raise AssertionError("images-malformed-page changed the cursor")

    _install_image_routes(tc, body, None)
    out_missing = tc.root / "human-missing-dir"
    human_missing = tc.run(_images_args(question=999, directory=out_missing))
    expect_exit(human_missing, 1, "images-human-not-on-page")
    if human_missing.stdout != "":
        raise AssertionError(
            f"images-human-not-on-page wrote stdout: {human_missing.stdout[:200]!r}"
        )
    if human_missing.stderr.strip() != NOT_ON_PAGE_MESSAGE:
        raise AssertionError(
            f"images-human-not-on-page stderr mismatch: {human_missing.stderr[:300]!r}"
        )
    assert_requests(
        human_missing,
        [("GET", WHOAMI_PATH), ("GET", _page_route(1))],
        "images-human-not-on-page",
        cookies=cookies,
    )
    if out_missing.exists():
        raise AssertionError("images-human-not-on-page created the directory")
    if cursor_path.read_bytes() != active_raw:
        raise AssertionError("images-human-not-on-page changed the cursor")
    return {"gates": 8}


@case(
    "ATT-10-attempt-images-http-failures-and-redirects",
    "image HTTP status errors stop or stay per-image, session expiry stops, and redirects stay safe",
    "ATT-10",
)
def att_10_images_http_failures(tc: Any) -> dict[str, Any]:
    cursor_path, cookies, secrets, _ = _start_cursor(tc)
    before_raw = cursor_path.read_bytes()
    before_state = _decrypt_cursor(tc, cursor_path)
    body = _page_body(
        _learner_question(
            1,
            _radios(1, ["o1", "o2"]),
            prompt=(
                '<p><img src="/content/good.png" alt="good">'
                '<img src="/content/bad.png" alt="bad"></p>'
            ),
        )
    )
    good_route = {"/content/good.png": _image_reply(PNG, "image/png")}
    for label, status in (("404", 404), ("403", 403), ("429", 429), ("500", 500)):
        out_dir = tc.root / f"http-{label}"
        routes = {
            **good_route,
            "/content/bad.png": _image_reply(b"bad response", "text/plain", status=status),
        }
        _install_image_routes(tc, body, routes)
        result = tc.run(_images_args(directory=out_dir, json_output=True))
        tag = _assertion_label(tc, f"images-http-{label}", ASSERT_PARITY)
        data = parse_success(tc, result, tag)
        expected = _expected_images(
            out_dir,
            [
                _expected_entry(
                    101,
                    1,
                    "good",
                    path=str(out_dir / "question-1-image-1.png"),
                    media_type="image/png",
                ),
                _expected_entry(101, 2, "bad", error=IMAGE_FAILED),
            ],
        )
        if data != expected:
            raise AssertionError(f"{tag}: data mismatch: {data!r} != {expected!r}")
        if result.stderr != "":
            raise AssertionError(f"{tag}: unexpected stderr: {result.stderr[:300]!r}")
        assert_requests(
            result,
            [
                ("GET", WHOAMI_PATH),
                ("GET", _page_route(1)),
                ("GET", "/content/good.png"),
                ("GET", "/content/bad.png"),
            ],
            tag,
            cookies=cookies,
        )
        if (out_dir / "question-1-image-1.png").read_bytes() != PNG:
            raise AssertionError(f"{tag}: good image was not saved before the failure")
        if (out_dir / "question-1-image-2.png").exists():
            raise AssertionError(f"{tag}: failed image wrote a file")
        assert_no_secrets_in_result(result, secrets, tag)

    for label, headers, message_class in (
        (
            "401",
            {"Content-Type": "text/plain"},
            "session",
        ),
        (
            "login-redirect",
            {"Location": "/d2l/login", "Content-Type": "text/html"},
            "session",
        ),
    ):
        out_dir = tc.root / f"http-{label}"
        bad_reply = (
            Reply(status=401, headers=headers, body=b"sign in")
            if label == "401"
            else Reply(status=302, headers=headers, body=b"")
        )
        _install_image_routes(tc, body, {**good_route, "/content/bad.png": bad_reply})
        result = tc.run(_images_args(directory=out_dir, json_output=True))
        tag = f"images-http-{label}"
        _assert_start_error(
            tc,
            result,
            tag,
            classification=ASSERT_PARITY_MESSAGE_MAPPING,
            native_code="session_expired",
            native_message=NATIVE_SESSION_EXPIRED,
            reference_message=REFERENCE_SESSION_EXPIRED,
        )
        assert_requests(
            result,
            [
                ("GET", WHOAMI_PATH),
                ("GET", _page_route(1)),
                ("GET", "/content/good.png"),
                ("GET", "/content/bad.png"),
            ],
            tag,
            cookies=cookies,
        )
        if (out_dir / "question-1-image-1.png").read_bytes() != PNG:
            raise AssertionError(f"{tag}: good image was not saved before expiry")
        assert_no_secrets_in_result(result, secrets, tag)

    out_redirect = tc.root / "http-other-redirect"
    other_redirect = Reply(
        status=302,
        headers={
            "Location": "https://evil.example/secret?x=1",
            "Content-Type": "text/html",
        },
        body=b"",
    )
    _install_image_routes(
        tc, body, {**good_route, "/content/bad.png": other_redirect}
    )
    result = tc.run(_images_args(directory=out_redirect, json_output=True))
    tag = _assertion_label(tc, "images-http-other-redirect", ASSERT_PARITY)
    data = parse_success(tc, result, tag)
    expected = _expected_images(
        out_redirect,
        [
            _expected_entry(
                101,
                1,
                "good",
                path=str(out_redirect / "question-1-image-1.png"),
                media_type="image/png",
            ),
            _expected_entry(101, 2, "bad", error=IMAGE_FAILED),
        ],
    )
    if data != expected:
        raise AssertionError(f"{tag}: data mismatch: {data!r} != {expected!r}")
    assert_requests(
        result,
        [
            ("GET", WHOAMI_PATH),
            ("GET", _page_route(1)),
            ("GET", "/content/good.png"),
            ("GET", "/content/bad.png"),
        ],
        tag,
        cookies=cookies,
    )
    if "evil.example" in result.stdout + result.stderr:
        raise AssertionError(f"{tag}: redirect target leaked into output")
    if cursor_path.read_bytes() != before_raw or _decrypt_cursor(tc, cursor_path) != before_state:
        raise AssertionError(f"{tag}: HTTP failure scenarios changed the cursor")
    return {"status_failures": 4, "session_failures": 2, "other_redirect": 1}
