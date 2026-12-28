"""Reference comparison cases for download rows DL-01..DL-14."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .support import (
    ENROLLMENTS_PATH,
    MANIFEST_FILENAME_NATIVE,
    MANIFEST_FILENAME_REFERENCE,
    ORIGIN,
    SEMESTERS_PATH,
    SHA256_RE,
    Reply,
    TargetCase,
    assert_command_failure,
    assert_downloaded_modes,
    assert_error_stdout_empty,
    assert_file_bytes,
    assert_human_canonical_contains,
    assert_human_contains,
    assert_human_omits,
    assert_json_result,
    assert_manifest_0600,
    assert_multi_result,
    assert_no_secrets_in_result,
    assert_no_secrets_in_tree,
    assert_requests,
    assert_result_doc,
    assert_tree_files,
    assert_tree_unchanged,
    assert_usage_human,
    assert_usage_json,
    attachment_path,
    attachment_record,
    canonical_message,
    case_registry,
    config_path,
    default_download_root,
    dropbox_detail_path,
    dropbox_list_path,
    enrollment,
    enrollment_page,
    expect_exit,
    expect_no_stderr,
    expect_stdout_empty,
    file_reply,
    file_sha256,
    folder_record,
    install_routes,
    json_reply,
    manifest_entry,
    manifest_filename,
    module_record,
    objects_page,
    parse_result_doc,
    run_download,
    run_sync,
    seed_cookies,
    semesters_reply,
    sha256_hex,
    text_reply,
    toc_path,
    toc_reply,
    topic_file_path,
    topic_html_path,
    topic_record,
    tree_signature,
    write_course_config,
    write_manifest,
    write_manifest_text,
    write_raw_config,
    write_tree_file,
)

CASES, case = case_registry()

COURSE = 44347
COURSE_NAME = "Signals & Systems"


def _manifest_entry_shape(synced: Any) -> dict[str, Any]:
    if not isinstance(synced, dict):
        raise AssertionError(f"expected manifest JSON object, got {synced!r}")
    return synced


def _assert_manifest_entry(
    entry: Any,
    *,
    filename: str,
    content: bytes,
    last_modified: str,
    label: str,
) -> None:
    if not isinstance(entry, dict):
        raise AssertionError(f"{label}: manifest entry is not an object: {entry!r}")
    if set(entry) != {"sha256", "filename", "size", "downloaded_at", "last_modified"}:
        raise AssertionError(f"{label}: manifest entry keys mismatch: {sorted(entry)}")
    if entry["filename"] != filename:
        raise AssertionError(f"{label}: manifest filename mismatch: {entry['filename']!r}")
    if entry["sha256"] != sha256_hex(content) or not SHA256_RE.fullmatch(entry["sha256"]):
        raise AssertionError(f"{label}: manifest sha256 mismatch: {entry['sha256']!r}")
    if entry["size"] != len(content):
        raise AssertionError(f"{label}: manifest size mismatch: {entry['size']!r}")
    if entry["last_modified"] != last_modified:
        raise AssertionError(f"{label}: manifest last_modified mismatch: {entry['last_modified']!r}")
    if not isinstance(entry["downloaded_at"], str) or not entry["downloaded_at"].endswith("Z"):
        raise AssertionError(f"{label}: downloaded_at is not a UTC timestamp: {entry['downloaded_at']!r}")


# ---------------------------------------------------------------------------
# DL-01 — basic file download, manifest schema, fallback filename, human output
# ---------------------------------------------------------------------------

@case(
    "DL-01",
    "single-course file download, manifest schema, fallback name and human progress",
    "DL-01",
)
def dl_01_basic_download(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    out = tc.root / "out"
    # Larger than the client's 1 MiB and 16 MiB internal buffers.
    lecture = b"PDF content here \x00\xff binary" * (20 * 1024 * 1024 // 26)
    notes = b"notes body"
    fallback = b"no disposition \x01\xfe"
    lm_lecture = "2026-02-03T04:05:06Z"
    lm_notes = "2026-02-04T05:06:07Z"
    lm_fallback = "2026-02-05T06:07:08Z"

    toc = {
        "Modules": [
            module_record(
                "Unit 1",
                module_id=101,
                topics=[
                    topic_record(12345, "Lecture 1.pdf", last_modified=lm_lecture),
                    topic_record(12346, "No disposition", last_modified=lm_fallback),
                ],
                modules=[
                    module_record(
                        "Sub 2",
                        module_id=102,
                        topics=[topic_record(12347, "notes.txt", last_modified=lm_notes)],
                    )
                ],
            )
        ]
    }
    routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(COURSE, COURSE_NAME, "SIG-1")])
        ),
        ("GET", toc_path(COURSE)): toc_reply(toc["Modules"]),
        ("GET", topic_file_path(COURSE, 12345)): file_reply(
            lecture,
            filename="Lecture%201.pdf",
            headers={"Last-Modified": "Wed, 21 Oct 2015 07:28:00 GMT"},
        ),
        ("GET", topic_file_path(COURSE, 12346)): file_reply(fallback),
        ("GET", topic_file_path(COURSE, 12347)): file_reply(notes, filename="notes.txt"),
    }
    install_routes(tc, routes)
    course_dir = out / f"{COURSE_NAME}-{COURSE}"
    manifest_path = course_dir / manifest_filename(tc)

    expected_requests = [
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/toc"),
        ("GET", ENROLLMENTS_PATH),
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/topics/12347/file"),
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/topics/12345/file"),
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/topics/12346/file"),
    ]
    expected_json = {
        "course_id": COURSE,
        "course_name": COURSE_NAME,
        "folder": str(course_dir),
        "manifest": str(manifest_path),
        "downloaded": [
            {
                "topic_id": "12347",
                "filename": "notes.txt",
                "size": len(notes),
                "path": "Unit 1/Sub 2/notes.txt",
            },
            {
                "topic_id": "12345",
                "filename": "Lecture 1.pdf",
                "size": len(lecture),
                "path": "Unit 1/Lecture 1.pdf",
            },
            {
                "topic_id": "12346",
                "filename": "topic_12346",
                "size": len(fallback),
                "path": "Unit 1/topic_12346",
            },
        ],
        "errors": [],
    }

    result = run_download(tc, [str(COURSE), "-o", str(out), "--json"])
    assert_json_result(
        tc,
        result,
        expected_json,
        label="DL-01 json",
        cookies=cookies,
        secrets=secrets,
        requests=expected_requests,
    )

    # On-disk content and manifest schema.
    assert_file_bytes(course_dir / "Unit 1" / "Sub 2" / "notes.txt", notes, "DL-01 notes")
    assert_file_bytes(course_dir / "Unit 1" / "Lecture 1.pdf", lecture, "DL-01 lecture")
    assert_file_bytes(course_dir / "Unit 1" / "topic_12346", fallback, "DL-01 fallback")
    manifest_path = assert_manifest_0600(course_dir, filename=manifest_filename(tc))
    manifest = _manifest_entry_shape(json.loads(manifest_path.read_text(encoding="utf-8")))
    if set(manifest) != {"12345", "12346", "12347"}:
        raise AssertionError(f"DL-01 manifest keys mismatch: {sorted(manifest)}")
    _assert_manifest_entry(
        manifest["12347"], filename="notes.txt", content=notes, last_modified=lm_notes, label="DL-01 m12347"
    )
    _assert_manifest_entry(
        manifest["12345"],
        filename="Lecture 1.pdf",
        content=lecture,
        last_modified=lm_lecture,
        label="DL-01 m12345",
    )
    _assert_manifest_entry(
        manifest["12346"],
        filename="topic_12346",
        content=fallback,
        last_modified=lm_fallback,
        label="DL-01 m12346",
    )
    assert_downloaded_modes(course_dir, "DL-01")
    assert_no_secrets_in_tree(course_dir, secrets, "DL-01 output tree")
    assert_no_secrets_in_result(result, secrets, "DL-01 json")

    # Human mode with --output-dir alias: reference text, not a table or JSON.
    human_out = tc.root / "out-human"
    routes_h = dict(routes)
    routes_h[("GET", topic_file_path(COURSE, 12345))] = file_reply(
        lecture, filename="Lecture%201.pdf"
    )
    install_routes(tc, routes_h)
    human = run_download(tc, [str(COURSE), "--output-dir", str(human_out)])
    assert_human_contains(
        human,
        [
            "  [1/3] Unit 1/Sub 2/notes.txt (0 KB)",
            f"  [2/3] Unit 1/Lecture 1.pdf ({len(lecture) / 1024:.0f} KB)",
            "  [3/3] Unit 1/topic_12346 (0 KB)",
            f"Done: 3/3 files downloaded to {human_out / f'{COURSE_NAME}-{COURSE}'}",
        ],
        "DL-01 human",
    )
    expect_no_stderr(human, "DL-01 human")
    assert_requests(human, expected_requests, "DL-01 human", cookies=cookies)
    assert_no_secrets_in_result(human, secrets, "DL-01 human")
    if human.stdout.lstrip().startswith("{"):
        raise AssertionError("DL-01 human output unexpectedly printed JSON")

    # Empty course: exit 0, no files/dirs/manifest, exact JSON and human text.
    # TOC + enrollments only (no body route).
    empty_routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(COURSE, COURSE_NAME, "SIG-1")])
        ),
        ("GET", toc_path(COURSE)): toc_reply([]),
    }
    install_routes(tc, empty_routes)
    empty_out = tc.root / "out-empty"
    empty_requests = [
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/toc"),
        ("GET", ENROLLMENTS_PATH),
    ]
    empty_json = run_download(tc, [str(COURSE), "-o", str(empty_out), "--json"])
    assert_json_result(
        tc,
        empty_json,
        {
            "course_id": COURSE,
            "course_name": COURSE_NAME,
            "folder": str(empty_out / f"{COURSE_NAME}-{COURSE}"),
            "errors": [],
            "manifest": str(empty_out / f"{COURSE_NAME}-{COURSE}" / manifest_filename(tc)),
            "downloaded": [],
        },
        label="DL-01 empty json",
        cookies=cookies,
        secrets=secrets,
        requests=empty_requests,
    )
    if empty_out.exists():
        raise AssertionError("DL-01 empty course created the output root")
    empty_human = run_download(tc, [str(COURSE), "-o", str(empty_out)])
    assert_human_contains(empty_human, ["No downloadable files found."], "DL-01 empty human")
    expect_no_stderr(empty_human, "DL-01 empty human")
    assert_requests(empty_human, empty_requests, "DL-01 empty human", cookies=cookies)
    if empty_out.exists():
        raise AssertionError("DL-01 empty human run created the output root")

    return {"requests": len(expected_requests), "downloaded": 3}


def _simple_course_routes(
    course: int = COURSE,
    name: str = COURSE_NAME,
    *,
    topic_id: int = 12345,
    module_title: str = "Unit",
    topic_title: str = "File",
    filename: str | None = "file.pdf",
    content: bytes = b"data",
    type_identifier: str = "File",
    last_modified: str = "2026-01-01T00:00:00Z",
) -> dict[tuple[str, str], Any]:
    return {
        ("GET", ENROLLMENTS_PATH): json_reply(enrollment_page([enrollment(course, name, "C1")])),
        ("GET", toc_path(course)): toc_reply(
            [
                module_record(
                    module_title,
                    module_id=1,
                    topics=[
                        topic_record(
                            topic_id,
                            topic_title,
                            type_identifier=type_identifier,
                            last_modified=last_modified,
                        )
                    ],
                )
            ]
        ),
        ("GET", topic_file_path(course, topic_id)): file_reply(content, filename=filename),
    }


def _download_document(
    course: int,
    name: str,
    folder: Path,
    manifest_path: Path,
    downloaded: list[dict[str, Any]],
    errors: list[dict[str, Any]] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "course_id": course,
        "course_name": name,
        "folder": str(folder),
        "manifest": str(manifest_path),
        "downloaded": downloaded,
        "errors": [] if errors is None else errors,
    }
    doc.update(extra)
    return doc


# ---------------------------------------------------------------------------
# DL-02 — content type selection, HTML extraction, unknown type warnings
# ---------------------------------------------------------------------------

@case(
    "DL-02",
    "content types file/html selection, HTML rich-text extraction, unknown warnings",
    "DL-02",
)
def dl_02_types_and_html(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    out = tc.root / "out"
    html_one = b"<p>Hello</p>"
    html_two = b"<i>top</i>"
    slides = b"slides-bytes"
    toc_modules = [
        module_record(
            "Week 1",
            module_id=201,
            topics=[
                topic_record(2001, "Slides", type_identifier="File", last_modified="2026-03-01T00:00:00Z"),
                topic_record(2002, "Reading Page", type_identifier="Html", last_modified="2026-03-02T00:00:00Z"),
                topic_record(
                    2003,
                    "Video Link",
                    type_identifier="Link",
                    url="https://video.invalid/secret-path",
                    last_modified="2026-03-03T00:00:00Z",
                ),
                topic_record(2006, "Top Level", type_identifier="Html", last_modified="2026-03-04T00:00:00Z"),
            ],
        )
    ]
    routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(enrollment_page([enrollment(COURSE, COURSE_NAME, "SIG-1")])),
        ("GET", toc_path(COURSE)): toc_reply(toc_modules),
        ("GET", topic_file_path(COURSE, 2001)): file_reply(slides, filename="slides.pdf"),
        ("GET", topic_html_path(COURSE, 2002)): json_reply(
            {"Title": "Reading Page", "Body": {"Text": html_one.decode()}}
        ),
        ("GET", topic_html_path(COURSE, 2006)): json_reply(
            {"Title": "Top Level", "Html": html_two.decode()}
        ),
    }
    install_routes(tc, routes)
    course_dir = out / f"{COURSE_NAME}-{COURSE}"
    manifest_path = course_dir / manifest_filename(tc)
    requests = [
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/toc"),
        ("GET", ENROLLMENTS_PATH),
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/topics/2001/file"),
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/topics/2002"),
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/topics/2006"),
    ]
    expected = _download_document(
        COURSE,
        COURSE_NAME,
        course_dir,
        manifest_path,
        [
            {
                "topic_id": "2001",
                "filename": "slides.pdf",
                "size": len(slides),
                "path": "Week 1/slides.pdf",
            },
            {
                "topic_id": "2002",
                "filename": "Reading Page.html",
                "size": len(html_one),
                "path": "Week 1/Reading Page.html",
            },
            {
                "topic_id": "2006",
                "filename": "Top Level.html",
                "size": len(html_two),
                "path": "Week 1/Top Level.html",
            },
        ],
    )
    result = run_download(tc, [str(COURSE), "-o", str(out), "--types", "file,html", "--json"])
    assert_result_doc(
        tc,
        result,
        expected,
        label="DL-02 file,html json",
        cookies=cookies,
        secrets=secrets,
        requests=requests,
        forbidden=["secret-path"],
    )
    assert_file_bytes(course_dir / "Week 1" / "slides.pdf", slides, "DL-02 slides")
    assert_file_bytes(course_dir / "Week 1" / "Reading Page.html", html_one, "DL-02 html body")
    assert_file_bytes(course_dir / "Week 1" / "Top Level.html", html_two, "DL-02 top html")
    manifest_path = assert_manifest_0600(course_dir, filename=manifest_filename(tc))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if set(manifest) != {"2001", "2002", "2006"}:
        raise AssertionError(f"DL-02 manifest keys mismatch: {sorted(manifest)}")
    _assert_manifest_entry(
        manifest["2002"],
        filename="Reading Page.html",
        content=html_one,
        last_modified="2026-03-02T00:00:00Z",
        label="DL-02 manifest html",
    )
    assert_downloaded_modes(course_dir, "DL-02")
    assert_no_secrets_in_tree(course_dir, secrets, "DL-02 tree")

    # --types file: no HTML topic fetch, no link fetch.
    out_file = tc.root / "out-file"
    file_requests = [
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/toc"),
        ("GET", ENROLLMENTS_PATH),
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/topics/2001/file"),
    ]
    file_expected = _download_document(
        COURSE,
        COURSE_NAME,
        out_file / f"{COURSE_NAME}-{COURSE}",
        out_file / f"{COURSE_NAME}-{COURSE}" / manifest_filename(tc),
        [
            {
                "topic_id": "2001",
                "filename": "slides.pdf",
                "size": len(slides),
                "path": "Week 1/slides.pdf",
            }
        ],
    )
    file_only = run_download(tc, [str(COURSE), "-o", str(out_file), "--types", "file", "--json"])
    assert_result_doc(
        tc,
        file_only,
        file_expected,
        label="DL-02 file only",
        cookies=cookies,
        secrets=secrets,
        requests=file_requests,
        forbidden=["secret-path"],
    )

    # --types html: only HTML topics fetched.
    out_html = tc.root / "out-html"
    html_requests = [
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/toc"),
        ("GET", ENROLLMENTS_PATH),
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/topics/2002"),
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/topics/2006"),
    ]
    html_expected = _download_document(
        COURSE,
        COURSE_NAME,
        out_html / f"{COURSE_NAME}-{COURSE}",
        out_html / f"{COURSE_NAME}-{COURSE}" / manifest_filename(tc),
        expected["downloaded"][1:],
    )
    html_only = run_download(tc, [str(COURSE), "-o", str(out_html), "--types", "html", "--json"])
    assert_result_doc(
        tc,
        html_only,
        html_expected,
        label="DL-02 html only",
        cookies=cookies,
        secrets=secrets,
        requests=html_requests,
    )

    # Unknown safe token warns on stderr; stdout stays one JSON document.
    out_warn = tc.root / "out-warn"
    warn_expected = _download_document(
        COURSE,
        COURSE_NAME,
        out_warn / f"{COURSE_NAME}-{COURSE}",
        out_warn / f"{COURSE_NAME}-{COURSE}" / manifest_filename(tc),
        [
            {
                "topic_id": "2001",
                "filename": "slides.pdf",
                "size": len(slides),
                "path": "Week 1/slides.pdf",
            }
        ],
    )
    warned = run_download(tc, [str(COURSE), "-o", str(out_warn), "--types", "file,bogus", "--json"])
    assert_result_doc(
        tc,
        warned,
        warn_expected,
        label="DL-02 unknown type",
        cookies=cookies,
        secrets=secrets,
        requests=file_requests,
        stderr_empty=False,
        stderr_fragments=["Warning: Unknown content type: bogus"],
    )
    assert_no_secrets_in_result(warned, secrets, "DL-02 unknown type")

    # Unsafe unknown token is replaced without echoing the token.
    out_unsafe = tc.root / "out-unsafe"
    unsafe_expected = _download_document(
        COURSE,
        COURSE_NAME,
        out_unsafe / f"{COURSE_NAME}-{COURSE}",
        out_unsafe / f"{COURSE_NAME}-{COURSE}" / manifest_filename(tc),
        [
            {
                "topic_id": "2001",
                "filename": "slides.pdf",
                "size": len(slides),
                "path": "Week 1/slides.pdf",
            }
        ],
    )
    generic_warning = run_download(
        tc,
        [str(COURSE), "-o", str(out_unsafe), "--types", "file,password hunterabcdef", "--json"],
    )
    assert_result_doc(
        tc,
        generic_warning,
        unsafe_expected,
        label="DL-02 unsafe unknown type",
        cookies=cookies,
        secrets=secrets,
        stderr_empty=False,
        stderr_fragments=["Warning: Ignored unsupported content type."],
        forbidden=["hunterabcdef"],
    )
    assert_no_secrets_in_result(generic_warning, secrets, "DL-02 unsafe warning")

    # Invalid HTML shape becomes a bounded per-topic error, no file/manifest.
    bad_routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(enrollment_page([enrollment(COURSE, COURSE_NAME, "SIG-1")])),
        ("GET", toc_path(COURSE)): toc_reply(
            [
                module_record(
                    "Bad",
                    module_id=202,
                    topics=[topic_record(2005, "Broken", type_identifier="Html")],
                )
            ]
        ),
        ("GET", topic_html_path(COURSE, 2005)): json_reply(
            {"Title": "Broken", "Body": {"Unknown": {"x": 1}}}
        ),
    }
    install_routes(tc, bad_routes)
    out_bad = tc.root / "out-bad"
    bad_expected = _download_document(
        COURSE,
        COURSE_NAME,
        out_bad / f"{COURSE_NAME}-{COURSE}",
        out_bad / f"{COURSE_NAME}-{COURSE}" / manifest_filename(tc),
        [],
        errors=[{"topic_id": "2005", "error": "Command failed."}],
    )
    bad = run_download(tc, [str(COURSE), "-o", str(out_bad), "--types", "html", "--json"])
    assert_result_doc(
        tc,
        bad,
        bad_expected,
        label="DL-02 bad html shape",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", f"/d2l/api/le/1.93/{COURSE}/content/toc"),
            ("GET", ENROLLMENTS_PATH),
            ("GET", f"/d2l/api/le/1.93/{COURSE}/content/topics/2005"),
        ],
    )
    if (out_bad / f"{COURSE_NAME}-{COURSE}").exists():
        raise AssertionError("DL-02 bad HTML shape wrote a course directory")
    return {"topics": 3, "warnings": 2}


# ---------------------------------------------------------------------------
# DL-03 — dry run plan, zero writes, read-only auth, path errors as JSON
# ---------------------------------------------------------------------------

@case(
    "DL-03",
    "dry-run plan array and human output, no bodies or writes, plan path error",
    "DL-03",
)
def dl_03_dry_run(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    toc_modules = [
        module_record(
            "Unit 1",
            module_id=301,
            topics=[
                topic_record(12345, "Lecture 1.pdf", last_modified="2026-04-01T00:00:00Z"),
                topic_record(12346, "Notes", last_modified="2026-04-02T00:00:00Z"),
            ],
        )
    ]
    routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(enrollment_page([enrollment(COURSE, COURSE_NAME, "SIG-1")])),
        ("GET", toc_path(COURSE)): toc_reply(toc_modules),
        ("GET", topic_file_path(COURSE, 12345)): file_reply(b"lecture", filename="Lecture 1.pdf"),
        ("GET", topic_file_path(COURSE, 12346)): file_reply(b"notes", filename="notes.txt"),
    }
    install_routes(tc, routes)
    out = tc.root / "out"
    course_dir = out / f"{COURSE_NAME}-{COURSE}"
    plan_requests = [
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/toc"),
        ("GET", ENROLLMENTS_PATH),
    ]
    expected_plan = [
        {"topic_id": 12345, "title": "Lecture 1.pdf", "path": "Unit 1/Lecture 1.pdf"},
        {"topic_id": 12346, "title": "Notes", "path": "Unit 1/Notes"},
    ]
    config_before = tree_signature(tc.config)
    home_before = tree_signature(tc.home)
    cwd_before = tree_signature(tc.cwd)
    result = run_download(tc, [str(COURSE), "-o", str(out), "--dry-run", "--json"])
    assert_result_doc(
        tc,
        result,
        expected_plan,
        label="DL-03 dry-run json",
        cookies=cookies,
        secrets=secrets,
        requests=plan_requests,
    )
    if out.exists():
        raise AssertionError("DL-03 dry run created the output root")
    assert_tree_unchanged(tc.config, config_before, "DL-03 config")
    assert_tree_unchanged(tc.home, home_before, "DL-03 home")
    assert_tree_unchanged(tc.cwd, cwd_before, "DL-03 cwd")

    # Human dry run, including the assignments note without any list call.
    out_h = tc.root / "out-human"
    human_dest = out_h / f"{COURSE_NAME}-{COURSE}"
    human = run_download(tc, [str(COURSE), "-o", str(out_h), "--dry-run", "--include-assignments"])
    expected_human = (
        f"Would download 2 files to {human_dest}/\n\n"
        "  [12345] Lecture 1.pdf\n"
        "  [12346] Notes\n"
        "\n  (Assignment downloads not shown in dry-run)\n"
    )
    if human.stdout != expected_human:
        raise AssertionError(f"DL-03 human plan mismatch: {human.stdout!r}")
    expect_no_stderr(human, "DL-03 human")
    expect_exit(human, 0, "DL-03 human")
    assert_requests(human, plan_requests, "DL-03 human", cookies=cookies)
    if out_h.exists():
        raise AssertionError("DL-03 human dry run created the output root")
    assert_no_secrets_in_result(human, secrets, "DL-03 human")
    assert_tree_unchanged(tc.config, config_before, "DL-03 config after human")

    # A local path error in dry run still returns a command-shaped JSON object.
    out_err = tc.root / "out-err"
    out_err.mkdir(mode=0o700)
    target = out_err / "real-plan-target"
    target.mkdir(mode=0o700)
    course_dir_link = out_err / f"{COURSE_NAME}-{COURSE}"
    course_dir_link.symlink_to(target)
    target_before = tree_signature(target)
    plan_error = run_download(tc, [str(COURSE), "-o", str(out_err), "--dry-run", "--json"])
    assert_result_doc(
        tc,
        plan_error,
        {
            "course_id": COURSE,
            "course_name": COURSE_NAME,
            "folder": str(course_dir_link),
            "planned": [],
            "errors": [{"error": "Course destination is a symlink; no files were written."}],
        },
        label="DL-03 dry-run path error",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=plan_requests,
    )
    assert_tree_unchanged(target, target_before, "DL-03 path error target")
    if course_dir_link.is_symlink() is False:
        raise AssertionError("DL-03 path error replaced the symlink")

    # Human plan failure prints the diagnostic to stderr and exits 1.
    human_err = run_download(tc, [str(COURSE), "-o", str(out_err), "--dry-run"])
    expect_exit(human_err, 1, "DL-03 human plan failure")
    if human_err.stdout != f"Would download 2 files to {course_dir_link}/\n\n\n":
        raise AssertionError(f"DL-03 human plan failure stdout mismatch: {human_err.stdout!r}")
    if "  FAILED: Course destination is a symlink; no files were written." not in human_err.stderr:
        raise AssertionError(f"DL-03 human plan failure stderr mismatch: {human_err.stderr!r}")
    assert_requests(human_err, plan_requests, "DL-03 human plan failure", cookies=cookies)
    return {"planned": 2}


# ---------------------------------------------------------------------------
# DL-04 — force replaces manifest metadata, re-downloads, deletes nothing
# ---------------------------------------------------------------------------

@case(
    "DL-04",
    "force rebuilds manifest from successes, overwrites live files, keeps unrelated files",
    "DL-04",
)
def dl_04_force(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    out = tc.root / "out"
    course_dir = out / f"{COURSE_NAME}-{COURSE}"
    manifest_path = course_dir / manifest_filename(tc)

    def routes_for(lecture: bytes, notes: bytes, stamp: str) -> dict[tuple[str, str], Any]:
        return {
            ("GET", ENROLLMENTS_PATH): json_reply(enrollment_page([enrollment(COURSE, COURSE_NAME, "SIG-1")])),
            ("GET", toc_path(COURSE)): toc_reply(
                [
                    module_record(
                        "Unit",
                        module_id=401,
                        topics=[
                            topic_record(12345, "Lecture", last_modified=stamp),
                            topic_record(12346, "Notes", last_modified=stamp),
                        ],
                    )
                ]
            ),
            ("GET", topic_file_path(COURSE, 12345)): file_reply(lecture, filename="Lecture.pdf"),
            ("GET", topic_file_path(COURSE, 12346)): file_reply(notes),
        }

    old_lecture, old_notes = b"old-lecture", b"old-notes"
    install_routes(tc, routes_for(old_lecture, old_notes, "2026-05-01T00:00:00Z"))
    initial = run_download(tc, [str(COURSE), "-o", str(out), "--json"])
    expect_exit(initial, 0, "DL-04 initial")
    assert_file_bytes(course_dir / "Unit" / "Lecture.pdf", old_lecture, "DL-04 initial lecture")
    assert_file_bytes(course_dir / "Unit" / "topic_12346", old_notes, "DL-04 initial notes")

    # Seed unrelated manifest entries and unrelated local files.
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    manifest["99999"] = manifest_entry("gone.pdf", b"gone-bytes", last_modified="2025-01-01T00:00:00Z")
    manifest["assignment_7_8"] = manifest_entry(
        "hw.pdf", b"hw-bytes", last_modified="", path="Assignments/HW/hw.pdf"
    )
    write_manifest(course_dir, manifest, filename=manifest_filename(tc))
    keep = write_tree_file(course_dir, "keep.txt", b"keep-me")
    orphan_local = write_tree_file(course_dir, "Unit/gone.pdf", b"gone-bytes")
    keep_before = keep.read_bytes()
    orphan_before = orphan_local.read_bytes()

    new_lecture, new_notes = b"new-lecture-bytes", b"new-notes"
    install_routes(tc, routes_for(new_lecture, new_notes, "2026-05-02T00:00:00Z"))
    requests = [
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/toc"),
        ("GET", ENROLLMENTS_PATH),
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/topics/12345/file"),
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/topics/12346/file"),
    ]
    expected = _download_document(
        COURSE,
        COURSE_NAME,
        course_dir,
        manifest_path,
        [
            {
                "topic_id": "12345",
                "filename": "Lecture.pdf",
                "size": len(new_lecture),
                "path": "Unit/Lecture.pdf",
            },
            {
                "topic_id": "12346",
                "filename": "topic_12346",
                "size": len(new_notes),
                "path": "Unit/topic_12346",
            },
        ],
    )
    forced = run_download(tc, [str(COURSE), "-o", str(out), "--force", "--json"])
    assert_result_doc(
        tc,
        forced,
        expected,
        label="DL-04 force json",
        cookies=cookies,
        secrets=secrets,
        requests=requests,
    )
    assert_file_bytes(course_dir / "Unit" / "Lecture.pdf", new_lecture, "DL-04 forced lecture")
    assert_file_bytes(course_dir / "Unit" / "topic_12346", new_notes, "DL-04 forced notes")
    assert_file_bytes(keep, keep_before, "DL-04 unrelated file")
    assert_file_bytes(orphan_local, orphan_before, "DL-04 orphan local file")
    manifest_path = assert_manifest_0600(course_dir, filename=manifest_filename(tc))
    rebuilt = _manifest_entry_shape(json.loads(manifest_path.read_text(encoding="utf-8")))
    if set(rebuilt) != {"12345", "12346"}:
        raise AssertionError(f"DL-04 force manifest keys mismatch: {sorted(rebuilt)}")
    _assert_manifest_entry(
        rebuilt["12345"],
        filename="Lecture.pdf",
        content=new_lecture,
        last_modified="2026-05-02T00:00:00Z",
        label="DL-04 m12345",
    )
    _assert_manifest_entry(
        rebuilt["12346"],
        filename="topic_12346",
        content=new_notes,
        last_modified="2026-05-02T00:00:00Z",
        label="DL-04 m12346",
    )
    assert_downloaded_modes(course_dir, "DL-04")

    # Human force output and counts.
    human = run_download(tc, [str(COURSE), "-o", str(out), "--force"])
    expected_human = (
        "  [1/2] Unit/Lecture.pdf (0 KB)\n"
        "  [2/2] Unit/topic_12346 (0 KB)\n"
        f"\nDone: 2/2 files downloaded to {course_dir}\n"
    )
    if human.stdout != expected_human:
        raise AssertionError(f"DL-04 human force mismatch: {human.stdout!r}")
    expect_no_stderr(human, "DL-04 human")
    expect_exit(human, 0, "DL-04 human")
    assert_requests(human, requests, "DL-04 human", cookies=cookies)

    # force + dry-run plans only and mutates nothing.
    manifest_before = manifest_path.read_bytes()
    tree_before = tree_signature(course_dir)
    plan = run_download(tc, [str(COURSE), "-o", str(out), "--force", "--dry-run", "--json"])
    assert_result_doc(
        tc,
        plan,
        [
            {"topic_id": 12345, "title": "Lecture", "path": "Unit/Lecture"},
            {"topic_id": 12346, "title": "Notes", "path": "Unit/Notes"},
        ],
        label="DL-04 force dry-run",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", f"/d2l/api/le/1.93/{COURSE}/content/toc"),
            ("GET", ENROLLMENTS_PATH),
        ],
    )
    assert_tree_unchanged(course_dir, tree_before, "DL-04 force dry-run tree")
    if manifest_path.read_bytes() != manifest_before:
        raise AssertionError("DL-04 force dry-run changed manifest bytes")

    # Force with an empty type selection replaces the manifest with {}.
    empty_routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(enrollment_page([enrollment(COURSE, COURSE_NAME, "SIG-1")])),
        ("GET", toc_path(COURSE)): toc_reply(
            [
                module_record(
                    "Links",
                    module_id=402,
                    topics=[topic_record(12999, "Link", type_identifier="Link")],
                )
            ]
        ),
    }
    install_routes(tc, empty_routes)
    empty = run_download(
        tc, [str(COURSE), "-o", str(out), "--force", "--types", "html", "--json"]
    )
    assert_result_doc(
        tc,
        empty,
        _download_document(COURSE, COURSE_NAME, course_dir, manifest_path, []),
        label="DL-04 force empty selection",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", f"/d2l/api/le/1.93/{COURSE}/content/toc"),
            ("GET", ENROLLMENTS_PATH),
        ],
    )
    manifest_path = assert_manifest_0600(course_dir, filename=manifest_filename(tc))
    if manifest_path.read_text(encoding="utf-8") != "{}":
        raise AssertionError(f"DL-04 force empty manifest mismatch: {manifest_path.read_text()!r}")
    assert_file_bytes(course_dir / "Unit" / "Lecture.pdf", new_lecture, "DL-04 kept after empty force")

    # Force with an empty selection and no manifest creates no directory.
    out_missing = tc.root / "out-missing"
    missing_dir = out_missing / f"{COURSE_NAME}-{COURSE}"
    missing_manifest = missing_dir / manifest_filename(tc)
    missing = run_download(
        tc, [str(COURSE), "-o", str(out_missing), "--force", "--types", "html", "--json"]
    )
    assert_result_doc(
        tc,
        missing,
        _download_document(COURSE, COURSE_NAME, missing_dir, missing_manifest, []),
        label="DL-04 force empty missing manifest",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", f"/d2l/api/le/1.93/{COURSE}/content/toc"),
            ("GET", ENROLLMENTS_PATH),
        ],
    )
    if out_missing.exists():
        raise AssertionError("DL-04 force empty missing manifest created the output root")
    return {"force_downloads": 2}


# ---------------------------------------------------------------------------
# DL-05 — output root validation, default root, safe names, destination bounds
# ---------------------------------------------------------------------------

@case(
    "DL-05",
    "output root validation, tilde/default roots, safe course folder and destination bounds",
    "DL-05",
)
def dl_05_output_root_and_naming(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    content = b"data-bytes"
    install_routes(tc, _simple_course_routes(content=content))
    simple_requests = [
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/toc"),
        ("GET", ENROLLMENTS_PATH),
        ("GET", f"/d2l/api/le/1.93/{COURSE}/content/topics/12345/file"),
    ]
    simple_downloaded = [
        {"topic_id": "12345", "filename": "file.pdf", "size": len(content), "path": "Unit/file.pdf"}
    ]

    # Tilde expansion under the isolated HOME.
    tilde_out = tc.home / "custom-out"
    tilde_dir = tilde_out / f"{COURSE_NAME}-{COURSE}"
    tilde = run_download(tc, [str(COURSE), "-o", "~/custom-out", "--json"])
    assert_result_doc(
        tc,
        tilde,
        _download_document(
            COURSE, COURSE_NAME, tilde_dir, tilde_dir / manifest_filename(tc), simple_downloaded
        ),
        label="DL-05 tilde root",
        cookies=cookies,
        secrets=secrets,
        requests=simple_requests,
    )
    assert_file_bytes(tilde_dir / "Unit" / "file.pdf", content, "DL-05 tilde file")

    # Default download root (~/Downloads/lighthouse, or ~/Downloads/lh native).
    default_root = default_download_root(tc)
    default_dir = default_root / f"{COURSE_NAME}-{COURSE}"
    default = run_download(tc, [str(COURSE), "--json"])
    assert_result_doc(
        tc,
        default,
        _download_document(
            COURSE, COURSE_NAME, default_dir, default_dir / manifest_filename(tc), simple_downloaded
        ),
        label="DL-05 default root",
        cookies=cookies,
        secrets=secrets,
        requests=simple_requests,
    )
    assert_file_bytes(default_dir / "Unit" / "file.pdf", content, "DL-05 default file")

    # Neutral names containing 'session'/'pass' are allowed.
    neutral_out = tc.root / "Session planning"
    neutral_dir = neutral_out / f"{COURSE_NAME}-{COURSE}"
    neutral = run_download(tc, [str(COURSE), "-o", str(neutral_out), "--json"])
    assert_result_doc(
        tc,
        neutral,
        _download_document(
            COURSE, COURSE_NAME, neutral_dir, neutral_dir / manifest_filename(tc), simple_downloaded
        ),
        label="DL-05 neutral root",
        cookies=cookies,
        secrets=secrets,
        requests=simple_requests,
    )
    for neutral_name in ("Session Notes", "Pass 1"):
        plan = run_download(
            tc, [str(COURSE), "-o", str(tc.root / neutral_name), "--dry-run", "--json"]
        )
        assert_result_doc(
            tc,
            plan,
            [
                {"topic_id": 12345, "title": "File", "path": "Unit/File"},
            ],
            label=f"DL-05 neutral plan {neutral_name}",
            cookies=cookies,
            secrets=secrets,
            requests=[
                ("GET", f"/d2l/api/le/1.93/{COURSE}/content/toc"),
                ("GET", ENROLLMENTS_PATH),
            ],
        )

    # Output-root validation failures happen before any request.
    real_dir = tc.root / "real-dir"
    real_dir.mkdir(mode=0o700)
    link_root = tc.root / "link-root"
    link_root.symlink_to(real_dir)
    payload = {"course_id": COURSE, "downloaded": [], "errors": []}
    symlink_message = "Output directory contains a symlinked path. Choose a real directory."
    symlink = run_download(tc, [str(COURSE), "-o", str(link_root), "--json"])
    assert_command_failure(
        tc,
        symlink,
        message=symlink_message,
        payload=payload,
        label="DL-05 symlink root",
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )
    link_parent = tc.root / "link-parent"
    link_parent.symlink_to(real_dir)
    component = run_download(tc, [str(COURSE), "-o", str(link_parent / "child"), "--json"])
    assert_command_failure(
        tc,
        component,
        message=symlink_message,
        payload=payload,
        label="DL-05 symlink component",
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )
    human_symlink = run_download(tc, [str(COURSE), "-o", str(link_root)])
    assert_command_failure(
        tc,
        human_symlink,
        message=symlink_message,
        payload=payload,
        label="DL-05 human symlink root",
        human=True,
        requests=[],
    )

    unsafe_message = "Output directory contains unsafe text. Choose a neutral directory name."
    for label, root_name, forbidden in (
        ("secret-shape", "password hunterabcdef", ["hunterabcdef"]),
        ("cookie-key", "d2lSessionVal=abc", ["d2lSessionVal"]),
        ("control", "bad\x01name", ["\x01"]),
    ):
        unsafe = run_download(tc, [str(COURSE), "-o", str(tc.root / root_name), "--json"])
        assert_command_failure(
            tc,
            unsafe,
            message=unsafe_message,
            payload=payload,
            label=f"DL-05 unsafe {label}",
            requests=[],
            cookies=cookies,
            secrets=secrets,
            forbidden=forbidden,
        )

    plain_file = tc.root / "plain-file"
    plain_file.write_bytes(b"not a directory")
    not_dir = run_download(tc, [str(COURSE), "-o", str(plain_file), "--json"])
    assert_command_failure(
        tc,
        not_dir,
        message="Output directory is not a directory. Choose a directory path.",
        payload=payload,
        label="DL-05 not a directory",
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )

    # Course names collapse whitespace and sanitize path-hostile characters.
    weird_course = 44348
    risky_name = "A/B:C?D  Course"
    install_routes(
        tc, _simple_course_routes(weird_course, risky_name, topic_id=12401, content=content)
    )
    out_name = tc.root / "out-name"
    safe_name = "A/B:C?D Course"
    name_dir = out_name / f"A_B_C_D Course-{weird_course}"
    name_result = run_download(tc, [str(weird_course), "-o", str(out_name), "--json"])
    assert_result_doc(
        tc,
        name_result,
        _download_document(
            weird_course,
            safe_name,
            name_dir,
            name_dir / manifest_filename(tc),
            [
                {
                    "topic_id": "12401",
                    "filename": "file.pdf",
                    "size": len(content),
                    "path": "Unit/file.pdf",
                }
            ],
        ),
        label="DL-05 safe course folder",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", f"/d2l/api/le/1.93/{weird_course}/content/toc"),
            ("GET", ENROLLMENTS_PATH),
            ("GET", f"/d2l/api/le/1.93/{weird_course}/content/topics/12401/file"),
        ],
    )
    assert_file_bytes(name_dir / "Unit" / "file.pdf", content, "DL-05 sanitized folder file")

    # Reserved metadata names are sanitized for topic dirs/files; the real
    # manifest stays at .lighthouse.json.
    install_routes(
        tc,
        _simple_course_routes(
            module_title=".lighthouse.json",
            topic_title=".lighthouse.json",
            filename=".lighthouse.json",
            content=b"metadata-looking-topic",
        ),
    )
    out_meta = tc.root / "out-meta"
    meta_dir = out_meta / f"{COURSE_NAME}-{COURSE}"
    meta_manifest = meta_dir / manifest_filename(tc)
    meta = run_download(tc, [str(COURSE), "-o", str(out_meta), "--json"])
    assert_result_doc(
        tc,
        meta,
        _download_document(
            COURSE,
            COURSE_NAME,
            meta_dir,
            meta_manifest,
            [
                {
                    "topic_id": "12345",
                    "filename": "lighthouse.json",
                    "size": len(b"metadata-looking-topic"),
                    "path": "lighthouse.json/lighthouse.json",
                }
            ],
        ),
        label="DL-05 reserved metadata name",
        cookies=cookies,
        secrets=secrets,
        requests=simple_requests,
    )
    assert_file_bytes(
        meta_dir / "lighthouse.json" / "lighthouse.json",
        b"metadata-looking-topic",
        "DL-05 metadata topic file",
    )
    assert_manifest_0600(meta_dir, filename=manifest_filename(tc))

    # Symlinked course destination is rejected before any body fetch.
    install_routes(tc, _simple_course_routes(content=content))
    out_course_sym = tc.root / "out-course-sym"
    out_course_sym.mkdir(mode=0o700)
    inside_course = out_course_sym / "inside-target"
    inside_course.mkdir(mode=0o700)
    marker = write_tree_file(inside_course, "marker.txt", b"outside")
    inside_before = tree_signature(inside_course)
    course_sym = out_course_sym / f"{COURSE_NAME}-{COURSE}"
    course_sym.symlink_to(inside_course)
    course_sym_result = run_download(tc, [str(COURSE), "-o", str(out_course_sym), "--json"])
    assert_result_doc(
        tc,
        course_sym_result,
        _download_document(
            COURSE,
            COURSE_NAME,
            course_sym,
            course_sym / manifest_filename(tc),
            [],
            errors=[{"error": "Course destination is a symlink; no files were written."}],
        ),
        label="DL-05 course dest symlink",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", f"/d2l/api/le/1.93/{COURSE}/content/toc"),
            ("GET", ENROLLMENTS_PATH),
        ],
    )
    assert_tree_unchanged(inside_course, inside_before, "DL-05 inside course dir")
    assert_file_bytes(marker, b"outside", "DL-05 inside marker")

    # A symlinked course destination resolving outside the root is rejected too.
    out_escape = tc.root / "out-course-escape"
    out_escape.mkdir(mode=0o700)
    outside_course = tc.root / "outside-course"
    outside_course.mkdir(mode=0o700)
    outside_marker = write_tree_file(outside_course, "marker.txt", b"outside")
    outside_before = tree_signature(outside_course)
    escape_sym = out_escape / f"{COURSE_NAME}-{COURSE}"
    escape_sym.symlink_to(outside_course)
    escape_result = run_download(tc, [str(COURSE), "-o", str(out_escape), "--json"])
    assert_result_doc(
        tc,
        escape_result,
        _download_document(
            COURSE,
            COURSE_NAME,
            escape_sym,
            escape_sym / manifest_filename(tc),
            [],
            errors=[{"error": "Course destination escapes the output root; no files were written."}],
        ),
        label="DL-05 course dest escape",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", f"/d2l/api/le/1.93/{COURSE}/content/toc"),
            ("GET", ENROLLMENTS_PATH),
        ],
    )
    assert_tree_unchanged(outside_course, outside_before, "DL-05 outside course dir")
    assert_file_bytes(outside_marker, b"outside", "DL-05 outside marker")

    # Symlinked manifest path is rejected before any body fetch.
    out_manifest_sym = tc.root / "out-manifest-sym"
    manifest_course = out_manifest_sym / f"{COURSE_NAME}-{COURSE}"
    manifest_course.mkdir(parents=True, mode=0o700)
    outside_manifest = tc.root / "outside-manifest.json"
    outside_manifest.write_bytes(b"outside-sentinel")
    outside_manifest.chmod(0o600)
    outside_manifest_before = outside_manifest.read_bytes()
    (manifest_course / manifest_filename(tc)).symlink_to(outside_manifest)
    manifest_sym_result = run_download(tc, [str(COURSE), "-o", str(out_manifest_sym), "--json"])
    assert_result_doc(
        tc,
        manifest_sym_result,
        _download_document(
            COURSE,
            COURSE_NAME,
            manifest_course,
            manifest_course / manifest_filename(tc),
            [],
            errors=[{"error": "Course manifest is a symlinked path; no files were written."}],
        ),
        label="DL-05 manifest symlink",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", f"/d2l/api/le/1.93/{COURSE}/content/toc"),
            ("GET", ENROLLMENTS_PATH),
        ],
    )
    if outside_manifest.read_bytes() != outside_manifest_before:
        raise AssertionError("DL-05 manifest symlink target was modified")

    # A non-directory course destination is rejected before any body fetch.
    out_not_dir = tc.root / "out-not-dir"
    course_file = out_not_dir / f"{COURSE_NAME}-{COURSE}"
    course_file.parent.mkdir(mode=0o700)
    course_file.write_bytes(b"course-file")
    course_file.chmod(0o600)
    not_dir_result = run_download(tc, [str(COURSE), "-o", str(out_not_dir), "--json"])
    assert_result_doc(
        tc,
        not_dir_result,
        _download_document(
            COURSE,
            COURSE_NAME,
            course_file,
            course_file / manifest_filename(tc),
            [],
            errors=[{"error": "Course destination is not a directory; no files were written."}],
        ),
        label="DL-05 course dest not directory",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", f"/d2l/api/le/1.93/{COURSE}/content/toc"),
            ("GET", ENROLLMENTS_PATH),
        ],
    )
    assert_file_bytes(course_file, b"course-file", "DL-05 course-file unchanged")
    assert_no_secrets_in_tree(tc.root, secrets, "DL-05 workspace tree")
    return {"roots": 6, "rejections": 8}


def _pipeline_entry(
    topic_id: Any,
    filename: str,
    path: str,
    content: bytes,
    *,
    sha256: str | None = None,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "topic_id": str(topic_id),
        "filename": filename,
        "path": path,
        "size_kb": round(len(content) / 1024, 1),
        "sha256": sha256 if sha256 is not None else sha256_hex(content),
    }
    if "." in filename:
        entry["extension"] = Path(filename).suffix.lower()
    return entry


def _multi_download_course(
    course: int,
    name: str,
    semester: str,
    folder: Path,
    downloaded: list[dict[str, Any]] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    provided = downloaded or []
    entry: dict[str, Any] = {
        "course_id": course,
        "course_name": name,
        "semester": semester,
        "root": str(folder),
        "manifest_total": len(provided),
        "downloaded": provided,
        "skipped": [],
        "updated": [],
        "duplicates": [],
        "errors": [],
        "assignments_downloaded": [],
        "assignment_errors": [],
    }
    entry.update(extra)
    return entry


def _multi_summary(courses: list[dict[str, Any]]) -> dict[str, Any]:
    summary: dict[str, Any] = {"courses_checked": len(courses)}
    for key in (
        "downloaded",
        "skipped",
        "updated",
        "duplicates",
        "errors",
        "assignments_downloaded",
        "assignment_errors",
    ):
        summary[key] = sum(len(course.get(key, [])) for course in courses)
    return summary


# ---------------------------------------------------------------------------
# DL-06 — semester/--also scope, fail-closed config, multi envelope
# ---------------------------------------------------------------------------

@case(
    "DL-06",
    "semester and --also scope resolution, latest default, trustworthy config, multi envelope",
    "DL-06",
)
def dl_06_semester_scope(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    sem_one = "AY 2025-26 | Sem I"
    sem_two = "AY 2025-26 | Sem II"
    semester_records = [
        {"OrgUnitId": 100, "Name": sem_one},
        {"OrgUnitId": 200, "Name": sem_two},
    ]
    contents = {14701: b"aaa", 14801: b"bbbb", 14901: b"cc"}
    routes = {
        ("GET", SEMESTERS_PATH): semesters_reply(semester_records),
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page(
                [
                    enrollment(44347, "Signals & Systems", "SIG-1"),
                    enrollment(44348, "Circuits", "CIR-1"),
                    enrollment(44349, "Sem I Course", "SEM-1"),
                    enrollment(44350, "Untracked Course", "UNT-1"),
                ]
            )
        ),
        ("GET", toc_path(44347)): toc_reply(
            [module_record("M47", module_id=471, topics=[topic_record(14701, "a")])]
        ),
        ("GET", topic_file_path(44347, 14701)): file_reply(contents[14701], filename="a.pdf"),
        ("GET", toc_path(44348)): toc_reply(
            [module_record("M48", module_id=481, topics=[topic_record(14801, "b")])]
        ),
        ("GET", topic_file_path(44348, 14801)): file_reply(contents[14801], filename="b.pdf"),
        ("GET", toc_path(44349)): toc_reply(
            [module_record("M49", module_id=491, topics=[topic_record(14901, "c")])]
        ),
        ("GET", topic_file_path(44349, 14901)): file_reply(contents[14901], filename="c.pdf"),
    }
    install_routes(tc, routes)
    write_course_config(
        tc,
        {
            "44347": {"name": "Signals & Systems", "semester": "Sem II"},
            "44348": {"name": "Circuits", "semester": "Sem II"},
            "44349": {"name": "Sem I Course", "semester": "Sem I"},
        },
    )

    def course_entry(course: int, name: str, out_dir: Path, topic_id: int, filename: str, module: str) -> dict[str, Any]:
        content = contents[topic_id]
        return _multi_download_course(
            course,
            name,
            sem_two if course != 44349 else sem_one,
            out_dir / f"{name}-{course}",
            [_pipeline_entry(topic_id, filename, f"{module}/{filename}", content)],
        )

    out1 = tc.root / "out-default"
    course_47 = course_entry(44347, "Signals & Systems", out1, 14701, "a.pdf", "M47")
    course_48 = _multi_download_course(
        44348,
        "Circuits",
        sem_two,
        out1 / "Circuits-44348",
        [_pipeline_entry(14801, "b.pdf", "M48/b.pdf", contents[14801])],
    )
    expected_default = {
        "semester": {"id": 200, "name": sem_two},
        "synced_at": "SYNCED_AT",
        "summary": _multi_summary([course_47, course_48]),
        "courses": [course_47, course_48],
        "also_errors": [],
    }
    default = run_download(tc, ["-o", str(out1), "--json"])
    assert_multi_result(
        tc,
        default,
        expected_default,
        label="DL-06 default latest semester",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", SEMESTERS_PATH),
            ("GET", ENROLLMENTS_PATH),
            ("GET", f"/d2l/api/le/1.93/44347/content/toc"),
            ("GET", f"/d2l/api/le/1.93/44347/content/topics/14701/file"),
            ("GET", f"/d2l/api/le/1.93/44348/content/toc"),
            ("GET", f"/d2l/api/le/1.93/44348/content/topics/14801/file"),
        ],
    )
    assert_file_bytes(
        out1 / "Signals & Systems-44347" / "M47" / "a.pdf", contents[14701], "DL-06 file 44347"
    )
    assert_file_bytes(out1 / "Circuits-44348" / "M48" / "b.pdf", contents[14801], "DL-06 file 44348")
    assert_manifest_0600(out1 / "Signals & Systems-44347", filename=manifest_filename(tc))
    assert_manifest_0600(out1 / "Circuits-44348", filename=manifest_filename(tc))

    # Multi dry run: planned per-course entries, no bodies, no output root.
    out_plan = tc.root / "out-plan"
    plan_47 = {
        "course_id": 44347,
        "course_name": "Signals & Systems",
        "semester": sem_two,
        "root": str(out_plan / "Signals & Systems-44347"),
        "manifest_total": 0,
        "planned": [{"topic_id": 14701, "title": "a", "path": "M47/a"}],
        "downloaded": [],
        "skipped": [],
        "updated": [],
        "duplicates": [],
        "errors": [],
    }
    plan_48 = {
        "course_id": 44348,
        "course_name": "Circuits",
        "semester": sem_two,
        "root": str(out_plan / "Circuits-44348"),
        "manifest_total": 0,
        "planned": [{"topic_id": 14801, "title": "b", "path": "M48/b"}],
        "downloaded": [],
        "skipped": [],
        "updated": [],
        "duplicates": [],
        "errors": [],
    }
    plan = run_download(tc, ["-o", str(out_plan), "--dry-run", "--json"])
    assert_multi_result(
        tc,
        plan,
        {
            "semester": {"id": 200, "name": sem_two},
            "synced_at": "SYNCED_AT",
            "summary": {
                "courses_checked": 2,
                "downloaded": 0,
                "skipped": 0,
                "updated": 0,
                "duplicates": 0,
                "errors": 0,
                "assignments_downloaded": 0,
                "assignment_errors": 0,
            },
            "courses": [plan_47, plan_48],
            "also_errors": [],
        },
        label="DL-06 multi dry-run",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", SEMESTERS_PATH),
            ("GET", ENROLLMENTS_PATH),
            ("GET", f"/d2l/api/le/1.93/44347/content/toc"),
            ("GET", f"/d2l/api/le/1.93/44348/content/toc"),
        ],
    )
    if out_plan.exists():
        raise AssertionError("DL-06 multi dry-run created the output root")

    # Numeric semester filter matches the API name segments for the config label.
    out2 = tc.root / "out-numeric-sem"
    course_49 = _multi_download_course(
        44349,
        "Sem I Course",
        sem_one,
        out2 / "Sem I Course-44349",
        [_pipeline_entry(14901, "c.pdf", "M49/c.pdf", contents[14901])],
    )
    numeric = run_download(tc, ["-s", "100", "-o", str(out2), "--json"])
    assert_multi_result(
        tc,
        numeric,
        {
            "semester": {"id": 100, "name": sem_one},
            "synced_at": "SYNCED_AT",
            "summary": _multi_summary([course_49]),
            "courses": [course_49],
            "also_errors": [],
        },
        label="DL-06 numeric semester",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", SEMESTERS_PATH),
            ("GET", ENROLLMENTS_PATH),
            ("GET", f"/d2l/api/le/1.93/44349/content/toc"),
            ("GET", f"/d2l/api/le/1.93/44349/content/topics/14901/file"),
        ],
    )

    # Text filter matches config labels directly (even when the resolved API
    # semester is the highest match, Sem II).
    out_text = tc.root / "out-text-sem"
    course_49_text = _multi_download_course(
        44349,
        "Sem I Course",
        sem_two,
        out_text / "Sem I Course-44349",
        [_pipeline_entry(14901, "c.pdf", "M49/c.pdf", contents[14901])],
    )
    text_filter = run_download(tc, ["-s", "Sem I", "-o", str(out_text), "--json"])
    assert_multi_result(
        tc,
        text_filter,
        {
            "semester": {"id": 200, "name": sem_two},
            "synced_at": "SYNCED_AT",
            "summary": _multi_summary([course_49_text]),
            "courses": [course_49_text],
            "also_errors": [],
        },
        label="DL-06 text semester",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", SEMESTERS_PATH),
            ("GET", ENROLLMENTS_PATH),
            ("GET", f"/d2l/api/le/1.93/44349/content/toc"),
            ("GET", f"/d2l/api/le/1.93/44349/content/topics/14901/file"),
        ],
    )

    # Missing semester fails before course TOCs.
    missing_sem = run_download(tc, ["-s", "missing", "-o", str(tc.root / "out-missing-sem"), "--json"])
    assert_command_failure(
        tc,
        missing_sem,
        message="No matching semester. Run: lighthouse semesters",
        payload={"courses": [], "also_errors": []},
        label="DL-06 missing semester",
        requests=[("GET", SEMESTERS_PATH), ("GET", ENROLLMENTS_PATH)],
        cookies=cookies,
        secrets=secrets,
    )

    # --also adds numeric and unique-name courses, dedups and preserves scope order.
    out_also = tc.root / "out-also"
    also_courses = [
        _multi_download_course(
            44347,
            "Signals & Systems",
            sem_two,
            out_also / "Signals & Systems-44347",
            [_pipeline_entry(14701, "a.pdf", "M47/a.pdf", contents[14701])],
        ),
        _multi_download_course(
            44348,
            "Circuits",
            sem_two,
            out_also / "Circuits-44348",
            [_pipeline_entry(14801, "b.pdf", "M48/b.pdf", contents[14801])],
        ),
        _multi_download_course(
            44349,
            "Sem I Course",
            sem_two,
            out_also / "Sem I Course-44349",
            [_pipeline_entry(14901, "c.pdf", "M49/c.pdf", contents[14901])],
        ),
    ]
    also = run_download(
        tc, ["--also", "44349", "--also", "44347", "-o", str(out_also), "--json"]
    )
    assert_multi_result(
        tc,
        also,
        {
            "semester": {"id": 200, "name": sem_two},
            "synced_at": "SYNCED_AT",
            "summary": _multi_summary(also_courses),
            "courses": also_courses,
            "also_errors": [],
        },
        label="DL-06 also dedup",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", SEMESTERS_PATH),
            ("GET", ENROLLMENTS_PATH),
            ("GET", f"/d2l/api/le/1.93/44347/content/toc"),
            ("GET", f"/d2l/api/le/1.93/44347/content/topics/14701/file"),
            ("GET", f"/d2l/api/le/1.93/44348/content/toc"),
            ("GET", f"/d2l/api/le/1.93/44348/content/topics/14801/file"),
            ("GET", f"/d2l/api/le/1.93/44349/content/toc"),
            ("GET", f"/d2l/api/le/1.93/44349/content/topics/14901/file"),
        ],
    )

    # --also misses are warnings; exit 0 while a course remains; inputs are not echoed.
    out_miss = tc.root / "out-also-miss"
    miss_courses = [
        _multi_download_course(
            44347,
            "Signals & Systems",
            sem_two,
            out_miss / "Signals & Systems-44347",
            [_pipeline_entry(14701, "a.pdf", "M47/a.pdf", contents[14701])],
        ),
        _multi_download_course(
            44348,
            "Circuits",
            sem_two,
            out_miss / "Circuits-44348",
            [_pipeline_entry(14801, "b.pdf", "M48/b.pdf", contents[14801])],
        ),
    ]
    miss = run_download(
        tc,
        [
            "--also",
            "password hunterabcdef",
            "--also",
            "Signals & Systems",
            "--also",
            "   ",
            "-o",
            str(out_miss),
            "--json",
        ],
    )
    assert_multi_result(
        tc,
        miss,
        {
            "semester": {"id": 200, "name": sem_two},
            "synced_at": "SYNCED_AT",
            "summary": _multi_summary(miss_courses),
            "courses": miss_courses,
            "also_errors": [
                "Course not found. Run: lh course list",
                "Command failed. Run: lh course list",
            ],
        },
        label="DL-06 also misses",
        exit_code=0,
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", SEMESTERS_PATH),
            ("GET", ENROLLMENTS_PATH),
            ("GET", f"/d2l/api/le/1.93/44347/content/toc"),
            ("GET", f"/d2l/api/le/1.93/44347/content/topics/14701/file"),
            ("GET", f"/d2l/api/le/1.93/44348/content/toc"),
            ("GET", f"/d2l/api/le/1.93/44348/content/topics/14801/file"),
        ],
        forbidden=["hunterabcdef"],
        canonicalize_errors=True,
    )

    # Ambiguous --also name is reported safely and keeps the semester courses.
    out_ambig = tc.root / "out-also-ambiguous"
    ambig_courses = [
        _multi_download_course(
            44347,
            "Signals & Systems",
            sem_two,
            out_ambig / "Signals & Systems-44347",
            [_pipeline_entry(14701, "a.pdf", "M47/a.pdf", contents[14701])],
        ),
        _multi_download_course(
            44348,
            "Circuits",
            sem_two,
            out_ambig / "Circuits-44348",
            [_pipeline_entry(14801, "b.pdf", "M48/b.pdf", contents[14801])],
        ),
    ]
    ambiguous = run_download(
        tc, ["--also", "Course", "-o", str(out_ambig), "--json"]
    )
    assert_multi_result(
        tc,
        ambiguous,
        {
            "semester": {"id": 200, "name": sem_two},
            "synced_at": "SYNCED_AT",
            "summary": _multi_summary(ambig_courses),
            "courses": ambig_courses,
            "also_errors": [
                "Ambiguous course match. Use a numeric OrgUnitId for an exact match."
            ],
        },
        label="DL-06 also ambiguous",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", SEMESTERS_PATH),
            ("GET", ENROLLMENTS_PATH),
            ("GET", f"/d2l/api/le/1.93/44347/content/toc"),
            ("GET", f"/d2l/api/le/1.93/44347/content/topics/14701/file"),
            ("GET", f"/d2l/api/le/1.93/44348/content/toc"),
            ("GET", f"/d2l/api/le/1.93/44348/content/topics/14801/file"),
        ],
        canonicalize_errors=True,
    )

    # Human multi output with an also error on stderr.
    out_human = tc.root / "out-human"
    human_requests = [
        ("GET", SEMESTERS_PATH),
        ("GET", ENROLLMENTS_PATH),
        ("GET", f"/d2l/api/le/1.93/44347/content/toc"),
        ("GET", f"/d2l/api/le/1.93/44347/content/topics/14701/file"),
        ("GET", f"/d2l/api/le/1.93/44348/content/toc"),
        ("GET", f"/d2l/api/le/1.93/44348/content/topics/14801/file"),
    ]
    human = run_download(tc, ["--also", "99999", "-o", str(out_human)])
    expect_exit(human, 0, "DL-06 human")
    if not human.stdout.startswith(f"Downloading courses from {sem_two}...\n\n"):
        raise AssertionError(f"DL-06 human header mismatch: {human.stdout[:200]!r}")
    assert_human_canonical_contains(
        human,
        [
            f"  [1/1] M47/a.pdf (0 KB)",
            f"Done: 1/1 files downloaded to {out_human / 'Signals & Systems-44347'}",
            f"  [1/1] M48/b.pdf (0 KB)",
            f"Done: 1/1 files downloaded to {out_human / 'Circuits-44348'}",
            "Download complete.",
        ],
        "DL-06 human body",
    )
    assert_requests(human, human_requests, "DL-06 human", cookies=cookies)
    if "Error: Course not found. Run: lh course list" not in canonical_message(human.stderr):
        raise AssertionError(f"DL-06 human stderr mismatch: {human.stderr!r}")
    assert_no_secrets_in_result(human, secrets, "DL-06 human")

    # No courses available for the operation.
    write_course_config(tc, {"99999": {"name": "Ghost", "semester": "Sem II"}})
    no_courses = run_download(tc, ["-o", str(tc.root / "out-none"), "--json"])
    assert_command_failure(
        tc,
        no_courses,
        message="No courses available for this operation.",
        payload={"courses": [], "also_errors": []},
        label="DL-06 no courses",
        requests=[("GET", SEMESTERS_PATH), ("GET", ENROLLMENTS_PATH)],
        cookies=cookies,
        secrets=secrets,
    )

    # Untrustworthy config fails closed before any request.
    write_raw_config(
        tc,
        json.dumps(
            {
                "tracked_courses": {
                    "bad": {"semester": "Sem II"},
                    "44347": {"name": "X", "semester": "   "},
                    "44348": [],
                }
            }
        ),
    )
    untrusted = run_download(tc, ["-o", str(tc.root / "out-untrusted"), "--json"])
    assert_command_failure(
        tc,
        untrusted,
        message=(
            "No trustworthy local semester configuration found. Use an explicit "
            "COURSE_ID or run: lighthouse config courses"
        ),
        payload={"courses": [], "also_errors": []},
        label="DL-06 untrusted config",
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )

    # Empty semester list is an error after fetching semesters and enrollments.
    write_course_config(
        tc,
        {
            "44347": {"name": "Signals & Systems", "semester": "Sem II"},
            "44348": {"name": "Circuits", "semester": "Sem II"},
        },
    )
    install_routes(
        tc,
        {
            ("GET", SEMESTERS_PATH): semesters_reply([]),
            ("GET", ENROLLMENTS_PATH): json_reply(enrollment_page([])),
        },
    )
    no_semesters = run_download(tc, ["-o", str(tc.root / "out-no-sem"), "--json"])
    assert_command_failure(
        tc,
        no_semesters,
        message="No semesters found. Run: lighthouse semesters",
        payload={"courses": [], "also_errors": []},
        label="DL-06 empty semesters",
        requests=[("GET", SEMESTERS_PATH), ("GET", ENROLLMENTS_PATH)],
        cookies=cookies,
        secrets=secrets,
    )
    return {"runs": 12}


# ---------------------------------------------------------------------------
# DL-07 — --include-assignments bulk download
# ---------------------------------------------------------------------------

@case(
    "DL-07",
    "bulk assignment attachment download after TOC, naming, dedupe, malformed folds",
    "DL-07",
)
def dl_07_include_assignments(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    topic_body = b"lecture-bytes"
    hw = b"essay"
    dup = b"dupessay"
    secret = b"secret"
    detail = b"detail!"
    extra = b"x" * 2048
    out = tc.root / "out"
    course_dir = out / f"{COURSE_NAME}-{COURSE}"
    folders = [
        folder_record(
            7001,
            "Homework 1",
            [
                attachment_record(501, "essay.pdf", len(hw)),
                attachment_record(502, "essay.pdf", len(dup)),
                attachment_record(503, "link.pdf", 0, type_code="Link"),
                attachment_record(0, "bad.pdf", 0),
                "bad-attachment",
            ],
        ),
        folder_record(
            7002,
            "password=hunterabcdef",
            [attachment_record(504, "password=hunterabcdef.pdf", len(secret))],
        ),
        folder_record(7003, "No Attachments Field", include_attachments=False),
        folder_record(7004, "Mismatched Detail", include_attachments=False),
        folder_record(7005, "Bad attachments shape", "nope"),
        folder_record(7006, "Bad detail shape", include_attachments=False),
        {"Id": 0, "Name": "Bad folder", "Attachments": [attachment_record(506, "ig.bin", 0)]},
        folder_record(7001, "Duplicate folder", [attachment_record(999, "ignored.pdf", 0)]),
        folder_record(7007, "Broken Attachment", [attachment_record(507, "broken.pdf", 0)]),
    ]
    routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(COURSE, COURSE_NAME, "SIG-1")])
        ),
        ("GET", toc_path(COURSE)): toc_reply(
            [module_record("Unit", module_id=471, topics=[topic_record(14701, "Lecture")])]
        ),
        ("GET", topic_file_path(COURSE, 14701)): file_reply(topic_body, filename="lecture.pdf"),
        ("GET", dropbox_list_path(COURSE)): json_reply(objects_page(folders)),
        ("GET", attachment_path(COURSE, 7001, 501)): file_reply(hw, filename="essay.pdf"),
        ("GET", attachment_path(COURSE, 7001, 502)): file_reply(dup, filename="essay.pdf"),
        ("GET", attachment_path(COURSE, 7002, 504)): file_reply(
            secret, filename="password=hunterabcdef.pdf"
        ),
        ("GET", dropbox_detail_path(COURSE, 7003)): json_reply(
            {
                "Id": 7003,
                "Name": "No Attachments Field",
                "Attachments": [attachment_record(505, "detail.txt", len(detail))],
            }
        ),
        ("GET", attachment_path(COURSE, 7003, 505)): file_reply(detail, filename="detail.txt"),
        ("GET", dropbox_detail_path(COURSE, 7004)): json_reply(
            {"Id": 9999, "Name": "Other", "Attachments": []}
        ),
        ("GET", dropbox_detail_path(COURSE, 7006)): json_reply([]),
        ("GET", attachment_path(COURSE, 7007, 507)): json_reply({}, status=500),
    }
    install_routes(tc, routes)
    requests = [
        ("GET", toc_path(COURSE)),
        ("GET", ENROLLMENTS_PATH),
        ("GET", topic_file_path(COURSE, 14701)),
        ("GET", dropbox_list_path(COURSE)),
        ("GET", attachment_path(COURSE, 7001, 501)),
        ("GET", attachment_path(COURSE, 7001, 502)),
        ("GET", attachment_path(COURSE, 7002, 504)),
        ("GET", dropbox_detail_path(COURSE, 7003)),
        ("GET", attachment_path(COURSE, 7003, 505)),
        ("GET", dropbox_detail_path(COURSE, 7004)),
        ("GET", dropbox_detail_path(COURSE, 7006)),
        ("GET", attachment_path(COURSE, 7007, 507)),
    ]
    downloaded_assignments = [
        {
            "file_id": 501,
            "folder_id": 7001,
            "filename": "essay.pdf",
            "path": "Assignments/Homework 1/essay.pdf",
            "size_kb": round(len(hw) / 1024, 1),
        },
        {
            "file_id": 502,
            "folder_id": 7001,
            "filename": "essay_1.pdf",
            "path": "Assignments/Homework 1/essay_1.pdf",
            "size_kb": round(len(dup) / 1024, 1),
        },
        {
            "file_id": 504,
            "folder_id": 7002,
            "filename": "attachment_504.pdf",
            "path": "Assignments/Folder-7002/attachment_504.pdf",
            "size_kb": round(len(secret) / 1024, 1),
        },
        {
            "file_id": 505,
            "folder_id": 7003,
            "filename": "detail.txt",
            "path": "Assignments/No Attachments Field/detail.txt",
            "size_kb": round(len(detail) / 1024, 1),
        },
    ]
    assignment_errors = [
        {
            "folder_id": 7001,
            "error": "Assignment record has an invalid identifier.",
            "type": "assignment_data",
        },
        {
            "folder_id": 7001,
            "error": "Assignment response has an invalid shape.",
            "type": "assignment_data",
        },
        {
            "folder_id": 7004,
            "error": "Assignment record has an invalid identifier.",
            "type": "assignment_data",
        },
        {
            "folder_id": 7005,
            "error": "Assignment response has an invalid shape.",
            "type": "assignment_data",
        },
        {
            "folder_id": 7006,
            "error": "Assignment response has an invalid shape.",
            "type": "assignment_data",
        },
        {
            "error": "Assignment record has an invalid identifier.",
            "type": "assignment_data",
        },
        {
            "folder_id": 7007,
            "file_id": 507,
            "error": "Remote server error (HTTP 500).",
        },
    ]
    expected = _download_document(
        COURSE,
        COURSE_NAME,
        course_dir,
        course_dir / manifest_filename(tc),
        [
            {
                "topic_id": "14701",
                "filename": "lecture.pdf",
                "size": len(topic_body),
                "path": "Unit/lecture.pdf",
            }
        ],
        assignments_downloaded=downloaded_assignments,
        assignment_errors=assignment_errors,
    )
    result = run_download(tc, [str(COURSE), "-o", str(out), "--include-assignments", "--json"])
    assert_result_doc(
        tc,
        result,
        expected,
        label="DL-07 bulk assignments json",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=requests,
        forbidden=["hunterabcdef"],
        stderr_empty=False,
        stderr_fragments=[
            "  FAILED attachment 507: Remote server error (HTTP 500)."
        ],
    )
    assert_file_bytes(course_dir / "Assignments/Homework 1/essay.pdf", hw, "DL-07 hw")
    assert_file_bytes(course_dir / "Assignments/Homework 1/essay_1.pdf", dup, "DL-07 dup")
    assert_file_bytes(
        course_dir / "Assignments/Folder-7002/attachment_504.pdf", secret, "DL-07 secret"
    )
    assert_file_bytes(
        course_dir / "Assignments/No Attachments Field/detail.txt", detail, "DL-07 detail"
    )
    manifest_path = assert_manifest_0600(course_dir, filename=manifest_filename(tc))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if set(manifest) != {
        "14701",
        "assignment_7001_501",
        "assignment_7001_502",
        "assignment_7002_504",
        "assignment_7003_505",
    }:
        raise AssertionError(f"DL-07 manifest keys mismatch: {sorted(manifest)}")
    if manifest["assignment_7001_502"]["filename"] != "essay_1.pdf":
        raise AssertionError("DL-07 disambiguated manifest filename mismatch")
    if manifest["assignment_7002_504"]["filename"] != "attachment_504.pdf":
        raise AssertionError("DL-07 secret manifest filename was not sanitized")
    if manifest["assignment_7002_504"]["path"] != "Assignments/Folder-7002/attachment_504.pdf":
        raise AssertionError("DL-07 assignment manifest path mismatch")
    if manifest["assignment_7002_504"]["last_modified"] != "":
        raise AssertionError("DL-07 assignment manifest last_modified should be empty")
    if "hunterabcdef" in manifest_path.read_text(encoding="utf-8"):
        raise AssertionError("DL-07 secret leaked into manifest")
    assert_downloaded_modes(course_dir, "DL-07")
    assert_no_secrets_in_tree(course_dir, secrets, "DL-07 tree")

    # Human mode prints the assignment count line and 7 assignment errors.
    out_human = tc.root / "out-human"
    human_dir = out_human / f"{COURSE_NAME}-{COURSE}"
    human = run_download(tc, [str(COURSE), "-o", str(out_human), "--include-assignments"])
    assert_human_contains(
        human,
        [
            "  [1/1] Unit/lecture.pdf (0 KB)",
            "Assignments: 4 attachment(s) downloaded",
            f"Done: 1/1 files downloaded to {human_dir}",
            "  7 assignment error(s)",
        ],
        "DL-07 human",
        exit_code=1,
    )
    assert_requests(human, requests, "DL-07 human", cookies=cookies)
    assert_no_secrets_in_result(human, secrets, "DL-07 human")
    assert_human_omits(human, ["hunterabcdef", "/d2l/", "https://"], "DL-07 human sensitive text")
    for fragment in (
        "  FAILED assignment: Assignment record has an invalid identifier.",
        "  FAILED assignment: Assignment response has an invalid shape.",
        "  FAILED assignment: Remote server error (HTTP 500).",
        "  FAILED attachment 507: Remote server error (HTTP 500).",
    ):
        if fragment not in human.stderr:
            raise AssertionError(f"DL-07 human stderr missing {fragment!r}: {human.stderr[:800]!r}")
    return {"assignment_downloads": 4, "assignment_errors": 7}


# ---------------------------------------------------------------------------
# DL-08 — --assignment folder-scoped bulk download
# ---------------------------------------------------------------------------

@case(
    "DL-08",
    "single-folder assignment bulk download, preflight before TOC, safe failures",
    "DL-08",
)
def dl_08_assignment_selector(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    notes = b"notes body"
    chosen = b"chosen-file"
    second = b"second-file"
    folders = [
        folder_record(
            8101,
            "Selected Folder",
            [
                attachment_record(601, "chosen.pdf", len(chosen)),
                attachment_record(602, "second.txt", len(second)),
            ],
        ),
        folder_record(8102, "Other Folder", [attachment_record(603, "other.pdf", 5)]),
        folder_record(8103, "Empty Folder", []),
    ]
    routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(COURSE, COURSE_NAME, "SIG-1")])
        ),
        ("GET", toc_path(COURSE)): toc_reply(
            [module_record("Unit", module_id=481, topics=[topic_record(15701, "notes")])]
        ),
        ("GET", topic_file_path(COURSE, 15701)): file_reply(notes, filename="notes.txt"),
        ("GET", dropbox_list_path(COURSE)): json_reply(objects_page(folders)),
        ("GET", attachment_path(COURSE, 8101, 601)): file_reply(chosen, filename="chosen.pdf"),
        ("GET", attachment_path(COURSE, 8101, 602)): file_reply(second, filename="second.txt"),
        ("GET", attachment_path(COURSE, 8102, 603)): file_reply(b"other", filename="other.pdf"),
    }
    install_routes(tc, routes)
    out = tc.root / "out"
    course_dir = out / f"{COURSE_NAME}-{COURSE}"
    expected = _download_document(
        COURSE,
        COURSE_NAME,
        course_dir,
        course_dir / manifest_filename(tc),
        [
            {
                "topic_id": "15701",
                "filename": "notes.txt",
                "size": len(notes),
                "path": "Unit/notes.txt",
            }
        ],
        assignments_downloaded=[
            {
                "file_id": 601,
                "folder_id": 8101,
                "filename": "chosen.pdf",
                "path": "Assignments/Selected Folder/chosen.pdf",
                "size_kb": round(len(chosen) / 1024, 1),
            },
            {
                "file_id": 602,
                "folder_id": 8101,
                "filename": "second.txt",
                "path": "Assignments/Selected Folder/second.txt",
                "size_kb": round(len(second) / 1024, 1),
            },
        ],
        assignment_errors=[],
    )
    result = run_download(tc, [str(COURSE), "--assignment", "8101", "-o", str(out), "--json"])
    assert_result_doc(
        tc,
        result,
        expected,
        label="DL-08 assignment folder",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", dropbox_list_path(COURSE)),
            ("GET", toc_path(COURSE)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(COURSE, 15701)),
            ("GET", attachment_path(COURSE, 8101, 601)),
            ("GET", attachment_path(COURSE, 8101, 602)),
        ],
    )
    assert_file_bytes(course_dir / "Assignments/Selected Folder/chosen.pdf", chosen, "DL-08 chosen")
    assert_file_bytes(course_dir / "Assignments/Selected Folder/second.txt", second, "DL-08 second")
    if (course_dir / "Assignments/Other Folder").exists():
        raise AssertionError("DL-08 downloaded attachments from an unselected folder")

    # Empty selected folder is success with empty assignment downloads.
    out_empty = tc.root / "out-empty"
    empty_dir = out_empty / f"{COURSE_NAME}-{COURSE}"
    empty = run_download(
        tc, [str(COURSE), "--assignment", "8103", "-o", str(out_empty), "--json"]
    )
    assert_result_doc(
        tc,
        empty,
        _download_document(
            COURSE,
            COURSE_NAME,
            empty_dir,
            empty_dir / manifest_filename(tc),
            [
                {
                    "topic_id": "15701",
                    "filename": "notes.txt",
                    "size": len(notes),
                    "path": "Unit/notes.txt",
                }
            ],
            assignments_downloaded=[],
            assignment_errors=[],
        ),
        label="DL-08 empty folder",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", dropbox_list_path(COURSE)),
            ("GET", toc_path(COURSE)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(COURSE, 15701)),
        ],
    )

    # Missing folder fails during preflight: no TOC or course directory.
    out_missing = tc.root / "out-missing"
    missing_dir = out_missing / f"{COURSE_NAME}-{COURSE}"
    missing = run_download(
        tc, [str(COURSE), "--assignment", "99999", "-o", str(out_missing), "--json"]
    )
    missing_doc = {
        "course_id": COURSE,
        "downloaded": [],
        "errors": [],
        "assignments_downloaded": [],
        "assignment_errors": [
            {
                "error": "Assignment folder not found. Run: lighthouse assignments",
                "type": "assignment_not_found",
            }
        ],
    }
    assert_result_doc(
        tc,
        missing,
        missing_doc,
        label="DL-08 missing folder",
        canonicalize_errors=True,
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", dropbox_list_path(COURSE))],
        stderr_empty=False,
        stderr_fragments=[
            "Error: Assignment folder not found. Run: lighthouse assignments"
        ],
    )
    if missing_dir.exists():
        raise AssertionError("DL-08 missing folder created the course directory")

    # Invalid folder list response (HTTP 500) fails preflight without TOC.
    out_bad = tc.root / "out-bad"
    install_routes(tc, {("GET", dropbox_list_path(COURSE)): json_reply({}, status=500)})
    bad = run_download(
        tc, [str(COURSE), "--assignment", "8101", "-o", str(out_bad), "--json"]
    )
    assert_result_doc(
        tc,
        bad,
        {
            "course_id": COURSE,
            "downloaded": [],
            "errors": [],
            "assignments_downloaded": [],
            "assignment_errors": [
                {"error": "Remote server error (HTTP 500).", "type": "assignment_list"}
            ],
        },
        label="DL-08 list failure",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", dropbox_list_path(COURSE))],
        stderr_empty=False,
        stderr_fragments=["Error: Remote server error (HTTP 500)."],
    )

    # Option validation happens before client, path, or request work.
    dry = run_download(
        tc, [str(COURSE), "--assignment", "8101", "--dry-run", "--json"]
    )
    assert_command_failure(
        tc,
        dry,
        message="--dry-run cannot be used with --assignment",
        payload={"course_id": COURSE, "downloaded": [], "errors": []},
        label="DL-08 dry-run assignment",
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )
    scope = run_download(tc, ["--assignment", "8101", "--json"])
    assert_command_failure(
        tc,
        scope,
        message="COURSE_ID is required when using --assignment or --attachment",
        payload={"course_id": None, "downloaded": [], "errors": []},
        label="DL-08 assignment scope",
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )

    # Human missing-folder error is exit 1 with empty stdout.
    install_routes(tc, routes)
    human = run_download(tc, [str(COURSE), "--assignment", "99999", "-o", str(out_missing)])
    assert_command_failure(
        tc,
        human,
        message="Assignment folder not found. Run: lighthouse assignments",
        payload={},
        label="DL-08 human missing folder",
        human=True,
        requests=[("GET", dropbox_list_path(COURSE))],
        cookies=cookies,
        secrets=secrets,
    )
    return {"folders": 4, "option_errors": 2}


# ---------------------------------------------------------------------------
# DL-09 — single attachment download (--assignment + --attachment)
# ---------------------------------------------------------------------------

@case(
    "DL-09",
    "single attachment download, owned path reuse, unowned/contested preservation",
    "DL-09",
)
def dl_09_single_attachment(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)

    def detail(folder_id: int, name: str = "Selected Folder", *, returned_id: Any = None) -> Reply:
        return json_reply(
            {
                "Id": returned_id if returned_id is not None else folder_id,
                "Name": name,
                "Attachments": [],
            }
        )

    body_901 = b"file-901"
    body_902 = b"y" * 2048
    routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(COURSE, COURSE_NAME, "SIG-1")])
        ),
        ("GET", dropbox_detail_path(COURSE, 8101)): detail(8101),
        ("GET", attachment_path(COURSE, 8101, 901)): file_reply(
            body_901, filename="file.pdf"
        ),
        ("GET", attachment_path(COURSE, 8101, 902)): file_reply(
            body_902, filename="password=hunterabcdef.pdf"
        ),
        ("GET", attachment_path(COURSE, 8101, 904)): file_reply(
            b"safe-body", filename="file.pdf"
        ),
        ("GET", attachment_path(COURSE, 8101, 905)): file_reply(
            b"new-contested", filename="contested.pdf"
        ),
        ("GET", attachment_path(COURSE, 8101, 903)): json_reply({}, status=500),
    }
    install_routes(tc, routes)
    single_requests = [
        ("GET", ENROLLMENTS_PATH),
        ("GET", dropbox_detail_path(COURSE, 8101)),
        ("GET", attachment_path(COURSE, 8101, 901)),
    ]

    # First single attachment download creates the owned manifest path.
    out1 = tc.root / "out1"
    course1 = out1 / f"{COURSE_NAME}-{COURSE}"
    target1 = course1 / "Assignments" / "Selected Folder" / "file.pdf"
    expected1 = {
        "course_id": COURSE,
        "folder_id": 8101,
        "file_id": 901,
        "path": str(target1),
        "size_kb": round(len(body_901) / 1024, 1),
        "filename": "file.pdf",
    }
    first = run_download(
        tc, [str(COURSE), "--assignment", "8101", "--attachment", "901", "-o", str(out1), "--json"]
    )
    assert_result_doc(
        tc,
        first,
        expected1,
        label="DL-09 first attachment",
        cookies=cookies,
        secrets=secrets,
        requests=single_requests,
    )
    assert_file_bytes(target1, body_901, "DL-09 target1")
    manifest1_path = assert_manifest_0600(course1, filename=manifest_filename(tc))
    manifest1 = json.loads(manifest1_path.read_text(encoding="utf-8"))
    if set(manifest1) != {"assignment_8101_901"}:
        raise AssertionError(f"DL-09 first manifest keys mismatch: {sorted(manifest1)}")
    if manifest1["assignment_8101_901"].get("path") != "Assignments/Selected Folder/file.pdf":
        raise AssertionError("DL-09 first manifest path mismatch")

    # A second download reuses the owned recorded path even if the server renames.
    body_901_v2 = b"file-901-v2"
    routes_v2 = dict(routes)
    routes_v2[("GET", attachment_path(COURSE, 8101, 901))] = file_reply(
        body_901_v2, filename="renamed.pdf"
    )
    install_routes(tc, routes_v2)
    second = run_download(
        tc, [str(COURSE), "--assignment", "8101", "--attachment", "901", "-o", str(out1), "--json"]
    )
    assert_result_doc(
        tc,
        second,
        {**expected1, "size_kb": round(len(body_901_v2) / 1024, 1)},
        label="DL-09 owned path reuse",
        cookies=cookies,
        secrets=secrets,
        requests=single_requests,
    )
    assert_file_bytes(target1, body_901_v2, "DL-09 owned reuse bytes")
    manifest1b = json.loads(manifest1_path.read_text(encoding="utf-8"))
    if manifest1b["assignment_8101_901"]["filename"] != "file.pdf":
        raise AssertionError("DL-09 owned reuse manifest filename changed")
    if manifest1b["assignment_8101_901"]["sha256"] != sha256_hex(body_901_v2):
        raise AssertionError("DL-09 owned reuse manifest sha mismatch")

    # Secret server filename becomes attachment_902.pdf and preserves unowned files.
    out2 = tc.root / "out2"
    course2 = out2 / f"{COURSE_NAME}-{COURSE}"
    folder2 = course2 / "Assignments" / "Selected Folder"
    unowned = write_tree_file(folder2, "attachment_902.pdf", b"unowned-local")
    expected2 = {
        "course_id": COURSE,
        "folder_id": 8101,
        "file_id": 902,
        "path": str(folder2 / "attachment_902_1.pdf"),
        "size_kb": round(len(body_902) / 1024, 1),
        "filename": "attachment_902_1.pdf",
    }
    unowned_result = run_download(
        tc, [str(COURSE), "--assignment", "8101", "--attachment", "902", "-o", str(out2), "--json"]
    )
    assert_result_doc(
        tc,
        unowned_result,
        expected2,
        label="DL-09 unowned and secret filename",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", ENROLLMENTS_PATH),
            ("GET", dropbox_detail_path(COURSE, 8101)),
            ("GET", attachment_path(COURSE, 8101, 902)),
        ],
        forbidden=["hunterabcdef"],
    )
    assert_file_bytes(unowned, b"unowned-local", "DL-09 unowned preserved")
    assert_file_bytes(folder2 / "attachment_902_1.pdf", body_902, "DL-09 disambiguated")
    manifest2 = json.loads(
        (course2 / manifest_filename(tc)).read_text(encoding="utf-8")
    )
    if manifest2["assignment_8101_902"]["filename"] != "attachment_902_1.pdf":
        raise AssertionError("DL-09 manifest filename not disambiguated")
    if "hunterabcdef" in json.dumps(manifest2):
        raise AssertionError("DL-09 secret leaked into manifest")

    # Traversal manifest path is rejected and the local outside file preserved.
    out3 = tc.root / "out3"
    course3 = out3 / f"{COURSE_NAME}-{COURSE}"
    evil_local = write_tree_file(course3, "evil.pdf", b"evil-marker")
    write_manifest(
        course3,
        {
            "assignment_8101_904": manifest_entry(
                "evil.pdf",
                b"old-content",
                last_modified="",
                path="Assignments/../evil.pdf",
            ),
            "assignment_8101_905": manifest_entry(
                "contested.pdf",
                b"old-905",
                last_modified="",
                path="Assignments/Selected Folder/contested.pdf",
            ),
            "assignment_8101_906": manifest_entry(
                "contested.pdf",
                b"old-906",
                last_modified="",
                path="Assignments/Selected Folder/contested.pdf",
            ),
        },
        filename=manifest_filename(tc),
    )
    contested_local = write_tree_file(
        course3, "Assignments/Selected Folder/contested.pdf", b"contested-local"
    )
    traversal = run_download(
        tc, [str(COURSE), "--assignment", "8101", "--attachment", "904", "-o", str(out3), "--json"]
    )
    assert_result_doc(
        tc,
        traversal,
        {
            "course_id": COURSE,
            "folder_id": 8101,
            "file_id": 904,
            "path": str(course3 / "Assignments" / "Selected Folder" / "file.pdf"),
            "size_kb": round(len(b"safe-body") / 1024, 1),
            "filename": "file.pdf",
        },
        label="DL-09 traversal manifest path",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", ENROLLMENTS_PATH),
            ("GET", dropbox_detail_path(COURSE, 8101)),
            ("GET", attachment_path(COURSE, 8101, 904)),
        ],
    )
    assert_file_bytes(evil_local, b"evil-marker", "DL-09 evil local preserved")
    contested = run_download(
        tc, [str(COURSE), "--assignment", "8101", "--attachment", "905", "-o", str(out3), "--json"]
    )
    assert_result_doc(
        tc,
        contested,
        {
            "course_id": COURSE,
            "folder_id": 8101,
            "file_id": 905,
            "path": str(course3 / "Assignments" / "Selected Folder" / "contested_1.pdf"),
            "size_kb": round(len(b"new-contested") / 1024, 1),
            "filename": "contested_1.pdf",
        },
        label="DL-09 contested path",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", ENROLLMENTS_PATH),
            ("GET", dropbox_detail_path(COURSE, 8101)),
            ("GET", attachment_path(COURSE, 8101, 905)),
        ],
    )
    assert_file_bytes(contested_local, b"contested-local", "DL-09 contested local preserved")
    assert_file_bytes(
        course3 / "Assignments" / "Selected Folder" / "contested_1.pdf",
        b"new-contested",
        "DL-09 contested new file",
    )

    # Corrupt manifest fails before the attachment body request and preserves bytes.
    out4 = tc.root / "out4"
    course4 = out4 / f"{COURSE_NAME}-{COURSE}"
    write_manifest_text(course4, "{broken", filename=manifest_filename(tc))
    corrupt_path = course4 / manifest_filename(tc)
    corrupt_before = corrupt_path.read_bytes()
    corrupt = run_download(
        tc, [str(COURSE), "--assignment", "8101", "--attachment", "901", "-o", str(out4), "--json"]
    )
    assert_command_failure(
        tc,
        corrupt,
        message="Assignment attachment download failed.",
        payload={},
        label="DL-09 corrupt manifest",
        requests=[
            ("GET", ENROLLMENTS_PATH),
            ("GET", dropbox_detail_path(COURSE, 8101)),
        ],
        cookies=cookies,
        secrets=secrets,
    )
    if corrupt_path.read_bytes() != corrupt_before:
        raise AssertionError("DL-09 corrupt manifest bytes changed")

    # Mismatched detail Id fails as assignment_data with no follow-up request.
    out5 = tc.root / "out5"
    routes_bad_id = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(COURSE, COURSE_NAME, "SIG-1")])
        ),
        ("GET", dropbox_detail_path(COURSE, 8101)): detail(8101, returned_id=9999),
        ("GET", attachment_path(COURSE, 8101, 901)): file_reply(body_901, filename="file.pdf"),
    }
    install_routes(tc, routes_bad_id)
    mismatch = run_download(
        tc, [str(COURSE), "--assignment", "8101", "--attachment", "901", "-o", str(out5), "--json"]
    )
    assert_command_failure(
        tc,
        mismatch,
        message="Assignment record has an invalid identifier.",
        payload={"type": "assignment_data"},
        label="DL-09 detail id mismatch",
        requests=[
            ("GET", ENROLLMENTS_PATH),
            ("GET", dropbox_detail_path(COURSE, 8101)),
        ],
        cookies=cookies,
        secrets=secrets,
    )

    # Attachment HTTP 500 is sanitized and writes no course directory.
    out7 = tc.root / "out7"
    install_routes(tc, routes)
    failed_attachment = run_download(
        tc, [str(COURSE), "--assignment", "8101", "--attachment", "903", "-o", str(out7), "--json"]
    )
    assert_command_failure(
        tc,
        failed_attachment,
        message="Assignment attachment download failed.",
        payload={},
        label="DL-09 attachment 500",
        requests=[
            ("GET", ENROLLMENTS_PATH),
            ("GET", dropbox_detail_path(COURSE, 8101)),
            ("GET", attachment_path(COURSE, 8101, 903)),
        ],
        cookies=cookies,
        secrets=secrets,
    )
    if (out7 / f"{COURSE_NAME}-{COURSE}").exists():
        raise AssertionError("DL-09 failed attachment created the course directory")

    # Human success line.
    out8 = tc.root / "out8"
    target8 = out8 / f"{COURSE_NAME}-{COURSE}" / "Assignments" / "Selected Folder" / "file.pdf"
    human = run_download(
        tc, [str(COURSE), "--assignment", "8101", "--attachment", "901", "-o", str(out8)]
    )
    assert_human_contains(human, [f"Downloaded: {target8} (0.0 KB)"], "DL-09 human")
    expect_no_stderr(human, "DL-09 human")
    assert_requests(human, single_requests, "DL-09 human", cookies=cookies)
    assert_no_secrets_in_result(human, secrets, "DL-09 human")
    return {"subcases": 9}


# ---------------------------------------------------------------------------
# DL-10 — option combination validation before client/path work
# ---------------------------------------------------------------------------

@case(
    "DL-10",
    "download/sync option combinations, non-positive selectors, usage exit codes",
    "DL-10",
)
def dl_10_option_validation(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    bad_root = tc.root / "bad-root-file"
    bad_root.write_bytes(b"not a directory")
    bad_root.chmod(0o600)

    # Option errors never touch the client or validate the output path.
    attachment_only = run_download(
        tc,
        [str(COURSE), "--attachment", "5", "-o", str(bad_root), "--json"],
    )
    assert_command_failure(
        tc,
        attachment_only,
        message="--attachment requires --assignment",
        payload={"course_id": COURSE, "downloaded": [], "errors": []},
        label="DL-10 attachment without assignment",
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )
    assert_command_failure(
        tc,
        run_download(
            tc, [str(COURSE), "--attachment", "5", "-o", str(bad_root)],
        ),
        message="--attachment requires --assignment",
        payload={},
        label="DL-10 attachment without assignment human",
        human=True,
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )
    missing_course = run_download(
        tc,
        ["--assignment", "5", "-o", str(bad_root), "--json"],
    )
    assert_command_failure(
        tc,
        missing_course,
        message="COURSE_ID is required when using --assignment or --attachment",
        payload={"course_id": None, "downloaded": [], "errors": []},
        label="DL-10 assignment without course",
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )
    missing_course_sync = run_sync(
        tc,
        ["--semester", "Sem II", "-o", str(tc.root / "out-sync-scope"), "--json"],
    )
    # No config is needed to observe the explicit-course scope branch; omitted
    # course hits the untrusted-config error before any request.
    assert_command_failure(
        tc,
        missing_course_sync,
        message=(
            "No trustworthy local semester configuration found. Use an explicit "
            "COURSE_ID or run: lighthouse config courses"
        ),
        payload={"courses": [], "also_errors": []},
        label="DL-10 sync scope untrusted config",
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )
    dry_assignment = run_download(
        tc,
        [str(COURSE), "--assignment", "5", "--dry-run", "-o", str(bad_root), "--json"],
    )
    assert_command_failure(
        tc,
        dry_assignment,
        message="--dry-run cannot be used with --assignment",
        payload={"course_id": COURSE, "downloaded": [], "errors": []},
        label="DL-10 dry-run assignment",
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )
    semester_with_course = run_download(
        tc,
        [str(COURSE), "--semester", "Sem II", "-o", str(bad_root), "--json"],
    )
    assert_command_failure(
        tc,
        semester_with_course,
        message="--semester and --also are only supported when COURSE_ID is omitted",
        payload={"course_id": COURSE, "downloaded": [], "errors": []},
        label="DL-10 semester with course",
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )
    also_with_course = run_download(
        tc,
        [str(COURSE), "--also", "123", "-o", str(bad_root), "--json"],
    )
    assert_command_failure(
        tc,
        also_with_course,
        message="--semester and --also are only supported when COURSE_ID is omitted",
        payload={"course_id": COURSE, "downloaded": [], "errors": []},
        label="DL-10 also with course",
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )
    sync_scope = run_sync(
        tc,
        [str(COURSE), "--semester", "Sem II", "-o", str(tc.root / "out-sync-opt"), "--json"],
    )
    assert_command_failure(
        tc,
        sync_scope,
        message="--semester and --also are only supported when COURSE_ID is omitted",
        payload={
            "course_id": COURSE,
            "downloaded": [],
            "skipped": [],
            "updated": [],
            "orphaned": [],
            "errors": [],
        },
        label="DL-10 sync explicit scope option",
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )
    sync_also = run_sync(tc, [str(COURSE), "--also", "123", "-o", str(tc.root / "out-sync-opt-h")])
    assert_command_failure(
        tc,
        sync_also,
        message="--semester and --also are only supported when COURSE_ID is omitted",
        payload={},
        label="DL-10 sync explicit also human",
        human=True,
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )

    # Non-positive selectors are Click usage failures: JSON one doc exit 1,
    # human exit 2 with empty stdout; invalid values are never echoed.
    usage_json = run_download(
        tc,
        [str(COURSE), "--assignment", "0", "--json"],
    )
    assert_usage_json(
        tc,
        usage_json,
        label="DL-10 non-positive assignment json",
        forbidden=["0"],
        secrets=secrets,
        requests=[],
        cookies=cookies,
    )
    usage_attachment = run_download(
        tc,
        [str(COURSE), "--assignment", "5", "--attachment", "-1", "--json"],
    )
    assert_usage_json(
        tc,
        usage_attachment,
        label="DL-10 negative attachment json",
        forbidden=["-1"],
        secrets=secrets,
        requests=[],
        cookies=cookies,
    )
    usage_bad_text = run_download(
        tc,
        [str(COURSE), "--assignment", "notanumber", "--json"],
    )
    assert_usage_json(
        tc,
        usage_bad_text,
        label="DL-10 bad selector text json",
        forbidden=["notanumber"],
        secrets=secrets,
        requests=[],
        cookies=cookies,
    )
    usage_human = run_download(tc, [str(COURSE), "--assignment", "notanumber"])
    assert_usage_human(
        tc,
        usage_human,
        label="DL-10 bad selector human",
        forbidden=["notanumber"],
    )
    sync_usage = run_sync(tc, [str(COURSE), "--dry-run", "--json"])
    assert_usage_json(
        tc,
        sync_usage,
        label="DL-10 sync has no dry-run",
        secrets=secrets,
        requests=[],
        cookies=cookies,
    )
    sync_usage_human = run_sync(tc, [str(COURSE), "--dry-run"])
    assert_usage_human(tc, sync_usage_human, label="DL-10 sync has no dry-run human")
    return {"option_errors": 8, "usage_errors": 5}


# ---------------------------------------------------------------------------
# DL-11 — file/path safety, sanitization, collisions, symlink refusals
# ---------------------------------------------------------------------------

@case(
    "DL-11",
    "name sanitization, reserved Assignments move, collisions, symlink refusals",
    "DL-11",
)
def dl_11_path_safety(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course_id = 44500
    raw_name = "A/B:C?D  Course"
    safe_name = "A/B:C?D Course"
    folder_name = "A_B_C_D Course-44500"
    out = tc.root / "out"
    course_dir = out / folder_name
    preexisting = write_tree_file(course_dir, "Unit 1/same.pdf", b"preexisting-unowned")

    long_name = "a" * 250 + ".pdf"
    fitted_name = "a" * 214 + ".pdf"
    bodies: dict[int, tuple[str, bytes]] = {
        17101: (".lighthouse.json", b"json-topic"),
        17102: ("con.pdf", b"con-body"),
        17103: ("COM1.txt", b"com1-body"),
        17104: ("evil.bin", b"evil-body"),
        17105: ("safe.pdf", b"safe-body"),
        17106: ("password=hunterabcdef.pdf", b"secret-a"),
        17107: (long_name, b"long-body"),
        17108: ("same.pdf", b"same-a"),
        17109: ("same.pdf", b"same-b"),
    }
    lm = "2026-04-01T00:00:00Z"
    modules = [
        module_record(
            "NUL",
            module_id=310,
            topics=[
                topic_record(17101, ".lighthouse.json", last_modified=lm),
                topic_record(17102, "con.pdf", last_modified=lm),
                topic_record(17103, "COM1.txt", last_modified=lm),
            ],
        ),
        module_record(
            "../../evil",
            module_id=311,
            topics=[topic_record(17104, "../../evil", last_modified=lm)],
        ),
        module_record(
            "Assignments",
            module_id=312,
            topics=[topic_record(17105, "safe", last_modified=lm)],
        ),
        module_record(
            "Unit 1",
            module_id=313,
            topics=[
                topic_record(17106, "secret title", last_modified=lm),
                topic_record(17107, "long", last_modified=lm),
                topic_record(17108, "same-a", last_modified=lm),
                topic_record(17109, "same-b", last_modified=lm),
            ],
        ),
    ]
    routes: dict[tuple[str, str], Any] = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(course_id, raw_name, "SAFE-1")])
        ),
        ("GET", toc_path(course_id)): toc_reply(modules),
    }
    expected_downloaded = []
    body_requests = []
    expected_paths = {
        17101: ("lighthouse.json", "_NUL/lighthouse.json"),
        17102: ("_con.pdf", "_NUL/_con.pdf"),
        17103: ("_COM1.txt", "_NUL/_COM1.txt"),
        17104: ("evil.bin", "_.._evil/evil.bin"),
        17105: ("safe.pdf", "_Content/Assignments/safe.pdf"),
        17106: ("topic_17106", "Unit 1/topic_17106"),
        17107: (fitted_name, f"Unit 1/{fitted_name}"),
        17108: ("same--topic-17108.pdf", "Unit 1/same--topic-17108.pdf"),
        17109: ("same--topic-17109.pdf", "Unit 1/same--topic-17109.pdf"),
    }
    for topic_id, (disposition, body) in bodies.items():
        routes[("GET", topic_file_path(course_id, topic_id))] = file_reply(
            body, filename=disposition
        )
        body_requests.append(("GET", topic_file_path(course_id, topic_id)))
        filename, path = expected_paths[topic_id]
        expected_downloaded.append(
            {"topic_id": str(topic_id), "filename": filename, "size": len(body), "path": path}
        )
    install_routes(tc, routes)
    result = run_download(tc, [str(course_id), "-o", str(out), "--json"])
    assert_result_doc(
        tc,
        result,
        _download_document(
            course_id,
            safe_name,
            course_dir,
            course_dir / manifest_filename(tc),
            expected_downloaded,
        ),
        label="DL-11 sanitized names",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", toc_path(course_id)), ("GET", ENROLLMENTS_PATH), *body_requests],
        forbidden=["hunterabcdef"],
        stderr_empty=False,
        stderr_fragments=[
            "Warning: Topic path overlapped the reserved Assignments directory; moved under _Content."
        ],
    )
    manifest_path = assert_manifest_0600(course_dir, filename=manifest_filename(tc))
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if set(manifest) != {str(tid) for tid in bodies}:
        raise AssertionError(f"DL-11 manifest keys mismatch: {sorted(manifest)}")
    if manifest["17101"]["filename"] != "lighthouse.json":
        raise AssertionError("DL-11 leading-dot filename was not stripped")
    if manifest["17102"]["filename"] != "_con.pdf":
        raise AssertionError("DL-11 Windows reserved filename was not prefixed")
    if manifest["17107"]["filename"] != fitted_name:
        raise AssertionError("DL-11 long filename was not fitted")
    if len(manifest["17107"]["filename"].encode("utf-8")) > 218:
        raise AssertionError("DL-11 fitted filename exceeds atomic name budget")
    if manifest["17108"]["filename"] == manifest["17109"]["filename"]:
        raise AssertionError("DL-11 colliding topics share a manifest filename")
    for topic_id, (disposition, body) in bodies.items():
        filename, path = expected_paths[topic_id]
        assert_file_bytes(course_dir / path, body, f"DL-11 topic {topic_id}")
        manifest_name = manifest[str(topic_id)]["filename"]
        if manifest_name != filename:
            raise AssertionError(
                f"DL-11 manifest filename for {topic_id} mismatch: {manifest_name!r}"
            )
    assert_file_bytes(preexisting, b"preexisting-unowned", "DL-11 unowned preserved")
    assert_downloaded_modes(course_dir, "DL-11")

    # Symlinked module directory is rejected before the body request.
    course_sym = 44501
    out_mod = tc.root / "out-module-sym"
    course_dir_mod = out_mod / "Path Guard-44501"
    outside_mod = tc.root / "outside-mod"
    outside_mod.mkdir(mode=0o700)
    outside_marker = write_tree_file(outside_mod, "marker.bin", b"outside-marker")
    outside_before = tree_signature(outside_mod)
    course_dir_mod.mkdir(parents=True, mode=0o700)
    (course_dir_mod / "Unit 1").symlink_to(outside_mod)
    install_routes(
        tc,
        {
            ("GET", ENROLLMENTS_PATH): json_reply(
                enrollment_page([enrollment(course_sym, "Path Guard", "PG-1")])
            ),
            ("GET", toc_path(course_sym)): toc_reply(
                [
                    module_record(
                        "Unit 1",
                        module_id=321,
                        topics=[topic_record(17201, "t.pdf", last_modified=lm)],
                    )
                ]
            ),
            ("GET", topic_file_path(course_sym, 17201)): file_reply(
                b"never-fetched", filename="t.pdf"
            ),
        },
    )
    module_symlink = run_download(tc, [str(course_sym), "-o", str(out_mod), "--json"])
    assert_result_doc(
        tc,
        module_symlink,
        _download_document(
            course_sym,
            "Path Guard",
            course_dir_mod,
            course_dir_mod / manifest_filename(tc),
            [],
            errors=[
                {
                    "topic_id": "17201",
                    "error": "Topic path contains a symlinked course directory.",
                }
            ],
        ),
        label="DL-11 module symlink",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course_sym)),
            ("GET", ENROLLMENTS_PATH),
        ],
    )
    assert_tree_unchanged(outside_mod, outside_before, "DL-11 outside module tree")
    assert_file_bytes(outside_marker, b"outside-marker", "DL-11 outside module marker")

    # Symlinked destination filename is refused and never overwritten.
    course_file = 44502
    out_file = tc.root / "out-file-sym"
    course_dir_file = out_file / "Path File-44502"
    outside_target = tc.root / "outside-target.bin"
    outside_target.write_bytes(b"outside-target")
    outside_target.chmod(0o600)
    target_before = outside_target.read_bytes()
    real_module = course_dir_file / "Unit 1"
    real_module.mkdir(parents=True, mode=0o700)
    (real_module / "t.pdf").symlink_to(outside_target)
    install_routes(
        tc,
        {
            ("GET", ENROLLMENTS_PATH): json_reply(
                enrollment_page([enrollment(course_file, "Path File", "PF-1")])
            ),
            ("GET", toc_path(course_file)): toc_reply(
                [
                    module_record(
                        "Unit 1",
                        module_id=331,
                        topics=[topic_record(17202, "t.pdf", last_modified=lm)],
                    )
                ]
            ),
            ("GET", topic_file_path(course_file, 17202)): file_reply(
                b"new-payload", filename="t.pdf"
            ),
        },
    )
    filename_symlink = run_download(tc, [str(course_file), "-o", str(out_file), "--json"])
    assert_result_doc(
        tc,
        filename_symlink,
        _download_document(
            course_file,
            "Path File",
            course_dir_file,
            course_dir_file / manifest_filename(tc),
            [],
            errors=[
                {
                    "topic_id": "17202",
                    "error": "Topic filename is a symlink; no files were written.",
                }
            ],
        ),
        label="DL-11 filename symlink",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course_file)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course_file, 17202)),
        ],
    )
    if outside_target.read_bytes() != target_before:
        raise AssertionError("DL-11 symlink target was modified")
    assert_no_secrets_in_result(filename_symlink, secrets, "DL-11 filename symlink")
    return {"topics": len(bodies), "symlink_refusals": 2}


# ---------------------------------------------------------------------------
# DL-12 — transfer bounds, 429 retry, failed topic isolation, redaction
# ---------------------------------------------------------------------------

@case(
    "DL-12",
    "download size bounds, Retry-After retry, failure isolation and redaction",
    "DL-12",
)
def dl_12_transfer_bounds(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    lm = "2026-01-01T00:00:00Z"
    routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(COURSE, COURSE_NAME, "SIG-1")])
        ),
        ("GET", toc_path(COURSE)): toc_reply(
            [module_record("Unit", module_id=501, topics=[topic_record(17301, "t.bin", last_modified=lm)])]
        ),
        ("GET", topic_file_path(COURSE, 17301)): file_reply(b"12345", filename="t.bin"),
    }
    install_routes(tc, routes)
    max_env = tc.env_name("MAX_DOWNLOAD_BYTES")
    base_requests = [
        ("GET", toc_path(COURSE)),
        ("GET", ENROLLMENTS_PATH),
    ]

    # Invalid size-limit env values fail before the body request.
    for index, raw_value in enumerate(("abc", str(1024 * 1024 * 1024 + 1))):
        out = tc.root / f"out-invalid-{index}"
        dir_name = out / f"{COURSE_NAME}-{COURSE}"
        result = run_download(
            tc,
            [str(COURSE), "-o", str(out), "--json"],
            extra_env={max_env: raw_value},
        )
        assert_result_doc(
            tc,
            result,
            _download_document(
                COURSE,
                COURSE_NAME,
                dir_name,
                dir_name / manifest_filename(tc),
                [],
                errors=[
                    {"topic_id": "17301", "error": "Binary download size limit is invalid."}
                ],
            ),
            label=f"DL-12 invalid limit {raw_value}",
            exit_code=1,
            cookies=cookies,
            secrets=secrets,
            requests=base_requests,
        )
        if out.exists():
            raise AssertionError("DL-12 invalid limit created the output root")

    # A body larger than the configured limit is rejected with a bounded error.
    out_limit = tc.root / "out-limit"
    dir_limit = out_limit / f"{COURSE_NAME}-{COURSE}"
    routes_big = dict(routes)
    routes_big[("GET", topic_file_path(COURSE, 17301))] = file_reply(
        b"1234567890", filename="t.bin"
    )
    install_routes(tc, routes_big)
    over_limit = run_download(
        tc,
        [str(COURSE), "-o", str(out_limit), "--json"],
        extra_env={max_env: "5"},
    )
    assert_result_doc(
        tc,
        over_limit,
        _download_document(
            COURSE,
            COURSE_NAME,
            dir_limit,
            dir_limit / manifest_filename(tc),
            [],
            errors=[
                {
                    "topic_id": "17301",
                    "error": "Binary download exceeds the configured size limit.",
                }
            ],
        ),
        label="DL-12 size limit exceeded",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[
            *base_requests,
            ("GET", topic_file_path(COURSE, 17301)),
        ],
    )
    if out_limit.exists():
        raise AssertionError("DL-12 rejected download created the output root")

    # A 429 with Retry-After: 0 is retried once and then succeeds.
    calls = {"count": 0}
    ok_body = b"retried-body"

    def flaky(request: Any) -> Reply:
        calls["count"] += 1
        if calls["count"] == 1:
            return Reply(
                status=429,
                headers={"Retry-After": "0", "Content-Type": "application/json"},
                body=b"{}",
            )
        return file_reply(ok_body, filename="t.bin")

    routes_retry = dict(routes)
    routes_retry[("GET", topic_file_path(COURSE, 17301))] = flaky
    install_routes(tc, routes_retry)
    out_retry = tc.root / "out-retry"
    dir_retry = out_retry / f"{COURSE_NAME}-{COURSE}"
    retried = run_download(tc, [str(COURSE), "-o", str(out_retry), "--json"])
    assert_result_doc(
        tc,
        retried,
        _download_document(
            COURSE,
            COURSE_NAME,
            dir_retry,
            dir_retry / manifest_filename(tc),
            [
                {
                    "topic_id": "17301",
                    "filename": "t.bin",
                    "size": len(ok_body),
                    "path": "Unit/t.bin",
                }
            ],
        ),
        label="DL-12 429 retry",
        cookies=cookies,
        secrets=secrets,
        requests=[
            *base_requests,
            ("GET", topic_file_path(COURSE, 17301)),
            ("GET", topic_file_path(COURSE, 17301)),
        ],
    )
    if calls["count"] != 2:
        raise AssertionError(f"DL-12 expected two body attempts, saw {calls['count']}")
    assert_file_bytes(dir_retry / "Unit" / "t.bin", ok_body, "DL-12 retry body")

    # One failed topic leaves the downloaded sibling and old manifest entries intact.
    out_fail = tc.root / "out-partial"
    dir_fail = out_fail / f"{COURSE_NAME}-{COURSE}"
    old_entry = manifest_entry("old.bin", b"old-data", last_modified=lm)
    write_manifest(
        dir_fail,
        {"99999": old_entry},
        filename=manifest_filename(tc),
    )
    routes_partial = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(COURSE, COURSE_NAME, "SIG-1")])
        ),
        ("GET", toc_path(COURSE)): toc_reply(
            [
                module_record(
                    "Unit",
                    module_id=502,
                    topics=[
                        topic_record(17401, "good", last_modified=lm),
                        topic_record(17402, "password hunterabcdef", last_modified=lm),
                    ],
                )
            ]
        ),
        ("GET", topic_file_path(COURSE, 17401)): file_reply(b"good-data", filename="a.pdf"),
        ("GET", topic_file_path(COURSE, 17402)): json_reply(
            {"Message": "secret /d2l/api/le/1.93?token=abc"}, status=500
        ),
    }
    install_routes(tc, routes_partial)
    partial = run_download(tc, [str(COURSE), "-o", str(out_fail), "--json"])
    assert_result_doc(
        tc,
        partial,
        _download_document(
            COURSE,
            COURSE_NAME,
            dir_fail,
            dir_fail / manifest_filename(tc),
            [
                {
                    "topic_id": "17401",
                    "filename": "a.pdf",
                    "size": len(b"good-data"),
                    "path": "Unit/a.pdf",
                }
            ],
            errors=[{"topic_id": "17402", "error": "Remote server error (HTTP 500)."}],
        ),
        label="DL-12 partial topic failure",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(COURSE)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(COURSE, 17401)),
            ("GET", topic_file_path(COURSE, 17402)),
        ],
        forbidden=["hunterabcdef", "/d2l/", "token=abc"],
    )
    manifest_fail = json.loads(
        (dir_fail / manifest_filename(tc)).read_text(encoding="utf-8")
    )
    if set(manifest_fail) != {"99999", "17401"}:
        raise AssertionError(f"DL-12 partial manifest keys mismatch: {sorted(manifest_fail)}")
    if manifest_fail["99999"] != old_entry:
        raise AssertionError("DL-12 partial run altered the unrelated manifest entry")

    # Multi-course errors drop failed course context and never leak URLs.
    sem_name = "AY 2025-26 | Sem II"
    other_course = 44348
    write_course_config(
        tc,
        {
            "44347": {"name": "Signals & Systems", "semester": "Sem II"},
            "44348": {"name": "Circuits", "semester": "Sem II"},
        },
    )
    routes_multi = {
        ("GET", SEMESTERS_PATH): semesters_reply(
            [{"OrgUnitId": 200, "Name": sem_name}]
        ),
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page(
                [
                    enrollment(COURSE, COURSE_NAME, "SIG-1"),
                    enrollment(other_course, "Circuits", "CIR-1"),
                ]
            )
        ),
        ("GET", toc_path(COURSE)): toc_reply(
            [
                module_record(
                    "Unit",
                    module_id=503,
                    topics=[
                        topic_record(17501, "safe", last_modified=lm),
                        topic_record(17502, "password hunterabcdef", last_modified=lm),
                    ],
                )
            ]
        ),
        ("GET", topic_file_path(COURSE, 17501)): file_reply(b"ok", filename="ok.pdf"),
        ("GET", topic_file_path(COURSE, 17502)): json_reply({}, status=500),
        ("GET", toc_path(other_course)): json_reply({}, status=500),
    }
    install_routes(tc, routes_multi)
    out_multi = tc.root / "out-multi"
    ok_entry = _multi_download_course(
        COURSE,
        COURSE_NAME,
        sem_name,
        out_multi / f"{COURSE_NAME}-{COURSE}",
        [_pipeline_entry(17501, "ok.pdf", "Unit/ok.pdf", b"ok")],
        errors=[{"topic_id": "17502", "error": "Remote server error (HTTP 500)."}],
    )
    failed_course = {
        "course_id": other_course,
        "course_name": "",
        "semester": sem_name,
        "root": str(out_multi),
        "manifest_total": 0,
        "downloaded": [],
        "skipped": [],
        "updated": [],
        "duplicates": [],
        "errors": [{"error": "Remote server error (HTTP 500)."}],
        "assignments_downloaded": [],
        "assignment_errors": [],
    }
    multi = run_download(tc, ["-o", str(out_multi), "--json"])
    assert_multi_result(
        tc,
        multi,
        {
            "semester": {"id": 200, "name": sem_name},
            "synced_at": "SYNCED_AT",
            "summary": _multi_summary([ok_entry, failed_course]),
            "courses": [ok_entry, failed_course],
            "also_errors": [],
        },
        label="DL-12 multi redaction",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", SEMESTERS_PATH),
            ("GET", ENROLLMENTS_PATH),
            ("GET", toc_path(COURSE)),
            ("GET", topic_file_path(COURSE, 17501)),
            ("GET", topic_file_path(COURSE, 17502)),
            ("GET", toc_path(other_course)),
        ],
        stderr_empty=False,
        stderr_fragments=["Error: Remote server error (HTTP 500)."],
        forbidden=["hunterabcdef", "/d2l/", "https://"],
    )
    return {"limit_runs": 3, "retry": 1, "isolation": 2}


# ---------------------------------------------------------------------------
# DL-13 — multi-course rendering, duplicates/metadata, human warnings/errors
# ---------------------------------------------------------------------------

def _assert_no_tmp_files_under(root: Path, label: str) -> None:
    if not root.exists():
        return
    leftovers = sorted(path.relative_to(root).as_posix() for path in root.rglob("*.tmp"))
    if leftovers:
        raise AssertionError(f"{label}: temporary files remain: {leftovers!r}")


@case(
    "DL-13",
    "multi-course download and sync documents, duplicates/metadata consistency and human diagnostics",
    "DL-13",
)
def dl_13_multi_rendering(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    sem_name = "AY 2025-26 | Sem II"
    course_a = 44101
    course_b = 44102
    course_c = 44103
    course_d = 44104
    name_a, name_b, name_c, name_d = "Alpha Course", "Beta Course", "Empty Course", "Fail Course"
    dupe = b"D" * 1500
    plain = b"plain\n"
    dupe_sha = sha256_hex(dupe)
    lm_a = "2026-01-01T00:00:00Z"
    lm_b = "2026-01-02T00:00:00Z"
    lm_c = "2026-01-03T00:00:00Z"
    lm_d = "2026-01-04T00:00:00Z"
    lm_e = "2026-01-05T00:00:00Z"
    routes = {
        ("GET", SEMESTERS_PATH): semesters_reply([{"OrgUnitId": 200, "Name": sem_name}]),
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page(
                [
                    enrollment(course_a, name_a, "ALP-1"),
                    enrollment(course_b, name_b, "BET-1"),
                    enrollment(course_c, name_c, "EMP-1"),
                    enrollment(course_d, name_d, "FAI-1"),
                ]
            )
        ),
        ("GET", toc_path(course_a)): toc_reply(
            [
                module_record(
                    "Unit",
                    module_id=601,
                    topics=[
                        topic_record(17601, "one", last_modified=lm_a),
                        topic_record(17602, "two", last_modified=lm_b),
                        topic_record(17603, "plain", last_modified=lm_c),
                    ],
                )
            ]
        ),
        ("GET", topic_file_path(course_a, 17601)): file_reply(dupe, filename="one.pdf"),
        ("GET", topic_file_path(course_a, 17602)): file_reply(dupe, filename="two.pdf"),
        ("GET", topic_file_path(course_a, 17603)): file_reply(plain, filename="plain"),
        ("GET", toc_path(course_b)): toc_reply(
            [
                module_record(
                    "Unit",
                    module_id=602,
                    topics=[
                        topic_record(17604, "beta", last_modified=lm_d),
                        topic_record(17605, "password=hunterabcdef", last_modified=lm_e),
                    ],
                )
            ]
        ),
        ("GET", topic_file_path(course_b, 17604)): file_reply(dupe, filename="beta.bin"),
        ("GET", topic_file_path(course_b, 17605)): json_reply(
            {"Message": "password=hunterabcdef /d2l/api/le?token=abc"}, status=500
        ),
        ("GET", toc_path(course_c)): toc_reply([]),
        ("GET", toc_path(course_d)): json_reply({}, status=500),
    }
    write_course_config(
        tc,
        {
            str(course_a): {"name": name_a, "semester": "Sem II"},
            str(course_b): {"name": name_b, "semester": "Sem II"},
            str(course_c): {"name": name_c, "semester": "Sem II"},
            str(course_d): {"name": name_d, "semester": "Sem II"},
        },
    )
    install_routes(tc, routes)
    out = tc.root / "out"
    dir_a = out / f"{name_a}-{course_a}"
    dir_b = out / f"{name_b}-{course_b}"
    dir_c = out / f"{name_c}-{course_c}"
    dir_d = out / f"{name_d}-{course_d}"
    entry_a1 = _pipeline_entry(17601, "one.pdf", "Unit/one.pdf", dupe)
    entry_a2 = _pipeline_entry(17602, "two.pdf", "Unit/two.pdf", dupe)
    entry_a3 = _pipeline_entry(17603, "plain", "Unit/plain", plain)
    entry_b1 = _pipeline_entry(17604, "beta.bin", "Unit/beta.bin", dupe)
    duplicates_a = [
        {"topic_id": "17601", "filename": "one.pdf", "sha256": dupe_sha},
        {"topic_id": "17602", "filename": "two.pdf", "sha256": dupe_sha},
    ]
    course_a_doc = _multi_download_course(
        course_a, name_a, sem_name, dir_a, [entry_a1, entry_a2, entry_a3],
        duplicates=duplicates_a,
    )
    course_b_doc = _multi_download_course(
        course_b,
        name_b,
        sem_name,
        dir_b,
        [entry_b1],
        errors=[{"topic_id": "17605", "error": "Remote server error (HTTP 500)."}],
    )
    course_c_doc = _multi_download_course(course_c, name_c, sem_name, dir_c, [])
    course_d_doc = {
        "course_id": course_d,
        "course_name": "",
        "semester": sem_name,
        "root": str(out),
        "manifest_total": 0,
        "downloaded": [],
        "skipped": [],
        "updated": [],
        "duplicates": [],
        "errors": [{"error": "Remote server error (HTTP 500)."}],
        "assignments_downloaded": [],
        "assignment_errors": [],
    }
    courses_download = [course_a_doc, course_b_doc, course_c_doc, course_d_doc]
    requests_download = [
        ("GET", SEMESTERS_PATH),
        ("GET", ENROLLMENTS_PATH),
        ("GET", toc_path(course_a)),
        ("GET", topic_file_path(course_a, 17601)),
        ("GET", topic_file_path(course_a, 17602)),
        ("GET", topic_file_path(course_a, 17603)),
        ("GET", toc_path(course_b)),
        ("GET", topic_file_path(course_b, 17604)),
        ("GET", topic_file_path(course_b, 17605)),
        ("GET", toc_path(course_c)),
        ("GET", toc_path(course_d)),
    ]

    download = run_download(tc, ["-o", str(out), "--json"])
    assert_multi_result(
        tc,
        download,
        {
            "semester": {"id": 200, "name": sem_name},
            "synced_at": "SYNCED_AT",
            "summary": _multi_summary(courses_download),
            "courses": courses_download,
            "also_errors": [],
        },
        label="DL-13 multi download",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=requests_download,
        stderr_empty=False,
        stderr_fragments=["Error: Remote server error (HTTP 500)."],
        forbidden=["hunterabcdef", "/d2l/", "https://", "token=abc"],
    )
    expected_summary = {
        "courses_checked": 4,
        "downloaded": 4,
        "skipped": 0,
        "updated": 0,
        "duplicates": 2,
        "errors": 2,
        "assignments_downloaded": 0,
        "assignment_errors": 0,
    }
    if download_doc := parse_result_doc(tc, download, "DL-13 summary doc", exit_code=1):
        if download_doc.get("summary") != expected_summary:
            raise AssertionError(
                f"DL-13 summary mismatch: {download_doc.get('summary')!r} != {expected_summary!r}"
            )
    assert_file_bytes(dir_a / "Unit" / "one.pdf", dupe, "DL-13 alpha one")
    assert_file_bytes(dir_a / "Unit" / "two.pdf", dupe, "DL-13 alpha two")
    assert_file_bytes(dir_a / "Unit" / "plain", plain, "DL-13 alpha plain")
    assert_file_bytes(dir_b / "Unit" / "beta.bin", dupe, "DL-13 beta")
    assert not (dir_b / "Unit" / "topic_17605").exists(), "failed topic wrote a file"
    assert not dir_c.exists(), "empty course created a directory"
    assert not dir_d.exists(), "failed course created a directory"
    manifest_a = json.loads(
        assert_manifest_0600(dir_a, filename=manifest_filename(tc)).read_text(encoding="utf-8")
    )
    manifest_b = json.loads(
        assert_manifest_0600(dir_b, filename=manifest_filename(tc)).read_text(encoding="utf-8")
    )
    if set(manifest_a) != {"17601", "17602", "17603"}:
        raise AssertionError(f"DL-13 alpha manifest keys mismatch: {sorted(manifest_a)}")
    if set(manifest_b) != {"17604"}:
        raise AssertionError(f"DL-13 beta manifest keys mismatch: {sorted(manifest_b)}")
    assert_downloaded_modes(dir_a, "DL-13 alpha")
    assert_downloaded_modes(dir_b, "DL-13 beta")
    assert_no_secrets_in_tree(tc.root / "out", secrets, "DL-13 output tree")
    _assert_no_tmp_files_under(out, "DL-13 multi download")

    # Human rendering: warnings and per-topic/course failures stay on stderr.
    human_out = tc.root / "out-human"
    install_routes(tc, routes)
    human = run_download(
        tc, ["-o", str(human_out), "--types", "file,mystery"]
    )
    expect_exit(human, 1, "DL-13 human download")
    if not human.stdout.startswith(f"Downloading courses from {sem_name}...\n\n"):
        raise AssertionError(f"DL-13 human header mismatch: {human.stdout[:200]!r}")
    if not human.stdout.rstrip("\n").endswith("Download complete."):
        raise AssertionError(f"DL-13 human footer missing: {human.stdout[-200:]!r}")
    assert_human_canonical_contains(
        human,
        [
            "  [1/3] Unit/one.pdf (1 KB)",
            "  [2/3] Unit/two.pdf (1 KB)",
            "  [3/3] Unit/plain (0 KB)",
            f"Done: 3/3 files downloaded to {human_out / f'{name_a}-{course_a}'}",
            "  [1/2] Unit/beta.bin (1 KB)",
            f"Done: 1/2 files downloaded to {human_out / f'{name_b}-{course_b}'}",
            "No downloadable files found.",
            "Download complete.",
        ],
        "DL-13 human body",
        exit_code=1,
    )
    for fragment in (
        "Warning: Unknown content type: mystery",
        "  FAILED topic 17605: Remote server error (HTTP 500).",
        "Error: Remote server error (HTTP 500).",
    ):
        if fragment not in canonical_message(human.stderr):
            raise AssertionError(
                f"DL-13 human stderr missing {fragment!r}: {human.stderr!r}"
            )
    assert_requests(human, requests_download, "DL-13 human", cookies=cookies)
    assert_human_omits(
        human,
        ["hunterabcdef", "/d2l/", "https://", "token=abc"],
        "DL-13 human redaction",
    )
    assert_no_secrets_in_result(human, secrets, "DL-13 human")

    # Multi-course sync rendering over the downloaded state: skipped + duplicate
    # accounting, per-course error isolation, empty and failed courses.
    install_routes(tc, routes)
    sync_skipped_a = [entry_a1, entry_a2, entry_a3]
    sync_skipped_b = [entry_b1]
    sync_a_doc = _multi_download_course(
        course_a,
        name_a,
        sem_name,
        human_out / f"{name_a}-{course_a}",
        [],
        skipped=sync_skipped_a,
        duplicates=duplicates_a,
        manifest_total=3,
        assignments_downloaded=[],
        assignments_skipped=[],
        assignments_updated=[],
        assignment_errors=[],
    )
    sync_a_doc["orphaned"] = []
    sync_b_doc = _multi_download_course(
        course_b,
        name_b,
        sem_name,
        human_out / f"{name_b}-{course_b}",
        [],
        skipped=sync_skipped_b,
        errors=[{"topic_id": "17605", "error": "Remote server error (HTTP 500)."}],
        manifest_total=1,
        assignments_downloaded=[],
        assignments_skipped=[],
        assignments_updated=[],
        assignment_errors=[],
    )
    sync_b_doc["orphaned"] = []
    sync_c_doc = _multi_download_course(
        course_c,
        name_c,
        sem_name,
        human_out / f"{name_c}-{course_c}",
        [],
        manifest_total=0,
        assignments_downloaded=[],
        assignments_skipped=[],
        assignments_updated=[],
        assignment_errors=[],
    )
    sync_c_doc["orphaned"] = []
    sync_d_doc = {
        "course_id": course_d,
        "course_name": "",
        "semester": sem_name,
        "root": str(human_out),
        "manifest_total": 0,
        "downloaded": [],
        "skipped": [],
        "updated": [],
        "orphaned": [],
        "duplicates": [],
        "errors": [{"error": "Remote server error (HTTP 500)."}],
        "assignments_downloaded": [],
        "assignment_errors": [],
        "assignments_skipped": [],
        "assignments_updated": [],
    }
    sync_courses = [sync_a_doc, sync_b_doc, sync_c_doc, sync_d_doc]
    sync_requests = [
        ("GET", SEMESTERS_PATH),
        ("GET", ENROLLMENTS_PATH),
        ("GET", toc_path(course_a)),
        ("GET", toc_path(course_b)),
        ("GET", topic_file_path(course_b, 17605)),
        ("GET", toc_path(course_c)),
        ("GET", toc_path(course_d)),
    ]
    synced = run_sync(tc, ["-o", str(human_out), "--json"])
    assert_multi_result(
        tc,
        synced,
        {
            "semester": {"id": 200, "name": sem_name},
            "synced_at": "SYNCED_AT",
            "summary": _multi_summary(sync_courses),
            "courses": sync_courses,
            "also_errors": [],
        },
        label="DL-13 multi sync",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=sync_requests,
        stderr_empty=False,
        stderr_fragments=["Error: Remote server error (HTTP 500)."],
        forbidden=["hunterabcdef", "/d2l/", "https://", "token=abc"],
    )
    return {"download_courses": 4, "sync_courses": 4}


# ---------------------------------------------------------------------------
# DL-14 — manifest schema, corruption rejection, atomic persistence
# ---------------------------------------------------------------------------

def _corrupt_manifest_case(
    tc: TargetCase,
    label: str,
    raw: bytes,
    *,
    forbidden: list[str] | None = None,
    via_download: bool = False,
) -> None:
    cookies, secrets = seed_cookies(tc)
    course = 44500
    name = "Manifest Course"
    out = tc.root / f"out-{label}"
    course_dir = out / f"{name}-{course}"
    manifest_path = write_manifest_text(
        course_dir, "", filename=manifest_filename(tc)
    )
    manifest_path.write_bytes(raw)
    manifest_path.chmod(0o600)
    routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(course, name, "MAN-1")])
        ),
        ("GET", toc_path(course)): toc_reply([]),
    }
    install_routes(tc, routes)
    before = tree_signature(course_dir)
    if via_download:
        result = run_download(tc, [str(course), "-o", str(out), "--json"])
        expected = _download_document(
            course,
            name,
            course_dir,
            manifest_path,
            [],
            errors=[{"error": "Command failed."}],
        )
    else:
        result = run_sync(tc, [str(course), "-o", str(out), "--json"])
        expected = {
            "course_id": course,
            "course_name": name,
            "folder": str(course_dir),
            "downloaded": [],
            "skipped": [],
            "updated": [],
            "orphaned": [],
            "errors": [{"error": "Command failed."}],
        }
    assert_result_doc(
        tc,
        result,
        expected,
        label=f"DL-14 manifest {label}",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", toc_path(course)), ("GET", ENROLLMENTS_PATH)],
        stderr_empty=False,
        stderr_fragments=["Warning: Corrupt manifest; performing full sync."],
        forbidden=forbidden or [],
    )
    assert_tree_unchanged(course_dir, before, f"DL-14 preserved manifest {label}")
    if manifest_path.read_bytes() != raw:
        raise AssertionError(f"DL-14 {label}: corrupt manifest bytes were overwritten")
    _assert_no_tmp_files_under(course_dir, f"DL-14 {label}")


@case(
    "DL-14",
    "manifest validation, legacy path boundary, owner-only atomic persistence and cleanup",
    "DL-14",
)
def dl_14_manifest_integrity(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 44500
    name = "Manifest Course"
    base_entry = {
        "sha256": "a" * 64,
        "filename": "file.pdf",
        "size": 0,
        "downloaded_at": "2026-01-01T00:00:00Z",
        "last_modified": "",
    }
    variants: list[tuple[str, bytes, list[str]]] = [
        ("corrupt-json", b"{broken", []),
        ("invalid-utf8", b"\xff", []),
        ("top-array", b"[]", []),
        ("non-object-entry", b'{"123": null}', []),
        (
            "missing-keys",
            json.dumps({"123": {"sha256": "a" * 64}}).encode(),
            [],
        ),
        (
            "negative-size",
            json.dumps({"123": {**base_entry, "size": -1}}).encode(),
            [],
        ),
        (
            "bool-size",
            json.dumps({"123": {**base_entry, "size": True}}).encode(),
            [],
        ),
        (
            "huge-size",
            json.dumps({"123": {**base_entry, "size": (1 << 63)}}).encode(),
            [],
        ),
        (
            "string-size",
            json.dumps({"123": {**base_entry, "size": "7"}}).encode(),
            [],
        ),
        (
            "nan-extra",
            b'{"123":{"sha256":"","filename":"f","size":0,'
            b'"downloaded_at":"","last_modified":"","note":NaN}}',
            [],
        ),
        (
            "infinity-extra",
            b'{"123":{"sha256":"","filename":"f","size":0,'
            b'"downloaded_at":"","last_modified":"","note":Infinity}}',
            [],
        ),
        (
            "overflow-float",
            b'{"123":{"sha256":"","filename":"f","size":0,'
            b'"downloaded_at":"","last_modified":"","note":1e999}}',
            [],
        ),
        (
            "missing-sha",
            json.dumps(
                {"123": {key: value for key, value in base_entry.items() if key != "sha256"}}
            ).encode(),
            [],
        ),
        (
            "empty-filename",
            json.dumps({"123": {**base_entry, "filename": ""}}).encode(),
            [],
        ),
        (
            "null-filename",
            json.dumps({"123": {**base_entry, "filename": None}}).encode(),
            [],
        ),
        (
            "nonstring-downloaded-at",
            json.dumps({"123": {**base_entry, "downloaded_at": 1}}).encode(),
            [],
        ),
        (
            "nonstring-path",
            json.dumps({"123": {**base_entry, "path": 1}}).encode(),
            [],
        ),
        (
            "secret-key",
            json.dumps({"SAMLResponse=MANIFEST_SECRET_SENTINEL": None}).encode(),
            ["SAMLResponse", "MANIFEST_SECRET_SENTINEL"],
        ),
    ]
    for label, raw, forbidden in variants:
        _corrupt_manifest_case(tc, label, raw, forbidden=forbidden)
    _corrupt_manifest_case(tc, "download-invalid-utf8", b"\xff", via_download=True)

    # Legacy non-digest hashes load as compatibility entries but never become
    # content identity in orphan projections or manifest metadata.
    empty_routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(course, name, "MAN-1")])
        ),
        ("GET", toc_path(course)): toc_reply([]),
    }
    for index, legacy_sha in enumerate((123, "not-a-digest", "a" * 63)):
        out_legacy = tc.root / f"out-legacy-sha-{index}"
        dir_legacy = out_legacy / f"{name}-{course}"
        manifest_legacy = write_manifest(
            dir_legacy,
            {"124": {**base_entry, "sha256": legacy_sha}},
            filename=manifest_filename(tc),
        )
        manifest_legacy.chmod(0o600)
        before_legacy = tree_signature(dir_legacy)
        install_routes(tc, empty_routes)
        legacy = run_sync(tc, [str(course), "-o", str(out_legacy), "--json"])
        assert_result_doc(
            tc,
            legacy,
            {
                "course_id": course,
                "course_name": name,
                "folder": str(dir_legacy),
                "downloaded": [],
                "skipped": [],
                "updated": [],
                "orphaned": [{"topic_id": "124", "size": 0, "size_kb": 0.0, "sha256": ""}],
                "errors": [],
            },
            label=f"DL-14 legacy sha {index}",
            cookies=cookies,
            secrets=secrets,
            requests=[("GET", toc_path(course)), ("GET", ENROLLMENTS_PATH)],
        )
        assert_tree_unchanged(dir_legacy, before_legacy, f"DL-14 legacy sha {index}")

    # Valid download: exact binary bytes, owner-only manifest and streaming rehash.
    out_valid = tc.root / "out-valid"
    dir_valid = out_valid / f"{name}-{course}"
    manifest_valid = dir_valid / manifest_filename(tc)
    binary = bytes(range(256)) * 1024
    lm_valid = "2026-04-01T00:00:00Z"
    lm_valid_two = "2026-04-02T00:00:00Z"
    updated_payload = b"updated binary\x00\xff"
    routes_valid = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(course, name, "MAN-1")])
        ),
        ("GET", toc_path(course)): toc_reply(
            [
                module_record(
                    "Unit",
                    module_id=701,
                    topics=[topic_record(18701, "binary", last_modified=lm_valid)],
                )
            ]
        ),
        ("GET", topic_file_path(course, 18701)): file_reply(
            binary, filename="binary.bin"
        ),
    }
    install_routes(tc, routes_valid)
    downloaded = run_download(tc, [str(course), "-o", str(out_valid), "--json"])
    assert_result_doc(
        tc,
        downloaded,
        _download_document(
            course,
            name,
            dir_valid,
            manifest_valid,
            [
                {
                    "topic_id": "18701",
                    "filename": "binary.bin",
                    "size": len(binary),
                    "path": "Unit/binary.bin",
                }
            ],
        ),
        label="DL-14 valid download",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course, 18701)),
        ],
    )
    assert_file_bytes(dir_valid / "Unit" / "binary.bin", binary, "DL-14 binary")
    manifest_path_valid = assert_manifest_0600(dir_valid, filename=manifest_filename(tc))
    manifest_data = _manifest_entry_shape(
        json.loads(manifest_path_valid.read_text(encoding="utf-8"))
    )
    if set(manifest_data) != {"18701"}:
        raise AssertionError(f"DL-14 valid manifest keys mismatch: {sorted(manifest_data)}")
    _assert_manifest_entry(
        manifest_data["18701"],
        filename="binary.bin",
        content=binary,
        last_modified=lm_valid,
        label="DL-14 valid entry",
    )
    assert_downloaded_modes(dir_valid, "DL-14 valid download")
    _assert_no_tmp_files_under(dir_valid, "DL-14 valid download")

    # A crash-left temp file is ignored, preserved, and the manifest is atomically replaced.
    stale_tmp = write_tree_file(
        dir_valid,
        f"{manifest_valid.name}.stale.tmp",
        b'{"incomplete": true}',
        mode=0o600,
    )
    routes_updated = dict(routes_valid)
    routes_updated[("GET", toc_path(course))] = toc_reply(
        [
            module_record(
                "Unit",
                module_id=701,
                topics=[topic_record(18701, "binary", last_modified=lm_valid_two)],
            )
        ]
    )
    routes_updated[("GET", topic_file_path(course, 18701))] = file_reply(
        updated_payload, filename="binary.bin"
    )
    install_routes(tc, routes_updated)
    resynced = run_sync(tc, [str(course), "-o", str(out_valid), "--json"])
    assert_result_doc(
        tc,
        resynced,
        {
            "course_id": course,
            "course_name": name,
            "folder": str(dir_valid),
            "downloaded": [],
            "skipped": [],
            "updated": [
                {
                    "topic_id": "18701",
                    "filename": "binary.bin",
                    "size_kb": round(len(updated_payload) / 1024, 1),
                    "path": "Unit/binary.bin",
                    "sha256": sha256_hex(updated_payload),
                    "extension": ".bin",
                }
            ],
            "orphaned": [],
            "errors": [],
        },
        label="DL-14 atomic manifest rewrite",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course, 18701)),
        ],
    )
    assert_file_bytes(stale_tmp, b'{"incomplete": true}', "DL-14 stale temp preserved")
    temps = sorted(path.name for path in dir_valid.rglob("*.tmp"))
    if temps != [stale_tmp.name]:
        raise AssertionError(f"DL-14 unexpected temp files after rewrite: {temps!r}")
    if not manifest_valid.is_file():
        raise AssertionError("DL-14 manifest missing after atomic rewrite")
    if manifest_valid.stat().st_mode & 0o777 != 0o600:
        raise AssertionError(
            f"DL-14 rewritten manifest mode is {oct(manifest_valid.stat().st_mode & 0o777)}"
        )
    manifest_after = json.loads(manifest_valid.read_text(encoding="utf-8"))
    _assert_manifest_entry(
        _manifest_entry_shape(manifest_after)["18701"],
        filename="binary.bin",
        content=updated_payload,
        last_modified=lm_valid_two,
        label="DL-14 updated entry",
    )

    # A failed replace after temp creation leaves no temp file, the old target
    # untouched and the prior manifest intact.
    out_atomic = tc.root / "out-atomic"
    dir_atomic = out_atomic / f"{name}-{course}"
    manifest_atomic = dir_atomic / manifest_filename(tc)
    lm_atomic = "2026-04-03T00:00:00Z"
    old_entry = manifest_entry("collide.bin", b"olddata", last_modified=lm_atomic)
    write_manifest(dir_atomic, {"18702": old_entry}, filename=manifest_filename(tc))
    manifest_atomic.chmod(0o600)
    collide_dir = dir_atomic / "Unit" / "collide.bin"
    collide_dir.mkdir(parents=True, mode=0o700)
    before_atomic = manifest_atomic.read_bytes()
    routes_atomic = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(course, name, "MAN-1")])
        ),
        ("GET", toc_path(course)): toc_reply(
            [
                module_record(
                    "Unit",
                    module_id=702,
                    topics=[topic_record(18702, "collide", last_modified=lm_atomic)],
                )
            ]
        ),
        ("GET", topic_file_path(course, 18702)): file_reply(
            b"newdata", filename="collide.bin"
        ),
    }
    install_routes(tc, routes_atomic)
    failed_replace = run_sync(tc, [str(course), "-o", str(out_atomic), "--json"])
    assert_result_doc(
        tc,
        failed_replace,
        {
            "course_id": course,
            "course_name": name,
            "folder": str(dir_atomic),
            "downloaded": [],
            "skipped": [],
            "updated": [],
            "orphaned": [],
            "errors": [{"topic_id": "18702", "error": "Command failed."}],
        },
        label="DL-14 replace failure cleanup",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course, 18702)),
        ],
    )
    if manifest_atomic.read_bytes() != before_atomic:
        raise AssertionError("DL-14 replace failure modified the prior manifest")
    if not collide_dir.is_dir():
        raise AssertionError("DL-14 replace failure removed the existing target directory")
    unit_children = sorted(path.name for path in (dir_atomic / "Unit").iterdir())
    if unit_children != ["collide.bin"]:
        raise AssertionError(
            f"DL-14 replace failure left temp or extra entries: {unit_children!r}"
        )
    _assert_no_tmp_files_under(dir_atomic, "DL-14 replace failure")
    assert_manifest_0600(dir_atomic, filename=manifest_filename(tc))

    # Native target boundary: a legacy .lighthouse.json is never read or migrated.
    if tc.is_native:
        out_legacy = tc.root / "out-legacy"
        dir_legacy = out_legacy / f"{name}-{course}"
        legacy_path = dir_legacy / MANIFEST_FILENAME_REFERENCE
        legacy_bytes = b'{"999":{"sha256":"' + b"a" * 64 + b'","filename":"old.bin","size":1,"downloaded_at":"","last_modified":""}}'
        dir_legacy.mkdir(parents=True, mode=0o700)
        legacy_path.write_bytes(legacy_bytes)
        legacy_path.chmod(0o600)
        install_routes(
            tc,
            {
                ("GET", ENROLLMENTS_PATH): json_reply(
                    enrollment_page([enrollment(course, name, "MAN-1")])
                ),
                ("GET", toc_path(course)): toc_reply(
                    [
                        module_record(
                            "Unit",
                            module_id=703,
                            topics=[topic_record(18703, "legacy", last_modified=lm_atomic)],
                        )
                    ]
                ),
                ("GET", topic_file_path(course, 18703)): file_reply(
                    b"new", filename="legacy.bin"
                ),
            },
        )
        legacy_result = run_sync(tc, [str(course), "-o", str(out_legacy), "--json"])
        if legacy_result.exit_code != 1:
            raise AssertionError(
                f"DL-14 native legacy manifest did not fail closed: {legacy_result.exit_code}"
            )
        if legacy_path.read_bytes() != legacy_bytes:
            raise AssertionError("DL-14 native legacy manifest was modified")
        if (dir_legacy / MANIFEST_FILENAME_NATIVE).exists():
            raise AssertionError("DL-14 native legacy run created a new manifest")
        for token in ("hunterabcdef",):
            if token in legacy_result.stdout or token in legacy_result.stderr:
                raise AssertionError(f"DL-14 native legacy leaked {token!r}")

    return {"invalid_variants": len(variants) + 1, "atomic_cases": 3}


__all__ = ["CASES"]
