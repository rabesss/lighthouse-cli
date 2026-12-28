"""Reference comparison cases for sync rows SYNC-01..SYNC-07."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from .support import (
    ENROLLMENTS_PATH,
    SEMESTERS_PATH,
    SHA256_RE,
    TargetCase,
    assert_command_failure,
    assert_downloaded_modes,
    assert_file_bytes,
    assert_human_contains,
    assert_manifest_0600,
    assert_multi_result,
    assert_no_secrets_in_result,
    assert_no_secrets_in_tree,
    assert_requests,
    assert_result_doc,
    assert_tree_unchanged,
    assert_usage_human,
    assert_usage_json,
    attachment_path,
    attachment_record,
    canonical_message,
    case_registry,
    default_download_root,
    dropbox_detail_path,
    dropbox_list_path,
    enrollment,
    enrollment_page,
    expect_exit,
    expect_no_stderr,
    file_reply,
    folder_record,
    install_routes,
    json_reply,
    manifest_entry,
    manifest_filename,
    module_record,
    objects_page,
    run_sync,
    seed_cookies,
    semesters_reply,
    sha256_hex,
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


# ---------------------------------------------------------------------------
# Shared sync helpers (kept local so this package never imports case modules)
# ---------------------------------------------------------------------------

def _manifest_entry_shape(manifest: Any) -> dict[str, Any]:
    if not isinstance(manifest, dict):
        raise AssertionError(f"expected manifest JSON object, got {manifest!r}")
    return manifest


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
        raise AssertionError(
            f"{label}: downloaded_at is not a UTC timestamp: {entry['downloaded_at']!r}"
        )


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


def _sync_document(
    course: int,
    name: str,
    folder: Path,
    *,
    downloaded: list[dict[str, Any]] | None = None,
    skipped: list[dict[str, Any]] | None = None,
    updated: list[dict[str, Any]] | None = None,
    orphaned: list[dict[str, Any]] | None = None,
    errors: list[dict[str, Any]] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "course_id": course,
        "course_name": name,
        "folder": str(folder),
        "downloaded": [] if downloaded is None else downloaded,
        "skipped": [] if skipped is None else skipped,
        "updated": [] if updated is None else updated,
        "orphaned": [] if orphaned is None else orphaned,
        "errors": [] if errors is None else errors,
    }
    doc.update(extra)
    return doc


def _orphan_entry(topic_id: str | None, size: int, sha256: str) -> dict[str, Any]:
    return {
        "topic_id": topic_id,
        "size": size,
        "size_kb": round(size / 1024, 1),
        "sha256": sha256,
    }


def _assert_no_tmp_files_under(root: Path, label: str) -> None:
    if not root.exists():
        return
    leftovers = sorted(path.relative_to(root).as_posix() for path in root.rglob("*.tmp"))
    if leftovers:
        raise AssertionError(f"{label}: temporary files remain: {leftovers!r}")


def _multi_sync_course(
    course: int,
    name: str,
    semester: str,
    folder: Path,
    *,
    downloaded: list[dict[str, Any]] | None = None,
    skipped: list[dict[str, Any]] | None = None,
    updated: list[dict[str, Any]] | None = None,
    orphaned: list[dict[str, Any]] | None = None,
    errors: list[dict[str, Any]] | None = None,
    duplicates: list[dict[str, Any]] | None = None,
    assignments_downloaded: list[dict[str, Any]] | None = None,
    assignments_skipped: list[dict[str, Any]] | None = None,
    assignments_updated: list[dict[str, Any]] | None = None,
    assignment_errors: list[dict[str, Any]] | None = None,
    manifest_total: int | None = None,
    **extra: Any,
) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "course_id": course,
        "course_name": name,
        "semester": semester,
        "root": str(folder),
        "manifest_total": (
            len(downloaded or []) + len(skipped or []) + len(updated or [])
            if manifest_total is None
            else manifest_total
        ),
        "downloaded": list(downloaded or []),
        "skipped": list(skipped or []),
        "updated": list(updated or []),
        "orphaned": list(orphaned or []),
        "duplicates": list(duplicates or []),
        "errors": list(errors or []),
        "assignments_downloaded": list(assignments_downloaded or []),
        "assignments_skipped": list(assignments_skipped or []),
        "assignments_updated": list(assignments_updated or []),
        "assignment_errors": list(assignment_errors or []),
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


def _multi_envelope(
    semester_id: int,
    semester_name: str,
    courses: list[dict[str, Any]],
    *,
    also_errors: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "semester": {"id": semester_id, "name": semester_name},
        "synced_at": "SYNCED_AT",
        "summary": _multi_summary(courses),
        "courses": courses,
        "also_errors": [] if also_errors is None else also_errors,
    }


# ---------------------------------------------------------------------------
# SYNC-01 — incremental sync: skip gating, new/changed/legacy, idempotence
# ---------------------------------------------------------------------------

@case(
    "SYNC-01",
    "incremental sync skip gating, new/changed/legacy entries and idempotence",
    "SYNC-01",
)
def sync_01_incremental(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 44601
    name = "Sync Signals"
    out = tc.root / "out"
    course_dir = out / f"{name}-{course}"
    manifest_path = course_dir / manifest_filename(tc)
    lm = {18100 + i: f"2026-01-0{i}T00:00:00Z" for i in range(1, 10)}
    bodies = {
        18101: b"unchanged-data",
        18102: b"brand-new",
        18103: b"new-changed-bytes",
        18104: b"fixed-edit",
        18105: b"restored",
        18106: b"fresh!",
        18107: b"restored-trunc",
        18108: b"shared-body-one",
        18109: b"shared-body-two",
    }
    titles = {
        18101: "Unchanged",
        18102: "New",
        18103: "Changed",
        18104: "Edited",
        18105: "Missing",
        18106: "Legacy",
        18107: "Truncated",
        18108: "Shared A",
        18109: "Shared B",
    }
    filenames = {
        18101: "unchanged.pdf",
        18102: "new.pdf",
        18103: "changed.pdf",
        18104: "edited.pdf",
        18105: "missing.pdf",
        18106: "legacy.pdf",
        18107: "trunc.pdf",
        18108: "shared.pdf",
        18109: "shared.pdf",
    }

    def toc_reply_for(overrides: dict[int, str] | None = None) -> Any:
        stamps = {**lm, **(overrides or {})}
        return toc_reply(
            [
                module_record(
                    "Unit",
                    module_id=801,
                    topics=[
                        topic_record(
                            tid,
                            titles[tid],
                            last_modified=stamps[tid],
                        )
                        for tid in sorted(titles)
                    ],
                )
            ]
        )

    routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(course, name, "SYN-1")])
        ),
        ("GET", toc_path(course)): toc_reply_for(),
    }
    for tid, body in bodies.items():
        routes[("GET", topic_file_path(course, tid))] = file_reply(
            body, filename=filenames[tid]
        )
    install_routes(tc, routes)

    # Seed local files and a manifest with mixed skip/update conditions.
    write_tree_file(course_dir, "Unit/unchanged.pdf", b"unchanged-data")
    write_tree_file(course_dir, "Unit/changed.pdf", b"old-changed")
    write_tree_file(course_dir, "Unit/edited.pdf", b"BBBB")
    write_tree_file(course_dir, "Unit/legacy.pdf", b"content")
    write_tree_file(course_dir, "Unit/trunc.pdf", b"long")
    write_tree_file(course_dir, "Unit/shared.pdf", b"shared-one")
    seeded = {
        "18101": manifest_entry(
            "unchanged.pdf",
            b"unchanged-data",
            last_modified=lm[18101],
            downloaded_at="2026-01-01T01:00:00Z",
        ),
        "18103": manifest_entry("changed.pdf", b"old-changed", last_modified="2026-01-02T12:00:00Z"),
        "18104": manifest_entry("edited.pdf", b"AAAA", last_modified=lm[18104]),
        "18105": manifest_entry("missing.pdf", b"missing-body", last_modified=lm[18105]),
        "18106": manifest_entry("legacy.pdf", sha256="legacy-hash", size=7, last_modified=lm[18106]),
        "18107": manifest_entry("trunc.pdf", b"longcontent", last_modified=lm[18107]),
        "18108": manifest_entry("shared.pdf", b"shared-one", last_modified=lm[18108]),
        "18109": manifest_entry("shared.pdf", b"shared-two", last_modified=lm[18109]),
    }
    write_manifest(course_dir, seeded, filename=manifest_filename(tc))

    expected_updated = [
        _pipeline_entry(18103, "changed.pdf", "Unit/changed.pdf", bodies[18103]),
        _pipeline_entry(18104, "edited.pdf", "Unit/edited.pdf", bodies[18104]),
        _pipeline_entry(18105, "missing.pdf", "Unit/missing.pdf", bodies[18105]),
        _pipeline_entry(18106, "legacy.pdf", "Unit/legacy.pdf", bodies[18106]),
        _pipeline_entry(18107, "trunc.pdf", "Unit/trunc.pdf", bodies[18107]),
        _pipeline_entry(
            18108, "shared--topic-18108.pdf", "Unit/shared--topic-18108.pdf", bodies[18108]
        ),
        _pipeline_entry(
            18109, "shared--topic-18109.pdf", "Unit/shared--topic-18109.pdf", bodies[18109]
        ),
    ]
    first_requests = [
        ("GET", toc_path(course)),
        ("GET", ENROLLMENTS_PATH),
        *[("GET", topic_file_path(course, tid)) for tid in range(18102, 18110)],
    ]
    first = run_sync(tc, [str(course), "-o", str(out), "--json"])
    assert_result_doc(
        tc,
        first,
        _sync_document(
            course,
            name,
            course_dir,
            downloaded=[_pipeline_entry(18102, "new.pdf", "Unit/new.pdf", bodies[18102])],
            skipped=[_pipeline_entry(18101, "unchanged.pdf", "Unit/unchanged.pdf", bodies[18101])],
            updated=expected_updated,
        ),
        label="SYNC-01 first sync",
        cookies=cookies,
        secrets=secrets,
        requests=first_requests,
    )
    assert_file_bytes(course_dir / "Unit/unchanged.pdf", bodies[18101], "SYNC-01 unchanged")
    assert_file_bytes(course_dir / "Unit/new.pdf", bodies[18102], "SYNC-01 new")
    assert_file_bytes(course_dir / "Unit/changed.pdf", bodies[18103], "SYNC-01 changed")
    assert_file_bytes(course_dir / "Unit/edited.pdf", bodies[18104], "SYNC-01 edited")
    assert_file_bytes(course_dir / "Unit/missing.pdf", bodies[18105], "SYNC-01 missing")
    assert_file_bytes(course_dir / "Unit/legacy.pdf", bodies[18106], "SYNC-01 legacy")
    assert_file_bytes(course_dir / "Unit/trunc.pdf", bodies[18107], "SYNC-01 truncated")
    assert_file_bytes(course_dir / "Unit/shared.pdf", b"shared-one", "SYNC-01 original shared kept")
    assert_file_bytes(
        course_dir / "Unit/shared--topic-18108.pdf", bodies[18108], "SYNC-01 contested 18108"
    )
    assert_file_bytes(
        course_dir / "Unit/shared--topic-18109.pdf", bodies[18109], "SYNC-01 contested 18109"
    )
    manifest_after = _manifest_entry_shape(
        json.loads(
            assert_manifest_0600(course_dir, filename=manifest_filename(tc)).read_text(
                encoding="utf-8"
            )
        )
    )
    if manifest_after["18101"] != seeded["18101"]:
        raise AssertionError("SYNC-01 skipped manifest entry was rewritten")
    _assert_manifest_entry(
        manifest_after["18102"], filename="new.pdf", content=bodies[18102],
        last_modified=lm[18102], label="SYNC-01 m18102",
    )
    _assert_manifest_entry(
        manifest_after["18103"], filename="changed.pdf", content=bodies[18103],
        last_modified=lm[18103], label="SYNC-01 m18103",
    )
    _assert_manifest_entry(
        manifest_after["18104"], filename="edited.pdf", content=bodies[18104],
        last_modified=lm[18104], label="SYNC-01 m18104",
    )
    _assert_manifest_entry(
        manifest_after["18106"], filename="legacy.pdf", content=bodies[18106],
        last_modified=lm[18106], label="SYNC-01 m18106",
    )
    _assert_manifest_entry(
        manifest_after["18108"], filename="shared--topic-18108.pdf", content=bodies[18108],
        last_modified=lm[18108], label="SYNC-01 m18108",
    )
    _assert_manifest_entry(
        manifest_after["18109"], filename="shared--topic-18109.pdf", content=bodies[18109],
        last_modified=lm[18109], label="SYNC-01 m18109",
    )
    assert_downloaded_modes(course_dir, "SYNC-01")
    _assert_no_tmp_files_under(course_dir, "SYNC-01 first sync")

    # Second run skips every topic with no body fetches and no manifest rewrite.
    manifest_before_second = manifest_path.read_bytes()
    tree_before_second = tree_signature(course_dir)
    all_skipped = [
        _pipeline_entry(18101, "unchanged.pdf", "Unit/unchanged.pdf", bodies[18101]),
        _pipeline_entry(18102, "new.pdf", "Unit/new.pdf", bodies[18102]),
        _pipeline_entry(18103, "changed.pdf", "Unit/changed.pdf", bodies[18103]),
        _pipeline_entry(18104, "edited.pdf", "Unit/edited.pdf", bodies[18104]),
        _pipeline_entry(18105, "missing.pdf", "Unit/missing.pdf", bodies[18105]),
        _pipeline_entry(18106, "legacy.pdf", "Unit/legacy.pdf", bodies[18106]),
        _pipeline_entry(18107, "trunc.pdf", "Unit/trunc.pdf", bodies[18107]),
        _pipeline_entry(
            18108, "shared--topic-18108.pdf", "Unit/shared--topic-18108.pdf", bodies[18108]
        ),
        _pipeline_entry(
            18109, "shared--topic-18109.pdf", "Unit/shared--topic-18109.pdf", bodies[18109]
        ),
    ]
    second = run_sync(tc, [str(course), "-o", str(out), "--json"])
    assert_result_doc(
        tc,
        second,
        _sync_document(course, name, course_dir, skipped=all_skipped),
        label="SYNC-01 idempotent second sync",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", toc_path(course)), ("GET", ENROLLMENTS_PATH)],
    )
    if manifest_path.read_bytes() != manifest_before_second:
        raise AssertionError("SYNC-01 skip-only sync rewrote the manifest")
    assert_tree_unchanged(course_dir, tree_before_second, "SYNC-01 second sync tree")

    # A changed TOC timestamp alone re-downloads the topic as updated.
    routes_third = dict(routes)
    routes_third[("GET", toc_path(course))] = toc_reply_for({18102: "2026-01-02T01:00:00Z"})
    install_routes(tc, routes_third)
    third = run_sync(tc, [str(course), "-o", str(out), "--json"])
    assert_result_doc(
        tc,
        third,
        _sync_document(
            course,
            name,
            course_dir,
            skipped=[entry for entry in all_skipped if entry["topic_id"] != "18102"],
            updated=[_pipeline_entry(18102, "new.pdf", "Unit/new.pdf", bodies[18102])],
        ),
        label="SYNC-01 timestamp-only change",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course, 18102)),
        ],
    )
    manifest_third = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest_third["18102"]["last_modified"] != "2026-01-02T01:00:00Z":
        raise AssertionError("SYNC-01 timestamp update was not persisted")
    assert_no_secrets_in_tree(course_dir, secrets, "SYNC-01 tree")
    assert_no_secrets_in_result(third, secrets, "SYNC-01 json")
    return {"topics": 9, "updated": 7, "timestamp_update": 1}


# ---------------------------------------------------------------------------
# SYNC-02 — manifest lifecycle: missing, corrupt, force, empty TOC
# ---------------------------------------------------------------------------

@case(
    "SYNC-02",
    "manifest lifecycle: missing, corrupt, force rebuild, failed downloads and empty TOC",
    "SYNC-02",
)
def sync_02_manifest_lifecycle(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 44602
    name = "Manifest Sync"

    # 1. Missing manifest performs a full download and writes a valid manifest.
    out_missing = tc.root / "out-missing"
    dir_missing = out_missing / f"{name}-{course}"
    lm1, lm2 = "2026-02-01T00:00:00Z", "2026-02-02T00:00:00Z"
    routes_missing = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(course, name, "MAN-1")])
        ),
        ("GET", toc_path(course)): toc_reply(
            [
                module_record(
                    "Unit",
                    module_id=802,
                    topics=[
                        topic_record(18201, "alpha", last_modified=lm1),
                        topic_record(18202, "beta", last_modified=lm2),
                    ],
                )
            ]
        ),
        ("GET", topic_file_path(course, 18201)): file_reply(b"alpha-body", filename="alpha.pdf"),
        ("GET", topic_file_path(course, 18202)): file_reply(b"beta-body", filename="beta.pdf"),
    }
    install_routes(tc, routes_missing)
    missing = run_sync(tc, [str(course), "-o", str(out_missing), "--json"])
    assert_result_doc(
        tc,
        missing,
        _sync_document(
            course,
            name,
            dir_missing,
            downloaded=[
                _pipeline_entry(18201, "alpha.pdf", "Unit/alpha.pdf", b"alpha-body"),
                _pipeline_entry(18202, "beta.pdf", "Unit/beta.pdf", b"beta-body"),
            ],
        ),
        label="SYNC-02 missing manifest",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course, 18201)),
            ("GET", topic_file_path(course, 18202)),
        ],
    )
    manifest_missing = _manifest_entry_shape(
        json.loads(
            assert_manifest_0600(dir_missing, filename=manifest_filename(tc)).read_text(
                encoding="utf-8"
            )
        )
    )
    if set(manifest_missing) != {"18201", "18202"}:
        raise AssertionError(f"SYNC-02 missing manifest keys mismatch: {sorted(manifest_missing)}")
    _assert_manifest_entry(
        manifest_missing["18201"], filename="alpha.pdf", content=b"alpha-body",
        last_modified=lm1, label="SYNC-02 m18201",
    )
    _assert_manifest_entry(
        manifest_missing["18202"], filename="beta.pdf", content=b"beta-body",
        last_modified=lm2, label="SYNC-02 m18202",
    )
    assert_downloaded_modes(dir_missing, "SYNC-02 missing")
    _assert_no_tmp_files_under(dir_missing, "SYNC-02 missing")

    # 2. Corrupt manifest warns, full-downloads, records failure and saves only
    #    the successful entries.
    out_corrupt = tc.root / "out-corrupt"
    dir_corrupt = out_corrupt / f"{name}-{course}"
    write_manifest_text(dir_corrupt, "{broken", filename=manifest_filename(tc))
    lm3, lm4 = "2026-02-03T00:00:00Z", "2026-02-04T00:00:00Z"
    routes_corrupt = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(course, name, "MAN-1")])
        ),
        ("GET", toc_path(course)): toc_reply(
            [
                module_record(
                    "Unit",
                    module_id=803,
                    topics=[
                        topic_record(18203, "good", last_modified=lm3),
                        topic_record(18204, "bad", last_modified=lm4),
                    ],
                )
            ]
        ),
        ("GET", topic_file_path(course, 18203)): file_reply(b"good-body", filename="good.pdf"),
        ("GET", topic_file_path(course, 18204)): json_reply({}, status=500),
    }
    install_routes(tc, routes_corrupt)
    corrupt = run_sync(tc, [str(course), "-o", str(out_corrupt), "--json"])
    assert_result_doc(
        tc,
        corrupt,
        _sync_document(
            course,
            name,
            dir_corrupt,
            downloaded=[_pipeline_entry(18203, "good.pdf", "Unit/good.pdf", b"good-body")],
            errors=[
                {"error": "Command failed."},
                {"topic_id": "18204", "error": "Remote server error (HTTP 500)."},
            ],
        ),
        label="SYNC-02 corrupt manifest",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course, 18203)),
            ("GET", topic_file_path(course, 18204)),
        ],
        stderr_empty=False,
        stderr_fragments=["Warning: Corrupt manifest; performing full sync."],
    )
    manifest_corrupt = _manifest_entry_shape(
        json.loads(
            assert_manifest_0600(dir_corrupt, filename=manifest_filename(tc)).read_text(
                encoding="utf-8"
            )
        )
    )
    if set(manifest_corrupt) != {"18203"}:
        raise AssertionError(
            f"SYNC-02 corrupt manifest keys mismatch: {sorted(manifest_corrupt)}"
        )
    _assert_manifest_entry(
        manifest_corrupt["18203"], filename="good.pdf", content=b"good-body",
        last_modified=lm3, label="SYNC-02 m18203",
    )
    if not (dir_corrupt / "Unit/good.pdf").is_file():
        raise AssertionError("SYNC-02 corrupt manifest did not write the successful topic")
    if (dir_corrupt / "Unit/topic_18204").exists():
        raise AssertionError("SYNC-02 corrupt manifest wrote a failed topic file")

    # 3. --force re-downloads every live topic, rebuilds the manifest from this
    #    run only, and deletes no local files.
    out_force = tc.root / "out-force"
    dir_force = out_force / f"{name}-{course}"
    lm_old = "2025-12-01T00:00:00Z"
    lm5, lm6 = "2026-02-05T00:00:00Z", "2026-02-06T00:00:00Z"
    write_tree_file(dir_force, "Unit/live.pdf", b"old-live")
    write_tree_file(dir_force, "Unit/orphan.pdf", b"orphan-bytes")
    write_tree_file(dir_force, "keep.txt", b"keep-me")
    write_manifest(
        dir_force,
        {
            "18205": manifest_entry("live.pdf", b"old-live", last_modified=lm_old),
            "18299": manifest_entry("orphan.pdf", b"orphan-bytes", last_modified=lm_old),
        },
        filename=manifest_filename(tc),
    )
    routes_force = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(course, name, "MAN-1")])
        ),
        ("GET", toc_path(course)): toc_reply(
            [
                module_record(
                    "Unit",
                    module_id=804,
                    topics=[
                        topic_record(18205, "live", last_modified=lm5),
                        topic_record(18206, "fresh", last_modified=lm6),
                    ],
                )
            ]
        ),
        ("GET", topic_file_path(course, 18205)): file_reply(b"new-live", filename="live.pdf"),
        ("GET", topic_file_path(course, 18206)): file_reply(b"fresh-file", filename="fresh.pdf"),
    }
    install_routes(tc, routes_force)
    forced = run_sync(tc, [str(course), "-o", str(out_force), "--force", "--json"])
    assert_result_doc(
        tc,
        forced,
        _sync_document(
            course,
            name,
            dir_force,
            downloaded=[
                _pipeline_entry(18205, "live.pdf", "Unit/live.pdf", b"new-live"),
                _pipeline_entry(18206, "fresh.pdf", "Unit/fresh.pdf", b"fresh-file"),
            ],
        ),
        label="SYNC-02 force json",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course, 18205)),
            ("GET", topic_file_path(course, 18206)),
        ],
    )
    manifest_force = _manifest_entry_shape(
        json.loads(
            assert_manifest_0600(dir_force, filename=manifest_filename(tc)).read_text(
                encoding="utf-8"
            )
        )
    )
    if set(manifest_force) != {"18205", "18206"}:
        raise AssertionError(f"SYNC-02 force manifest keys mismatch: {sorted(manifest_force)}")
    _assert_manifest_entry(
        manifest_force["18205"], filename="live.pdf", content=b"new-live",
        last_modified=lm5, label="SYNC-02 m18205",
    )
    assert_file_bytes(dir_force / "Unit/live.pdf", b"new-live", "SYNC-02 force live")
    assert_file_bytes(dir_force / "Unit/fresh.pdf", b"fresh-file", "SYNC-02 force fresh")
    assert_file_bytes(dir_force / "Unit/orphan.pdf", b"orphan-bytes", "SYNC-02 force orphan kept")
    assert_file_bytes(dir_force / "keep.txt", b"keep-me", "SYNC-02 force unrelated kept")

    # 4. --force with a partial failure persists only successful entries and
    #    still removes stale manifest metadata.
    out_force_fail = tc.root / "out-force-fail"
    dir_force_fail = out_force_fail / f"{name}-{course}"
    write_tree_file(dir_force_fail, "Unit/old-orphan.pdf", b"old-orphan")
    write_manifest(
        dir_force_fail,
        {"18255": manifest_entry("old-orphan.pdf", b"old-orphan", last_modified=lm_old)},
        filename=manifest_filename(tc),
    )
    lm7, lm8 = "2026-02-07T00:00:00Z", "2026-02-08T00:00:00Z"
    routes_force_fail = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(course, name, "MAN-1")])
        ),
        ("GET", toc_path(course)): toc_reply(
            [
                module_record(
                    "Unit",
                    module_id=805,
                    topics=[
                        topic_record(18207, "good", last_modified=lm7),
                        topic_record(18208, "bad", last_modified=lm8),
                    ],
                )
            ]
        ),
        ("GET", topic_file_path(course, 18207)): file_reply(b"forced-good", filename="good.pdf"),
        ("GET", topic_file_path(course, 18208)): json_reply({}, status=500),
    }
    install_routes(tc, routes_force_fail)
    force_fail = run_sync(tc, [str(course), "-o", str(out_force_fail), "--force", "--json"])
    assert_result_doc(
        tc,
        force_fail,
        _sync_document(
            course,
            name,
            dir_force_fail,
            downloaded=[_pipeline_entry(18207, "good.pdf", "Unit/good.pdf", b"forced-good")],
            errors=[{"topic_id": "18208", "error": "Remote server error (HTTP 500)."}],
        ),
        label="SYNC-02 force partial failure",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course, 18207)),
            ("GET", topic_file_path(course, 18208)),
        ],
    )
    manifest_force_fail = json.loads(
        assert_manifest_0600(dir_force_fail, filename=manifest_filename(tc)).read_text(
            encoding="utf-8"
        )
    )
    if set(manifest_force_fail) != {"18207"}:
        raise AssertionError(
            f"SYNC-02 force failure manifest keys mismatch: {sorted(manifest_force_fail)}"
        )
    assert_file_bytes(
        dir_force_fail / "Unit/old-orphan.pdf", b"old-orphan", "SYNC-02 force failure kept file"
    )

    # 5. Empty TOC preserves orphaned entries and exits 0 (JSON and human).
    out_empty = tc.root / "out-empty-toc"
    dir_empty = out_empty / f"{name}-{course}"
    orphan_entry = manifest_entry("gone.pdf", b"gone", last_modified=lm_old)
    write_tree_file(dir_empty, "Unit/gone.pdf", b"gone")
    write_manifest(dir_empty, {"18209": orphan_entry}, filename=manifest_filename(tc))
    manifest_empty_before = (dir_empty / manifest_filename(tc)).read_bytes()
    tree_empty_before = tree_signature(dir_empty)
    install_routes(
        tc,
        {
            ("GET", ENROLLMENTS_PATH): json_reply(
                enrollment_page([enrollment(course, name, "MAN-1")])
            ),
            ("GET", toc_path(course)): toc_reply([]),
        },
    )
    empty = run_sync(tc, [str(course), "-o", str(out_empty), "--json"])
    assert_result_doc(
        tc,
        empty,
        _sync_document(
            course,
            name,
            dir_empty,
            orphaned=[_orphan_entry("18209", 4, sha256_hex(b"gone"))],
        ),
        label="SYNC-02 empty TOC json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", toc_path(course)), ("GET", ENROLLMENTS_PATH)],
    )
    if (dir_empty / manifest_filename(tc)).read_bytes() != manifest_empty_before:
        raise AssertionError("SYNC-02 empty TOC rewrote the manifest")
    assert_tree_unchanged(dir_empty, tree_empty_before, "SYNC-02 empty TOC tree")
    empty_human = run_sync(tc, [str(course), "-o", str(out_empty)])
    assert_human_contains(
        empty_human, ["No downloadable files found; 1 orphaned."], "SYNC-02 empty TOC human"
    )
    expect_no_stderr(empty_human, "SYNC-02 empty TOC human")
    assert_requests(
        empty_human,
        [("GET", toc_path(course)), ("GET", ENROLLMENTS_PATH)],
        "SYNC-02 empty TOC human",
        cookies=cookies,
    )
    assert_tree_unchanged(dir_empty, tree_empty_before, "SYNC-02 empty TOC human tree")
    assert_no_secrets_in_tree(dir_empty, secrets, "SYNC-02 tree")
    return {"scenarios": 5, "forced": 2}


# ---------------------------------------------------------------------------
# SYNC-03 — orphaned entry projection, preservation and separation
# ---------------------------------------------------------------------------

@case(
    "SYNC-03",
    "orphaned projections, normalization, preservation across skip/empty/partial and errors",
    "SYNC-03",
)
def sync_03_orphans(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 44603
    name = "Orphans Sync"
    out = tc.root / "out"
    course_dir = out / f"{name}-{course}"
    manifest_path = course_dir / manifest_filename(tc)
    lm_live = "2026-02-02T00:00:00Z"
    lm_old = "2025-01-01T00:00:00Z"
    live_body = b"live-body"
    named_digest = sha256_hex(b"named")
    write_tree_file(course_dir, "Unit/live.pdf", live_body)
    write_tree_file(course_dir, "Unit/old.pdf", b"modified-local")
    named_local = write_tree_file(course_dir, "named.bin", b"named")
    seeded = {
        "2001": manifest_entry("old.pdf", b"old-content", last_modified=lm_old),
        "000": manifest_entry("zero.pdf", b"zero!", last_modified=lm_old),
        "abc": manifest_entry(
            "named.bin", b"named", sha256=named_digest.upper(), last_modified=lm_old
        ),
        "0": manifest_entry("zero-id.txt", b"zid", last_modified=lm_old),
        "2002": manifest_entry("live.pdf", live_body, last_modified=lm_live),
    }
    write_manifest(course_dir, seeded, filename=manifest_filename(tc))
    manifest_initial = manifest_path.read_bytes()
    expected_orphans = [
        _orphan_entry(None, 3, sha256_hex(b"zid")),
        _orphan_entry(None, 5, sha256_hex(b"zero!")),
        _orphan_entry("2001", len(b"old-content"), sha256_hex(b"old-content")),
        _orphan_entry(None, 5, named_digest),
    ]
    expected_empty_orphans = [
        _orphan_entry(None, 3, sha256_hex(b"zid")),
        _orphan_entry(None, 5, sha256_hex(b"zero!")),
        _orphan_entry("2001", len(b"old-content"), sha256_hex(b"old-content")),
        _orphan_entry("2002", len(live_body), sha256_hex(live_body)),
        _orphan_entry(None, 5, named_digest),
    ]
    routes_live = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(course, name, "ORP-1")])
        ),
        ("GET", toc_path(course)): toc_reply(
            [
                module_record(
                    "Unit",
                    module_id=806,
                    topics=[topic_record(2002, "live", last_modified=lm_live)],
                )
            ]
        ),
        ("GET", topic_file_path(course, 2002)): file_reply(live_body, filename="live.pdf"),
    }
    install_routes(tc, routes_live)
    tree_before = tree_signature(course_dir)
    live = run_sync(tc, [str(course), "-o", str(out), "--json"])
    assert_result_doc(
        tc,
        live,
        _sync_document(
            course,
            name,
            course_dir,
            skipped=[_pipeline_entry(2002, "live.pdf", "Unit/live.pdf", live_body)],
            orphaned=expected_orphans,
        ),
        label="SYNC-03 mixed skip and orphans",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", toc_path(course)), ("GET", ENROLLMENTS_PATH)],
        forbidden=["old.pdf", "zero.pdf", "named.bin", "zero-id.txt", "modified-local"],
    )
    if manifest_path.read_bytes() != manifest_initial:
        raise AssertionError("SYNC-03 skip-only sync rewrote the manifest")
    assert_tree_unchanged(course_dir, tree_before, "SYNC-03 mixed tree")

    # Empty TOC keeps orphans reported and the manifest untouched.
    install_routes(
        tc,
        {
            ("GET", ENROLLMENTS_PATH): json_reply(
                enrollment_page([enrollment(course, name, "ORP-1")])
            ),
            ("GET", toc_path(course)): toc_reply([]),
        },
    )
    empty = run_sync(tc, [str(course), "-o", str(out), "--json"])
    assert_result_doc(
        tc,
        empty,
        _sync_document(course, name, course_dir, orphaned=expected_empty_orphans),
        label="SYNC-03 empty TOC orphans",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", toc_path(course)), ("GET", ENROLLMENTS_PATH)],
    )
    if manifest_path.read_bytes() != manifest_initial:
        raise AssertionError("SYNC-03 empty TOC rewrote the manifest")
    assert_tree_unchanged(course_dir, tree_before, "SYNC-03 empty tree")
    human = run_sync(tc, [str(course), "-o", str(out)])
    expect_exit(human, 0, "SYNC-03 human empty TOC")
    if human.stdout != "No downloadable files found; 5 orphaned.\n":
        raise AssertionError(f"SYNC-03 human orphan line mismatch: {human.stdout!r}")
    expect_no_stderr(human, "SYNC-03 human empty TOC")
    assert_requests(
        human,
        [("GET", toc_path(course)), ("GET", ENROLLMENTS_PATH)],
        "SYNC-03 human empty TOC",
        cookies=cookies,
    )
    assert_tree_unchanged(course_dir, tree_before, "SYNC-03 human empty tree")

    # Partial sync updates the live topic while preserving every orphan entry.
    new_live_body = b"live-body-v2"
    lm_live_new = "2026-03-03T00:00:00Z"
    routes_partial = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(course, name, "ORP-1")])
        ),
        ("GET", toc_path(course)): toc_reply(
            [
                module_record(
                    "Unit",
                    module_id=806,
                    topics=[topic_record(2002, "live", last_modified=lm_live_new)],
                )
            ]
        ),
        ("GET", topic_file_path(course, 2002)): file_reply(new_live_body, filename="live.pdf"),
    }
    install_routes(tc, routes_partial)
    partial = run_sync(tc, [str(course), "-o", str(out), "--json"])
    assert_result_doc(
        tc,
        partial,
        _sync_document(
            course,
            name,
            course_dir,
            updated=[_pipeline_entry(2002, "live.pdf", "Unit/live.pdf", new_live_body)],
            orphaned=expected_orphans,
        ),
        label="SYNC-03 partial preserves orphans",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course, 2002)),
        ],
    )
    manifest_partial = _manifest_entry_shape(
        json.loads(
            assert_manifest_0600(course_dir, filename=manifest_filename(tc)).read_text(
                encoding="utf-8"
            )
        )
    )
    if set(manifest_partial) != {"2001", "000", "abc", "0", "2002"}:
        raise AssertionError(
            f"SYNC-03 partial manifest keys mismatch: {sorted(manifest_partial)}"
        )
    for key, original in seeded.items():
        if key == "2002":
            continue
        expected_entry = dict(original)
        expected_entry["sha256"] = expected_entry["sha256"].lower()
        if manifest_partial[key] != expected_entry:
            raise AssertionError(
                f"SYNC-03 orphan {key} changed in manifest: "
                f"{manifest_partial[key]!r} != {expected_entry!r}"
            )
    assert_file_bytes(course_dir / "Unit/old.pdf", b"modified-local", "SYNC-03 orphan file kept")
    assert_file_bytes(named_local, b"named", "SYNC-03 named orphan file kept")
    assert_file_bytes(course_dir / "Unit/live.pdf", new_live_body, "SYNC-03 live updated")

    # A failing live topic stays in errors; orphans stay separate and the old
    # manifest bytes are retained because nothing succeeded.
    out_error = tc.root / "out-error"
    dir_error = out_error / f"{name}-{course}"
    write_tree_file(dir_error, "orphan3001.pdf", b"orphan-3")
    write_manifest(
        dir_error,
        {"3001": manifest_entry("orphan3001.pdf", b"orphan-3", last_modified=lm_old)},
        filename=manifest_filename(tc),
    )
    manifest_error_before = (dir_error / manifest_filename(tc)).read_bytes()
    tree_error_before = tree_signature(dir_error)
    install_routes(
        tc,
        {
            ("GET", ENROLLMENTS_PATH): json_reply(
                enrollment_page([enrollment(course, name, "ORP-1")])
            ),
            ("GET", toc_path(course)): toc_reply(
                [
                    module_record(
                        "Unit",
                        module_id=807,
                        topics=[topic_record(2003, "failing", last_modified="2026-04-04T00:00:00Z")],
                    )
                ]
            ),
            ("GET", topic_file_path(course, 2003)): json_reply({}, status=500),
        },
    )
    errored = run_sync(tc, [str(course), "-o", str(out_error), "--json"])
    assert_result_doc(
        tc,
        errored,
        _sync_document(
            course,
            name,
            dir_error,
            orphaned=[_orphan_entry("3001", 8, sha256_hex(b"orphan-3"))],
            errors=[{"topic_id": "2003", "error": "Remote server error (HTTP 500)."}],
        ),
        label="SYNC-03 errors separate from orphans",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course, 2003)),
        ],
    )
    if (dir_error / manifest_filename(tc)).read_bytes() != manifest_error_before:
        raise AssertionError("SYNC-03 failed run rewrote the manifest")
    assert_tree_unchanged(dir_error, tree_error_before, "SYNC-03 failed run tree")
    assert_no_secrets_in_tree(tc.root / "out", secrets, "SYNC-03 tree")
    assert_no_secrets_in_result(partial, secrets, "SYNC-03 partial json")
    return {"orphan_entries": 4, "scenarios": 4}


# ---------------------------------------------------------------------------
# SYNC-04 — sync result rendering, counts, per-item fields, empty TOC
# ---------------------------------------------------------------------------

@case(
    "SYNC-04",
    "sync JSON/human result separation, item fields, summary counts and empty TOC",
    "SYNC-04",
)
def sync_04_result_rendering(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 44604
    name = "Summary Sync"
    lm = {
        18401: "2026-04-01T00:00:00Z",
        18402: "2026-04-02T00:00:00Z",
        18403: "2026-04-03T00:00:00Z",
        18404: "2026-04-04T00:00:00Z",
        18405: "2026-04-05T00:00:00Z",
    }
    old_lm = "2026-03-01T00:00:00Z"
    bodies = {
        18401: b"new-body",
        18402: b"same-body",
        18403: b"changed-new-body",
        18405: b"s" * 1536,
    }
    orphan_body = b"orphan-body"
    filenames = {
        18401: "new.pdf",
        18402: "same.pdf",
        18403: "changed.pdf",
        18405: "Slides.PDF",
    }
    titles = {
        18401: "New Topic",
        18402: "Unchanged",
        18403: "Changed",
        18404: "Bad",
        18405: "Slides",
    }

    routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(course, name, "SUM-1")])
        ),
        ("GET", toc_path(course)): toc_reply(
            [
                module_record(
                    "Unit",
                    module_id=840,
                    topics=[
                        topic_record(tid, titles[tid], last_modified=lm[tid])
                        for tid in sorted(titles)
                    ],
                )
            ]
        ),
    }
    for tid in (18401, 18402, 18403, 18405):
        routes[("GET", topic_file_path(course, tid))] = file_reply(
            bodies[tid], filename=filenames[tid]
        )
    routes[("GET", topic_file_path(course, 18404))] = json_reply({}, status=500)
    install_routes(tc, routes)

    seeded = {
        "18402": manifest_entry(
            "same.pdf", bodies[18402], last_modified=lm[18402],
            downloaded_at="2026-04-02T01:00:00Z",
        ),
        "18403": manifest_entry("changed.pdf", b"old-changed", last_modified=old_lm),
        "18494": manifest_entry("gone.pdf", orphan_body, last_modified=old_lm),
    }

    def seed_course(course_dir: Path) -> None:
        write_tree_file(course_dir, "Unit/same.pdf", bodies[18402])
        write_tree_file(course_dir, "Unit/changed.pdf", b"old-changed")
        write_tree_file(course_dir, "Unit/gone.pdf", orphan_body)
        write_manifest(course_dir, seeded, filename=manifest_filename(tc))

    def expected_doc(course_dir: Path) -> dict[str, Any]:
        return _sync_document(
            course,
            name,
            course_dir,
            downloaded=[
                _pipeline_entry(18401, "new.pdf", "Unit/new.pdf", bodies[18401]),
                _pipeline_entry(18405, "Slides.PDF", "Unit/Slides.PDF", bodies[18405]),
            ],
            skipped=[
                _pipeline_entry(18402, "same.pdf", "Unit/same.pdf", bodies[18402]),
            ],
            updated=[
                _pipeline_entry(18403, "changed.pdf", "Unit/changed.pdf", bodies[18403]),
            ],
            orphaned=[_orphan_entry("18494", len(orphan_body), sha256_hex(orphan_body))],
            errors=[{"topic_id": "18404", "error": "Remote server error (HTTP 500)."}],
        )

    expected_requests = [
        ("GET", toc_path(course)),
        ("GET", ENROLLMENTS_PATH),
        ("GET", topic_file_path(course, 18401)),
        ("GET", topic_file_path(course, 18403)),
        ("GET", topic_file_path(course, 18404)),
        ("GET", topic_file_path(course, 18405)),
    ]
    out_json = tc.root / "out-json"
    dir_json = out_json / f"{name}-{course}"
    seed_course(dir_json)
    result = run_sync(tc, [str(course), "-o", str(out_json), "--json"])
    assert_result_doc(
        tc,
        result,
        expected_doc(dir_json),
        label="SYNC-04 JSON result",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=expected_requests,
    )
    manifest_json = _manifest_entry_shape(
        json.loads(
            assert_manifest_0600(dir_json, filename=manifest_filename(tc)).read_text(
                encoding="utf-8"
            )
        )
    )
    if set(manifest_json) != {"18401", "18402", "18403", "18405", "18494"}:
        raise AssertionError(f"SYNC-04 manifest keys mismatch: {sorted(manifest_json)}")
    if manifest_json["18402"] != seeded["18402"]:
        raise AssertionError("SYNC-04 skipped manifest entry was rewritten")
    if manifest_json["18494"] != seeded["18494"]:
        raise AssertionError("SYNC-04 orphan manifest entry was rewritten")
    _assert_manifest_entry(
        manifest_json["18401"], filename="new.pdf", content=bodies[18401],
        last_modified=lm[18401], label="SYNC-04 m18401",
    )
    _assert_manifest_entry(
        manifest_json["18403"], filename="changed.pdf", content=bodies[18403],
        last_modified=lm[18403], label="SYNC-04 m18403",
    )
    _assert_manifest_entry(
        manifest_json["18405"], filename="Slides.PDF", content=bodies[18405],
        last_modified=lm[18405], label="SYNC-04 m18405",
    )
    assert_file_bytes(dir_json / "Unit/new.pdf", bodies[18401], "SYNC-04 new")
    assert_file_bytes(dir_json / "Unit/Slides.PDF", bodies[18405], "SYNC-04 slides")
    assert_file_bytes(dir_json / "Unit/changed.pdf", bodies[18403], "SYNC-04 changed")
    assert_file_bytes(dir_json / "Unit/gone.pdf", orphan_body, "SYNC-04 orphan kept")
    assert_downloaded_modes(dir_json, "SYNC-04")
    _assert_no_tmp_files_under(dir_json, "SYNC-04 JSON")

    # Human output shows every category count and still exits 1 on a course error.
    out_human = tc.root / "out-human"
    dir_human = out_human / f"{name}-{course}"
    seed_course(dir_human)
    human = run_sync(tc, [str(course), "-o", str(out_human)])
    expected_line = f"Synced {name}: 2 new, 1 updated, 1 skipped, 1 orphaned, 1 errors\n"
    expect_exit(human, 1, "SYNC-04 human result")
    if human.stdout != expected_line:
        raise AssertionError(
            f"SYNC-04 human line mismatch: {human.stdout!r} != {expected_line!r}"
        )
    expect_no_stderr(human, "SYNC-04 human result")
    assert_requests(human, expected_requests, "SYNC-04 human", cookies=cookies)
    assert_no_secrets_in_result(human, secrets, "SYNC-04 human")
    assert_file_bytes(dir_human / "Unit/new.pdf", bodies[18401], "SYNC-04 human new")
    assert_file_bytes(
        dir_human / "Unit/changed.pdf", bodies[18403], "SYNC-04 human changed"
    )
    _assert_no_tmp_files_under(dir_human, "SYNC-04 human")

    # Empty TOC with no manifest is safe: zero downloads, exit 0, no files.
    out_empty = tc.root / "out-empty"
    dir_empty = out_empty / f"{name}-{course}"
    install_routes(
        tc,
        {
            ("GET", ENROLLMENTS_PATH): json_reply(
                enrollment_page([enrollment(course, name, "SUM-1")])
            ),
            ("GET", toc_path(course)): toc_reply([]),
        },
    )
    empty = run_sync(tc, [str(course), "-o", str(out_empty), "--json"])
    assert_result_doc(
        tc,
        empty,
        _sync_document(course, name, dir_empty),
        label="SYNC-04 empty TOC json",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", toc_path(course)), ("GET", ENROLLMENTS_PATH)],
    )
    if dir_empty.exists():
        raise AssertionError("SYNC-04 empty TOC created the course directory")
    empty_human = run_sync(tc, [str(course), "-o", str(out_empty)])
    expect_exit(empty_human, 0, "SYNC-04 empty TOC human")
    if empty_human.stdout != "No downloadable files found.\n":
        raise AssertionError(
            f"SYNC-04 empty human line mismatch: {empty_human.stdout!r}"
        )
    expect_no_stderr(empty_human, "SYNC-04 empty TOC human")
    assert_requests(
        empty_human,
        [("GET", toc_path(course)), ("GET", ENROLLMENTS_PATH)],
        "SYNC-04 empty human",
        cookies=cookies,
    )
    if dir_empty.exists():
        raise AssertionError("SYNC-04 empty human TOC created the course directory")
    assert_no_secrets_in_tree(tc.root / "out-json", secrets, "SYNC-04 tree")
    return {"topics": 5, "orphans": 1, "empty_toc": True}


# ---------------------------------------------------------------------------
# SYNC-05 — multi-course scope, --semester/--also, fail-closed config
# ---------------------------------------------------------------------------

@case(
    "SYNC-05",
    "sync semester/--also scope resolution, multi envelope, fail-closed config, explicit rejection",
    "SYNC-05",
)
def sync_05_scope(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    sem_one = "AY 2026-27 | Sem I"
    sem_two = "AY 2026-27 | Sem II"
    semester_records = [
        {"OrgUnitId": 300, "Name": sem_one},
        {"OrgUnitId": 400, "Name": sem_two},
    ]
    alpha, beta, gamma = 44611, 44612, 44613
    names = {alpha: "Scope Alpha", beta: "Scope Beta", gamma: "Scope Gamma"}
    contents = {alpha: b"alpha-scope", beta: b"beta-scope", gamma: b"gamma-scope"}
    topic_ids = {alpha: 18501, beta: 18502, gamma: 18503}
    filenames = {alpha: "alpha.pdf", beta: "beta.pdf", gamma: "gamma.pdf"}

    def base_routes() -> dict[tuple[str, str], Any]:
        routes: dict[tuple[str, str], Any] = {
            ("GET", SEMESTERS_PATH): semesters_reply(semester_records),
            ("GET", ENROLLMENTS_PATH): json_reply(
                enrollment_page(
                    [
                        enrollment(alpha, names[alpha], "SA-1"),
                        enrollment(beta, names[beta], "SB-1"),
                        enrollment(gamma, names[gamma], "SG-1"),
                    ]
                )
            ),
        }
        for cid, module in ((alpha, "M11"), (beta, "M12"), (gamma, "M13")):
            tid = topic_ids[cid]
            routes[("GET", toc_path(cid))] = toc_reply(
                [
                    module_record(
                        module,
                        module_id=cid - 44000,
                        topics=[topic_record(tid, filenames[cid][: -4])],
                    )
                ]
            )
            routes[("GET", topic_file_path(cid, tid))] = file_reply(
                contents[cid], filename=filenames[cid]
            )
        return routes

    def course_result(
        cid: int, semester: str, out_dir: Path, *, manifest_total: int = 1
    ) -> dict[str, Any]:
        tid = topic_ids[cid]
        module = {alpha: "M11", beta: "M12", gamma: "M13"}[cid]
        return _multi_sync_course(
            cid,
            names[cid],
            semester,
            out_dir / f"{names[cid]}-{cid}",
            downloaded=[
                _pipeline_entry(
                    tid, filenames[cid], f"{module}/{filenames[cid]}", contents[cid]
                )
            ],
            manifest_total=manifest_total,
        )

    write_course_config(
        tc,
        {
            str(alpha): {"name": names[alpha], "semester": "Sem II"},
            str(beta): {"name": names[beta], "semester": "Sem II"},
            str(gamma): {"name": names[gamma], "semester": "Sem I"},
        },
    )
    install_routes(tc, base_routes())

    # Default latest semester (highest OrgUnitId) syncs the two Sem II courses.
    out_default = tc.root / "out-default"
    default_courses = [
        course_result(alpha, sem_two, out_default),
        course_result(beta, sem_two, out_default),
    ]
    default = run_sync(tc, ["-o", str(out_default), "--json"])
    assert_multi_result(
        tc,
        default,
        _multi_envelope(400, sem_two, default_courses),
        label="SYNC-05 default latest semester",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", SEMESTERS_PATH),
            ("GET", ENROLLMENTS_PATH),
            ("GET", toc_path(alpha)),
            ("GET", topic_file_path(alpha, topic_ids[alpha])),
            ("GET", toc_path(beta)),
            ("GET", topic_file_path(beta, topic_ids[beta])),
        ],
    )
    assert_file_bytes(
        out_default / f"{names[alpha]}-{alpha}/M11/alpha.pdf",
        contents[alpha],
        "SYNC-05 default alpha",
    )
    assert_file_bytes(
        out_default / f"{names[beta]}-{beta}/M12/beta.pdf",
        contents[beta],
        "SYNC-05 default beta",
    )
    assert_manifest_0600(
        out_default / f"{names[alpha]}-{alpha}", filename=manifest_filename(tc)
    )
    assert_manifest_0600(
        out_default / f"{names[beta]}-{beta}", filename=manifest_filename(tc)
    )

    # Numeric -s matches the resolved semester API name against config labels.
    out_numeric = tc.root / "out-numeric"
    numeric_course = course_result(gamma, sem_one, out_numeric)
    numeric = run_sync(tc, ["-s", "300", "-o", str(out_numeric), "--json"])
    assert_multi_result(
        tc,
        numeric,
        _multi_envelope(300, sem_one, [numeric_course]),
        label="SYNC-05 numeric semester",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", SEMESTERS_PATH),
            ("GET", ENROLLMENTS_PATH),
            ("GET", toc_path(gamma)),
            ("GET", topic_file_path(gamma, topic_ids[gamma])),
        ],
    )

    # Text --semester resolves by API name substring (Sem I matches Sem II
    # too, highest OrgUnitId wins) while config labels are filtered directly.
    out_text = tc.root / "out-text"
    text_course = course_result(gamma, sem_two, out_text)
    text_filter = run_sync(tc, ["--semester", "Sem I", "-o", str(out_text), "--json"])
    assert_multi_result(
        tc,
        text_filter,
        _multi_envelope(400, sem_two, [text_course]),
        label="SYNC-05 text semester",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", SEMESTERS_PATH),
            ("GET", ENROLLMENTS_PATH),
            ("GET", toc_path(gamma)),
            ("GET", topic_file_path(gamma, topic_ids[gamma])),
        ],
    )

    # --also adds numeric/name courses, dedups and preserves deterministic order.
    out_also = tc.root / "out-also"
    also_courses = [
        course_result(alpha, sem_two, out_also),
        course_result(beta, sem_two, out_also),
        course_result(gamma, sem_two, out_also),
    ]
    also = run_sync(
        tc,
        ["--also", str(gamma), "--also", str(alpha), "-o", str(out_also), "--json"],
    )
    assert_multi_result(
        tc,
        also,
        _multi_envelope(400, sem_two, also_courses),
        label="SYNC-05 also dedup",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", SEMESTERS_PATH),
            ("GET", ENROLLMENTS_PATH),
            ("GET", toc_path(alpha)),
            ("GET", topic_file_path(alpha, topic_ids[alpha])),
            ("GET", toc_path(beta)),
            ("GET", topic_file_path(beta, topic_ids[beta])),
            ("GET", toc_path(gamma)),
            ("GET", topic_file_path(gamma, topic_ids[gamma])),
        ],
    )

    default_two_requests = [
        ("GET", SEMESTERS_PATH),
        ("GET", ENROLLMENTS_PATH),
        ("GET", toc_path(alpha)),
        ("GET", topic_file_path(alpha, topic_ids[alpha])),
        ("GET", toc_path(beta)),
        ("GET", topic_file_path(beta, topic_ids[beta])),
    ]

    # Also misses are resolved before course work; inputs are not echoed and
    # remaining semester courses keep exit 0 (actual reference behavior).
    out_miss = tc.root / "out-also-miss"
    miss_courses = [
        course_result(alpha, sem_two, out_miss),
        course_result(beta, sem_two, out_miss),
    ]
    miss = run_sync(
        tc,
        [
            "--also",
            "password hunterabcdef",
            "--also",
            names[alpha],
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
        _multi_envelope(
            400,
            sem_two,
            miss_courses,
            also_errors=[
                "Course not found. Run: lh course list",
                "Command failed. Run: lh course list",
            ],
        ),
        label="SYNC-05 also misses",
        exit_code=0,
        cookies=cookies,
        secrets=secrets,
        requests=default_two_requests,
        forbidden=["hunterabcdef"],
        canonicalize_errors=True,
    )

    out_ambig = tc.root / "out-also-ambiguous"
    ambig_courses = [
        course_result(alpha, sem_two, out_ambig),
        course_result(beta, sem_two, out_ambig),
    ]
    ambiguous = run_sync(tc, ["--also", "Scope", "-o", str(out_ambig), "--json"])
    assert_multi_result(
        tc,
        ambiguous,
        _multi_envelope(
            400,
            sem_two,
            ambig_courses,
            also_errors=[
                "Ambiguous course match. Use a numeric OrgUnitId for an exact match."
            ],
        ),
        label="SYNC-05 also ambiguous",
        cookies=cookies,
        secrets=secrets,
        requests=default_two_requests,
        canonicalize_errors=True,
    )

    # Human multi output uses the Syncing header, no download footer, and
    # prints also errors on stderr while exiting 0.
    out_human = tc.root / "out-human"
    human = run_sync(tc, ["--also", "99999", "-o", str(out_human)])
    expected_human = (
        f"Syncing courses from {sem_two}...\n"
        "\n"
        f"Synced {names[alpha]}: 1 new, 0 updated, 0 skipped, 0 orphaned, 0 errors\n"
        f"Synced {names[beta]}: 1 new, 0 updated, 0 skipped, 0 orphaned, 0 errors\n"
    )
    expect_exit(human, 0, "SYNC-05 human")
    if human.stdout != expected_human:
        raise AssertionError(
            f"SYNC-05 human stdout mismatch: {human.stdout!r} != {expected_human!r}"
        )
    if "Download complete." in human.stdout:
        raise AssertionError("SYNC-05 sync human printed the download footer")
    expected_stderr = "  Error: Course not found. Run: lighthouse courses\n"
    if canonical_message(human.stderr) != canonical_message(expected_stderr):
        raise AssertionError(
            f"SYNC-05 human stderr mismatch: {human.stderr!r}"
        )
    assert_requests(human, default_two_requests, "SYNC-05 human", cookies=cookies)
    assert_no_secrets_in_result(human, secrets, "SYNC-05 human")
    if "99999" in human.stdout or "99999" in human.stderr:
        raise AssertionError("SYNC-05 human echoed a missing --also value")

    # A per-course failure stays visible in the envelope and exits 1 while
    # the remaining course still syncs.
    out_error = tc.root / "out-course-error"
    error_courses = [
        course_result(alpha, sem_two, out_error),
        {
            "course_id": beta,
            "course_name": "",
            "semester": sem_two,
            "root": str(out_error),
            "manifest_total": 0,
            "downloaded": [],
            "skipped": [],
            "updated": [],
            "orphaned": [],
            "duplicates": [],
            "errors": [{"error": "Remote server error (HTTP 500)."}],
            "assignments_downloaded": [],
            "assignments_skipped": [],
            "assignments_updated": [],
            "assignment_errors": [],
        },
    ]
    routes_error = base_routes()
    routes_error[("GET", toc_path(beta))] = json_reply({}, status=500)
    install_routes(tc, routes_error)
    failed_course = run_sync(tc, ["-o", str(out_error), "--json"])
    assert_multi_result(
        tc,
        failed_course,
        _multi_envelope(400, sem_two, error_courses),
        label="SYNC-05 multi course error",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", SEMESTERS_PATH),
            ("GET", ENROLLMENTS_PATH),
            ("GET", toc_path(alpha)),
            ("GET", topic_file_path(alpha, topic_ids[alpha])),
            ("GET", toc_path(beta)),
        ],
        stderr_empty=False,
        stderr_fragments=["Error: Remote server error (HTTP 500)."],
    )
    assert_file_bytes(
        out_error / f"{names[alpha]}-{alpha}/M11/alpha.pdf",
        contents[alpha],
        "SYNC-05 error run alpha",
    )

    # Missing semester filter fails before any course TOC.
    install_routes(tc, base_routes())
    missing_sem = run_sync(
        tc,
        ["-s", "missing", "-o", str(tc.root / "out-missing-sem"), "--json"],
    )
    assert_command_failure(
        tc,
        missing_sem,
        message="No matching semester. Run: lighthouse semesters",
        payload={"courses": [], "also_errors": []},
        label="SYNC-05 missing semester",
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
                    str(alpha): {"name": "X", "semester": "   "},
                    str(beta): [],
                }
            }
        ),
    )
    untrusted = run_sync(tc, ["-o", str(tc.root / "out-untrusted"), "--json"])
    assert_command_failure(
        tc,
        untrusted,
        message=(
            "No trustworthy local semester configuration found. Use an explicit "
            "COURSE_ID or run: lighthouse config courses"
        ),
        payload={"courses": [], "also_errors": []},
        label="SYNC-05 untrusted config",
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )

    # Empty semesters is next; empty semester list fails after both fetches.
    write_course_config(
        tc,
        {
            str(alpha): {"name": names[alpha], "semester": "Sem II"},
            str(beta): {"name": names[beta], "semester": "Sem II"},
        },
    )
    install_routes(
        tc,
        {
            ("GET", SEMESTERS_PATH): semesters_reply([]),
            ("GET", ENROLLMENTS_PATH): json_reply(enrollment_page([])),
        },
    )
    no_semesters = run_sync(tc, ["-o", str(tc.root / "out-no-sem"), "--json"])
    assert_command_failure(
        tc,
        no_semesters,
        message="No semesters found. Run: lighthouse semesters",
        payload={"courses": [], "also_errors": []},
        label="SYNC-05 empty semesters",
        requests=[("GET", SEMESTERS_PATH), ("GET", ENROLLMENTS_PATH)],
        cookies=cookies,
        secrets=secrets,
    )

    # Tracked config with no matching enrollment course.
    write_course_config(tc, {"99999": {"name": "Ghost", "semester": "Sem II"}})
    install_routes(tc, base_routes())
    no_courses = run_sync(tc, ["-o", str(tc.root / "out-none"), "--json"])
    assert_command_failure(
        tc,
        no_courses,
        message="No courses available for this operation.",
        payload={"courses": [], "also_errors": []},
        label="SYNC-05 no courses",
        requests=[("GET", SEMESTERS_PATH), ("GET", ENROLLMENTS_PATH)],
        cookies=cookies,
        secrets=secrets,
    )

    # Explicit COURSE rejects --semester/--also after output-root validation.
    sync_payload = {
        "course_id": alpha,
        "downloaded": [],
        "skipped": [],
        "updated": [],
        "orphaned": [],
        "errors": [],
    }
    bad_root = tc.root / "bad-root-file"
    bad_root.write_bytes(b"not a directory")
    bad_root.chmod(0o600)
    bad_output = run_sync(
        tc,
        [str(alpha), "--semester", "Sem II", "-o", str(bad_root), "--json"],
    )
    assert_command_failure(
        tc,
        bad_output,
        message="Output directory is not a directory. Choose a directory path.",
        payload=sync_payload,
        label="SYNC-05 explicit course validates output root first",
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )
    for option in (("--semester", "Sem II"), ("--also", "123")):
        rejected = run_sync(
            tc,
            [str(alpha), *option, "-o", str(tc.root / "out-sync-opt"), "--json"],
        )
        assert_command_failure(
            tc,
            rejected,
            message=(
                "--semester and --also are only supported when COURSE_ID is omitted"
            ),
            payload=sync_payload,
            label=f"SYNC-05 explicit course rejects {option[0]}",
            requests=[],
            cookies=cookies,
            secrets=secrets,
        )
    rejected_human = run_sync(
        tc, [str(alpha), "--also", "123", "-o", str(tc.root / "out-sync-opt-human")]
    )
    assert_command_failure(
        tc,
        rejected_human,
        message="--semester and --also are only supported when COURSE_ID is omitted",
        payload={},
        label="SYNC-05 explicit course rejects --also human",
        human=True,
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )

    # Sync has no --dry-run option.
    assert_usage_json(
        tc,
        run_sync(tc, [str(alpha), "--dry-run", "--json"]),
        label="SYNC-05 sync has no dry-run json",
        secrets=secrets,
        requests=[],
        cookies=cookies,
    )
    assert_usage_human(
        tc,
        run_sync(tc, [str(alpha), "--dry-run"]),
        label="SYNC-05 sync has no dry-run human",
    )
    return {"runs": 15}


# ---------------------------------------------------------------------------
# SYNC-06 — assignment attachment sync (single and multi)
# ---------------------------------------------------------------------------

@case(
    "SYNC-06",
    "sync --include-assignments single/multi skip rules, malformed entries and selectors",
    "SYNC-06",
)
def sync_06_assignments(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 44605
    name = "Assignment Sync"
    out = tc.root / "out"
    course_dir = out / f"{name}-{course}"
    topic_lm = "2026-06-01T00:00:00Z"
    old_lm = "2025-12-01T00:00:00Z"
    topic_body = b"lecture-sync"
    keep_body = b"keep-body"
    remote_size_body = b"AAAAA"
    legacy_body = b"legacy-2"
    restored_body = b"restored"
    new_body = b"new-attach"
    evil_new = b"evil-new"
    unrelated_evil = b"keep-unrelated"
    same_size_body = b"AAAA"
    path_body = b"pathy"
    secret_body = b"hush-hush"
    stale_body = b"stale-body"
    orphan_body = b"orphan-body"

    folders = [
        folder_record(
            7101,
            "Homework 1",
            [
                attachment_record(601, "keep.pdf", len(keep_body)),
                attachment_record(602, "remote-size.pdf", len(remote_size_body)),
                attachment_record(603, "legacy.pdf", len(legacy_body)),
                attachment_record(604, "missing.pdf", len(restored_body)),
                attachment_record(605, "new.pdf", len(new_body)),
                attachment_record(606, "evil.pdf", len(evil_new)),
                attachment_record(608, "same-size.pdf", len(same_size_body)),
                attachment_record(609, "path.pdf", len(path_body)),
            ],
        ),
        folder_record(7102, "Mismatched Detail", include_attachments=False),
        folder_record(7103, "Bad Attachments Shape", "nope"),
        folder_record(
            7104,
            "password=hunterabcdef",
            [attachment_record(607, "password=hunterabcdef.pdf", len(secret_body))],
        ),
        {
            "Id": 0,
            "Name": "Bad folder",
            "Attachments": [attachment_record(999, "ignored.pdf", 0)],
        },
        folder_record(7106, "Detail Bad Shape", include_attachments=False),
        "bad-folder",
    ]
    routes = {
        ("GET", ENROLLMENTS_PATH): json_reply(
            enrollment_page([enrollment(course, name, "ASN-1")])
        ),
        ("GET", toc_path(course)): toc_reply(
            [
                module_record(
                    "Unit",
                    module_id=850,
                    topics=[
                        topic_record(18601, "Lecture", last_modified=topic_lm),
                    ],
                )
            ]
        ),
        ("GET", dropbox_list_path(course)): json_reply(objects_page(folders)),
        ("GET", attachment_path(course, 7101, 602)): file_reply(
            remote_size_body, filename="remote-size.pdf"
        ),
        ("GET", attachment_path(course, 7101, 603)): file_reply(
            legacy_body, filename="legacy.pdf"
        ),
        ("GET", attachment_path(course, 7101, 604)): file_reply(
            restored_body, filename="missing.pdf"
        ),
        ("GET", attachment_path(course, 7101, 605)): file_reply(
            new_body, filename="new.pdf"
        ),
        ("GET", attachment_path(course, 7101, 606)): file_reply(
            evil_new, filename="evil.pdf"
        ),
        ("GET", attachment_path(course, 7101, 608)): file_reply(
            same_size_body, filename="same-size.pdf"
        ),
        ("GET", attachment_path(course, 7101, 609)): file_reply(
            path_body, filename="path.pdf"
        ),
        ("GET", dropbox_detail_path(course, 7102)): json_reply(
            {"Id": 9999, "Name": "Other", "Attachments": []}
        ),
        ("GET", attachment_path(course, 7104, 607)): file_reply(
            secret_body, filename="password=hunterabcdef.pdf"
        ),
        ("GET", dropbox_detail_path(course, 7106)): json_reply([]),
    }
    install_routes(tc, routes)

    write_tree_file(course_dir, "Unit/lecture.pdf", topic_body)
    write_tree_file(course_dir, "Unit/gone.pdf", orphan_body)
    write_tree_file(course_dir, "Assignments/Homework 1/keep.pdf", keep_body)
    write_tree_file(course_dir, "Assignments/Homework 1/remote-size.pdf", b"AAAA")
    write_tree_file(course_dir, "Assignments/Homework 1/legacy.pdf", b"legacy-0")
    write_tree_file(course_dir, "Assignments/Homework 1/evil.pdf", unrelated_evil)
    write_tree_file(course_dir, "Assignments/Homework 1/same-size.pdf", b"BBBB")
    write_tree_file(course_dir, "Assignments/Other/path.pdf", path_body)
    write_tree_file(course_dir, "Assignments/Homework 1/stale.pdf", stale_body)
    seeded = {
        "18601": manifest_entry(
            "lecture.pdf", topic_body, last_modified=topic_lm,
            downloaded_at="2026-06-01T01:00:00Z",
        ),
        "18699": manifest_entry("gone.pdf", orphan_body, last_modified=old_lm),
        "assignment_7101_601": manifest_entry(
            "keep.pdf", keep_body, last_modified="",
            path="Assignments/Homework 1/keep.pdf",
        ),
        "assignment_7101_602": manifest_entry(
            "remote-size.pdf", b"AAAA", last_modified="",
            path="Assignments/Homework 1/remote-size.pdf",
        ),
        "assignment_7101_603": manifest_entry(
            "legacy.pdf", sha256="legacy-hash", size=8, last_modified="",
            path="Assignments/Homework 1/legacy.pdf",
        ),
        "assignment_7101_604": manifest_entry(
            "missing.pdf", b"old-missing", last_modified="",
            path="Assignments/Homework 1/missing.pdf",
        ),
        "assignment_7101_606": manifest_entry(
            "evil.pdf", b"old-evil", last_modified="",
            path="../../outside/evil.pdf",
        ),
        "assignment_7101_608": manifest_entry(
            "same-size.pdf", same_size_body, last_modified="",
            path="Assignments/Homework 1/same-size.pdf",
        ),
        "assignment_7101_609": manifest_entry(
            "path.pdf", path_body, last_modified="",
            path="Assignments/Other/path.pdf",
        ),
        "assignment_7101_699": manifest_entry(
            "stale.pdf", stale_body, last_modified="",
            path="Assignments/Homework 1/stale.pdf",
        ),
    }
    write_manifest(course_dir, seeded, filename=manifest_filename(tc))

    expected_requests = [
        ("GET", toc_path(course)),
        ("GET", ENROLLMENTS_PATH),
        ("GET", dropbox_list_path(course)),
        ("GET", attachment_path(course, 7101, 602)),
        ("GET", attachment_path(course, 7101, 603)),
        ("GET", attachment_path(course, 7101, 604)),
        ("GET", attachment_path(course, 7101, 605)),
        ("GET", attachment_path(course, 7101, 606)),
        ("GET", attachment_path(course, 7101, 608)),
        ("GET", attachment_path(course, 7101, 609)),
        ("GET", dropbox_detail_path(course, 7102)),
        ("GET", attachment_path(course, 7104, 607)),
        ("GET", dropbox_detail_path(course, 7106)),
    ]
    expected = _sync_document(
        course,
        name,
        course_dir,
        skipped=[
            _pipeline_entry(18601, "lecture.pdf", "Unit/lecture.pdf", topic_body),
        ],
        orphaned=[
            _orphan_entry("18699", len(orphan_body), sha256_hex(orphan_body)),
            _orphan_entry(None, len(stale_body), sha256_hex(stale_body)),
        ],
        assignments_downloaded=[
            {
                "file_id": 605,
                "folder_id": 7101,
                "filename": "new.pdf",
                "path": "Assignments/Homework 1/new.pdf",
                "size_kb": round(len(new_body) / 1024, 1),
            },
            {
                "file_id": 607,
                "folder_id": 7104,
                "filename": "attachment_607.pdf",
                "path": "Assignments/Folder-7104/attachment_607.pdf",
                "size_kb": round(len(secret_body) / 1024, 1),
            },
        ],
        assignments_skipped=[
            {
                "file_id": 601,
                "folder_id": 7101,
                "filename": "keep.pdf",
                "path": "Assignments/Homework 1/keep.pdf",
            }
        ],
        assignments_updated=[
            {
                "file_id": 602,
                "folder_id": 7101,
                "filename": "remote-size.pdf",
                "path": "Assignments/Homework 1/remote-size.pdf",
                "size_kb": round(len(remote_size_body) / 1024, 1),
            },
            {
                "file_id": 603,
                "folder_id": 7101,
                "filename": "legacy.pdf",
                "path": "Assignments/Homework 1/legacy.pdf",
                "size_kb": round(len(legacy_body) / 1024, 1),
            },
            {
                "file_id": 604,
                "folder_id": 7101,
                "filename": "missing.pdf",
                "path": "Assignments/Homework 1/missing.pdf",
                "size_kb": round(len(restored_body) / 1024, 1),
            },
            {
                "file_id": 606,
                "folder_id": 7101,
                "filename": "evil_1.pdf",
                "path": "Assignments/Homework 1/evil_1.pdf",
                "size_kb": round(len(evil_new) / 1024, 1),
            },
            {
                "file_id": 608,
                "folder_id": 7101,
                "filename": "same-size.pdf",
                "path": "Assignments/Homework 1/same-size.pdf",
                "size_kb": round(len(same_size_body) / 1024, 1),
            },
            {
                "file_id": 609,
                "folder_id": 7101,
                "filename": "path.pdf",
                "path": "Assignments/Homework 1/path.pdf",
                "size_kb": round(len(path_body) / 1024, 1),
            },
        ],
        assignment_errors=[
            {
                "folder_id": 7102,
                "error": "Assignment record has an invalid identifier.",
                "type": "assignment_data",
            },
            {
                "folder_id": 7103,
                "error": "Assignment response has an invalid shape.",
                "type": "assignment_data",
            },
            {
                "error": "Assignment record has an invalid identifier.",
                "type": "assignment_data",
            },
            {
                "folder_id": 7106,
                "error": "Assignment response has an invalid shape.",
                "type": "assignment_data",
            },
            {
                "error": "Assignment response has an invalid shape.",
                "type": "assignment_list",
            },
        ],
    )
    result = run_sync(
        tc, [str(course), "-o", str(out), "--include-assignments", "--json"]
    )
    assert_result_doc(
        tc,
        result,
        expected,
        label="SYNC-06 single assignment sync",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=expected_requests,
        forbidden=["hunterabcdef"],
    )
    manifest_path = assert_manifest_0600(course_dir, filename=manifest_filename(tc))
    manifest_after = _manifest_entry_shape(
        json.loads(manifest_path.read_text(encoding="utf-8"))
    )
    if set(manifest_after) != {
        "18601", "18699",
        "assignment_7101_601", "assignment_7101_602", "assignment_7101_603",
        "assignment_7101_604", "assignment_7101_605", "assignment_7101_606",
        "assignment_7101_608", "assignment_7101_609", "assignment_7101_699",
        "assignment_7104_607",
    }:
        raise AssertionError(f"SYNC-06 manifest keys mismatch: {sorted(manifest_after)}")
    for key in ("18601", "18699", "assignment_7101_601", "assignment_7101_699"):
        if manifest_after[key] != seeded[key]:
            raise AssertionError(f"SYNC-06 manifest entry {key} was unexpectedly rewritten")
    for key, expected_name, expected_body, expected_path in (
        ("assignment_7101_602", "remote-size.pdf", remote_size_body, "Assignments/Homework 1/remote-size.pdf"),
        ("assignment_7101_603", "legacy.pdf", legacy_body, "Assignments/Homework 1/legacy.pdf"),
        ("assignment_7101_604", "missing.pdf", restored_body, "Assignments/Homework 1/missing.pdf"),
        ("assignment_7101_605", "new.pdf", new_body, "Assignments/Homework 1/new.pdf"),
        ("assignment_7101_606", "evil_1.pdf", evil_new, "Assignments/Homework 1/evil_1.pdf"),
        ("assignment_7101_608", "same-size.pdf", same_size_body, "Assignments/Homework 1/same-size.pdf"),
        ("assignment_7101_609", "path.pdf", path_body, "Assignments/Homework 1/path.pdf"),
        ("assignment_7104_607", "attachment_607.pdf", secret_body, "Assignments/Folder-7104/attachment_607.pdf"),
    ):
        entry = manifest_after[key]
        if entry.get("filename") != expected_name or entry.get("path") != expected_path:
            raise AssertionError(
                f"SYNC-06 manifest {key} name/path mismatch: {entry!r}"
            )
        if entry.get("sha256") != sha256_hex(expected_body) or entry.get("size") != len(expected_body):
            raise AssertionError(f"SYNC-06 manifest {key} digest/size mismatch: {entry!r}")
        if entry.get("last_modified") != "" or not isinstance(entry.get("downloaded_at"), str):
            raise AssertionError(f"SYNC-06 manifest {key} metadata mismatch: {entry!r}")
    assert_file_bytes(course_dir / "Assignments/Homework 1/new.pdf", new_body, "SYNC-06 new")
    assert_file_bytes(
        course_dir / "Assignments/Folder-7104/attachment_607.pdf",
        secret_body,
        "SYNC-06 secret attachment",
    )
    assert_file_bytes(
        course_dir / "Assignments/Homework 1/evil.pdf",
        unrelated_evil,
        "SYNC-06 unrelated file kept",
    )
    assert_file_bytes(
        course_dir / "Assignments/Other/path.pdf", path_body, "SYNC-06 old path file kept"
    )
    assert_file_bytes(
        course_dir / "Assignments/Homework 1/stale.pdf", stale_body, "SYNC-06 stale file kept"
    )
    assert_file_bytes(course_dir / "Unit/gone.pdf", orphan_body, "SYNC-06 orphan file kept")
    if "hunterabcdef" in manifest_path.read_text(encoding="utf-8"):
        raise AssertionError("SYNC-06 secret leaked into the manifest")
    assert_downloaded_modes(course_dir, "SYNC-06 single")
    assert_no_secrets_in_tree(course_dir, secrets, "SYNC-06 single tree")

    # Human sync with an empty TOC and --include-assignments prints the synced
    # line with assignment clauses and exits 1 for assignment errors.
    out_human = tc.root / "out-human"
    dir_human = out_human / f"{name}-{course}"
    install_routes(
        tc,
        {
            ("GET", ENROLLMENTS_PATH): json_reply(
                enrollment_page([enrollment(course, name, "ASN-1")])
            ),
            ("GET", toc_path(course)): toc_reply([]),
            ("GET", dropbox_list_path(course)): json_reply(
                objects_page(
                    [
                        folder_record(
                            7201,
                            "HW",
                            [attachment_record(701, "one.pdf", len(b"one"))],
                        ),
                        folder_record(7202, "Bad", "nope"),
                    ]
                )
            ),
            ("GET", attachment_path(course, 7201, 701)): file_reply(
                b"one", filename="one.pdf"
            ),
        },
    )
    human = run_sync(tc, [str(course), "-o", str(out_human), "--include-assignments"])
    expected_human = (
        f"Synced {name}: 0 new, 1 assignment new, 0 updated, 0 skipped, "
        "0 orphaned, 0 errors, 1 assignment errors\n"
    )
    expect_exit(human, 1, "SYNC-06 human assignments")
    if human.stdout != expected_human:
        raise AssertionError(
            f"SYNC-06 human line mismatch: {human.stdout!r} != {expected_human!r}"
        )
    expect_no_stderr(human, "SYNC-06 human assignments")
    assert_requests(
        human,
        [
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", dropbox_list_path(course)),
            ("GET", attachment_path(course, 7201, 701)),
        ],
        "SYNC-06 human",
        cookies=cookies,
    )
    assert_file_bytes(
        dir_human / "Assignments/HW/one.pdf", b"one", "SYNC-06 human attachment"
    )
    manifest_human = _manifest_entry_shape(
        json.loads(
            assert_manifest_0600(dir_human, filename=manifest_filename(tc)).read_text(
                encoding="utf-8"
            )
        )
    )
    if set(manifest_human) != {"assignment_7201_701"}:
        raise AssertionError(
            f"SYNC-06 human manifest keys mismatch: {sorted(manifest_human)}"
        )
    assert_no_secrets_in_result(human, secrets, "SYNC-06 human")

    # Multi-course sync scope with --include-assignments: per-course assignment
    # fields, assignment skips and deterministic ordering.
    sem_two = "AY 2026-27 | Sem II"
    multi_a, multi_b = 44606, 44607
    multi_names = {multi_a: "Multi Assign A", multi_b: "Multi Assign B"}
    topic_a, topic_b = 18801, 18802
    topic_a_body, topic_b_body = b"topic-a", b"att-b"
    att_a_body, att_b_body = b"att-a", b"att-b"
    out_multi = tc.root / "out-multi"
    dir_multi_a = out_multi / f"{multi_names[multi_a]}-{multi_a}"
    dir_multi_b = out_multi / f"{multi_names[multi_b]}-{multi_b}"
    write_course_config(
        tc,
        {
            str(multi_a): {"name": multi_names[multi_a], "semester": "Sem II"},
            str(multi_b): {"name": multi_names[multi_b], "semester": "Sem II"},
        },
    )
    write_tree_file(dir_multi_b, "Unit/b.pdf", b"topic-b")
    write_tree_file(dir_multi_b, "Assignments/HW B/b-att.pdf", att_b_body)
    write_manifest(
        dir_multi_b,
        {
            str(topic_b): manifest_entry(
                "b.pdf", b"topic-b", last_modified="2026-06-02T00:00:00Z"
            ),
            "assignment_7302_703": manifest_entry(
                "b-att.pdf",
                att_b_body,
                last_modified="",
                path="Assignments/HW B/b-att.pdf",
            ),
        },
        filename=manifest_filename(tc),
    )
    install_routes(
        tc,
        {
            ("GET", SEMESTERS_PATH): semesters_reply(
                [{"OrgUnitId": 400, "Name": sem_two}]
            ),
            ("GET", ENROLLMENTS_PATH): json_reply(
                enrollment_page(
                    [
                        enrollment(multi_a, multi_names[multi_a], "MA-1"),
                        enrollment(multi_b, multi_names[multi_b], "MB-1"),
                    ]
                )
            ),
            ("GET", toc_path(multi_a)): toc_reply(
                [
                    module_record(
                        "Unit",
                        module_id=861,
                        topics=[
                            topic_record(
                                topic_a, "Topic A",
                                last_modified="2026-06-01T00:00:00Z",
                            )
                        ],
                    )
                ]
            ),
            ("GET", topic_file_path(multi_a, topic_a)): file_reply(
                topic_a_body, filename="a.pdf"
            ),
            ("GET", dropbox_list_path(multi_a)): json_reply(
                objects_page(
                    [
                        folder_record(
                            7301,
                            "HW A",
                            [attachment_record(702, "a-att.pdf", len(att_a_body))],
                        )
                    ]
                )
            ),
            ("GET", attachment_path(multi_a, 7301, 702)): file_reply(
                att_a_body, filename="a-att.pdf"
            ),
            ("GET", toc_path(multi_b)): toc_reply(
                [
                    module_record(
                        "Unit",
                        module_id=862,
                        topics=[
                            topic_record(
                                topic_b, "Topic B",
                                last_modified="2026-06-02T00:00:00Z",
                            )
                        ],
                    )
                ]
            ),
            ("GET", dropbox_list_path(multi_b)): json_reply(
                objects_page(
                    [
                        folder_record(
                            7302,
                            "HW B",
                            [attachment_record(703, "b-att.pdf", len(att_b_body))],
                        )
                    ]
                )
            ),
        },
    )
    multi_courses = [
        _multi_sync_course(
            multi_a,
            multi_names[multi_a],
            sem_two,
            dir_multi_a,
            downloaded=[
                _pipeline_entry(topic_a, "a.pdf", "Unit/a.pdf", topic_a_body)
            ],
            assignments_downloaded=[
                {
                    "file_id": 702,
                    "folder_id": 7301,
                    "filename": "a-att.pdf",
                    "path": "Assignments/HW A/a-att.pdf",
                    "size_kb": round(len(att_a_body) / 1024, 1),
                }
            ],
            manifest_total=2,
        ),
        _multi_sync_course(
            multi_b,
            multi_names[multi_b],
            sem_two,
            dir_multi_b,
            skipped=[
                _pipeline_entry(topic_b, "b.pdf", "Unit/b.pdf", b"topic-b")
            ],
            assignments_skipped=[
                {
                    "file_id": 703,
                    "folder_id": 7302,
                    "filename": "b-att.pdf",
                    "path": "Assignments/HW B/b-att.pdf",
                }
            ],
            manifest_total=2,
        ),
    ]
    multi = run_sync(
        tc,
        ["--semester", "400", "--include-assignments", "-o", str(out_multi), "--json"],
    )
    assert_multi_result(
        tc,
        multi,
        _multi_envelope(400, sem_two, multi_courses),
        label="SYNC-06 multi assignment sync",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", SEMESTERS_PATH),
            ("GET", ENROLLMENTS_PATH),
            ("GET", toc_path(multi_a)),
            ("GET", topic_file_path(multi_a, topic_a)),
            ("GET", dropbox_list_path(multi_a)),
            ("GET", attachment_path(multi_a, 7301, 702)),
            ("GET", toc_path(multi_b)),
            ("GET", dropbox_list_path(multi_b)),
        ],
    )
    assert_file_bytes(
        dir_multi_a / "Unit/a.pdf", topic_a_body, "SYNC-06 multi topic a"
    )
    assert_file_bytes(
        dir_multi_a / "Assignments/HW A/a-att.pdf",
        att_a_body,
        "SYNC-06 multi attachment a",
    )
    assert_file_bytes(
        dir_multi_b / "Assignments/HW B/b-att.pdf",
        att_b_body,
        "SYNC-06 multi attachment b kept",
    )
    assert_manifest_0600(dir_multi_a, filename=manifest_filename(tc))
    assert_manifest_0600(dir_multi_b, filename=manifest_filename(tc))

    # Sync exposes no --assignment/--attachment selector options: Click usage
    # failures never touch the fixture or echo the rejected token.
    assert_usage_json(
        tc,
        run_sync(tc, [str(course), "--assignment", "notanumber", "--json"]),
        label="SYNC-06 sync rejects --assignment json",
        forbidden=["notanumber"],
        secrets=secrets,
        requests=[],
        cookies=cookies,
    )
    assert_usage_json(
        tc,
        run_sync(tc, [str(course), "--attachment", "-9", "--json"]),
        label="SYNC-06 sync rejects --attachment json",
        forbidden=["-9"],
        secrets=secrets,
        requests=[],
        cookies=cookies,
    )
    assert_usage_human(
        tc,
        run_sync(tc, [str(course), "--assignment", "notanumber"]),
        label="SYNC-06 sync rejects --assignment human",
        forbidden=["notanumber"],
    )
    return {
        "single_downloaded": 2,
        "single_updated": 6,
        "single_skipped": 1,
        "assignment_errors": 5,
        "multi_courses": 2,
    }


# ---------------------------------------------------------------------------
# SYNC-07 — types, output dirs, force, atomicity, symlinks and reserved paths
# ---------------------------------------------------------------------------

@case(
    "SYNC-07",
    "sync types/output-dir/force, atomic writes and cleanup, symlink and reserved paths",
    "SYNC-07",
)
def sync_07_types_and_atomicity(tc: TargetCase) -> dict[str, Any]:
    cookies, secrets = seed_cookies(tc)
    course = 44610
    name = "Atomic Sync"
    binary_body = bytes(range(256)) * 64
    html_text = "<p>Html body</p>"
    html_body = html_text.encode("utf-8")
    lm1 = "2026-07-01T00:00:00Z"
    lm2 = "2026-07-02T00:00:00Z"
    lm3 = "2026-07-03T00:00:00Z"
    enrollments_route = ("GET", ENROLLMENTS_PATH)
    enroll_reply = json_reply(
        enrollment_page([enrollment(course, name, "ATM-1")])
    )

    def sync_payload(course_id: int) -> dict[str, Any]:
        return {
            "course_id": course_id,
            "downloaded": [],
            "skipped": [],
            "updated": [],
            "orphaned": [],
            "errors": [],
        }

    toc_a = toc_reply(
        [
            module_record(
                "Week",
                module_id=910,
                topics=[
                    topic_record(
                        18701, "Slides",
                        type_identifier="File", last_modified=lm1,
                    ),
                    topic_record(
                        18702, "Reading",
                        type_identifier="Html", last_modified=lm2,
                    ),
                    topic_record(
                        18703, "Video",
                        type_identifier="Link", last_modified=lm3,
                    ),
                ],
            )
        ]
    )
    routes_a = {
        enrollments_route: enroll_reply,
        ("GET", toc_path(course)): toc_a,
        ("GET", topic_file_path(course, 18701)): file_reply(
            binary_body, filename="slides.bin"
        ),
        ("GET", topic_html_path(course, 18702)): json_reply(
            {"Title": "Reading", "Body": {"Text": html_text}}
        ),
    }

    # --types file,html downloads both, binary bytes are exact and HTML uses
    # the topic route without /file.
    out_a = tc.root / "out-file-html"
    dir_a = out_a / f"{name}-{course}"
    install_routes(tc, routes_a)
    both = run_sync(
        tc,
        [str(course), "--output-dir", str(out_a), "--types", "file,html", "--json"],
    )
    assert_result_doc(
        tc,
        both,
        _sync_document(
            course,
            name,
            dir_a,
            downloaded=[
                _pipeline_entry(
                    18701, "slides.bin", "Week/slides.bin", binary_body
                ),
                _pipeline_entry(
                    18702, "Reading.html", "Week/Reading.html", html_body
                ),
            ],
        ),
        label="SYNC-07 file+html",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course, 18701)),
            ("GET", topic_html_path(course, 18702)),
        ],
    )
    assert_file_bytes(
        dir_a / "Week/slides.bin", binary_body, "SYNC-07 binary exact"
    )
    assert_file_bytes(
        dir_a / "Week/Reading.html", html_body, "SYNC-07 html bytes"
    )
    manifest_a_path = assert_manifest_0600(dir_a, filename=manifest_filename(tc))
    manifest_a = _manifest_entry_shape(
        json.loads(manifest_a_path.read_text(encoding="utf-8"))
    )
    if set(manifest_a) != {"18701", "18702"}:
        raise AssertionError(f"SYNC-07 file+html manifest keys: {sorted(manifest_a)}")
    _assert_manifest_entry(
        manifest_a["18701"], filename="slides.bin", content=binary_body,
        last_modified=lm1, label="SYNC-07 m18701",
    )
    _assert_manifest_entry(
        manifest_a["18702"], filename="Reading.html", content=html_body,
        last_modified=lm2, label="SYNC-07 m18702",
    )
    assert_downloaded_modes(dir_a, "SYNC-07 file+html")
    _assert_no_tmp_files_under(dir_a, "SYNC-07 file+html")

    # Switching to --types html skips the HTML topic, never fetches file bodies
    # and does not ophan the still-live file topic.
    manifest_a_before = manifest_a_path.read_bytes()
    tree_a_before = tree_signature(dir_a)
    html_only = run_sync(
        tc, [str(course), "-o", str(out_a), "--types", "html", "--json"]
    )
    assert_result_doc(
        tc,
        html_only,
        _sync_document(
            course,
            name,
            dir_a,
            skipped=[
                _pipeline_entry(
                    18702, "Reading.html", "Week/Reading.html", html_body
                )
            ],
        ),
        label="SYNC-07 html only keeps live file",
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", toc_path(course)), ("GET", ENROLLMENTS_PATH)],
    )
    if manifest_a_path.read_bytes() != manifest_a_before:
        raise AssertionError("SYNC-07 html-only skip rewrote the manifest")
    assert_tree_unchanged(dir_a, tree_a_before, "SYNC-07 html-only tree")

    # Unknown allowlisted type warns and only the matching file is fetched.
    out_b = tc.root / "out-mystery"
    dir_b = out_b / f"{name}-{course}"
    mystery = run_sync(
        tc,
        [str(course), "-o", str(out_b), "--types", "file,mystery", "--json"],
    )
    assert_result_doc(
        tc,
        mystery,
        _sync_document(
            course,
            name,
            dir_b,
            downloaded=[
                _pipeline_entry(
                    18701, "slides.bin", "Week/slides.bin", binary_body
                )
            ],
        ),
        label="SYNC-07 unknown type mystery",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course, 18701)),
        ],
        stderr_empty=False,
        stderr_fragments=["Warning: Unknown content type: mystery"],
    )
    if mystery.stderr.splitlines() != ["Warning: Unknown content type: mystery"]:
        raise AssertionError(
            f"SYNC-07 mystery warning lines mismatch: {mystery.stderr!r}"
        )
    assert_manifest_0600(dir_b, filename=manifest_filename(tc))
    assert_file_bytes(dir_b / "Week/slides.bin", binary_body, "SYNC-07 mystery binary")

    # Secret-shaped unknown type is not echoed in the generic warning.
    out_c = tc.root / "out-secret-type"
    dir_c = out_c / f"{name}-{course}"
    unsafe_type = run_sync(
        tc,
        [
            str(course),
            "-o", str(out_c),
            "--types", "file,password=hunterabcdef",
            "--json",
        ],
    )
    assert_result_doc(
        tc,
        unsafe_type,
        _sync_document(
            course,
            name,
            dir_c,
            downloaded=[
                _pipeline_entry(
                    18701, "slides.bin", "Week/slides.bin", binary_body
                )
            ],
        ),
        label="SYNC-07 unsafe unknown type",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course, 18701)),
        ],
        forbidden=["hunterabcdef"],
        stderr_empty=False,
        stderr_fragments=["Warning: Ignored unsupported content type."],
    )
    if unsafe_type.stderr.splitlines() != [
        "Warning: Ignored unsupported content type."
    ]:
        raise AssertionError(
            f"SYNC-07 unsafe warning lines mismatch: {unsafe_type.stderr!r}"
        )
    assert_manifest_0600(dir_c, filename=manifest_filename(tc))

    # -o expands a tilde against the isolated HOME.
    tilde_lm = "2026-07-13T00:00:00Z"
    out_tilde = tc.home / "sync-tilde"
    dir_tilde = out_tilde / f"{name}-{course}"
    install_routes(
        tc,
        {
            enrollments_route: enroll_reply,
            ("GET", toc_path(course)): toc_reply(
                [
                    module_record(
                        "Unit",
                        module_id=920,
                        topics=[
                            topic_record(18703, "Tilde", last_modified=tilde_lm)
                        ],
                    )
                ]
            ),
            ("GET", topic_file_path(course, 18703)): file_reply(
                b"tilde-body", filename="tilde.pdf"
            ),
        },
    )
    tilde = run_sync(tc, [str(course), "-o", "~/sync-tilde", "--json"])
    assert_result_doc(
        tc,
        tilde,
        _sync_document(
            course,
            name,
            dir_tilde,
            downloaded=[
                _pipeline_entry(
                    18703, "tilde.pdf", "Unit/tilde.pdf", b"tilde-body"
                )
            ],
        ),
        label="SYNC-07 tilde output dir",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course, 18703)),
        ],
    )
    assert_file_bytes(dir_tilde / "Unit/tilde.pdf", b"tilde-body", "SYNC-07 tilde file")
    assert_manifest_0600(dir_tilde, filename=manifest_filename(tc))

    # No --output-dir uses the platform default root.
    default_root = default_download_root(tc)
    dir_default = default_root / f"{name}-{course}"
    install_routes(
        tc,
        {
            enrollments_route: enroll_reply,
            ("GET", toc_path(course)): toc_reply(
                [
                    module_record(
                        "Unit",
                        module_id=921,
                        topics=[
                            topic_record(
                                18704, "Default",
                                last_modified="2026-07-14T00:00:00Z",
                            )
                        ],
                    )
                ]
            ),
            ("GET", topic_file_path(course, 18704)): file_reply(
                b"default-body", filename="default.pdf"
            ),
        },
    )
    defaulted = run_sync(tc, [str(course), "--json"])
    assert_result_doc(
        tc,
        defaulted,
        _sync_document(
            course,
            name,
            dir_default,
            downloaded=[
                _pipeline_entry(
                    18704, "default.pdf", "Unit/default.pdf", b"default-body"
                )
            ],
        ),
        label="SYNC-07 default output root",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course, 18704)),
        ],
    )
    assert_file_bytes(
        dir_default / "Unit/default.pdf", b"default-body", "SYNC-07 default file"
    )
    assert_manifest_0600(dir_default, filename=manifest_filename(tc))

    # Symlinked output root fails before any request.
    outside_root = tc.root / "outside-root"
    outside_root.mkdir(mode=0o700)
    write_tree_file(outside_root, "marker.txt", b"outside-root-marker")
    outside_root_before = tree_signature(outside_root)
    link_root = tc.root / "linked-root"
    link_root.symlink_to(outside_root, target_is_directory=True)
    linked_json = run_sync(tc, [str(course), "-o", str(link_root), "--json"])
    assert_command_failure(
        tc,
        linked_json,
        message="Output directory contains a symlinked path. Choose a real directory.",
        payload=sync_payload(course),
        label="SYNC-07 symlinked output root json",
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )
    linked_human = run_sync(tc, [str(course), "-o", str(link_root)])
    assert_command_failure(
        tc,
        linked_human,
        message="Output directory contains a symlinked path. Choose a real directory.",
        payload={},
        label="SYNC-07 symlinked output root human",
        human=True,
        requests=[],
        cookies=cookies,
        secrets=secrets,
    )
    assert_tree_unchanged(outside_root, outside_root_before, "SYNC-07 linked root")

    # Symlinked course destination is rejected after TOC/enrollments but before
    # any topic body fetch.
    out_sym = tc.root / "out-course-sym"
    out_sym.mkdir(mode=0o700)
    dir_sym = out_sym / f"{name}-{course}"
    outside_course = tc.root / "outside-course"
    outside_course.mkdir(mode=0o700)
    write_tree_file(outside_course, "marker.bin", b"outside-course-marker")
    outside_course_before = tree_signature(outside_course)
    dir_sym.symlink_to(outside_course, target_is_directory=True)
    install_routes(
        tc,
        {
            enrollments_route: enroll_reply,
            ("GET", toc_path(course)): toc_reply(
                [
                    module_record(
                        "Unit",
                        module_id=922,
                        topics=[
                            topic_record(
                                18705, "safe",
                                last_modified="2026-07-15T00:00:00Z",
                            )
                        ],
                    )
                ]
            ),
            ("GET", topic_file_path(course, 18705)): file_reply(
                b"never-fetched", filename="safe.pdf"
            ),
        },
    )
    course_symlink = run_sync(tc, [str(course), "-o", str(out_sym), "--json"])
    assert_result_doc(
        tc,
        course_symlink,
        _sync_document(
            course,
            name,
            dir_sym,
            errors=[
                {
                    "error": (
                        "Course destination escapes the output root; "
                        "no files were written."
                    )
                }
            ],
        ),
        label="SYNC-07 course symlink escaping root",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", toc_path(course)), ("GET", ENROLLMENTS_PATH)],
    )
    assert_tree_unchanged(
        outside_course, outside_course_before, "SYNC-07 outside course tree"
    )

    # A course destination symlink that resolves inside the output root is
    # still refused before any topic body fetch.
    out_inner = tc.root / "out-course-inner-sym"
    out_inner.mkdir(mode=0o700)
    inner_target = out_inner / "inner-target"
    inner_target.mkdir(mode=0o700)
    write_tree_file(inner_target, "marker.bin", b"inner-course-marker")
    inner_target_before = tree_signature(inner_target)
    inner_sym = out_inner / f"{name}-{course}"
    inner_sym.symlink_to(inner_target, target_is_directory=True)
    course_inner_symlink = run_sync(tc, [str(course), "-o", str(out_inner), "--json"])
    assert_result_doc(
        tc,
        course_inner_symlink,
        _sync_document(
            course,
            name,
            inner_sym,
            errors=[
                {"error": "Course destination is a symlink; no files were written."}
            ],
        ),
        label="SYNC-07 course symlink inside root",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", toc_path(course)), ("GET", ENROLLMENTS_PATH)],
    )
    assert_tree_unchanged(
        inner_target, inner_target_before, "SYNC-07 inner course tree"
    )

    # Symlinked module directory is rejected before the topic body fetch.
    out_mod = tc.root / "out-module-sym"
    dir_mod = out_mod / f"{name}-{course}"
    outside_mod = tc.root / "outside-module"
    outside_mod.mkdir(mode=0o700)
    write_tree_file(outside_mod, "marker.bin", b"outside-module-marker")
    outside_mod_before = tree_signature(outside_mod)
    dir_mod.mkdir(parents=True, mode=0o700)
    (dir_mod / "Unit").symlink_to(outside_mod, target_is_directory=True)
    install_routes(
        tc,
        {
            enrollments_route: enroll_reply,
            ("GET", toc_path(course)): toc_reply(
                [
                    module_record(
                        "Unit",
                        module_id=923,
                        topics=[
                            topic_record(
                                18706, "t",
                                last_modified="2026-07-16T00:00:00Z",
                            )
                        ],
                    )
                ]
            ),
            ("GET", topic_file_path(course, 18706)): file_reply(
                b"never-fetched", filename="t.pdf"
            ),
        },
    )
    module_symlink = run_sync(tc, [str(course), "-o", str(out_mod), "--json"])
    assert_result_doc(
        tc,
        module_symlink,
        _sync_document(
            course,
            name,
            dir_mod,
            errors=[
                {
                    "topic_id": "18706",
                    "error": "Topic path contains a symlinked course directory.",
                }
            ],
        ),
        label="SYNC-07 module symlink",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[("GET", toc_path(course)), ("GET", ENROLLMENTS_PATH)],
    )
    assert_tree_unchanged(outside_mod, outside_mod_before, "SYNC-07 outside module tree")
    if (dir_mod / manifest_filename(tc)).exists():
        raise AssertionError("SYNC-07 module symlink failure wrote a manifest")

    # A reserved Assignments module is moved under _Content with a warning.
    out_res = tc.root / "out-reserved"
    dir_res = out_res / f"{name}-{course}"
    install_routes(
        tc,
        {
            enrollments_route: enroll_reply,
            ("GET", toc_path(course)): toc_reply(
                [
                    module_record(
                        "Assignments",
                        module_id=924,
                        topics=[
                            topic_record(
                                18707, "safe",
                                last_modified="2026-07-17T00:00:00Z",
                            )
                        ],
                    )
                ]
            ),
            ("GET", topic_file_path(course, 18707)): file_reply(
                b"safe-body", filename="safe.pdf"
            ),
        },
    )
    reserved = run_sync(tc, [str(course), "-o", str(out_res), "--json"])
    assert_result_doc(
        tc,
        reserved,
        _sync_document(
            course,
            name,
            dir_res,
            downloaded=[
                _pipeline_entry(
                    18707, "safe.pdf", "_Content/Assignments/safe.pdf", b"safe-body"
                )
            ],
        ),
        label="SYNC-07 reserved Assignments path",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course, 18707)),
        ],
        stderr_empty=False,
        stderr_fragments=[
            "Warning: Topic path overlapped the reserved Assignments directory; "
            "moved under _Content."
        ],
    )
    assert_file_bytes(
        dir_res / "_Content/Assignments/safe.pdf",
        b"safe-body",
        "SYNC-07 reserved moved file",
    )
    if (dir_res / "Assignments").exists():
        raise AssertionError("SYNC-07 wrote into the reserved Assignments directory")
    assert_manifest_0600(dir_res, filename=manifest_filename(tc))

    # Atomic topic write failure leaves no temp file and preserves prior
    # manifest entries while merging the successful topic.
    out_part = tc.root / "out-partial"
    dir_part = out_part / f"{name}-{course}"
    write_tree_file(dir_part, "Unit/keep.bin", b"keep-data")
    write_tree_file(dir_part, "Unit/kept.pdf", b"kept-body")
    (dir_part / "Unit/collide.bin").mkdir(mode=0o700)
    seeded_part = {
        "18799": manifest_entry(
            "keep.bin", b"keep-data", last_modified="2025-01-01T00:00:00Z"
        ),
        "18705": manifest_entry(
            "collide.bin", b"old-collide", last_modified="2025-12-01T00:00:00Z"
        ),
        "18706": manifest_entry(
            "kept.pdf", b"kept-body", last_modified="2026-07-06T00:00:00Z"
        ),
    }
    write_manifest(dir_part, seeded_part, filename=manifest_filename(tc))
    install_routes(
        tc,
        {
            enrollments_route: enroll_reply,
            ("GET", toc_path(course)): toc_reply(
                [
                    module_record(
                        "Unit",
                        module_id=930,
                        topics=[
                            topic_record(
                                18703, "good", last_modified="2026-07-03T00:00:00Z"
                            ),
                            topic_record(
                                18704, "broken", last_modified="2026-07-04T00:00:00Z"
                            ),
                            topic_record(
                                18705, "collide", last_modified="2026-07-05T00:00:00Z"
                            ),
                            topic_record(
                                18706, "Kept", last_modified="2026-07-06T00:00:00Z"
                            ),
                        ],
                    )
                ]
            ),
            ("GET", topic_file_path(course, 18703)): file_reply(
                b"good-bytes", filename="good.pdf"
            ),
            ("GET", topic_file_path(course, 18704)): json_reply({}, status=500),
            ("GET", topic_file_path(course, 18705)): file_reply(
                b"collide-body", filename="collide.bin"
            ),
        },
    )
    partial = run_sync(tc, [str(course), "-o", str(out_part), "--json"])
    assert_result_doc(
        tc,
        partial,
        _sync_document(
            course,
            name,
            dir_part,
            downloaded=[
                _pipeline_entry(
                    18703, "good.pdf", "Unit/good.pdf", b"good-bytes"
                )
            ],
            skipped=[
                _pipeline_entry(
                    18706, "kept.pdf", "Unit/kept.pdf", b"kept-body"
                )
            ],
            orphaned=[_orphan_entry("18799", 9, sha256_hex(b"keep-data"))],
            errors=[
                {"topic_id": "18704", "error": "Remote server error (HTTP 500)."},
                {"topic_id": "18705", "error": "Command failed."},
            ],
        ),
        label="SYNC-07 partial atomic topic failure",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course, 18703)),
            ("GET", topic_file_path(course, 18704)),
            ("GET", topic_file_path(course, 18705)),
        ],
    )
    manifest_part = _manifest_entry_shape(
        json.loads(
            assert_manifest_0600(dir_part, filename=manifest_filename(tc)).read_text(
                encoding="utf-8"
            )
        )
    )
    if set(manifest_part) != {"18703", "18705", "18706", "18799"}:
        raise AssertionError(
            f"SYNC-07 partial manifest keys mismatch: {sorted(manifest_part)}"
        )
    for key in ("18705", "18706", "18799"):
        if manifest_part[key] != seeded_part[key]:
            raise AssertionError(
                f"SYNC-07 partial manifest entry {key} was rewritten"
            )
    _assert_manifest_entry(
        manifest_part["18703"], filename="good.pdf", content=b"good-bytes",
        last_modified="2026-07-03T00:00:00Z", label="SYNC-07 m18703",
    )
    assert_file_bytes(dir_part / "Unit/good.pdf", b"good-bytes", "SYNC-07 good")
    assert_file_bytes(dir_part / "Unit/keep.bin", b"keep-data", "SYNC-07 keep")
    assert_file_bytes(dir_part / "Unit/kept.pdf", b"kept-body", "SYNC-07 kept")
    if not (dir_part / "Unit/collide.bin").is_dir():
        raise AssertionError("SYNC-07 failed topic removed the colliding directory")
    assert_downloaded_modes(dir_part, "SYNC-07 partial")
    _assert_no_tmp_files_under(dir_part, "SYNC-07 partial")

    # --force rebuilds the manifest from this run while deleting no local files.
    out_force = tc.root / "out-force"
    dir_force = out_force / f"{name}-{course}"
    write_tree_file(dir_force, "Unit/force.pdf", b"old-force")
    write_tree_file(dir_force, "Unit/orphan.pdf", b"orphan-force")
    write_tree_file(dir_force, "keep.txt", b"keep-me")
    write_manifest(
        dir_force,
        {
            "18720": manifest_entry(
                "force.pdf", b"old-force", last_modified="2025-12-01T00:00:00Z"
            ),
            "18799": manifest_entry(
                "orphan.pdf", b"orphan-force", last_modified="2025-12-01T00:00:00Z"
            ),
        },
        filename=manifest_filename(tc),
    )
    install_routes(
        tc,
        {
            enrollments_route: enroll_reply,
            ("GET", toc_path(course)): toc_reply(
                [
                    module_record(
                        "Unit",
                        module_id=940,
                        topics=[
                            topic_record(
                                18720, "Live",
                                last_modified="2026-07-20T00:00:00Z",
                            )
                        ],
                    )
                ]
            ),
            ("GET", topic_file_path(course, 18720)): file_reply(
                b"forced-new", filename="force.pdf"
            ),
        },
    )
    forced = run_sync(tc, [str(course), "-o", str(out_force), "--force", "--json"])
    assert_result_doc(
        tc,
        forced,
        _sync_document(
            course,
            name,
            dir_force,
            downloaded=[
                _pipeline_entry(
                    18720, "force.pdf", "Unit/force.pdf", b"forced-new"
                )
            ],
        ),
        label="SYNC-07 force sync",
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", topic_file_path(course, 18720)),
        ],
    )
    manifest_force = _manifest_entry_shape(
        json.loads(
            assert_manifest_0600(dir_force, filename=manifest_filename(tc)).read_text(
                encoding="utf-8"
            )
        )
    )
    if set(manifest_force) != {"18720"}:
        raise AssertionError(
            f"SYNC-07 force manifest keys mismatch: {sorted(manifest_force)}"
        )
    _assert_manifest_entry(
        manifest_force["18720"], filename="force.pdf", content=b"forced-new",
        last_modified="2026-07-20T00:00:00Z", label="SYNC-07 m18720",
    )
    assert_file_bytes(dir_force / "Unit/force.pdf", b"forced-new", "SYNC-07 force live")
    assert_file_bytes(
        dir_force / "Unit/orphan.pdf", b"orphan-force", "SYNC-07 force orphan kept"
    )
    assert_file_bytes(dir_force / "keep.txt", b"keep-me", "SYNC-07 force unrelated kept")
    _assert_no_tmp_files_under(dir_force, "SYNC-07 force")

    # Atomic attachment failure cleans its temp file and leaves the manifest
    # and surrounding tree untouched.
    out_att = tc.root / "out-attachment-atomic"
    dir_att = out_att / f"{name}-{course}"
    write_manifest(
        dir_att,
        {
            "assignment_7201_701": manifest_entry(
                "hw.pdf", b"old-hw", last_modified="",
                path="Assignments/HW/hw.pdf",
            )
        },
        filename=manifest_filename(tc),
    )
    (dir_att / "Assignments/HW/hw.pdf").mkdir(parents=True, mode=0o700)
    manifest_att_before = (dir_att / manifest_filename(tc)).read_bytes()
    tree_att_before = tree_signature(dir_att)
    install_routes(
        tc,
        {
            enrollments_route: enroll_reply,
            ("GET", toc_path(course)): toc_reply([]),
            ("GET", dropbox_list_path(course)): json_reply(
                objects_page(
                    [
                        folder_record(
                            7201,
                            "HW",
                            [attachment_record(701, "hw.pdf", len(b"new-hw"))],
                        )
                    ]
                )
            ),
            ("GET", attachment_path(course, 7201, 701)): file_reply(
                b"new-hw", filename="hw.pdf"
            ),
        },
    )
    failed_attachment = run_sync(
        tc,
        [str(course), "-o", str(out_att), "--include-assignments", "--json"],
    )
    assert_result_doc(
        tc,
        failed_attachment,
        _sync_document(
            course,
            name,
            dir_att,
            orphaned=[_orphan_entry(None, 6, sha256_hex(b"old-hw"))],
            assignments_downloaded=[],
            assignments_skipped=[],
            assignments_updated=[],
            assignment_errors=[
                {
                    "folder_id": 7201,
                    "file_id": 701,
                    "error": "Command failed.",
                }
            ],
        ),
        label="SYNC-07 attachment atomic failure",
        exit_code=1,
        cookies=cookies,
        secrets=secrets,
        requests=[
            ("GET", toc_path(course)),
            ("GET", ENROLLMENTS_PATH),
            ("GET", dropbox_list_path(course)),
            ("GET", attachment_path(course, 7201, 701)),
        ],
    )
    if (dir_att / manifest_filename(tc)).read_bytes() != manifest_att_before:
        raise AssertionError("SYNC-07 failed attachment rewrote the manifest")
    assert_tree_unchanged(dir_att, tree_att_before, "SYNC-07 attachment failure tree")
    _assert_no_tmp_files_under(dir_att, "SYNC-07 attachment failure")
    return {"types": 3, "roots": 4, "atomic_failures": 2}


__all__ = ["CASES"]
