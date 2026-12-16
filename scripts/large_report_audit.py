"""Exercise report consumers on synthetic data. Run on Linux from the repository root."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import multiprocessing
import random
import resource
import shutil
import sqlite3
import sys
import tempfile
import time
import zipfile
from contextlib import nullcontext
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Callable

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from zscope.orchestration.jobs.service import ScanJobService
from zscope.orchestration.validation_store import ValidationKey, ValidationResult, ValidationRun
from zscope.reporting.job_result_projection import project_live_validation_result
from zscope.reporting.json_io import write_report_atomic
from zscope.reporting.schema import REPORT_SCHEMA_VERSION
from zscope.web.review_reports import (
    MAX_DOCUMENT_BYTES,
    MAX_IMPORT_BYTES,
    MAX_IMPORT_DOCUMENTS,
    ReportReviewService,
    report_issue_identity,
)
from zscope.web.services import ReportFeedbackService

BINDING = dict(job_id="job_scale", run_id="run_scale", input_revision="rev", status="running")
REVIEW_CASES = ("audit", "review-export", "review-lookup")
REPORT_CASES = (
    "bind",
    "queue",
    "detail",
    "live",
    "live-detail",
    "resume",
    "rebind",
    "list",
    "preview",
    "sarif",
    "legacy",
    "offline",
    "import-empty",
    "import-edited",
    "feedback",
    "history",
    "http",
    "http-queue",
    "browse",
)
CASES = REPORT_CASES + REVIEW_CASES + ("symbols",)
REPORT = "zscope_batch_report.json"
VIEW = "with_needs_review"


def issue(index: int, common: str, unique_kib: int, builds: int = 1) -> dict[str, Any]:
    site, variant = divmod(index, builds)
    key = f"row_{site}"
    return {
        "obligation_uid": key,
        "build_context_id": "build_a" if builds == 1 else f"build_{variant}",
        "function": key,
        "location": f"example.c:{site + 1}",
        "category": "example",
        "description": f"Example record {index}",
        "impact_level": "medium",
        "validation_status": "validated" if index % 3 else "needs_review",
        "evidence_pack": {
            "ast_cfg": {"text": common},
            "notes": key + "y" * (unique_kib * 1024),
            "final_score": 0.5,
        },
    }


def prepare(root: Path, args: argparse.Namespace) -> None:
    random_source = random.Random(42)

    def sample(size_kib: int) -> str:
        return base64.b64encode(random_source.randbytes(size_kib * 768)).decode("ascii")

    common = sample(args.evidence_kib) if args.randomized else "x" * (args.evidence_kib * 1024)
    narrative = "description " * (args.narrative_kib * 1024 // 12)
    shared_nodes = [
        {"index": i, "text": f"record {i}", "links": [i, i + 1]} for i in range(args.shared_nodes)
    ]
    rows = []
    for i in range(args.rows):
        item = issue(i, common, 0 if args.randomized else args.unique_kib, args.builds)
        if shared_nodes:
            item["evidence_pack"]["ast_cfg"]["nodes"] = shared_nodes
        if args.distinct_evidence:
            item["evidence_pack"]["ast_cfg"]["text"] = (
                sample(args.evidence_kib) if args.randomized else common + str(i)
            )
        if args.randomized:
            item["evidence_pack"]["notes"] += sample(args.unique_kib)
        if args.nodes:
            item["evidence_pack"]["details"] = [
                {"index": index, "text": f"detail {i} - {index}"} for index in range(args.nodes)
            ]
        if narrative:
            for field in ("code_snippet", "reasoning", "validation_reasoning", "suggested_fix"):
                item[field] = narrative + str(i)
        rows.append(item)
    confirmed = [item for item in rows if item["validation_status"] == "validated"]
    report = {
        "schema_version": REPORT_SCHEMA_VERSION,
        "run_manifest": {"project_id": "sample", "run_id": "run_scale"},
        "issues": confirmed,
        "report_views": {
            "default": {"issues": confirmed, "included_needs_review_count": 0},
            VIEW: {"issues": rows, "included_needs_review_count": len(rows) - len(confirmed)},
        },
    }
    before_write = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    started = time.perf_counter()
    write_report_atomic(root / REPORT, report)
    write_seconds = time.perf_counter() - started
    after_write = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if "import-edited" in args.case:
        # Mirror the reader's request without charging document generation or the
        # original expanded report heap to the importing process.
        from zscope.reporting.issue_markdown import REVIEW_END, REVIEW_START, build_document
        from zscope.web.review_reports import report_identity

        scoped = report_identity(report, str(root / "edited.json"))
        with (root / "edits.jsonl").open("w", encoding="utf-8") as drafts:
            for index, item in enumerate(rows):
                header = build_document(item, scoped).split("\n---\n", 1)[0]
                text = f"{header}\n---\n{REVIEW_START}\nreview {index}\n{REVIEW_END}\n"
                drafts.write(json.dumps({"path": f"row_{index}.md", "content": text}) + "\n")
    if "history" in args.case:
        store = ScanJobService(root / "zscope.yaml", store_root=root)._locate_store()
        store.initialize()
        with sqlite3.connect(store.db_path) as conn:
            coverage = json.dumps({"description": common})
            conn.executemany(
                """INSERT INTO jobs
                   (job_id, run_id, revision, input_revision, status, created_at, updated_at,
                    config_path, config_sha256, project_root, project_id, working_directory,
                    run_dir, owner_token, coverage_json)
                   VALUES (?, ?, 1, 'rev', 'completed', '2026', '2026', 'config', 'hash',
                           'root', 'sample', 'root', 'run', 'example', ?)""",
                ((f"job_{i:08}", f"run_{i}", coverage) for i in range(args.rows)),
            )
    validation_seconds = 0.0
    if {"live", "live-detail", "resume", "rebind"}.intersection(args.case):
        (root / BINDING["job_id"]).mkdir()
        run = ValidationRun(
            root,
            job_id=BINDING["job_id"],
            run_id=BINDING["run_id"],
            input_revision=BINDING["input_revision"],
            fence=nullcontext,
            report_progress=lambda _: None,
        )
        started = time.perf_counter()
        run.start(len(rows), [])
        for start in range(0, len(rows), 64):
            run.commit(
                [
                    ValidationResult(
                        ValidationKey(
                            row["obligation_uid"],
                            row["build_context_id"],
                            "e",
                            "d",
                            "c",
                            "s",
                            "rev",
                            "m",
                        ),
                        row,
                        {},
                        "issues" if row["validation_status"] == "validated" else "observations",
                    )
                    for row in rows[start : start + 64]
                ]
            )
        validation_seconds = time.perf_counter() - started
    print(
        json.dumps(
            {
                "rows": args.rows,
                "evidence_kib": args.evidence_kib,
                "unique_kib": args.unique_kib,
                "nodes": args.nodes,
                "shared_nodes": args.shared_nodes,
                "builds": args.builds,
                "narrative_kib": args.narrative_kib,
                "randomized": args.randomized,
                "distinct_evidence": args.distinct_evidence,
                "report_bytes": (root / REPORT).stat().st_size,
                "write_seconds": round(write_seconds, 4),
                "write_peak_delta_mib": round((after_write - before_write) / 1024, 1),
                "history_bytes": store.db_path.stat().st_size if "history" in args.case else 0,
                "validation_seconds": round(validation_seconds, 4),
                "validation_bytes": sum(
                    p.stat().st_size for p in root.glob("*/validation-state.sqlite3")
                ),
            }
        ),
        flush=True,
    )


def measure_symbols(count: int) -> None:
    """All entries match, with eight build variants tied on name and path."""
    from zscope.web.semantics_service import SemanticsService

    symbols = [
        {
            "name": f"Item{(count - index - 1) // 8:09}",
            "file": "example.c",
            "build_context_id": str(index),
        }
        for index in range(count)
    ]
    before = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    started = time.perf_counter()
    first, total = SemanticsService._symbol_page(symbols, "item", 1)
    seconds = time.perf_counter() - started
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    second, _ = SemanticsService._symbol_page(symbols, "item", 2)
    assert total == count
    assert first + second == sorted(symbols, key=lambda row: row["name"])[:60]
    print(
        json.dumps(
            {
                "case": "symbols",
                "rows": count,
                "seconds": [round(seconds, 4)],
                "peak_mib": round(peak / 1024, 1),
                "query_peak_delta_mib": round((peak - before) / 1024, 1),
            }
        ),
        flush=True,
    )


def measure_review(root: Path, args: argparse.Namespace, case: str) -> None:
    """Isolate audit appends, full exports and lookup cost without baseline writes."""
    from zscope.review_memory.store import ReviewMemoryStore

    directory = root / case
    store = ReviewMemoryStore(directory)
    output = directory / "export.json"
    if case != "audit":
        notes = "x" * (args.evidence_kib * 1024)
        with sqlite3.connect(store.db_path) as conn:
            conn.executemany(
                "INSERT INTO review_records VALUES (?,?,?,?,?)",
                (
                    (
                        str(i),
                        "p",
                        "sample",
                        json.dumps(
                            {"review_id": str(i), "finding": {"id": str(i), "notes": notes}}
                        ),
                        "2026",
                    )
                    for i in range(args.rows)
                ),
            )
    if case == "review-lookup":
        feedback = ReportFeedbackService(
            user_config_store=SimpleNamespace(upsert_finding_baseline=lambda *_: None)
        )
        feedback.review_memory_store = store
        updates = [
            {
                "id": str(i + args.rows),
                "function": "row",
                "category": "example",
                "validation_status": "validated",
            }
            for i in range(args.rows)
        ]
    started = time.perf_counter()
    if case == "audit":
        for i in range(args.rows):
            store.append_audit("example", {"number": i, "note": "demo" * 20})
    elif case == "review-export":
        store.write_export(output)
    else:
        result = feedback.persist_validation_feedback(updates)
        assert not result["review_memory_errors"]
        assert result["baseline_upserts"] == args.rows
    seconds = time.perf_counter() - started
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    if case == "audit":
        status = store.verify_audit_integrity()
        assert status["valid"] and status["events"] == args.rows
    if case == "review-export":
        with output.open("rb") as exported:
            assert sum(b'"review_id":' in line for line in exported) == args.rows
    print(
        json.dumps(
            {
                "case": case,
                "rows": args.rows,
                "evidence_kib": args.evidence_kib,
                "seconds": [round(seconds, 4)],
                "peak_mib": round(peak / 1024, 1),
                "output_bytes": output.stat().st_size if output.exists() else 0,
            }
        ),
        flush=True,
    )
    output.unlink(missing_ok=True)


def measure(root: Path, rows: int, case: str, persist_baselines: bool, builds: int = 1) -> None:
    from zscope.mcp.assistant_findings import _current_findings, _page
    from zscope.mcp.provider import ZScopeMcpProvider
    from zscope.orchestration.jobs.owner import Owner
    from zscope.reporting.sarif_exporter import save_sarif_report

    path = root / REPORT
    if case == "feedback":
        path = Path(shutil.copyfile(path, root / "edit.json"))
    elif case == "import-edited":
        path = Path(shutil.copyfile(path, root / "edited.json"))
    state = None
    if persist_baselines and case == "import-edited":
        from zscope.config.user_config_store import UserConfigStore

        state = UserConfigStore(root / "zscope.semantics.yaml", project_root=root)
    feedback = ReportFeedbackService(user_config_store=state, report_filename=str(path))
    review = ReportReviewService(feedback)
    jobs = ScanJobService(root / "zscope.yaml", store_root=root)
    samples = []
    output = root / f"{case}.out"
    last = report_issue_identity({}, issue(rows - 1, "", 0, builds))
    if case in {"http", "http-queue"}:
        from zscope.web.server import ZScopeHandler

        handler: Any = object.__new__(ZScopeHandler)
        handler.headers = {"Accept-Encoding": "gzip"}
        handler.send_response = lambda status: None
        handler.end_headers = lambda: None
        headers: dict[str, str] = {}
        handler.send_header = headers.__setitem__
        response = (
            feedback.load_report()
            if case == "http"
            else feedback.selected_view_payload(f"/?view={VIEW}&projection=queue")
        )
    if case == "feedback":
        feedback.load_report()
    if case == "import-empty":
        from zscope.reporting.issue_markdown import build_document

        docs = [
            {"path": f"row_{i}.md", "content": build_document(issue(i, "", 0, builds), "0" * 64)}
            for i in range(rows)
        ]
    elif case == "import-edited":
        with (root / "edits.jsonl").open(encoding="utf-8") as drafts:
            docs = [json.loads(line) for line in drafts]
    for _ in range(2 if case in {"queue", "live", "list", "detail"} else 1):
        started = time.perf_counter()
        if case == "bind":
            owner: Any = Owner(
                store=jobs._locate_store(),
                job_id=BINDING["job_id"],
                run_id=BINDING["run_id"],
                run_dir=root,
                launch_path=root / "launch.json",
                token="example",
            )
            owner.launch = {"report_candidates": [str(path)]}
            owner._event = lambda *args, **kwargs: None
            bound = owner._bind_report({})
            assert (
                bound["available"] and len(bound["_parsed"]["report_views"][VIEW]["issues"]) == rows
            )
        elif case == "queue":
            queue = feedback.selected_view_payload(f"/?view={VIEW}&projection=queue")
            assert len(queue["findings"]) == rows
        elif case == "detail":
            assert review.issue_report(last)["issue_id"] == last
        elif case == "browse":
            _, _, issues, _, _ = review.catalog(include_suppressed=True)
            assert len(issues) == rows
            for key in issues:
                assert review.issue_report(key, with_details=True)["issue_id"] == key
        elif case == "live":
            live = project_live_validation_result(
                jobs, BINDING, view=VIEW, full_report=False, projection="queue"
            )
            assert len(live["findings"]["findings"]) == rows
        elif case == "live-detail":
            key = "partial:" + last
            live = project_live_validation_result(
                jobs,
                BINDING,
                view=VIEW,
                full_report=True,
                projection="detail",
                detail_keys=frozenset({key}),
            )
            detail = ReportReviewService(
                feedback, bound=(live["findings"]["report"], live["review_scope"]["filename"])
            )
            assert detail.issue_report(key)["issue_id"] == key
        elif case in {"resume", "rebind"}:
            run = ValidationRun(
                root,
                job_id=BINDING["job_id"],
                run_id="later" if case == "resume" else BINDING["run_id"],
                input_revision=BINDING["input_revision"],
                fence=nullcontext,
                report_progress=lambda _: None,
            )
            restored = run.previous_results()
            assert len(restored) == (rows + builds - 1) // builds
            for i in range(0, rows, builds):
                variants = restored[f"row_{i // builds}"]
                assert {result.key.build_context_id for result in variants} == {
                    issue(j, "", 0, builds)["build_context_id"]
                    for j in range(i, min(i + builds, rows))
                }
                assert all(r.key.build_context_id == r.issue["build_context_id"] for r in variants)
            if case == "rebind":
                run.start(rows, [r for variants in restored.values() for r in variants])
                assert run.progress is not None and run.progress["resumed"] == rows
        elif case == "list":
            page = _page(_current_findings(feedback, VIEW), root, {"page": 1})
            assert page["filtered_total"] == rows and len(page["findings"]) == min(rows, 20)
        elif case == "preview":
            provider = object.__new__(ZScopeMcpProvider)
            provider.max_result_chars = 60000
            text = provider._bounded_json_text(feedback.load_report())
            assert json.loads(text)
        elif case == "sarif":
            save_sarif_report(path, output)
        elif case == "history":
            history = jobs.list(compact=True)
            assert history.status_code == 200 and len(history.payload["jobs"]) == rows
            assert not jobs._locate_store().list_jobs(active_only=True)
        elif case in {"http", "http-queue"}:
            with output.open("wb") as stream:
                handler.wfile = stream
                handler._send_json(response)
            assert int(headers["Content-Length"]) == output.stat().st_size
        elif case == "legacy":
            from zscope.cli.report_export import main

            sys.argv = [
                "zscope-report",
                "export",
                "--input",
                str(path),
                "--output",
                str(output),
                "--format",
                "legacy-json",
            ]
            main()
        elif case == "offline":
            with output.open("wb") as stream:
                parts = review.write_offline_report(stream, split=True)
        elif case in {"import-empty", "import-edited"}:
            result = review.import_reviews({"documents": docs})
            expected = "skipped_empty" if case == "import-empty" else "updated"
            assert result["counts"] == {expected: rows}, result["counts"]
            if state is not None:
                assert result["persistence"]["feedback_persistence"]["baseline_upserts"] == rows
        elif case == "feedback":
            result = feedback.save_validation_feedback(
                [{"issue_id": last, "validation_status": "validated", "user_rebuttal": "reviewed"}]
            )
            assert result["saved_to_report"]
        samples.append(round(time.perf_counter() - started, 4))
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    print(
        json.dumps(
            {
                "case": case,
                "seconds": samples,
                "peak_mib": round(peak / 1024, 1),
                **({"parts": parts} if case == "offline" else {}),
                **({"baseline_bytes": state.db_path.stat().st_size} if state is not None else {}),
                "output_bytes": output.stat().st_size if output.exists() else 0,
            }
        ),
        flush=True,
    )
    if case == "bind":
        with path.open("rb") as source:
            assert bound["report_id"] == hashlib.file_digest(source, "sha256").hexdigest()
    if case == "offline":
        # Validate outside the measured generation time, even for multi-volume exports.
        with zipfile.ZipFile(output) as archive:
            assert archive.testzip() is None
            names = archive.namelist()
            docs_in_zip = [Path(name).name for name in names if name.endswith(".md")]
            assert len(set(docs_in_zip)) == len(docs_in_zip) == rows
            pages = [name for name in names if name.endswith("/index.html")]
            assert len(pages) == parts
            report_ids = set()
            listed = set()
            for number, page_name in enumerate(pages, 1):
                html = archive.read(page_name).decode()
                marker = 'id="zscope-manifest" type="application/json">'
                manifest = json.loads(html.split(marker, 1)[1].split("</script>", 1)[0])
                assert manifest["part"] == number and manifest["parts"] == parts
                report_ids.add(manifest["report_id"])
                keys = set()
                size = 0
                for item in manifest["issues"]:
                    key = item["issue_id"]
                    assert item["path"] == f"issues/{key}.md"
                    assert key not in listed
                    listed.add(key)
                    keys.add(key)
                    info = archive.getinfo(f"{Path(page_name).parent}/{item['path']}")
                    assert info.file_size <= MAX_DOCUMENT_BYTES
                    size += info.file_size
                assert set(manifest["views"][VIEW]) == keys
                assert set(manifest["views"]["default"]) <= keys
                assert 0 < len(keys) <= MAX_IMPORT_DOCUMENTS
                assert size <= MAX_IMPORT_BYTES
            assert len(report_ids) == 1 and len(listed) == rows
    if case == "import-edited":
        saved = ReportFeedbackService(report_filename=str(path)).load_report()
        issues = saved["report_views"][VIEW]["issues"]
        assert len(issues) == rows and issues[-1]["user_rebuttal"] == f"review {rows-1}"
        if state is not None:
            with sqlite3.connect(state.db_path) as db:
                reviewed = set()
                for (payload,) in db.execute("SELECT issue_json FROM finding_baselines"):
                    item = json.loads(payload)
                    index = int(item["user_rebuttal"].removeprefix("review "))
                    original = issue(index, "", 0, builds)
                    assert item["build_context_id"] == original["build_context_id"]
                    assert item["obligation_uid"] == original["obligation_uid"]
                    reviewed.add(index)
                assert reviewed == set(range(rows))
    output.unlink(missing_ok=True)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rows", type=int, default=4601)
    parser.add_argument("--evidence-kib", type=int, default=32, help="Shared text per record")
    parser.add_argument("--unique-kib", type=int, default=4, help="Unique text per record")
    parser.add_argument("--nodes", type=int, default=0, help="Extra nested objects per record")
    parser.add_argument(
        "--shared-nodes", type=int, default=0, help="Nested objects in shared evidence"
    )
    parser.add_argument("--builds", type=int, default=1, help="Build variants per source location")
    parser.add_argument(
        "--narrative-kib", type=int, default=0, help="Length of each of four detail fields"
    )
    parser.add_argument("--randomized", action="store_true", help="Use seeded high-entropy text")
    parser.add_argument(
        "--persist-baselines",
        action="store_true",
        help="Include project SQLite writes in import-edited",
    )
    parser.add_argument(
        "--distinct-evidence", action="store_true", help="Use different evidence for each row"
    )
    parser.add_argument("--case", choices=CASES, nargs="+", default=list(CASES))
    args = parser.parse_args()
    if (
        args.rows <= 0
        or args.builds <= 0
        or min(
            args.evidence_kib, args.unique_kib, args.nodes, args.shared_nodes, args.narrative_kib
        )
        < 0
    ):
        parser.error("use positive rows and builds and nonnegative evidence sizes")
    ctx = multiprocessing.get_context("spawn")
    with tempfile.TemporaryDirectory(prefix="zscope-scale-") as tmp:
        root = Path(tmp)
        tasks: list[tuple[Callable[..., None], tuple[Any, ...]]] = []
        if set(args.case).intersection(REPORT_CASES):
            tasks.append((prepare, (root, args)))
        for case in dict.fromkeys(args.case):
            if case == "symbols":
                tasks.append((measure_symbols, (args.rows,)))
            elif case in REVIEW_CASES:
                tasks.append((measure_review, (root, args, case)))
            else:
                tasks.append(
                    (measure, (root, args.rows, case, args.persist_baselines, args.builds))
                )
        for target, params in tasks:
            proc = ctx.Process(target=target, args=params)
            proc.start()
            proc.join()
            if proc.exitcode:
                raise SystemExit(f"{target.__name__} failed ({proc.exitcode})")


if __name__ == "__main__":
    main()
