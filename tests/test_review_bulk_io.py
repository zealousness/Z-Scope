"""Bulk review I/O preserves the JSON contract and the audit chain."""

from concurrent.futures import ThreadPoolExecutor
import hashlib
import io
import json
import sqlite3

from click.testing import CliRunner
import pytest

from zscope.cli.review_memory import export_memory, list_records
from zscope.config.user_config_store import UserConfigStore
from zscope.review_memory.store import ReviewMemoryStore, _last_event_hash


def test_batch_lookup_preserves_match_priority_build_and_concurrent_additions(
    tmp_path, monkeypatch
):
    store = ReviewMemoryStore(tmp_path)
    another = ReviewMemoryStore(tmp_path)

    def save(key, **finding):
        another.save_record(
            {
                "schema_version": "zscope.review-record.v1",
                "review_id": key,
                "project_id": "p",
                "finding": {"id": "common", **finding},
                "user_rebuttal": "Note",
                "status": "pending_extraction",
                "created_at": "2026-12-01T00:00:00Z",
            }
        )

    save("review_a", dedup_key="one", build_context_id="A")
    save("review_b", dedup_key="one", build_context_id="B")
    save("review_c", dedup_key="two", build_context_id="A")
    monkeypatch.setattr(store, "list_records", lambda: pytest.fail("loaded history"))
    with store.validation_batch() as apply:
        apply({"id": "common", "dedup_key": "one", "build_context_id": "A"})
        assert store.get_record("review_a")["status"] == "superseded"
        assert store.get_record("review_b")["status"] == "pending_extraction"
        assert store.get_record("review_c")["status"] == "pending_extraction"
        save("review_new", candidate_uid="new", evidence_pack={"build_context_id": "C"})
        apply({"candidate_uid": "new", "build_context_id": "C"})
        assert store.get_record("review_new")["status"] == "superseded"
        apply({"candidate_uid": "new", "build_context_id": "C"})
    assert store.verify_audit_integrity()["valid"]


@pytest.mark.parametrize("explicit", [True, False])
def test_bulk_feedback_keeps_all_builds_with_one_connection(tmp_path, monkeypatch, explicit):
    from zscope.web.services import ReportFeedbackService, feedback_dedup_key

    store = UserConfigStore(tmp_path / "zscope.semantics.yaml")
    feedback = ReportFeedbackService(user_config_store=store)
    updates = [
        {
            "function": "example",
            "location": "sample.c:15",
            "category": "example",
            "validation_status": "validated",
            "user_rebuttal": f"review {i}",
            **({"dedup_key": "legacy-site"} if explicit else {}),
            **(
                {"build_context_id": scope}
                if i % 2
                else {"evidence_pack": {"build_context_id": scope}}
            ),
        }
        for i, scope in enumerate(["Debug", "debug", "", "other"])
    ]
    opened = []
    connect = store._connect

    def track():
        db = connect()
        opened.append(db)
        return db

    monkeypatch.setattr(store, "_connect", track)
    assert feedback.persist_validation_feedback(updates)["baseline_upserts"] == len(updates)
    assert len(opened) == 1
    with pytest.raises(sqlite3.ProgrammingError):
        opened[0].execute("SELECT 1")
    keys = set()
    for update in updates:
        baseline = store.get_finding_baseline_for_issue(update, feedback_dedup_key(update))
        assert baseline["match_strategy"] == "dedup_key"
        assert baseline["user_rebuttal"] == update["user_rebuttal"]
        keys.add(baseline["dedup_key"])
    assert len(keys) == len(updates)


def test_legacy_build_review_moves_atomically_and_only_once(tmp_path):
    store = UserConfigStore(tmp_path / "zscope.semantics.yaml")
    old = {"dedup_key": "site", "build_context_id": "A", "user_rebuttal": "first"}
    other = dict(old, build_context_id="B", user_rebuttal="second")
    unknown = dict(old, build_context_id="", user_rebuttal="unknown")
    with sqlite3.connect(store.db_path) as db:
        db.execute(
            "INSERT INTO finding_baselines(dedup_key, status, issue_json) VALUES(?,?,?)",
            ("site", "false_positive", json.dumps(old)),
        )
        db.execute(
            "CREATE TRIGGER interrupt BEFORE INSERT ON finding_baselines "
            "BEGIN SELECT RAISE(ABORT, 'stopped'); END"
        )
    assert store.get_finding_baseline_for_issue(old)["user_rebuttal"] == "first"
    assert store.get_finding_baseline_for_issue(unknown) is None
    with pytest.raises(sqlite3.IntegrityError, match="stopped"):
        store.upsert_finding_baseline("SITE", "true_positive", unknown)
    assert json.loads(store.get_finding_baseline("site")["issue_json"]) == old
    with sqlite3.connect(store.db_path) as db:
        db.execute("DROP TRIGGER interrupt")
    store.upsert_finding_baseline("site", "true_positive", unknown)
    store.upsert_finding_baseline("site", "false_positive", other)
    restored = store.get_finding_baseline_for_issue(old)
    assert restored["user_rebuttal"] == "first"
    key = restored["dedup_key"]
    assert key == "site|build=" + hashlib.sha256(b"A").hexdigest()
    store.upsert_finding_baseline(key, "false_positive", dict(old, user_rebuttal="changed"))
    assert store.get_finding_baseline_for_issue(old)["user_rebuttal"] == "changed"
    assert store.clear_false_positive_baseline(old)
    assert store.get_finding_baseline_for_issue(old) is None
    assert store.get_finding_baseline_for_issue(other)["user_rebuttal"] == "second"
    assert store.get_finding_baseline_for_issue(unknown)["user_rebuttal"] == "unknown"


def test_missing_build_with_a_stale_scoped_key_keeps_the_named_review(tmp_path):
    store = UserConfigStore(tmp_path / "zscope.semantics.yaml")
    key = "old|build=" + hashlib.sha256(b"named").hexdigest()
    named = {"dedup_key": key, "build_context_id": "named", "user_rebuttal": "original"}
    unknown = {"dedup_key": key, "user_rebuttal": "unknown"}
    store.upsert_finding_baseline(key, "false_positive", named)
    store.upsert_finding_baseline(key, "false_positive", unknown)
    assert store.get_finding_baseline_for_issue(named)["user_rebuttal"] == "original"
    missing = store.get_finding_baseline_for_issue(unknown)
    assert missing["dedup_key"] != key and missing["user_rebuttal"] == "unknown"
    assert store.clear_false_positive_baseline(unknown)
    assert store.get_finding_baseline_for_issue(unknown) is None
    assert store.get_finding_baseline_for_issue(named)["user_rebuttal"] == "original"


def test_bulk_feedback_indexes_once_for_unchanged_history(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from zscope.web.services import ReportFeedbackService

    service = ReportFeedbackService(
        user_config_store=SimpleNamespace(upsert_finding_baseline=lambda *args: None)
    )
    store = service.review_memory_store = ReviewMemoryStore(tmp_path)
    statements = []
    connect = sqlite3.connect

    def traced(*args, **kwargs):
        db = connect(*args, **kwargs)
        db.set_trace_callback(statements.append)
        return db

    monkeypatch.setattr(sqlite3, "connect", traced)
    updates = [{"id": str(i), "validation_status": "validated"} for i in range(256)]
    result = service.persist_validation_feedback(updates)
    assert not result["review_memory_errors"]
    assert sum("record_json FROM review_records" in query for query in statements) == 1


def test_bulk_proposals_check_origin_subject_and_external_commits_once(tmp_path, monkeypatch):
    from test_review_memory_acceptance_gaps import _pattern, _record

    store = ReviewMemoryStore(tmp_path)
    another = ReviewMemoryStore(tmp_path)
    for index in range(4):
        store.save_record(
            dict(
                _record(),
                review_id=f"r{index}",
                review_subject_id=f"s{index}",
                finding={"id": str(index)},
            )
        )

    def save(key, origin, subject, status="proposed"):
        another.save_proposal(
            dict(
                _pattern(),
                pattern_id=key,
                origin_review_ids=[origin],
                review_subject_id=subject,
                status=status,
            )
        )

    save("both", "r0", "s0")
    save("subject", "other", "s1", "advisory")
    save("origin", "r2", "other")
    save("disabled", "r3", "s3", "disabled")
    statements = []
    connect = sqlite3.connect

    def traced(*args, **kwargs):
        db = connect(*args, **kwargs)
        db.set_trace_callback(statements.append)
        return db

    monkeypatch.setattr(sqlite3, "connect", traced)
    monkeypatch.setattr(store, "list_proposals", lambda: pytest.fail("expanded proposal table"))
    with store.validation_batch() as apply:
        for index, expected in enumerate(("both", "subject", "origin")):
            assert apply({"id": str(index)})["pattern_ids"] == [expected]
        assert apply({"id": "0"}) == {"review_ids": [], "pattern_ids": []}
        assert not apply({"id": "3"})["pattern_ids"]
        save("later", "r3", "other")
        assert apply({"id": "3"})["pattern_ids"] == ["later"]
    assert store.get_proposal("disabled")["status"] == "disabled"
    assert store.active_pointer()["pattern_ids"] == []
    assert store.verify_audit_integrity()["valid"]
    assert sum("pattern_id, pattern_json FROM pattern_proposals" in sql for sql in statements) == 2


def test_only_read_audit_tail_and_keep_full_integrity_check(tmp_path):
    stream = io.BytesIO(b"\n" * 1_000_000 + b'{"event_hash":"last"}\n\n')
    starts = []
    read = stream.read

    def read_at(size):
        starts.append(stream.tell())
        return read(size)

    stream.read = read_at
    assert _last_event_hash(stream) == "last"
    assert len(starts) == 1 and starts[0] > 900_000
    store = ReviewMemoryStore(tmp_path)
    store.append_audit("first", {"text": "示例" * 9000})
    audit = store.audit_dir / "events.jsonl"
    with audit.open("ab") as file:
        file.write(b"\n  \n" * 5000)
    store.append_audit("second", {})
    audit.write_bytes(audit.read_bytes().rstrip())
    other = ReviewMemoryStore(tmp_path)
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(
            pool.map(lambda i: (store, other)[i % 2].append_audit("example", {"i": i}), range(200))
        )
    status = store.verify_audit_integrity()
    assert status["valid"] and status["events"] == 202
    audit.write_bytes(audit.read_bytes().replace(b"first", b"other", 1))
    assert not store.verify_audit_integrity()["valid"]


@pytest.mark.parametrize("count", [0, 11])
def test_first_export_and_digests_stream_sorted_proposals(tmp_path, monkeypatch, count):
    store = ReviewMemoryStore(tmp_path)
    with sqlite3.connect(store.db_path) as conn:
        for index in range(count):
            key = str(index)
            state = "advisory" if index % 2 else "proposed"
            data = {"note": "资料\n" * 100, "pattern_id": key, "status": state}
            conn.execute(
                "INSERT INTO pattern_proposals VALUES (?,?,?,?,?)",
                (key, str(index % 3), state, json.dumps(data), str(index % 4)),
            )
    all_items = store.list_proposals()
    subset = store.list_proposals("1")
    active = [item for item in all_items if item["status"] == "advisory"]
    monkeypatch.setattr(store, "list_proposals", lambda *a, **kw: pytest.fail("expanded the table"))
    path = tmp_path / "export.json"
    store.write_export(path)
    pointer = json.loads(path.read_text())["active"]
    assert pointer["pattern_ids"] == [item["pattern_id"] for item in active]
    assert (
        pointer["digest"]
        == hashlib.sha256(
            json.dumps(active, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()
        ).hexdigest()
    )
    for project, rows in [(None, all_items), ("1", subset)]:
        assert (
            store.proposal_digest(project)
            == hashlib.sha256(
                json.dumps(rows, ensure_ascii=False, sort_keys=True).encode()
            ).hexdigest()
        )


@pytest.mark.parametrize("count", [0, 61])
def test_cli_export_and_listing_match_materialized_api_without_loading_tables(
    tmp_path, count, monkeypatch
):
    store = ReviewMemoryStore(tmp_path)
    with sqlite3.connect(store.db_path) as conn:
        for i in range(count):
            key = str(i)
            raw = json.dumps({"id": i, "note": "资料" * 100, "status": "proposed"})
            for table in ("review_records", "pattern_proposals"):
                conn.execute(
                    f"INSERT INTO {table} VALUES (?,?,?,?,?)", (key, "p", "proposed", raw, "now")
                )
            conn.execute(
                "INSERT INTO pattern_matches VALUES (?,?,?,?,?)", (key, "scan", "{}", raw, "now")
            )
            conn.execute("INSERT INTO knowledge_promotions VALUES (?,?,?)", (str(i // 2), key, raw))
    if count:
        store.create_extraction_job(["example"])
    expected = store.export_json()
    for name in (
        "list_records",
        "list_proposals",
        "list_matches",
        "promotions",
        "list_extraction_jobs",
    ):
        monkeypatch.setattr(store, name, lambda: pytest.fail("expanded a complete table"))
    runner = CliRunner()
    result = runner.invoke(list_records, obj={"store": store})
    assert result.exit_code == 0, result.exception
    assert json.loads(result.output) == {
        key: expected[key] for key in ("jobs", "proposals", "records")
    }
    output = tmp_path / "export.json"
    result = runner.invoke(export_memory, ["--output", str(output)], obj={"store": store})
    assert result.exit_code == 0, result.exception
    assert json.loads(output.read_text()) == expected
    if count:
        original = output.read_bytes()
        with sqlite3.connect(store.db_path) as conn:
            conn.execute("UPDATE review_records SET record_json='!' WHERE review_id='0'")
        with pytest.raises(json.JSONDecodeError):
            store.write_export(output)
        assert output.read_bytes() == original
        assert not list(tmp_path.glob(".report-*.tmp"))


def test_validation_batch_uses_indexed_record_keys_and_backfills_raw_sql_rows(tmp_path, monkeypatch):
    store = ReviewMemoryStore(tmp_path)
    for idx in range(50):
        store.save_record(
            {
                "schema_version": "zscope.review-record.v1",
                "review_id": f"r_{idx}",
                "project_id": "p",
                "finding": {"id": f"f_{idx}", "dedup_key": f"dk_{idx}", "build_context_id": "B1"},
                "user_rebuttal": "Note",
                "status": "pending_extraction",
                "created_at": "2026-12-01T00:00:00Z",
            }
        )
    # Simulate a legacy/raw-SQL row inserted without touching review_record_keys.
    legacy = {
        "schema_version": "zscope.review-record.v1",
        "review_id": "r_legacy",
        "project_id": "p",
        "finding": {"id": "f_legacy", "dedup_key": "dk_legacy", "build_context_id": "B1"},
        "user_rebuttal": "Legacy note",
        "status": "pending_extraction",
        "created_at": "2026-12-01T00:00:00Z",
    }
    with sqlite3.connect(store.db_path) as conn:
        conn.execute(
            "INSERT INTO review_records VALUES (?, ?, ?, ?, ?)",
            ("r_legacy", "p", "pending_extraction", json.dumps(legacy), legacy["created_at"]),
        )

    decoded = []
    real_loads = json.loads

    def track_loads(raw, *args, **kwargs):
        decoded.append(raw)
        return real_loads(raw, *args, **kwargs)

    monkeypatch.setattr(json, "loads", track_loads)
    # First lookup backfills ONLY the 1 unindexed legacy row and does not decode the 50 indexed rows.
    first = store.supersede_for_finding({"id": "f_missing", "dedup_key": "dk_missing", "build_context_id": "B1"})
    assert first == {"review_ids": [], "pattern_ids": []}
    assert len(decoded) == 1

    # Second lookup for a non-matching finding decodes 0 record_json rows.
    decoded.clear()
    second = store.supersede_for_finding({"id": "f_missing", "dedup_key": "dk_missing", "build_context_id": "B1"})
    assert second == {"review_ids": [], "pattern_ids": []}
    assert len(decoded) == 0

    # Backfilled legacy row is now matched via the SQLite key index.
    matched = store.supersede_for_finding({"id": "f_legacy", "dedup_key": "dk_legacy", "build_context_id": "B1"})
    assert matched["review_ids"] == ["r_legacy"]
