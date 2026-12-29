"""Onboarding and HTTP publication boundaries. Synthetic receipts are labelled."""

from copy import deepcopy
import json
import os
from pathlib import Path
import subprocess
import time

from click.testing import CliRunner
import pytest
import yaml

from zscope.cli.config_cli import main
from zscope.config.config import ConfigLoader
from zscope.config.project_semantics import (
    ProjectSemanticsStore,
    canonical_digest,
    file_sha256,
    validate_project_semantics,
)
from zscope.config.semantics_workflow import (
    WORKFLOW_SCHEMA,
    project_inputs,
    revision,
    roots_digest,
    workflow_status,
    require_workflow,
)
from zscope.orchestration.primitive_discovery import (
    _write_discovery_evidence,
    _human_discovery_receipt,
)
from zscope.web.projects import ProjectLibrary
from zscope.web.semantics_service import SemanticsService


def test_incremental_evidence_reader_preserves_json_and_both_digests(monkeypatch):
    import hashlib
    import io

    from zscope.config import evidence_json
    from zscope.config.project_semantics import discovery_digests

    workflow = {"contexts": [{"path": "中文/😀.c", "args": ["a\nb", '"', "\\"]}] * 3}
    payload = {"receipt": {"workflow": workflow}, "values": [True, None, {}, [], -1.5e-25, 100]}
    for block in (1, 2, 7, 53, 256):
        monkeypatch.setattr(evidence_json, "_BLOCK", block)
        for indent in (None, 2):
            raw = (json.dumps(payload, ensure_ascii=False, indent=indent) + "\n").encode()
            parsed, digest = evidence_json.read_evidence_json(io.BytesIO(raw))
            assert parsed == payload
            assert digest == hashlib.sha256(raw).digest()
            assert discovery_digests(parsed) == (
                canonical_digest(payload),
                canonical_digest(workflow),
            )
    for damaged in (b'{"x":[1,]}', b'{"x":true,}', b'{"x":[', b"{} {}", b"[1e]", b'{"x" []}'):
        with pytest.raises(ValueError):
            evidence_json.read_evidence_json(io.BytesIO(damaged))
    for prefix in (b'[{"bad":!}', b"[1e?"):
        damaged = io.BytesIO(prefix + b" " * 4096)
        with pytest.raises(ValueError):
            evidence_json.read_evidence_json(damaged)
        assert damaged.tell() == 256


def test_concurrent_evidence_readers_only_decode_once(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    import threading

    from zscope.config import evidence_json, semantics_workflow as workflow

    monkeypatch.setattr(workflow, "_EVIDENCE_CACHE_MIN_BYTES", 1)
    directory = tmp_path / ".zscope_snapshots" / "semantics"
    directory.mkdir(parents=True)
    path = directory / "inventory-cold.json"
    path.write_text('{"snapshot":{"id":1}}')
    read = evidence_json.read_evidence_json
    start = threading.Barrier(4)
    calls = []

    def slow_read(stream, progress=None):
        calls.append(1)
        time.sleep(0.03)
        return read(stream, progress)

    def request(_):
        start.wait(timeout=5)
        return workflow.evidence_payload(tmp_path, str(path.relative_to(tmp_path)), copy=False)

    monkeypatch.setattr(evidence_json, "read_evidence_json", slow_read)
    with ThreadPoolExecutor(max_workers=4) as pool:
        rows = list(pool.map(request, range(4)))
    assert rows == [{"snapshot": {"id": 1}}] * 4
    assert len(calls) == 1


def test_large_discovery_evidence_rechecks_same_size_restored_mtime(tmp_path, monkeypatch):
    from zscope.config.semantics_workflow import evidence_payload
    from zscope.config.project_semantics import ProjectSemanticsError

    payload = {"sample": "A", "padding": "x" * (4 * 1024 * 1024)}
    directory = tmp_path / ".zscope_snapshots" / "semantics"
    directory.mkdir(parents=True)
    path = directory / f"discovery-{canonical_digest(payload)}.json"
    path.write_text(json.dumps(payload))
    reference = path.relative_to(tmp_path).as_posix()
    assert evidence_payload(tmp_path, reference)["sample"] == "A"
    stamp = path.stat()
    path.write_text(json.dumps({**payload, "sample": "B"}))
    os.utime(path, ns=(stamp.st_atime_ns, stamp.st_mtime_ns))
    # Simulate a mount that reports identical metadata for the replacement.
    original_stat = Path.stat
    with monkeypatch.context() as patch:
        patch.setattr(os, "fstat", lambda fd: stamp)
        patch.setattr(Path, "stat", lambda p, **kw: stamp if p == path else original_stat(p, **kw))
        with pytest.raises(ProjectSemanticsError, match="摘要不匹配"):
            evidence_payload(tmp_path, reference)


def test_evidence_cache_isolates_nested_values_on_cold_and_warm_reads(tmp_path, monkeypatch):
    from zscope.config import semantics_workflow as workflow

    payload = {
        "receipt": {"workflow": {"builds": ["original"]}},
        "padding": "x" * (4 * 1024 * 1024),
    }
    directory = tmp_path / ".zscope_snapshots" / "semantics"
    directory.mkdir(parents=True)
    path = directory / f"discovery-{canonical_digest(payload)}.json"
    path.write_text(json.dumps(payload))
    ref = str(path.relative_to(tmp_path))
    first, digest = workflow.evidence_payload_with_digest(tmp_path, ref)
    first["receipt"]["workflow"]["builds"].append("changed")
    monkeypatch.setattr(
        workflow, "canonical_digest", lambda _: pytest.fail("warm read recomputed digest")
    )
    monkeypatch.setattr(json, "loads", lambda _: pytest.fail("warm read reparsed evidence"))
    second = workflow.evidence_payload(tmp_path, ref)
    assert second["receipt"]["workflow"]["builds"] == ["original"]
    second["receipt"]["workflow"].clear()
    third, again = workflow.evidence_payload_with_digest(tmp_path, ref)
    assert third == payload and again == digest


def test_idle_evidence_expires_without_another_request(tmp_path, monkeypatch):
    import threading
    import weakref
    from zscope.config import semantics_workflow as workflow

    class Payload(dict):
        pass

    cache = workflow._EvidenceCache(idle_seconds=0.05)
    trimmed = threading.Event()
    monkeypatch.setattr(
        workflow, "_trim_linux_heap", lambda *, collect: trimmed.set() if not collect else None
    )
    payload = Payload(items=[1])
    reference = weakref.ref(payload)
    cache.put((tmp_path, b"key"), (payload, "digest", False))
    del payload
    assert trimmed.wait(5)
    assert reference() is None and cache._timer is None


def test_evidence_ttl_renews_only_hits_and_preserves_readers(tmp_path, monkeypatch):
    from types import SimpleNamespace
    from zscope.config import semantics_workflow as workflow

    now = 0
    cache = workflow._EvidenceCache(idle_seconds=120)
    scheduled = []
    monkeypatch.setattr(workflow, "time", SimpleNamespace(monotonic=lambda: now))
    monkeypatch.setattr(workflow, "_trim_linux_heap", lambda **kw: None)
    monkeypatch.setattr(cache, "_schedule", scheduled.append)
    first, second = (tmp_path, b"a"), (tmp_path, b"b")
    cache.put(first, ({"name": "full"}, None, False))
    cache.put(second, ({"name": "compact"}, None, True))
    now = 90
    held = cache.get(first, include_fact_summaries=True)
    assert cache.get(second, include_fact_summaries=True) is None
    now = 120
    cache._expire()
    assert second not in cache._entries and scheduled[-1] == 90
    now = 211
    assert cache.get(first, include_fact_summaries=False) is None
    cache._expire()
    assert not cache._entries and held[0] == {"name": "full"}


@pytest.mark.parametrize("replace_file", [False, True])
def test_inventory_cache_hash_and_parse_stay_bound_under_replacement(
    tmp_path, monkeypatch, replace_file
):
    from zscope.config import semantics_workflow as workflow

    directory = tmp_path / ".zscope_snapshots" / "semantics"
    directory.mkdir(parents=True)
    path = directory / "inventory-fixture.json"
    old = json.dumps({"snapshot": {"value": "A"}})
    new = json.dumps({"snapshot": {"value": "B"}})
    path.write_text(old)
    monkeypatch.setattr(workflow, "_EVIDENCE_CACHE_MIN_BYTES", 1)
    digest_of_open_file = workflow._file_sha256_bytes

    def swap_after_hash(handle):
        digest = digest_of_open_file(handle)
        if replace_file:
            replacement = path.with_suffix(".tmp")
            replacement.write_text(new)
            replacement.replace(path)
        else:
            path.write_text(new)
        return digest

    ref = str(path.relative_to(tmp_path))
    with monkeypatch.context() as patch:
        patch.setattr(workflow, "_file_sha256_bytes", swap_after_hash)
        result = workflow.evidence_payload(tmp_path, ref)
    assert result["snapshot"]["value"] == ("A" if replace_file else "B")
    assert workflow.evidence_payload(tmp_path, ref)["snapshot"]["value"] == "B"
    path.write_text(old)
    assert workflow.evidence_payload(tmp_path, ref)["snapshot"]["value"] == "A"


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "unit.c").write_text(
        "#include <stdlib.h>\nvoid *allocate(unsigned long n) { return malloc(n); }\nvoid release(void *p) { free(p); }\n"
    )
    (root / "compile_commands.json").write_text(
        json.dumps(
            [{"directory": str(root), "file": "unit.c", "arguments": ["clang", "-c", "unit.c"]}]
        )
    )
    library = ProjectLibrary(tmp_path / "projects.json")
    library.create(
        {
            "directory": str(root),
            "filename": "custom.yaml",
            "language": "c_cpp",
            "compile_commands": "compile_commands.json",
            "base_url": "http://127.0.0.1:1/v1",
            "model": "synthetic",
            "api_key": "synthetic",
        }
    )
    return SemanticsService(root / "custom.yaml")


def base(service):
    data = service.status()
    return {"version": data["version"], "evidence_version": data["evidence_version"]}


def test_mcp_declare_primitives_one_atomic_write_and_shared_inventory(project, monkeypatch):
    from zscope.mcp.assistant import AssistantProvider
    from zscope.web import semantics_service

    library = ProjectLibrary(project.root.parent / "projects.json")
    provider = AssistantProvider(library)
    symbols = [
        {
            "id": build,
            "build_context_id": build,
            "usr": "c:@F@allocate",
            "name": "allocate",
            "signature": "void *(unsigned long)",
            "file": "unit.c",
            "parameter_count": 1,
        }
        for build in ("a", "b")
    ]
    calls = []
    save = semantics_service.save_document

    def inventory(self):
        calls.append("inventory")
        return {"current": True, "version": "iv", "symbols": symbols}

    def save_once(*args, **kwargs):
        calls.append("save")
        return save(*args, **kwargs)

    monkeypatch.setattr(SemanticsService, "_inventory", inventory)
    monkeypatch.setattr(semantics_service, "save_document", save_once)
    args = {
        **base(project),
        "project_id": library.list()["projects"][0]["project_id"],
        "inventory_version": "iv",
    }
    first = {"symbol_id": "a", "role": "allocator", "condition": "return_nonnull"}
    second = {"symbol_id": "b", "role": "allocator"}

    def declare(items, **changes):
        return provider.call_tool(
            "semantics.declare_primitives", {**args, "items": items, **changes}
        )

    try:
        schemas = {tool["name"]: tool["inputSchema"] for tool in provider.list_tools()}
        item_schema = schemas["zscope.semantics.declare_primitives"]["properties"]["items"]["items"]
        assert item_schema["required"] == ["symbol_id", "role"]
        assert not item_schema["additionalProperties"]
        assert "version" not in item_schema["properties"]
        before = project.location().read_bytes()
        for bad in (
            [],
            [first] * 101,
            [first, {**first, "replace": True}],
            [first, {**second, "symbol_id": "missing"}],
            [first, {**second, "version": "foreign"}],
            [first, {**second, "argument": True}],
            [first, {**second, "role": "unknown"}],
        ):
            result = declare(bad)
            assert not result["success"] and result["code"] == "semantics_invalid", result
        for key in ("version", "inventory_version", "evidence_version"):
            assert declare([first], **{key: "stale"})["code"] == "semantics_conflict"
        assert "save" not in calls and project.location().read_bytes() == before
        calls.clear()
        result = declare([first, second])
        assert result["success"] and result["declared"] == 2, result
        assert calls == ["inventory", "save"]
        rows = project.read()[1]["interfaces"]
        assert [row["id"] for row in rows] == result["interface_ids"]
        assert [row["selector"]["build_context_id"] for row in rows] == ["a", "b"]
        assert all(row["status"] == "pending" and not row["variants"] for row in rows)
        assert declare([first])["code"] == "semantics_conflict"
        updated = {**first, "replace": True, "condition": "always"}
        current = base(project)
        assert not declare([updated, second], **current)["success"]
        assert project.read()[1]["interfaces"] == rows
        assert declare([updated], **current)["success"]
        assert project.read()[1]["interfaces"][0]["cases"][0]["when"] == {"op": "true"}
        # The old single-item entry point still uses the same replacement rules.
        result = provider.call_tool(
            "semantics.declare_primitive", {**args, **base(project), **first, "replace": True}
        )
        assert result["success"] and project.read()[1]["interfaces"] == rows
    finally:
        provider.close()


def candidate(root, identifier="project:allocate", *, valid=True):
    digest = file_sha256(root / "unit.c")
    return {
        "id": identifier,
        "primitive": False,
        "basis": "derived_wrapper",
        "status": "pending",
        "selector": {
            "kind": "function",
            "name": "allocate",
            "usr": "c:@F@allocate",
            "signature": "void *(unsigned long)",
            "file": "unit.c",
        },
        "cases": [{"when": {"op": "true" if valid else "unknown"}, "effect": "applies"}],
        "otherwise": "unknown",
        "effects": [
            {
                "domain": "resource",
                "role": "allocator",
                "operation": "allocate",
                "carrier": {"root": "return", "phase": "post", "dereference": 0, "members": []},
                "strength": "must_under_guard",
                "resource_family": "heap",
            }
        ],
        "pairs": ["builtin:free"],
        "derived_from": ["builtin:malloc"],
        "evidence_digest": digest,
        "variants": [
            {
                "target_id": "main",
                "build_context_id": "synthetic-build",
                "usr": "c:@F@allocate",
                "signature": "void *(unsigned long)",
                "file": "unit.c",
                "source_sha256": digest,
                "evidence_sha256": digest,
                "native_input_hash": digest,
                "identity_status": "exact",
            }
        ],
    }


def synthetic_receipt(service, monkeypatch, rows=(), *, recommended_groups=None):
    # This fixture exercises authority/version logic, not native inference.
    monkeypatch.setattr(
        "zscope.retrieval.build_context.context_input_status", lambda context: "current"
    )
    monkeypatch.setattr(
        "zscope.orchestration.instance_semantics_context._native_inputs_current",
        lambda context: True,
    )
    path, document = service.read()
    document["interfaces"] = list(deepcopy(rows))
    receipt = {
        "schema": "zscope.primitive-discovery.v1",
        "declaration": "none_known",
        "coverage_gaps": [],
        "workflow": {
            "schema": WORKFLOW_SCHEMA,
            "inputs": project_inputs(service.root, service.config_path),
            "contexts": [{"synthetic": True}],
            "roots_digest": roots_digest(document),
            "native_tool": {},
        },
        "analyzed_function_instances": 2,
        "interface_candidates": len(rows),
    }
    if recommended_groups is not None:
        receipt["recommended_groups"] = recommended_groups
        receipt["resource_summary"] = {
            "functions": 2,
            "recommended": sum(len(g["primary_pairs"]) + len(g["other_pairs"]) for g in recommended_groups),
        }
    reference = _write_discovery_evidence(
        service.root, receipt=receipt, interfaces=list(rows), dispatchers=[], pointer_bindings=[]
    )
    receipt["evidence_ref"] = reference
    document["discovery_receipt"] = _human_discovery_receipt(receipt)
    for row in document["interfaces"]:
        row["evidence_ref"] = reference + "#" + row["id"]
    ProjectSemanticsStore(path).write(document)


def test_large_symbol_and_semantic_pages_are_stable_across_equal_build_names(project, monkeypatch):
    from zscope.config.semantics_workflow import COLLECTIONS, catalog_entries

    symbols = [
        {"name": name, "file": file, "build_context_id": str(index)}
        for name, file in (
            ("zzz", "item.c"),
            ("xItem", "x.c"),
            ("ItemMore", "x.c"),
            ("Item", "x.h"),
            ("Item", "x.c"),
            ("miss", "x.c"),
        )
        for index in range(37)
    ]
    monkeypatch.setattr(project, "_inventory", lambda: {"symbols": symbols, "current": True})
    expected = [row for i in reversed(range(5)) for row in symbols[37 * i : 37 * (i + 1)]]
    pages = []
    for i in range(1, 9):
        code, result = project.get("/api/semantics/symbols", f"q=ITEM&page={i}")
        assert code == 200 and result["total"] == len(expected)
        pages.extend(result["symbols"])
    assert pages == expected
    assert project.get("/api/semantics/symbols", "page=2")[1]["symbols"] == symbols[30:60]
    data = {key: [] for key in COLLECTIONS}
    data["interfaces"] = [{"id": str(i), "status": "pending"} for i in range(4601)]
    data["discovery_receipt"] = {}
    monkeypatch.setattr(project, "snapshot", lambda **_: (None, data, "v", ""))
    code, last = project.get("/api/semantics/entries", "state=todo&page=154")
    assert code == 200 and last["total"] == 4601
    assert [row["id"] for row in last["rows"]] == [str(i) for i in range(4590, 4601)]
    receipt = {"resource_groups": [{"id": "saved"}]}
    assert catalog_entries(receipt, "resources", reviews=object()) == receipt["resource_groups"]


def test_web_saved_summary_and_checked_catalog_are_separate(project, monkeypatch):
    from unittest.mock import Mock
    from zscope.config import semantics_workflow as workflow
    from zscope.config.v3_preparation import prepare_saved_config

    synthetic_receipt(project, monkeypatch, [candidate(project.root)], recommended_groups=[])
    read = Mock(wraps=workflow._load_evidence_cached)
    monkeypatch.setattr(workflow, "_load_evidence_cached", read)
    code, saved = project.get("/api/semantics", "view=summary")
    assert code == 200 and saved["stage"] == "checking"
    assert not saved["ready"] and not saved["discovery_current"] and not saved["can_complete"]
    assert saved["counts"]["pending"] == 1 and "catalog" not in saved
    queue = project.get("/api/semantics/entries", "view=queue")[1]
    assert queue["total"] == 1
    row = queue["rows"][0]
    assert "variants" not in row and row["variant_count"] == 1
    query = "id=" + row["id"]
    entry = project.get("/api/semantics/entry", query + "&view=saved")[1]
    assert entry["evidence_pending"] and not entry["evidence"]
    assert entry["row_version"] == row["row_version"]
    read.assert_not_called()
    evidence = project.get("/api/semantics/entry", query + "&view=evidence")[1]
    assert evidence["row_version"] == row["row_version"]
    assert "row" not in evidence and evidence["version"] == entry["version"]
    read.assert_called_once()
    read.reset_mock()
    code, checked = project.get("/api/semantics", "view=dashboard")
    assert code == 200 and checked["discovery_current"]
    assert checked["version"] == saved["version"] == checked["catalog"]["version"]
    read.assert_called_once()
    read.reset_mock()
    assert project.get("/api/semantics/entries", "state=catalog")[1] == checked["catalog"]
    read.assert_called_once()
    read.reset_mock()
    prepared = prepare_saved_config(str(project.config_path))
    assert prepared["version3"]["project_semantics"]["workflow"]["discovery_current"]
    read.assert_called_once()

    (project.root / "extra.h").write_text("/* changed */")
    code, stale = project.get("/api/semantics", "view=dashboard")
    assert code == 200 and not stale["discovery_current"] and "catalog" not in stale
    assert project.get("/api/semantics/entries", "state=catalog")[0] == 409


def test_empty_project_requires_explicit_declaration_discovery_and_zero_result_review(
    project, monkeypatch
):
    assert project.status()["stage"] == "undeclared"
    config = ConfigLoader.load(str(project.config_path), read_only=True)
    with pytest.raises(ValueError, match="尚未就绪"):
        require_workflow(config)
    response = project.post(
        "/api/semantics/declare", {**base(project), "declaration": "none_known"}
    )
    assert response[0] == 200 and response[1]["stage"] == "needs_discovery"
    assert project.post("/api/semantics/complete", base(project))[0] == 400
    synthetic_receipt(project, monkeypatch)
    assert project.status()["stage"] == "needs_review"
    assert project.post("/api/semantics/complete", base(project))[0] == 200
    require_workflow(config)
    (project.root / "new.h").write_text("#define NEW_INTERFACE 1\n")
    assert not project.status()["ready"]
    require_workflow(config)


def test_atomic_batch_rejects_invalid_branch_without_partial_decision(project, monkeypatch):
    rows = [candidate(project.root), candidate(project.root, "project:invalid", valid=False)]
    synthetic_receipt(project, monkeypatch, rows)
    original = project.location().read_bytes()
    queue = project.get("/api/semantics/entries")[1]["rows"]
    items = [{**row, "decision": "confirmed"} for row in queue]
    assert project.post("/api/semantics/review", {**base(project), "items": items})[0] == 400
    assert project.location().read_bytes() == original
    assert (
        project.post(
            "/api/semantics/review", {**base(project), "items": [items[0]], "preview": True}
        )[0]
        == 200
    )
    assert project.location().read_bytes() == original
    assert project.post("/api/semantics/review", {**base(project), "items": [items[0]]})[0] == 200
    second = {**items[1], "decision": "rejected", "reason": "条件未知，不授予执行效果"}
    assert project.post("/api/semantics/review", {**base(project), "items": [second]})[0] == 200
    assert project.status()["discovery_current"]
    assert project.post("/api/semantics/complete", base(project))[1]["ready"]


def test_yaml_comments_drafts_and_external_edit_conflicts(project):
    path = project.location()
    path.write_text("# keep this review comment\n" + path.read_text())
    before = base(project)
    content = path.read_text()
    assert (
        project.post("/api/semantics/save", {**before, "content": content + "# reviewer footer\n"})[
            0
        ]
        == 200
    )
    assert "# reviewer footer" in path.read_text()
    assert project.post("/api/semantics/save", {**before, "content": content})[0] == 409
    original = path.read_bytes()
    assert (
        project.post("/api/semantics/save", {**base(project), "content": "interfaces: [broken"})[0]
        == 400
    )
    assert path.read_bytes() == original


def test_receipt_cannot_be_forged_in_advanced_yaml(project):
    path, document = project.read()
    document["discovery_receipt"] = {"human_review": {"ready": True}}
    code, result = project.post(
        "/api/semantics/save", {**base(project), "content": yaml.safe_dump(document)}
    )
    assert code == 400 and "收据" in result["error"]
    assert not project.status()["ready"]


def test_entry_draft_preserves_evidence_and_comments(project, monkeypatch):
    synthetic_receipt(project, monkeypatch, [candidate(project.root)])
    entry = project.get("/api/semantics/entry", "id=project:allocate")[1]
    code, result = project.post(
        "/api/semantics/draft",
        {
            **entry,
            "id": entry["row"]["id"],
            "content": entry["content"] + "\nreview_note: retained draft\n",
        },
    )
    assert code == 200, result
    assert project.read()[1]["interfaces"][0]["review_note"] == "retained draft"


def test_cli_review_completion_and_read_only_status(project, monkeypatch):
    runner = CliRunner()
    result = runner.invoke(
        main, ["review-semantics", "--config", str(project.config_path), "--declare-none", "--json"]
    )
    assert result.exit_code == 0, result.output
    synthetic_receipt(project, monkeypatch)
    before = project.location().read_bytes()
    result = runner.invoke(
        main, ["review-semantics", "--config", str(project.config_path), "--json"]
    )
    assert result.exit_code == 0 and not json.loads(result.output)["ready"]
    assert project.location().read_bytes() == before
    result = runner.invoke(
        main, ["review-semantics", "--config", str(project.config_path), "--complete", "--json"]
    )
    assert result.exit_code == 0 and json.loads(result.output)["ready"]


def test_worker_lock_blocks_semantic_publication_and_job_creation(project):
    from zscope.orchestration.jobs.service import ScanJobService

    code = "from pathlib import Path; import time; from zscope.config.semantics_workflow import project_activity; import sys\nwith project_activity(Path(sys.argv[1])):\n print('locked',flush=True); time.sleep(10)"
    import sys

    process = subprocess.Popen(
        [sys.executable, "-c", code, str(project.root)], stdout=subprocess.PIPE, text=True
    )
    try:
        assert process.stdout.readline().strip() == "locked"
        assert (
            project.post("/api/semantics/declare", {**base(project), "declaration": "none_known"})[
                0
            ]
            == 409
        )
        response = ScanJobService(project.config_path, spawn_owner=False).start(
            request_id="semantics-gate-test"
        )
        assert (
            response.status_code == 409
            and response.payload["code"] == "project_semantics_not_ready"
        )
        assert response.payload["details"]["reason"] == "project_activity_busy"
    finally:
        process.terminate()
        process.wait(timeout=10)


def test_legacy_scan_request_requires_same_onboarding(project):
    from zscope.orchestration.scan_request import ScanRequestService, ScanRequestError

    with pytest.raises(ScanRequestError, match="项目原语尚未就绪"):
        ScanRequestService(project.config_path).start()


def test_read_only_task_gate_does_not_create_state(project):
    from zscope.orchestration.primitive_tasks import PrimitiveTasks

    tasks = PrimitiveTasks(project.config_path)
    assert not tasks.db.exists()
    assert tasks.has_active() is False
    assert not tasks.db.exists()


def test_effective_semantics_path_and_business_answer_store(project):
    from zscope.orchestration.jobs.scan_work import _business_answers_digest
    from zscope.config.user_config_store import UserConfigStore

    config = ConfigLoader.load(str(project.config_path), read_only=True)
    assert Path(config.analysis.user_config_db) == project.location()
    before = project.location().read_bytes()
    empty_digest = _business_answers_digest(config)
    assert empty_digest is not None
    store = UserConfigStore(project.location())
    assert store.db_path == project.root / ".zscope/snapshots/user_config.state.db"
    assert _business_answers_digest(config) == empty_digest
    assert project.location().read_bytes() == before


def test_document_snapshot_rejects_invalid_yaml_and_racing_editor(project, monkeypatch):
    path = project.location()
    original = path.read_text()
    path.write_text(original + "\ninterfaces: []\n")
    assert project.get("/api/semantics/document")[0] == 400
    path.write_text("interfaces: [\n")
    assert project.get("/api/semantics/document")[0] == 400
    path.write_text(original)
    monkeypatch.setattr("zscope.web.semantics_service.revision", lambda _: "changed-during-read")
    assert project.get("/api/semantics/document")[0] == 409


def test_confirmed_unknown_or_false_applies_is_not_executable(project):
    path, document = project.read()
    row = candidate(project.root)
    row["status"] = "confirmed"
    document["interfaces"] = [row]
    for condition in ({"op": "unknown"}, {"op": "false"}, {"op": "not", "item": {"op": "true"}}):
        row["cases"] = [{"when": condition, "effect": "applies"}]
        with pytest.raises(ValueError, match="applies"):
            validate_project_semantics(document)


@pytest.mark.skipif(
    not os.environ.get("Z_SCOPE_TEST_CLANG_INDEXER"),
    reason="Requires actual matching Linux native tool",
)
def test_real_native_discovery_and_current_receipt(project, monkeypatch):
    from zscope.retrieval.code_index import CodeIndex
    from zscope.orchestration.primitive_discovery import discover_project_primitives
    from zscope.orchestration import primitive_discovery as discovery_module

    infer = discovery_module.infer_native_wrapper
    attempts = []

    def observe(context, registry):
        result = infer(context, registry)
        attempts.append((context["func_name"], result))
        return result

    monkeypatch.setattr(discovery_module, "infer_native_wrapper", observe)

    source = project.root / "unit.c"
    source.write_text(
        '#if __has_include("policy.runtime")\n#include "policy.runtime"\n#endif\n'
        + source.read_text()
        + "void *second_layer(unsigned long n) { void *p=allocate(n); return p; }\n"
    )
    project.post("/api/semantics/declare", {**base(project), "declaration": "none_known"})
    config = ConfigLoader.load(str(project.config_path), read_only=True)
    config.indexing.backend = "clang"
    config.indexing.clang_frontend = "batch"
    config.indexing.clang_indexer_path = os.environ["Z_SCOPE_TEST_CLANG_INDEXER"]
    index = CodeIndex(
        project.root,
        config.project.compile_commands_path,
        source_root=project.root,
        indexing_config=config.indexing,
        wait_for_cpg=True,
        defer_svf=True,
    )
    stages = []
    try:
        result = discover_project_primitives(
            config, index, progress=lambda stage, details: stages.append(stage)
        )
    finally:
        index.close()
    assert result["receipt"]["analyzed_function_instances"] >= 2
    assert "model_review" in stages and "merging" in stages
    assert project.status()["discovery_current"], project.status()
    assert project.status()["ready"] and project.status()["automatic_ready"]
    assert not project.read()[1]["interfaces"]
    assert any(
        row["name"] == "second_layer" and row["origin"] == "native_wrapper"
        for group in result["receipt"]["resource_groups"] for row in group["interfaces"]
    ), attempts
    assert not project.status()["can_complete"]
    # A generated report is unrelated to the complete native lookup set.
    # An arbitrary-suffix previously absent include is a real input change.
    (project.root / "report.json").write_text("{}")
    assert project.status()["discovery_current"], project.status()
    (project.root / "policy.runtime").write_text("#define CHANGED_POLICY 1\n")
    assert not project.status()["discovery_current"]


@pytest.mark.skipif(
    not os.environ.get("Z_SCOPE_TEST_CLANG_INDEXER"), reason="Requires matching Linux native tool"
)
def test_detached_inventory_persists_and_replays_without_model(project, monkeypatch):
    native = Path(os.environ["Z_SCOPE_TEST_CLANG_INDEXER"])
    monkeypatch.setenv("PATH", str(native.parent) + os.pathsep + os.environ["PATH"])
    payload = {**base(project), "mode": "inventory", "request_id": "native-inventory-test"}
    code, result = project.post("/api/semantics/tasks", payload)
    assert code == 202, result
    task = result["task"]
    replay = project.post("/api/semantics/tasks", payload)
    assert replay[0] == 202 and replay[1]["task"]["id"] == task["id"]
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        state = project.tasks.get(task["id"])
        if state["task"]["status"] not in {"queued", "running", "publishing"}:
            break
        time.sleep(0.2)
    assert state["task"]["status"] == "completed", state
    rebuilt = SemanticsService(project.config_path)
    symbols = rebuilt.get("/api/semantics/symbols")[1]
    assert symbols["current"] and symbols["total"] >= 2, symbols
    assert "model_review" not in [event["stage"] for event in state["events"]]
    assert project.status()["stage"] == "undeclared"
    symbol = next(row for row in symbols["symbols"] if row["name"] == "allocate")
    response = project.post(
        "/api/semantics/primitive",
        {
            **base(project),
            "inventory_version": symbols["version"],
            "symbol_id": symbol["id"],
            "role": "allocator",
        },
    )
    assert response[0] == 200, response
    assert project.read()[1]["interfaces"][0]["selector"]["usr"] == symbol["usr"]
    assert project.read()[1]["interfaces"][0]["selector"]["build_context_id"] == symbol[
        "build_context_id"
    ]
    assert not project.status()["ready"]
    # Exercise the actual Web task path after guided declaration, not only the
    # in-process discovery core. The fixture's model endpoint is unavailable;
    # deterministic results remain pending and never gain model authority.
    code, result = project.post(
        "/api/semantics/tasks",
        {**base(project), "mode": "discovery", "request_id": "native-web-discovery-test"},
    )
    assert code == 202, result
    deadline = time.monotonic() + 60
    while time.monotonic() < deadline:
        state = rebuilt.tasks.get(result["task"]["id"])
        if state["task"]["status"] not in {"queued", "running", "publishing"}:
            break
        time.sleep(0.2)
    assert state["task"]["status"] == "completed", state
    assert rebuilt.status()["stage"] == "needs_review", rebuilt.status()
    assert "model_review" in [event["stage"] for event in state["events"]]
    assert all(row["status"] == "pending" for row in rebuilt.read()[1]["interfaces"])


def test_task_cancel_before_claim_and_request_conflict(project, monkeypatch):
    monkeypatch.setattr(
        "zscope.orchestration.primitive_tasks.subprocess.Popen", lambda *args, **kwargs: None
    )
    payload = {**base(project), "mode": "inventory", "request_id": "queued-task-test"}
    code, created = project.post("/api/semantics/tasks", payload)
    assert code == 202
    assert project.status()["stage"] == "discovering"
    assert project.post("/api/semantics/tasks", {**payload, "mode": "discovery"})[0] == 409
    task_id = created["task"]["id"]
    before = project.location().read_bytes()
    assert project.post("/api/semantics/cancel", {"id": task_id})[0] == 200
    # execute normally registers a signal handler; preserve pytest's handler.
    import signal

    handler = signal.getsignal(signal.SIGTERM)
    try:
        project.tasks.execute(task_id)
    finally:
        signal.signal(signal.SIGTERM, handler)
    assert project.tasks.get(task_id)["task"]["status"] == "cancelled"
    assert project.location().read_bytes() == before


def test_fast_contract_proposals_publish_final_counts_before_merging(project, monkeypatch):
    from zscope.orchestration import primitive_tasks

    monkeypatch.setattr(primitive_tasks.subprocess, "Popen", lambda *args, **kwargs: None)
    monkeypatch.setattr(primitive_tasks.signal, "signal", lambda *args: None)
    code, created = project.post(
        "/api/semantics/tasks",
        {**base(project), "mode": "discovery", "request_id": "cached-discovery"},
    )
    assert code == 202
    task_id = created["task"]["id"]
    final = {"eligible": 2, "completed": 2, "cache_hits": 2, "failed": 0, "remaining": 0}

    def prepare(config, *, mode, progress):
        progress(
            "model_contract_proposals", {**final, "completed": 0, "cache_hits": 0, "remaining": 2}
        )
        progress("model_contract_proposals", final)
        progress("merging", {})
        return {}

    monkeypatch.setattr(primitive_tasks, "run_preparation", prepare)
    project.tasks.execute(task_id)
    state = project.tasks.get(task_id)
    assert state["task"]["status"] == "completed"
    assert state["task"]["proposal_progress"] == final
    events = [e["details"] for e in state["events"] if e["stage"] == "model_contract_proposals"]
    assert events[-1] == final


@pytest.mark.parametrize("outcome", ["cancel", "crash"])
def test_live_preparation_owner_cancel_and_crash_preserve_yaml(project, monkeypatch, outcome):
    """Real detached owner/locks/signals; only slow preparation is controlled."""
    import sys

    before = project.location().read_bytes()
    with monkeypatch.context() as patch:
        patch.setattr("zscope.orchestration.primitive_tasks.subprocess.Popen", lambda *a, **k: None)
        code, result = project.post(
            "/api/semantics/tasks",
            {**base(project), "mode": "inventory", "request_id": "live-owner-" + outcome},
        )
    assert code == 202
    task_id = result["task"]["id"]
    script = """
import sys, time
from pathlib import Path
from zscope.orchestration import primitive_tasks
def controlled(config, *, mode, progress):
    progress('preparing_index', {'fixture': 'controlled slow preparation'})
    while True:
        time.sleep(0.1)
primitive_tasks.run_preparation = controlled
primitive_tasks.PrimitiveTasks(Path(sys.argv[1])).execute(sys.argv[2])
"""
    process = subprocess.Popen(
        [sys.executable, "-c", script, str(project.config_path), task_id],
        start_new_session=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 20
        while time.monotonic() < deadline:
            task = project.tasks.get(task_id)["task"]
            if task.get("stage") == "preparing_index":
                break
            if process.poll() is not None:
                pytest.fail(process.stderr.read())
            time.sleep(0.1)
        assert task["status"] == "running" and task["pid"] == process.pid
        if outcome == "cancel":
            assert project.post("/api/semantics/cancel", {"id": task_id})[0] == 200
        else:
            process.kill()
        process.wait(timeout=10)
        reopened = SemanticsService(project.config_path)
        task = reopened.tasks.get(task_id)["task"]
        assert task["status"] == ("cancelled" if outcome == "cancel" else "failed")
        assert not reopened.tasks.has_active()
        assert project.location().read_bytes() == before
        assert project.post(
            "/api/semantics/declare", {**base(project), "declaration": "none_known"}
        )[0] == 200
    finally:
        if process.poll() is None:
            process.kill()
        process.wait(timeout=10)


@pytest.mark.skipif(
    not os.environ.get("Z_SCOPE_TEST_CLANG_INDEXER"), reason="Requires matching Linux native tool"
)
def test_real_native_macro_and_overload_identity_in_two_builds(project, monkeypatch):
    from zscope.retrieval.code_index import CodeIndex
    from zscope.orchestration.primitive_discovery import (
        discover_project_primitives,
        _stream_function_work,
    )
    from zscope.orchestration import primitive_discovery as discovery_module

    infer = discovery_module.infer_native_wrapper
    attempts = []

    def observe(context, registry):
        result = infer(context, registry)
        attempts.append((context["func_name"], result))
        return result

    monkeypatch.setattr(discovery_module, "infer_native_wrapper", observe)

    root_declaration = candidate(project.root)
    (project.root / "unit.c").unlink()
    source = project.root / "chain.cpp"
    source.write_text(
        "#include <stdlib.h>\n"
        "void *project_acquire(unsigned long n) { return malloc(n); }\n"
        "void *layered(unsigned long n) { return project_acquire(n); }\n"
        "void *layered(unsigned n) { return project_acquire(n); }\n"
        "#define PROJECT_ALLOC(n) project_acquire(n)\n"
        "void *macro_caller(unsigned long n) { return PROJECT_ALLOC(n); }\n"
    )
    commands = [
        {
            "directory": str(project.root),
            "file": source.name,
            "arguments": ["clang++", "-c", source.name, f"-DMODE={mode}"],
        }
        for mode in (1, 2)
    ]
    (project.root / "compile_commands.json").write_text(json.dumps(commands))
    project.post("/api/semantics/declare", {**base(project), "declaration": "none_known"})
    config = ConfigLoader.load(str(project.config_path), read_only=True)
    config.indexing.backend = "clang"
    config.indexing.clang_frontend = "batch"
    config.indexing.clang_indexer_path = os.environ["Z_SCOPE_TEST_CLANG_INDEXER"]
    index = CodeIndex(
        project.root,
        config.project.compile_commands_path,
        source_root=project.root,
        indexing_config=config.indexing,
        wait_for_cpg=True,
        defer_svf=True,
    )
    try:
        # A known custom root is an explicit user specification, chosen from
        # real native identity; the overloaded wrappers must still be inferred.
        _, gaps, work, _ = _stream_function_work(index, project.root)
        assert not gaps, gaps
        overloaded_instances = [
            item for functions in work.values() for item in functions if item[3] == "layered"
        ]
        assert len(overloaded_instances) == 4
        assert len({item[0].usr for item in overloaded_instances}) == 2
        scope, _, _, name, signature = next(
            item
            for functions in work.values()
            for item in functions
            if item[3] == "project_acquire"
        )
        root = root_declaration
        root.update(primitive=True, basis="expected_contract", variants=[])
        root["selector"] = {
            "kind": "function",
            "name": name,
            "file": source.name,
            "signature": signature,
            "usr": scope.usr,
        }
        document = project.read()[1]
        document["interfaces"] = [root]
        document["discovery_receipt"]["declaration"] = "custom"
        ProjectSemanticsStore(project.location()).write(document)
        receipt = discover_project_primitives(config, index)["receipt"]
    finally:
        index.close()
    rows = project.read()[1]["interfaces"]
    assert all(len(row["variants"]) == 2 for row in rows)
    assert all(
        variant.get("definition_span") and variant.get("interface_source_sha256")
        for row in rows if row["selector"]["kind"] == "function"
        for variant in row["variants"]
    )
    assert all(row["status"] == "pending" for row in rows)
    assert attempts
    assert all(row["selector"].get("usr") for row in rows)
    macros = [row for clue in receipt["optional_clues"] for row in clue["proposals"]
              if row["selector"]["kind"] == "macro"]
    assert macros and all(len(row["variants"]) == 2 for row in macros)
    assert all(row["selector"].get("usr") for row in macros)
    assert project.status()["discovery_current"] and not project.status()["ready"]


def _synthetic_program_function(
    source: Path,
    *,
    name: str,
    usr: str,
    line: int,
    end_line: int,
    complete: bool = True,
    signature: str = "int (void)",
) -> dict:
    return {
        "kind": "program_function",
        "complete": complete,
        "owner": {"usr": usr, "name": name, "file": str(source), "line": line},
        "callable": {
            "usr": usr,
            "name": name,
            "qualified_name": name,
            "canonical_signature": signature,
            "external_linkage": True,
            "location": {"file": str(source), "line": line, "offset": 0},
        },
        "definition_start": {"file": str(source), "line": line, "column": 1, "offset": 0},
        "definition_end": {"file": str(source), "line": end_line, "column": 1, "offset": 0},
        "parameters": [],
        "events": [],
    }


def test_stream_function_work_and_inventory_classify_function_level_gaps(tmp_path):
    from zscope.orchestration.primitive_discovery import _stream_function_work
    from zscope.orchestration.primitive_preparation import _stream_symbol_inventory

    source = tmp_path / "sample.c"
    source.write_text(
        "int good(void) { return 1; }\n"
        "int bad_cfg(void) { return 2; }\n"
        "int dup_fn(void) { return 3; }\n",
        encoding="utf-8",
    )
    missing_source = tmp_path / "vanished.c"
    rows = [
        _synthetic_program_function(source, name="good", usr="c:@F@good", line=1, end_line=1),
        _synthetic_program_function(
            source, name="bad_cfg", usr="c:@F@bad_cfg", line=2, end_line=2, complete=False
        ),
        _synthetic_program_function(source, name="dup_fn", usr="c:@F@dup_fn", line=3, end_line=3),
        _synthetic_program_function(source, name="dup_fn", usr="c:@F@dup_fn", line=3, end_line=3),
        {
            "kind": "program_access",
            "owner": {
                "usr": "c:@F@orphan_access",
                "name": "orphan_access",
                "file": str(source),
                "line": 1,
            },
        },
        _synthetic_program_function(
            missing_source, name="missing_src", usr="c:@F@missing_src", line=1, end_line=1
        ),
    ]

    class FakeIndex:
        def get_build_contexts(self):
            return [
                {
                    "build_context_id": "build-a",
                    "source": str(source),
                    "status": "indexed",
                    "dependencies_complete": True,
                }
            ]

        def get_compilation_facts(self, build, *, kinds=()):
            assert build == "build-a"
            return [row for row in rows if row["kind"] in kinds]

    index = FakeIndex()
    inv_rows, inv_gaps = _stream_symbol_inventory(index, tmp_path, target_id="main")
    assert [row["name"] for row in inv_rows] == ["good", "missing_src"]
    assert sorted(inv_gaps) == [
        "program_facts_cfg_incomplete:build-a:c:@F@bad_cfg",
        "program_facts_duplicate_bodies:build-a:c:@F@dup_fn:count=2",
    ]

    scopes, disc_gaps, work, manifests = _stream_function_work(index, tmp_path)
    assert len(scopes) == 5
    assert [item[3] for item in work["build-a"]] == ["good"]
    assert len(manifests) == 1
    assert sorted(disc_gaps) == [
        "function_body_unavailable:build-a:c:@F@missing_src",
        "program_facts_cfg_incomplete:build-a:c:@F@bad_cfg",
        "program_facts_duplicate_bodies:build-a:c:@F@dup_fn:count=2",
        "program_facts_missing_body:build-a:c:@F@orphan_access",
    ]


def test_inventory_preparation_skips_incomplete_functions_and_surfaces_gaps(project, monkeypatch):
    from zscope.mcp.assistant import AssistantProvider
    from zscope.orchestration.primitive_preparation import run_preparation
    from zscope.web.projects import ProjectLibrary

    source = project.root / "unit.c"
    source.write_text(
        "int healthy(void) { return 0; }\n"
        "int broken_cfg(void) { return 1; }\n"
        "int dup_getter(void) { return 2; }\n",
        encoding="utf-8",
    )
    facts = [
        _synthetic_program_function(source, name="healthy", usr="c:@F@healthy", line=1, end_line=1),
        _synthetic_program_function(
            source, name="broken_cfg", usr="c:@F@broken_cfg", line=2, end_line=2, complete=False
        ),
        _synthetic_program_function(
            source, name="dup_getter", usr="c:@F@dup_getter", line=3, end_line=3
        ),
        _synthetic_program_function(
            source, name="dup_getter", usr="c:@F@dup_getter", line=3, end_line=3
        ),
    ]

    class FakeCodeIndex:
        def __init__(self, *args, **kwargs):
            pass

        def get_build_contexts(self):
            return [
                {
                    "build_context_id": "build-ok",
                    "source": str(source),
                    "status": "indexed",
                    "dependencies_complete": True,
                }
            ]

        def get_compilation_facts(self, build, *, kinds=()):
            assert build == "build-ok"
            return [row for row in facts if row["kind"] in kinds]

        def close(self):
            pass

    monkeypatch.setattr("zscope.retrieval.code_index.CodeIndex", FakeCodeIndex)
    monkeypatch.setattr(
        "zscope.retrieval.build_context.context_input_status", lambda context: "current"
    )
    monkeypatch.setattr(
        "zscope.orchestration.instance_semantics_context._native_inputs_current",
        lambda context: True,
    )

    config = ConfigLoader.load(str(project.config_path), read_only=True)
    events = []
    result = run_preparation(
        config, mode="inventory", progress=lambda stage, details: events.append((stage, details))
    )
    assert [row["name"] for row in result["symbols"]] == ["healthy"]
    assert result["skipped_symbol_count"] == 2
    assert result["coverage_gaps"] == [
        "program_facts_cfg_incomplete:build-ok:c:@F@broken_cfg",
        "program_facts_duplicate_bodies:build-ok:c:@F@dup_getter:count=2",
    ]
    assert any(stage == "merging" and details.get("skipped") == 2 for stage, details in events)

    # Persist the completed inventory result and verify Web API + MCP Assistant surface the gaps.
    task_id = "inv-gap-task"
    result_path = project.tasks.directory / f"{task_id}.json"
    result_path.write_text(json.dumps(result, ensure_ascii=False), encoding="utf-8")
    task_record = {
        "id": task_id,
        "mode": "inventory",
        "status": "completed",
        "request_id": task_id,
        "created_at": time.time(),
        "updated_at": time.time(),
        "result_ref": result_path.relative_to(project.root).as_posix(),
    }
    with project.tasks.connection() as con:
        con.execute(
            "INSERT INTO tasks(id, request_id, payload, data) VALUES (?, ?, ?, ?)",
            (task_id, task_id, "synthetic", json.dumps(task_record, ensure_ascii=False)),
        )
    status_code, payload = project.get("/api/semantics/symbols")
    assert status_code == 200
    assert payload["current"] is True
    assert payload["total"] == 1
    assert payload["skipped_symbol_count"] == 2
    assert payload["coverage_gaps"] == result["coverage_gaps"]
    assert payload["coverage_gaps_truncated"] is False

    library = ProjectLibrary(project.root.parent / "projects.json")
    provider = AssistantProvider(library)
    try:
        project_id = library.list()["projects"][0]["project_id"]
        mcp_payload = provider.call_tool("semantics.search_symbols", {"project_id": project_id})
        assert mcp_payload["success"] is True
        assert mcp_payload["skipped_symbol_count"] == 2
        assert mcp_payload["coverage_gaps"] == result["coverage_gaps"]
    finally:
        provider.close()

    # >50 skipped gaps are truncated in the HTTP payload while retaining exact count.
    many_gaps = [f"program_facts_cfg_incomplete:build-ok:c:@F@fn_{i:03d}" for i in range(60)]
    result_path.write_text(
        json.dumps(
            {**result, "coverage_gaps": many_gaps, "skipped_symbol_count": 60},
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    _, truncated_payload = project.get("/api/semantics/symbols")
    assert truncated_payload["skipped_symbol_count"] == 60
    assert len(truncated_payload["coverage_gaps"]) == 50
    assert truncated_payload["coverage_gaps_truncated"] is True

    # Stale inputs clear both symbols and skipped gap metadata.
    source.write_text(source.read_text(encoding="utf-8") + "\n/* changed */\n", encoding="utf-8")
    _, stale_payload = project.get("/api/semantics/symbols")
    assert stale_payload["current"] is False
    assert stale_payload["symbols"] == []
    assert stale_payload["skipped_symbol_count"] == 0
    assert stale_payload["coverage_gaps"] == []
    assert stale_payload["coverage_gaps_truncated"] is False


def test_inventory_preparation_blocks_tu_failures_and_all_incomplete(project, monkeypatch):
    from zscope.orchestration.primitive_preparation import run_preparation

    source = project.root / "unit.c"
    source.write_text("int healthy(void) { return 0; }\n", encoding="utf-8")
    good_row = _synthetic_program_function(
        source, name="healthy", usr="c:@F@healthy", line=1, end_line=1
    )
    bad_row = _synthetic_program_function(
        source, name="healthy", usr="c:@F@healthy", line=1, end_line=1, complete=False
    )

    monkeypatch.setattr(
        "zscope.retrieval.build_context.context_input_status", lambda context: "current"
    )
    monkeypatch.setattr(
        "zscope.orchestration.instance_semantics_context._native_inputs_current",
        lambda context: True,
    )
    config = ConfigLoader.load(str(project.config_path), read_only=True)

    # TU-level non-current context must still block.
    class StaleTuIndex:
        def __init__(self, *args, **kwargs):
            pass

        def get_build_contexts(self):
            return [
                {
                    "build_context_id": "build-ok",
                    "source": str(source),
                    "status": "indexed",
                    "dependencies_complete": True,
                },
                {
                    "build_context_id": "build-stale",
                    "source": str(source),
                    "status": "failed",
                    "dependencies_complete": False,
                    "failure": {
                        "code": "native_extraction_failed",
                        "reason": "missing simpo_pb.h",
                    },
                },
            ]

        def get_compilation_facts(self, build, *, kinds=()):
            return [good_row] if build == "build-ok" else []

        def close(self):
            pass

    monkeypatch.setattr("zscope.retrieval.code_index.CodeIndex", StaleTuIndex)
    with pytest.raises(ValueError) as inv_exc:
        run_preparation(config, mode="inventory")
    inv_msg = str(inv_exc.value)
    assert "build_context_not_current:build-stale" in inv_msg
    assert f"source={source}" in inv_msg
    assert "status=failed" in inv_msg
    assert "missing simpo_pb.h" in inv_msg
    assert "共 1 条" in inv_msg

    # Provider error on a TU must still block.
    class FailingFactIndex(StaleTuIndex):
        def get_build_contexts(self):
            return [
                {
                    "build_context_id": "build-err",
                    "source": str(source),
                    "status": "indexed",
                    "dependencies_complete": True,
                }
            ]

        def get_compilation_facts(self, build, *, kinds=()):
            raise RuntimeError("sqlite read error")

    monkeypatch.setattr("zscope.retrieval.code_index.CodeIndex", FailingFactIndex)
    with pytest.raises(ValueError, match="function_inventory_unavailable:build-err:RuntimeError"):
        run_preparation(config, mode="inventory")

    # Zero complete symbols across all TUs must still block.
    class AllIncompleteIndex(StaleTuIndex):
        def get_build_contexts(self):
            return [
                {
                    "build_context_id": "build-only",
                    "source": str(source),
                    "status": "indexed",
                    "dependencies_complete": True,
                }
            ]

        def get_compilation_facts(self, build, *, kinds=()):
            return [bad_row]

    monkeypatch.setattr("zscope.retrieval.code_index.CodeIndex", AllIncompleteIndex)
    with pytest.raises(
        ValueError,
        match="native 接口目录未找到任何完整函数实例.*program_facts_cfg_incomplete:build-only:c:@F@healthy",
    ):
        run_preparation(config, mode="inventory")


def test_discovery_degrades_on_function_gaps_but_blocks_tu_and_declared_root_gaps(
    project, monkeypatch
):
    from types import SimpleNamespace
    from zscope.orchestration.primitive_discovery import discover_project_primitives
    from zscope.semantics.contracts import ContractRegistry
    from zscope.semantics.models import LocalPatternSemantics

    source = project.root / "unit.c"
    source.write_text(
        "int healthy(void) { return 0; }\n"
        "int bad_cfg(void) { return 1; }\n"
        "int dup_fn(void) { return 2; }\n",
        encoding="utf-8",
    )
    facts_rows = [
        _synthetic_program_function(source, name="healthy", usr="c:@F@healthy", line=1, end_line=1),
        _synthetic_program_function(
            source, name="bad_cfg", usr="c:@F@bad_cfg", line=2, end_line=2, complete=False
        ),
        _synthetic_program_function(source, name="dup_fn", usr="c:@F@dup_fn", line=3, end_line=3),
        _synthetic_program_function(source, name="dup_fn", usr="c:@F@dup_fn", line=3, end_line=3),
        {
            "kind": "program_access",
            "owner": {
                "usr": "c:@F@orphan_fn",
                "name": "orphan_fn",
                "file": str(source),
                "line": 1,
            },
        },
    ]

    class FakeIndex:
        def __init__(self, contexts, rows):
            self._contexts = contexts
            self._rows = rows

        def get_build_contexts(self):
            return list(self._contexts)

        def get_compilation_facts(self, build, *, kinds=()):
            if "macro" in kinds:
                return []
            return [row for row in self._rows if row["kind"] in kinds]

    monkeypatch.setattr(
        "zscope.retrieval.build_context.context_input_status", lambda context: "current"
    )
    monkeypatch.setattr(
        "zscope.orchestration.instance_semantics_context._native_inputs_current",
        lambda context: True,
    )
    monkeypatch.setattr(
        "zscope.orchestration.primitive_discovery.freeze_instance_context",
        lambda **kwargs: SimpleNamespace(
            unavailable={},
            snapshots={
                scope.identity: SimpleNamespace(scope=scope) for scope in kwargs["scopes"]
            },
        ),
    )
    monkeypatch.setattr(
        "zscope.orchestration.primitive_discovery.materialize_effect_semantics",
        lambda snapshot: (LocalPatternSemantics(contracts=ContractRegistry()), {}),
    )
    monkeypatch.setattr(
        "zscope.orchestration.primitive_contract_proposals.propose_contracts",
        lambda *args, **kwargs: (list(kwargs.get("existing") or []), {"schema": "synthetic", "errors": []}),
    )

    project.post("/api/semantics/declare", {**base(project), "declaration": "none_known"})
    config = ConfigLoader.load(str(project.config_path), read_only=True)
    ok_context = [
        {
            "build_context_id": "build-a",
            "source": str(source),
            "status": "indexed",
            "dependencies_complete": True,
        }
    ]
    result = discover_project_primitives(config, FakeIndex(ok_context, facts_rows))
    receipt = result["receipt"]
    assert receipt["unique_function_instances"] == 4
    assert receipt["analyzed_function_instances"] == 1
    assert receipt["skipped_function_instances"] == 3
    assert receipt["blocking_coverage_gaps"] == []
    expected_function_gaps = {
        "program_facts_cfg_incomplete:build-a:c:@F@bad_cfg",
        "program_facts_duplicate_bodies:build-a:c:@F@dup_fn:count=2",
        "program_facts_missing_body:build-a:c:@F@orphan_fn",
    }
    assert expected_function_gaps.issubset(set(receipt["coverage_gaps"]))
    status = project.status()
    assert status["stage"] == "ready"
    assert status["automatic_ready"] is True
    assert status["can_complete"] is False
    assert status["receipt"]["skipped_function_instances"] == 3
    assert status["coverage_gap_count"] == len(receipt["coverage_gaps"])

    # A declared primitive root whose function was skipped must enter blocking_coverage_gaps.
    doc = project.read()[1]
    root_row = candidate(project.root, "project:primitive:bad_cfg")
    root_row.update(primitive=True, basis="expected_contract", status="pending", variants=[])
    root_row["selector"] = {
        "kind": "function",
        "name": "bad_cfg",
        "usr": "c:@F@bad_cfg",
        "signature": "int (void)",
        "file": "unit.c",
    }
    doc["interfaces"] = [root_row]
    doc["discovery_receipt"]["declaration"] = "custom"
    ProjectSemanticsStore(project.location()).write(doc)
    root_result = discover_project_primitives(config, FakeIndex(ok_context, facts_rows))
    assert "configured_primitive_not_resolved:project:primitive:bad_cfg" in (
        root_result["receipt"]["blocking_coverage_gaps"]
    )
    blocked_status = project.status()
    assert blocked_status["ready"] is False
    assert blocked_status["can_complete"] is False

    class TwoBuilds(FakeIndex):
        def get_compilation_facts(self, build, *, kinds=()):
            rows = super().get_compilation_facts(build, kinds=kinds)
            if build == "build-b":
                return [{**row, "complete": True} if row.get("owner", {}).get("name") == "bad_cfg"
                        else row for row in rows]
            return rows

    two = TwoBuilds([*ok_context, {**ok_context[0], "build_context_id": "build-b"}], facts_rows)
    mixed = discover_project_primitives(config, two)["receipt"]
    assert "configured_primitive_incomplete:project:primitive:bad_cfg:build-a:c:@F@bad_cfg" in mixed["blocking_coverage_gaps"]
    bound = project.read()[1]["interfaces"][0]
    assert [variant["build_context_id"] for variant in bound["variants"]] == ["build-b"]
    assert project.status()["can_complete"] is False

    doc = project.read()[1]
    doc["interfaces"][0]["selector"]["build_context_id"] = "build-b"
    ProjectSemanticsStore(project.location()).write(doc)
    assert discover_project_primitives(config, two)["receipt"]["blocking_coverage_gaps"] == []

    # TU-level non-current context must still hard-fail discovery with actionable details.
    bad_tu_contexts = [
        *ok_context,
        {
            "build_context_id": "build-broken",
            "source": str(source),
            "status": "failed",
            "dependencies_complete": False,
            "failure": {
                "code": "native_extraction_failed",
                "reason": "fatal error: 'simpo_pb.h' file not found",
            },
        },
    ]
    with pytest.raises(ValueError) as exc_info:
        discover_project_primitives(config, FakeIndex(bad_tu_contexts, facts_rows))
    msg = str(exc_info.value)
    assert "build_context_not_current:build-broken" in msg
    assert f"source={source}" in msg
    assert "status=failed" in msg
    assert "dependencies_complete=False" in msg
    assert "simpo_pb.h" in msg
    assert "1 total" in msg

    # Zero complete functions must still hard-fail discovery.
    only_bad_rows = [row for row in facts_rows if row.get("owner", {}).get("name") != "healthy"]
    with pytest.raises(ValueError, match="no complete native function instances were available"):
        discover_project_primitives(config, FakeIndex(ok_context, only_bad_rows))


@pytest.mark.skipif(
    not os.environ.get("Z_SCOPE_TEST_CLANG_INDEXER"), reason="Requires matching Linux native tool"
)
@pytest.mark.parametrize("legacy", [False, pytest.param(True, marks=pytest.mark.skipif(
    not os.environ.get("Z_SCOPE_TEST_LEGACY_OWNER_INDEXER"), reason="requires legacy macro-owner indexer"))])
def test_real_native_single_line_macro_two_functions_and_multiline_signature(project, legacy):
    from zscope.orchestration.primitive_discovery import (
        _stream_function_work,
        discover_project_primitives,
    )
    from zscope.orchestration.primitive_preparation import _stream_symbol_inventory
    from zscope.retrieval.code_index import CodeIndex
    from zscope.retrieval.instance_index import InstanceScope, ScopedCodeIndex

    source = project.root / "unit.c"
    source.write_text(
        "#include <stdlib.h>\n"
        "struct IDopraNtsMsg { int kind; };\n"
        "static int g_notify_count = 0;\n"
        "static void notify_change(void) { g_notify_count++; }\n"
        "#define DEFINE_SMP_ACCESS_INTFACE(type, name) \\\n"
        "  static type *g_##name = 0; \\\n"
        "  type *SMP_Get##name(void) { return g_##name; } \\\n"
        "  void SMP_Set##name(type *p) { g_##name = p; notify_change(); }\n"
        "DEFINE_SMP_ACCESS_INTFACE(struct IDopraNtsMsg, IDopraNtsMsg)\n"
        "static void *\n"
        "multiline_alloc(unsigned long n) {\n"
        "  return malloc(n);\n"
        "}\n",
        encoding="utf-8",
    )
    project.post("/api/semantics/declare", {**base(project), "declaration": "none_known"})
    config = ConfigLoader.load(str(project.config_path), read_only=True)
    config.indexing.backend = "clang"
    config.indexing.clang_frontend = "batch"
    config.indexing.clang_indexer_path = os.environ[
        "Z_SCOPE_TEST_LEGACY_OWNER_INDEXER" if legacy else "Z_SCOPE_TEST_CLANG_INDEXER"
    ]
    index = CodeIndex(
        project.root,
        config.project.compile_commands_path,
        source_root=project.root,
        indexing_config=config.indexing,
        wait_for_cpg=True,
        defer_svf=True,
    )
    try:
        build = index.get_build_contexts()[0]["build_context_id"]

        # 1. Inventory and discovery work streams both succeed with zero gaps.
        inv_rows, inv_gaps = _stream_symbol_inventory(index, project.root, target_id="main")
        if legacy:
            _, discovery_gaps, _, _ = _stream_function_work(index, project.root)
            for name in ("SMP_GetIDopraNtsMsg", "SMP_SetIDopraNtsMsg"):
                usr = "c:@F@" + name
                assert f"ambiguous_program_access_owner:{build}:{usr}" in discovery_gaps
                for symbol in (name, usr):
                    for file_arg, context in (("", build), ("unit.c", ""), ("", "")):
                        facts = index.get_function_program_facts(symbol, file_arg, build_context_id=context)
                        assert facts["complete"] is False, (symbol, file_arg, context, facts)
                        assert facts["reason"] == "ambiguous_program_access_owner", (symbol, facts)
                        assert facts["accesses"] == [] and facts["events"] == []
            return
        assert inv_gaps == [], inv_gaps
        inv_by_name = {row["name"]: row for row in inv_rows}
        assert "SMP_GetIDopraNtsMsg" in inv_by_name
        assert "SMP_SetIDopraNtsMsg" in inv_by_name
        assert inv_by_name["SMP_GetIDopraNtsMsg"]["usr"] != inv_by_name["SMP_SetIDopraNtsMsg"]["usr"]

        _, work_gaps, work, _ = _stream_function_work(index, project.root)
        assert work_gaps == [], work_gaps
        work_names = {item[3] for item in work[build]}
        assert {"SMP_GetIDopraNtsMsg", "SMP_SetIDopraNtsMsg", "multiline_alloc"} <= work_names

        # 2. Exact AST ownership separates program_access and call rows for getter vs setter.
        get_usr = inv_by_name["SMP_GetIDopraNtsMsg"]["usr"]
        set_usr = inv_by_name["SMP_SetIDopraNtsMsg"]["usr"]
        get_facts = index.get_function_program_facts(get_usr, "", build_context_id=build)
        set_facts = index.get_function_program_facts(set_usr, "", build_context_id=build)
        assert get_facts["complete"] is True and len(get_facts["functions"]) == 1
        assert set_facts["complete"] is True and len(set_facts["functions"]) == 1
        assert [row["access_kind"] for row in get_facts["accesses"]] == ["read"]
        assert [row["access_kind"] for row in set_facts["accesses"]] == ["write"]

        # Bare-name queries also resolve cleanly without ambiguity.
        assert index.get_function_program_facts("SMP_GetIDopraNtsMsg", "", build_context_id=build)["complete"] is True
        assert index.get_function_program_facts("SMP_SetIDopraNtsMsg", "", build_context_id=build)["complete"] is True

        call_rows = index.get_compilation_facts(build, kinds=("call",))
        notify_calls = [
            row for row in call_rows if (row.get("target") or {}).get("name") == "notify_change"
        ]
        assert len(notify_calls) == 1
        assert (notify_calls[0].get("owner") or {}).get("usr") == set_usr

        # 3. Multi-line signature owner.line stays aligned across program_function and call rows.
        multi_usr = inv_by_name["multiline_alloc"]["usr"]
        multi_fn_rows = index.get_compilation_facts(
            build, symbol=multi_usr, kinds=("program_function",)
        )
        multi_call_rows = [
            row for row in call_rows if (row.get("owner") or {}).get("usr") == multi_usr
        ]
        assert len(multi_fn_rows) == 1 and len(multi_call_rows) == 1
        assert multi_fn_rows[0]["owner"]["line"] == multi_call_rows[0]["owner"]["line"]

        scoped = ScopedCodeIndex(
            index,
            InstanceScope(
                build_context_id=build,
                usr=multi_usr,
                identity=f"{build}:{multi_usr}",
                source=str(source),
                function_names=("multiline_alloc",),
            ),
        )
        callees = scoped.get_callees("multiline_alloc")
        assert any(item.get("name") == "malloc" for item in callees), callees

        # 4. Full discovery completes cleanly with zero skipped functions.
        result = discover_project_primitives(config, index)
        assert result["receipt"]["skipped_function_instances"] == 0
    finally:
        index.close()


def test_legacy_aliased_program_function_rows_disambiguate_by_callable(tmp_path):
    from zscope.retrieval.clang_backend import ClangBackend
    from zscope.retrieval.instance_index import InstanceScope, ScopedCodeIndex

    source = tmp_path / "macro.c"
    source.write_text("int a(void){return 0;}\n", encoding="utf-8")
    getter = {
        "kind": "program_function",
        "complete": True,
        "owner": {"usr": "c:@F@SMP_GetX", "name": "SMP_GetX", "file": str(source), "line": 1},
        "callable": {
            "usr": "c:@F@SMP_GetX",
            "name": "SMP_GetX",
            "qualified_name": "SMP_GetX",
            "canonical_signature": "void *(void)",
        },
        "events": [],
    }
    setter_aliased = {
        "kind": "program_function",
        "complete": True,
        # Simulates legacy v1.3.6 native output where owner was aliased to the getter.
        "owner": {"usr": "c:@F@SMP_GetX", "name": "SMP_GetX", "file": str(source), "line": 1},
        "callable": {
            "usr": "c:@F@SMP_SetX",
            "name": "SMP_SetX",
            "qualified_name": "SMP_SetX",
            "canonical_signature": "void (void *)",
        },
        "events": [],
    }

    class FakeDb:
        def get_build_context(self, build_id):
            return {
                "build_context_id": build_id,
                "source": str(source),
                "status": "indexed",
                "dependencies_complete": True,
            }

        def get_compilation_facts(self, build_id, *, symbol="", file_path="", kinds=()):
            rows = [getter, setter_aliased]
            if not symbol:
                return rows
            if symbol == "c:@F@SMP_GetX" or symbol == "SMP_GetX":
                return rows
            return []

    backend = object.__new__(ClangBackend)
    backend._db = FakeDb()

    for query, expected_usr in (
        ("c:@F@SMP_GetX", "c:@F@SMP_GetX"),
        ("c:@F@SMP_SetX", "c:@F@SMP_SetX"),
        ("SMP_GetX", "c:@F@SMP_GetX"),
        ("SMP_SetX", "c:@F@SMP_SetX"),
    ):
        facts = backend.get_function_program_facts(query, "", build_context_id="build-legacy")
        assert facts["complete"] is True, (query, facts)
        assert len(facts["functions"]) == 1
        assert facts["functions"][0]["callable"]["usr"] == expected_usr

    class FakeCodeIndex:
        def get_build_context(self, build_id):
            return FakeDb().get_build_context(build_id)

        def get_build_contexts(self, file_path=""):
            return [FakeDb().get_build_context("build-legacy")]

        def get_compilation_facts(self, build_id, *, symbol="", file_path="", kinds=()):
            return [getter, setter_aliased] if "program_function" in kinds else []

    scoped = ScopedCodeIndex(
        FakeCodeIndex(),
        InstanceScope(
            build_context_id="build-legacy",
            usr="c:@F@SMP_GetX",
            identity="build-legacy:c:@F@SMP_GetX",
            source=str(source),
            function_names=("SMP_GetX",),
        ),
    )
    scoped._receipt_scope_problem = lambda: ""  # type: ignore[method-assign]
    listed = scoped.list_function_instances()
    assert {(item.usr, item.function_names) for item in listed} == {
        ("c:@F@SMP_GetX", ("SMP_GetX",)),
        ("c:@F@SMP_SetX", ("SMP_SetX",)),
    }


def test_svf_indexing_config_changes_do_not_invalidate_project_inputs(tmp_path):
    """Tuning indexing.svf (e.g. exclusive_pools) must not force primitive rediscovery."""
    from zscope.config.semantics_workflow import _inputs_match, project_inputs

    cfg = tmp_path / "zscope.yaml"
    (tmp_path / "a.c").write_text("int main(void) { return 0; }\n", encoding="utf-8")
    cfg.write_text(
        "config_version: 3\n"
        "llms:\n"
        "  default:\n"
        "    base_urls: ['https://example.invalid/v1']\n"
        "    models: ['m']\n"
        "    api_key: 'k'\n"
        "project:\n"
        "  language: c_cpp\n"
        "  platform: linux_user\n"
        "  targets:\n"
        "    - id: main\n"
        "      compile_commands: compile_commands.json\n",
        encoding="utf-8",
    )
    before = project_inputs(tmp_path, cfg)

    cfg.write_text(
        cfg.read_text(encoding="utf-8")
        + "indexing:\n"
        "  svf:\n"
        "    exclusive_pools:\n"
        "      - name: tool_a\n"
        "        paths: ['a.c']\n",
        encoding="utf-8",
    )
    after = project_inputs(tmp_path, cfg)
    assert before == after
    assert _inputs_match(before, after)

    legacy_snapshot = {
        **before,
        "configuration": {
            **before["configuration"],
            "indexing": {"svf": {"scope": "entry"}},
        },
    }
    assert _inputs_match(legacy_snapshot, after)


def test_primitive_tasks_closes_sqlite_connections_without_fd_leak(tmp_path):
    import os
    from zscope.orchestration.primitive_tasks import PrimitiveTasks

    cfg = tmp_path / "zscope.yaml"
    cfg.write_text("config_version: 3\n", encoding="utf-8")
    tasks = PrimitiveTasks(cfg)
    with tasks.connection() as con:
        con.execute("SELECT 1")
    before = len(os.listdir("/proc/self/fd"))
    for _ in range(40):
        tasks.list()
        tasks.has_active()
    after = len(os.listdir("/proc/self/fd"))
    assert after - before <= 2


def test_discovery_current_reports_not_run_for_empty_receipt(tmp_path):
    from zscope.config.semantics_workflow import discovery_current

    current, reason = discovery_current({"discovery_receipt": {}}, tmp_path)
    assert current is False
    assert "尚未执行" in reason
    assert "不属于当前工程" not in reason


def test_preparation_progress_hook_forwards_indexing_phases_and_progress():
    from zscope.orchestration.jobs.scheduler_hook import (
        bind_active_job_hook,
        report_job_phase,
        report_job_progress,
    )
    from zscope.orchestration.primitive_preparation import _PreparationProgressHook

    events = []
    hook = _PreparationProgressHook(lambda stage, **details: events.append((stage, details)))
    with bind_active_job_hook(hook):
        report_job_phase("indexing_clang_import", message="importing 10 tus", total=10, unit="tus")
        report_job_progress(completed=10, total=10, active=0, unit="tus", force=True)
    assert any(
        stage == "preparing_index" and d.get("phase") == "indexing_clang_import"
        for stage, d in events
    )
    assert any(
        stage == "preparing_index" and d.get("completed") == 10 and d.get("total") == 10
        for stage, d in events
    )


def test_roots_digest_ignores_pair_order_and_snapshot_cache_invalidates_on_edit(project):
    from zscope.config.semantics_workflow import roots_digest
    from zscope.web.semantics_service import SemanticsService

    svc = project
    semantics = svc.location()
    assert semantics is not None
    doc_a = {
        "interfaces": [
            {
                "id": "project:primitive:alloc1",
                "primitive": True,
                "status": "pending",
                "selector": {"kind": "function", "name": "my_alloc", "file": "a.c"},
                "basis": "expected_contract",
                "effects": [],
                "cases": [],
                "otherwise": "unknown",
                "pairs": ["project:primitive:z_free", "project:primitive:a_clear_free"],
                "derived_from": ["builtin:malloc", "builtin:calloc"],
            }
        ]
    }
    doc_b = {
        "interfaces": [
            {
                **doc_a["interfaces"][0],
                "pairs": ["project:primitive:a_clear_free", "project:primitive:z_free"],
                "derived_from": ["builtin:calloc", "builtin:malloc"],
            }
        ]
    }
    assert roots_digest(doc_a) == roots_digest(doc_b)

    _, d1, v1, _ = svc.snapshot(copy=False)
    _, d2, v2, _ = svc.snapshot(copy=False)
    assert v1 == v2
    assert d1 is d2
    # External edit must invalidate snapshot cache immediately.
    semantics.write_text("# external comment\n" + semantics.read_text(encoding="utf-8"), encoding="utf-8")
    _, d3, v3, _ = svc.snapshot(copy=False)
    assert v3 != v1
    assert d3 is not d1


def test_configured_discovery_contracts_prunes_unrelated_pending_rows(tmp_path: Path) -> None:
    from zscope.orchestration.primitive_discovery import _configured_discovery_contracts

    def _iface(identifier: str, name: str, status: str, *, pairs=None, derived_from=None, domain="resource"):
        return {
            "id": identifier,
            "primitive": status == "confirmed",
            "status": status,
            "selector": {"kind": "function", "name": name, "file": "src/mem.c"},
            "variants": [
                {
                    "build_context_id": "ctx-1",
                    "usr": f"c:@F@{name}",
                    "file": "src/mem.c",
                    "line": 10,
                    "target_id": "t1",
                }
            ],
            "basis": "external_model",
            "effects": [
                {
                    "domain": domain,
                    "role": "allocator" if "alloc" in name else "deallocator",
                    "operation": "allocator" if "alloc" in name else "deallocator",
                    "carrier": {"root": "return" if "alloc" in name else "argument", "index": None if "alloc" in name else 0, "steps": []},
                    "resource_family": "custom_heap",
                    "strength": "must_under_guard",
                }
            ],
            "cases": [{"when": {"op": "true"}, "effect": "applies"}],
            "otherwise": "unknown",
            "pairs": list(pairs or []),
            "derived_from": list(derived_from or []),
            "evidence_summary": f"summary for {name}",
            "evidence_digest": "a" * 64,
            "evidence_ref": "ev#1",
        }

    confirmed_free = _iface("project:free_root", "my_free", "confirmed")
    pending_pair_target = _iface("project:pending_pair", "my_clear_free", "pending")
    # Unrelated pending rows must be ignored completely rather than deep-copied
    # and validated on every build context.
    unrelated_pending = _iface(
        "project:unrelated_pending", "my_noise_alloc", "pending", domain="must_not_be_validated"
    )
    candidate = _iface(
        "project:alloc_root",
        "my_alloc",
        "pending",
        pairs=["project:free_root", "project:pending_pair"],
    )
    doc = {
        "schema_version": "zscope.project-semantics.v1",
        "interfaces": [confirmed_free, pending_pair_target, unrelated_pending],
        "dispatchers": [],
        "function_pointer_bindings": [],
        "discovery_receipt": {},
    }
    contracts = _configured_discovery_contracts(doc, [candidate], "ctx-1")
    names = {c.symbol.name for c in contracts}
    assert names == {"my_alloc"}
    assert "my_noise_alloc" not in names


def test_discovery_evidence_and_human_receipt_stream_without_mutation(tmp_path: Path) -> None:
    import json
    from zscope.config.project_semantics import canonical_digest
    from zscope.orchestration.primitive_discovery import (
        _human_discovery_receipt,
        _write_discovery_evidence,
    )

    receipt = {
        "workflow": {"schema": "zscope.semantics-workflow.v1", "roots_digest": "abc"},
        "native_discovery_diagnostics": [{"code": "d1"}, {"code": "d2"}],
        "contract_proposals": {
            "schema": "v1",
            "eligible": 3,
            "reviewed": 2,
            "cache_hits": 1,
            "requests": 1,
            "policy": "strict",
            "errors": ["e1"],
            "raw_payload": [{"big": True}],
        },
        "function_fact_summaries": [{"usr": "c:@F@a", "fact_digest": "1"}, {"usr": "c:@F@b", "fact_digest": "2"}],
        "coverage_gaps": [f"gap:{i}" for i in range(60)],
    }
    llm_audit = {"policy": "ambiguous_only_human_final", "reviewed": 1}
    rel = _write_discovery_evidence(
        tmp_path,
        receipt=receipt,
        interfaces=[],
        dispatchers=[],
        pointer_bindings=[],
        llm_audit=llm_audit,
    )
    evidence_path = tmp_path / rel
    assert evidence_path.exists()
    loaded = json.loads(evidence_path.read_text(encoding="utf-8"))
    assert evidence_path.stem == "discovery-" + canonical_digest(loaded)
    assert evidence_path.read_bytes() == json.dumps(
        loaded, sort_keys=True, ensure_ascii=False, separators=(",", ":")
    ).encode("utf-8")

    human = _human_discovery_receipt(receipt)
    assert human["native_discovery_diagnostic_count"] == 2
    assert human["function_fact_summary_count"] == 2
    assert human["function_fact_summary_digest"] == canonical_digest(receipt["function_fact_summaries"])
    assert human["workflow_digest"] == canonical_digest(receipt["workflow"])
    assert human["coverage_gap_count"] == 60
    assert human["coverage_gaps_truncated"] is True
    assert len(human["coverage_gaps"]) == 50
    assert human["contract_proposals"]["errors"] == 1
    assert human["contract_proposals"]["cache_hits"] == 1
    assert "raw_payload" not in human["contract_proposals"]
    # Input receipt must not be mutated in place.
    assert "function_fact_summaries" in receipt
    assert "workflow" in receipt


def test_interrupted_evidence_write_never_publishes_partial_archive(tmp_path, monkeypatch):
    def interrupted(payload, *, write):
        write(b"{")
        raise OSError("interrupted write")

    monkeypatch.setattr(
        "zscope.orchestration.primitive_discovery.streaming_canonical_digest", interrupted
    )
    with pytest.raises(OSError, match="interrupted write"):
        _write_discovery_evidence(
            tmp_path, receipt={}, interfaces=[], dispatchers=[], pointer_bindings=[]
        )
    assert not list((tmp_path / ".zscope" / "semantics").iterdir())


def test_evidence_payload_omits_fact_summaries_in_compact_cache_while_verifying_digest(tmp_path: Path) -> None:
    import json
    from zscope.config.project_semantics import ProjectSemanticsError, canonical_digest
    from zscope.config.semantics_workflow import evidence_payload

    ev_dir = tmp_path / ".zscope_snapshots" / "semantics"
    ev_dir.mkdir(parents=True)
    full = {
        "schema": "zscope.primitive-discovery-evidence.v1",
        "receipt": {
            "workflow": {"schema": "zscope.semantics-workflow.v1"},
            "function_fact_summaries": [{"usr": "c:@F@foo", "fact_digest": "1"}],
            "blocking_coverage_gaps": [],
        },
        "interfaces": [{"id": "project:foo"}],
        "dispatchers": [],
        "function_pointer_bindings": [],
        "llm_audit": {},
    }
    digest = canonical_digest(full)
    ref = f".zscope_snapshots/semantics/discovery-{digest}.json"
    ev_path = tmp_path / ref
    ev_path.write_text(json.dumps(full), encoding="utf-8")

    compact = evidence_payload(tmp_path, ref, copy=False, include_fact_summaries=False)
    assert "function_fact_summaries" not in compact["receipt"]
    assert compact["interfaces"] == [{"id": "project:foo"}]

    full_loaded = evidence_payload(tmp_path, ref, copy=False, include_fact_summaries=True)
    assert full_loaded["receipt"]["function_fact_summaries"] == [{"usr": "c:@F@foo", "fact_digest": "1"}]

    # Tampering with function_fact_summaries must still fail digest verification.
    tampered = {**full, "receipt": {**full["receipt"], "function_fact_summaries": [{"usr": "c:@F@bar"}]}}
    ev_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(ProjectSemanticsError):
        evidence_payload(tmp_path, ref, copy=False, include_fact_summaries=False)



@pytest.mark.parametrize("explicit", [False, True])
def test_mcp_review_previews_effects_and_preserves_long_note(project, monkeypatch, explicit):
    from zscope.mcp.assistant import AssistantProvider
    from zscope.mcp.assistant_reviews import FORM

    row = candidate(project.root)
    row["cases"][0]["effect"] = "unknown"
    synthetic_receipt(project, monkeypatch, [row])
    saved = project.read()[1]["interfaces"][0]
    item = {
        "collection": "interfaces", "id": row["id"], "decision": "confirmed",
        "row_version": canonical_digest(saved), "reason": "证" * 8000 + "末尾依据",
    }
    if explicit:
        item["cases"] = [{
            "when": {"op": "compare", "left": {"kind": "return"}, "operator": "!=",
                     "right": {"kind": "literal", "value": None}},
            "effect": "applies",
        }]
    library = ProjectLibrary(project.root.parent / "projects.json")
    provider = AssistantProvider(library)
    try:
        args = {**base(project), "items": [item], "project_id": library.list()["projects"][0]["project_id"]}
        schema = next(t["inputSchema"] for t in provider.list_tools() if t["name"] == "zscope.semantics.review")
        assert schema["properties"]["preview"]["type"] == "boolean"
        request = provider.call_tool("semantics.review", args)
        assert not request["success"] and request["code"] == "human_confirmation_required"
        assert project.read()[1]["interfaces"][0] == saved
        forms = []

        def user_selects_one(form):
            forms.append(form)
            return {"action": "accept", "content": {"item_1": True}}

        context = FORM.set(("session", user_selects_one))
        try:
            preview = provider.call_tool("semantics.review", {**args, "preview": True})
            assert preview["success"] and not preview["saved"], preview
            assert project.read()[1]["interfaces"][0] == saved
            confirm = {"project_id": args["project_id"], "review_id": preview["confirmation"]["review_id"]}
            result = provider.call_tool("semantics.confirm_review", confirm)
            assert provider.call_tool("semantics.confirm_review", confirm) == result
        finally:
            FORM.reset(context)
        assert len(forms) == 1
        option = forms[0]["requestedSchema"]["properties"]["item_1"]
        assert option["default"] is False
        assert ("每次调用都生效" in option["description"]) is not explicit
        change, = preview["review_conditions"]
        assert change["before"] == saved["cases"]
        assert change["auto_promoted"] is not explicit
        assert change["after"] == item.get("cases", [{"when": {"op": "true"}, "effect": "applies"}])
        assert result["success"] and result["saved"], result
        assert result["review_conditions"] == preview["review_conditions"]
        updated = project.read()[1]["interfaces"][0]
        assert updated["cases"] == change["after"]
        assert updated["review_note"] == item["reason"]
        repeated = provider.call_tool("semantics.review", {
            **args, **base(project), "preview": True,
            "items": [{**item, "row_version": canonical_digest(updated)}],
        })
        assert repeated["state"] == "unchanged" and "confirmation" not in repeated
    finally:
        provider.close()


def test_nested_semantics_uses_project_evidence_and_preserves_edits(project, monkeypatch):
    from zscope.config.semantics_workflow import REVIEW_POLICY

    rows = [candidate(project.root, "project:auto"), candidate(project.root, "project:edited")]
    synthetic_receipt(project, monkeypatch, rows)
    document = project.read()[1]
    document["interfaces"][1]["review_note"] = "保留人工编辑"
    nested = project.root / "conf" / "nested.yaml"
    nested.parent.mkdir()
    store = ProjectSemanticsStore(nested)
    store.write(document)
    stats = store.merge_discovery(
        project_root=project.root, interfaces=[],
        receipt={**document["discovery_receipt"], "review_policy": REVIEW_POLICY},
    )
    assert stats["stale"] == 1
    remaining, = store.read()["interfaces"]
    assert remaining["id"] == "project:edited" and remaining["status"] == "stale"


def test_latest_inventory_skips_failed_and_unrelated_tasks(project):
    tasks = project.tasks
    assert tasks.latest_completed_inventory() is None
    with tasks.connection() as con:
        for task_id, mode, status in [
            ("first", "inventory", "completed"),
            ("latest", "inventory", "completed"),
            ("failed", "inventory", "failed"),
            ("other", "discovery", "completed"),
        ]:
            task = {"id": task_id, "mode": mode, "status": status}
            con.execute("INSERT INTO tasks(id, data) VALUES (?, ?)", (task_id, json.dumps(task)))
    assert tasks.latest_completed_inventory()["id"] == "latest"


@pytest.mark.parametrize("count", [49, 50, 51])
def test_inventory_lookup_does_not_depend_on_history_window(project, monkeypatch, count):
    monkeypatch.setattr("zscope.config.semantics_workflow._discovery_context_current", lambda *a, **kw: True)
    with project.tasks.connection() as con:
        path = project.tasks.directory / "inventory.json"
        path.write_text(json.dumps({
            "snapshot": {"contexts": [{}], "inputs": project_inputs(project.root, project.config_path)},
            "symbols": [{"name": "allocate", "id": "one"}],
        }))
        for i in range(count + 1):
            task = {"id": str(i), "mode": "discovery" if i else "inventory", "status": "completed",
                    "result_ref": path.relative_to(project.root).as_posix()}
            con.execute("INSERT INTO tasks(id, data) VALUES (?, ?)", (str(i), json.dumps(task)))
    status = project.status()
    assert status["task_total"] == count + 1
    assert status["tasks_truncated"] == (count >= 50)
    code, data = project.get("/api/semantics/symbols")
    assert code == 200 and data["current"] and data["total"] == 1, data


def test_review_allows_rejecting_stale_rows_and_promotes_unknown_discovery_placeholder(
    project, monkeypatch
):
    from zscope.config.project_semantics import ProjectSemanticsStore, canonical_digest

    unknown_row = candidate(project.root, "project:factory_alloc")
    unknown_row["cases"] = [{"when": {"op": "true"}, "effect": "unknown"}]
    synthetic_receipt(project, monkeypatch, [unknown_row])

    # Inject a stale row absent from current evidence (simulating a superseded
    # LLM proposal left behind by an earlier discovery round).
    store = ProjectSemanticsStore(project.location())
    doc = store.read(allow_unbound_primitive_proposals=True)
    stale_row = deepcopy(unknown_row)
    stale_row["id"] = "project:function:old_superseded:deadbeef1234"
    stale_row["primitive"] = False
    stale_row["status"] = "stale"
    stale_row["evidence_digest"] = "0" * 64
    doc["interfaces"].append(stale_row)
    store.write(doc)

    _, doc_now, version, _ = project.snapshot(copy=False)
    ev_ver = doc_now["discovery_receipt"].get("evidence_ref", "")
    stale_now = next(r for r in doc_now["interfaces"] if r["id"] == stale_row["id"])
    target_now = next(r for r in doc_now["interfaces"] if r["id"] == unknown_row["id"])

    # Confirming a stale row without current evidence MUST still fail (409).
    code_confirm_stale, _ = project.post(
        "/api/semantics/review",
        {
            "version": version,
            "evidence_version": ev_ver,
            "items": [
                {
                    "collection": "interfaces",
                    "id": stale_now["id"],
                    "row_version": canonical_digest(stale_now),
                    "decision": "confirmed",
                    "reason": "should fail",
                }
            ],
        },
    )
    assert code_confirm_stale == 409

    # Rejecting the stale row AND confirming the unknown-placeholder row MUST succeed (200).
    code_ok, payload_ok = project.post(
        "/api/semantics/review",
        {
            "version": version,
            "evidence_version": ev_ver,
            "items": [
                {
                    "collection": "interfaces",
                    "id": stale_now["id"],
                    "row_version": canonical_digest(stale_now),
                    "decision": "rejected",
                    "reason": "superseded by current discovery round",
                },
                {
                    "collection": "interfaces",
                    "id": target_now["id"],
                    "row_version": canonical_digest(target_now),
                    "decision": "confirmed",
                    "reason": "verified genuine allocator wrapper",
                },
            ],
        },
    )
    assert code_ok == 200, payload_ok
    updated = store.read(allow_unbound_primitive_proposals=True)
    updated_by_id = {r["id"]: r for r in updated["interfaces"]}
    assert updated_by_id[stale_now["id"]]["status"] == "rejected"
    assert updated_by_id[target_now["id"]]["status"] == "confirmed"
    assert updated_by_id[target_now["id"]]["cases"] == [{"when": {"op": "true"}, "effect": "applies"}]
    code_done, done_payload = project.post("/api/semantics/complete", base(project))
    assert code_done == 200 and done_payload["ready"] is True


def test_unresolved_confirmed_primitive_surfaces_in_todo_and_can_be_rejected(
    project, monkeypatch
):
    from zscope.config.project_semantics import ProjectSemanticsStore, canonical_digest

    current_row = candidate(project.root, "project:current_alloc")
    old_prim_1 = deepcopy(current_row)
    old_prim_1["id"] = "project:primitive:old_toolchain_bc_0001"
    old_prim_1["primitive"] = True
    old_prim_1["basis"] = "expected_contract"
    old_prim_1["status"] = "confirmed"
    old_prim_1["selector"]["build_context_id"] = "old-rotated-build-context-1"
    old_prim_1["variants"] = [
        {**old_prim_1["variants"][0], "build_context_id": "old-rotated-build-context-1"}
    ]
    old_prim_2 = deepcopy(old_prim_1)
    old_prim_2["id"] = "project:primitive:old_toolchain_bc_0002"
    old_prim_2["selector"]["build_context_id"] = "old-rotated-build-context-2"
    old_prim_2["variants"] = [
        {**old_prim_2["variants"][0], "build_context_id": "old-rotated-build-context-2"}
    ]

    synthetic_receipt(project, monkeypatch, [current_row])
    store = ProjectSemanticsStore(project.location())
    doc = store.read(allow_unbound_primitive_proposals=True)
    doc["interfaces"].extend([old_prim_1, old_prim_2])
    store.write(doc)

    # Publish a matching discovery evidence archive with blocking_coverage_gaps
    # recording both unresolved primitives (simulating a compiler upgrade).
    blocking = [
        f"configured_primitive_not_resolved:{old_prim_1['id']}",
        f"configured_primitive_not_resolved:{old_prim_2['id']}",
    ]
    receipt = {
        "schema": "zscope.primitive-discovery.v1",
        "declaration": "custom",
        "coverage_gaps": [],
        "blocking_coverage_gaps": blocking,
        "workflow": {
            "schema": WORKFLOW_SCHEMA,
            "inputs": project_inputs(project.root, project.config_path),
            "contexts": [{"synthetic": True}],
            "roots_digest": roots_digest(doc),
            "native_tool": {},
        },
        "analyzed_function_instances": 2,
        "interface_candidates": 1,
    }
    ev_ref = _write_discovery_evidence(
        project.root,
        receipt=receipt,
        interfaces=[current_row],
        dispatchers=[],
        pointer_bindings=[],
    )
    receipt["evidence_ref"] = ev_ref
    human_receipt = _human_discovery_receipt(receipt)

    # 1. merge_discovery must mark confirmed unresolved primitives as stale.
    stats = store.merge_discovery(
        interfaces=[{**current_row, "evidence_ref": ev_ref + "#" + current_row["id"]}],
        dispatchers=[],
        pointer_bindings=[],
        receipt=human_receipt,
        allow_unbound_primitive_proposals=True,
    )
    assert stats["stale"] >= 2
    merged = store.read(allow_unbound_primitive_proposals=True)
    merged_by_id = {r["id"]: r for r in merged["interfaces"]}
    assert merged_by_id[old_prim_1["id"]]["status"] == "stale"
    assert merged_by_id[old_prim_1["id"]]["stale_reason"] == "configured_primitive_not_resolved"

    # 2. Even if an older YAML still has status="confirmed" alongside the
    # blocking gap, state="todo" must surface it, confirming must fail (409),
    # and rejecting must succeed across multiple batches (even after roots_digest
    # shifts on the first rejection).
    merged_by_id[old_prim_1["id"]]["status"] = "confirmed"
    merged_by_id[old_prim_1["id"]].pop("stale_reason", None)
    store.write(merged)
    code_list, list_payload = project.get("/api/semantics/entries", "state=todo")
    assert code_list == 200
    listed = {r["id"]: r for r in list_payload["rows"]}
    assert old_prim_1["id"] in listed
    assert listed[old_prim_1["id"]]["stale_reason"] == "configured_primitive_not_resolved"

    _, doc_now, version, _ = project.snapshot(copy=False)
    ev_ver = doc_now["discovery_receipt"].get("evidence_ref", "")
    prim1_now = next(r for r in doc_now["interfaces"] if r["id"] == old_prim_1["id"])
    code_confirm, _ = project.post(
        "/api/semantics/review",
        {
            "version": version,
            "evidence_version": ev_ver,
            "items": [
                {
                    "collection": "interfaces",
                    "id": prim1_now["id"],
                    "row_version": canonical_digest(prim1_now),
                    "decision": "confirmed",
                    "reason": "must fail without current evidence",
                }
            ],
        },
    )
    assert code_confirm == 409

    # Batch 1: reject first unresolved primitive (shifts roots_digest).
    code_reject_1, reject_payload_1 = project.post(
        "/api/semantics/review",
        {
            "version": version,
            "evidence_version": ev_ver,
            "items": [
                {
                    "collection": "interfaces",
                    "id": prim1_now["id"],
                    "row_version": canonical_digest(prim1_now),
                    "decision": "rejected",
                    "reason": "retired obsolete build_context_id primitive after toolchain upgrade",
                }
            ],
        },
    )
    assert code_reject_1 == 200, reject_payload_1
    assert reject_payload_1["ready"] is False

    # Batch 2: reject second unresolved primitive after roots_digest already shifted.
    _, doc_after_1, version_2, _ = project.snapshot(copy=False)
    prim2_now = next(r for r in doc_after_1["interfaces"] if r["id"] == old_prim_2["id"])
    code_reject_2, reject_payload_2 = project.post(
        "/api/semantics/review",
        {
            "version": version_2,
            "evidence_version": ev_ver,
            "items": [
                {
                    "collection": "interfaces",
                    "id": prim2_now["id"],
                    "row_version": canonical_digest(prim2_now),
                    "decision": "rejected",
                    "reason": "retired second obsolete build_context_id primitive",
                }
            ],
        },
    )
    assert code_reject_2 == 200, reject_payload_2
    after = store.read(allow_unbound_primitive_proposals=True)
    after_by_id = {r["id"]: r for r in after["interfaces"]}
    assert after_by_id[old_prim_1["id"]]["status"] == "rejected"
    assert after_by_id[old_prim_2["id"]]["status"] == "rejected"
    assert "stale_reason" not in after_by_id[old_prim_1["id"]]
    assert "stale_reason" not in after_by_id[old_prim_2["id"]]


def test_primitive_tasks_compacts_discovery_result_json(project, monkeypatch):
    from zscope.orchestration import primitive_tasks

    _, _, version, _ = project.snapshot(copy=False)
    config_rev = revision(project.config_path)
    task_id = "compact-discovery-task"
    task_record = {
        "id": task_id,
        "mode": "discovery",
        "status": "queued",
        "created_at": time.time(),
        "document_revision": version,
        "config_revision": config_rev,
        "stage": "queued",
    }
    with project.tasks.connection() as con:
        con.execute(
            "INSERT INTO tasks(id, request_id, payload, data) VALUES (?, ?, ?, ?)",
            (task_id, task_id, "synthetic", json.dumps(task_record, ensure_ascii=False)),
        )

    monkeypatch.setattr(
        primitive_tasks,
        "run_preparation",
        lambda config, mode, progress: {
            "receipt": {
                "evidence_ref": ".zscope_snapshots/semantics/discovery-fake.json",
                "function_fact_summaries": [{"usr": "c:@F@huge", "payload": "x" * 1024}],
                "behaviour_summaries": [{"usr": "c:@F@huge"}],
            },
            "merge": {"added": 1},
            "path": str(project.location()),
        },
    )
    project.tasks.execute(task_id)
    saved = json.loads((project.tasks.directory / f"{task_id}.json").read_text(encoding="utf-8"))
    assert saved["receipt"]["evidence_ref"] == ".zscope_snapshots/semantics/discovery-fake.json"
    assert "function_fact_summaries" not in saved["receipt"]
    assert "behaviour_summaries" not in saved["receipt"]
    assert saved["merge"] == {"added": 1}


def test_portable_bundle_native_tool_validation_and_discovery_publish(project, monkeypatch):
    from zscope.config import semantics_workflow as sw
    from zscope.orchestration import primitive_discovery as pd

    bundle = project.root.parent / "portable-bundle"
    (bundle / "bin").mkdir(parents=True)
    launcher = bundle / "bin" / "zscope-launch"
    launcher.write_bytes(b"#!/bin/sh\nexit 0\n")
    launcher.chmod(0o755)
    indexer = bundle / "bin" / "zscope-clang-indexer"
    indexer.symlink_to("zscope-launch")
    (bundle / "bundle.json").write_text(
        json.dumps(
            {
                "schema_version": "zscope.portable.v1",
                "profile": "cpp",
                "tools": {
                    "zscope-clang-indexer": "bin/zscope-clang-indexer",
                    "clangd": "bin/zscope-clang-indexer",
                    "gclang": "bin/zscope-clang-indexer",
                    "get-bc": "bin/zscope-clang-indexer",
                    "llvm-link": "bin/zscope-clang-indexer",
                    "wpa": "bin/zscope-clang-indexer",
                },
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setenv("Z_SCOPE_BUNDLE_ROOT", str(bundle))

    config = ConfigLoader.load(str(project.config_path), read_only=True)
    config.indexing.clang_indexer_path = str(indexer)
    tool_snap = sw.native_tool_snapshot(config)
    assert tool_snap["path"] == "bundle:bin/zscope-launch"
    assert tool_snap["sha256"] == revision(launcher)
    assert sw.native_tool_current(tool_snap) is True
    assert sw.native_tool_current({"path": "bundle:../outside", "sha256": "abc"}) is False

    # Issue 1: SemanticsService._inventory() must expand bundle: native_tool paths.
    ctx = {
        "build_context_id": "b1",
        "status": "indexed",
        "dependencies_complete": True,
        "command": {
            "source": str(project.root / "unit.c"),
            "directory": str(project.root),
            "arguments": ["clang", "-c", str(project.root / "unit.c")],
            "response_files": {},
            "environment": {},
        },
        "tool": {"path": str(launcher), "sha256": tool_snap["sha256"]},
        "dependencies": {str(project.root / "unit.c"): revision(project.root / "unit.c")},
    }
    inv_snapshot = {
        "schema": sw.WORKFLOW_SCHEMA,
        "inputs": sw.project_inputs(project.root, project.config_path),
        "contexts": [ctx],
        "portable_contexts": {"b1": "a" * 64},
        "lookup_inputs": {"b1": "b" * 64},
        "roots_digest": sw.roots_digest(project.read()[1]),
        "native_tool": tool_snap,
    }
    inv_file = project.tasks.directory / "inv-portable.json"
    inv_file.parent.mkdir(parents=True, exist_ok=True)
    inv_file.write_text(
        json.dumps(
            {
                "mode": "inventory",
                "snapshot": inv_snapshot,
                "symbols": [
                    {
                        "id": "sym-1",
                        "name": "allocate",
                        "signature": "void *(unsigned long)",
                        "usr": "c:@F@allocate",
                        "file": "unit.c",
                        "build_context_id": "b1",
                        "target_id": "main",
                        "line": 1,
                        "parameter_count": 1,
                    }
                ],
                "coverage_gaps": [],
                "skipped_symbol_count": 0,
            }
        ),
        encoding="utf-8",
    )
    with project.tasks.connection() as con:
        con.execute(
            "INSERT INTO tasks(id, request_id, payload, data) VALUES (?, ?, ?, ?)",
            (
                "inv-portable",
                "inv-portable",
                "p",
                json.dumps(
                    {
                        "id": "inv-portable",
                        "mode": "inventory",
                        "status": "completed",
                        "created_at": time.time(),
                        "result_ref": inv_file.relative_to(project.root).as_posix(),
                    }
                ),
            ),
        )
    monkeypatch.setattr(sw, "_discovery_context_current", lambda *a, **k: True)
    inventory = project._inventory()
    assert inventory["current"] is True
    assert len(inventory["symbols"]) == 1

    # Unsetting Z_SCOPE_BUNDLE_ROOT must fail closed.
    monkeypatch.delenv("Z_SCOPE_BUNDLE_ROOT")
    assert project._inventory()["current"] is False
    monkeypatch.setenv("Z_SCOPE_BUNDLE_ROOT", str(bundle))

    # Issue 3: discovery_snapshot reuses matching portable_contexts and lookup_inputs from inventory.
    class _FakeIndex:
        def get_build_contexts(self):
            return [ctx]

    monkeypatch.setattr(
        "zscope.retrieval.build_context.context_input_status", lambda *a, **k: "current"
    )
    monkeypatch.setattr(
        "zscope.orchestration.instance_semantics_context._native_inputs_current",
        lambda *a, **k: True,
    )
    portable_calls = 0
    lookup_calls = 0

    def fail_portable(*a, **k):
        nonlocal portable_calls
        portable_calls += 1
        return "recomputed-portable"

    def fail_lookup(*a, **k):
        nonlocal lookup_calls
        lookup_calls += 1
        return "recomputed-lookup"

    monkeypatch.setattr("zscope.retrieval.portable_identity.portable_build_context_id", fail_portable)
    monkeypatch.setattr(sw, "_lookup_inputs_digest", fail_lookup)

    reused = sw.discovery_snapshot(config, _FakeIndex(), project.read()[1], reuse_snapshot=inv_snapshot)
    assert portable_calls == 0
    assert lookup_calls == 0
    assert reused["portable_contexts"] == {"b1": "a" * 64}
    assert reused["lookup_inputs"] == {"b1": "b" * 64}
    assert reused["native_tool"] == tool_snap

    # Changing a context forces recomputation instead of stale reuse.
    mutated_ctx = {**ctx, "dependencies": {str(project.root / "unit.c"): "different"}}
    class _MutatedIndex:
        def get_build_contexts(self):
            return [mutated_ctx]

    recomputed = sw.discovery_snapshot(
        config, _MutatedIndex(), project.read()[1], reuse_snapshot=inv_snapshot
    )
    assert portable_calls == 1
    assert lookup_calls == 1
    assert recomputed["portable_contexts"] == {"b1": "recomputed-portable"}
    assert recomputed["lookup_inputs"] == {"b1": "recomputed-lookup"}

    # Issue 5: _discover_locked end-to-end publish succeeds under Z_SCOPE_BUNDLE_ROOT
    # and reuses the completed inventory snapshot's portable_contexts & lookup_inputs.
    from types import SimpleNamespace
    from zscope.semantics.contracts import ContractRegistry
    from zscope.semantics.models import LocalPatternSemantics

    source = project.root / "unit.c"
    fact_row = _synthetic_program_function(
        source, name="allocate", usr="c:@F@allocate", line=1, end_line=1
    )

    class _FullFakeIndex:
        def get_build_contexts(self):
            return [ctx]

        def get_compilation_facts(self, build, *, kinds=()):
            if "macro" in kinds:
                return []
            return [fact_row] if "program_function" in kinds else []

    monkeypatch.setattr(
        "zscope.orchestration.primitive_discovery.freeze_instance_context",
        lambda **kwargs: SimpleNamespace(
            unavailable={},
            snapshots={
                scope.identity: SimpleNamespace(scope=scope) for scope in kwargs["scopes"]
            },
        ),
    )
    monkeypatch.setattr(
        "zscope.orchestration.primitive_discovery.materialize_effect_semantics",
        lambda snapshot: (LocalPatternSemantics(contracts=ContractRegistry()), {}),
    )
    monkeypatch.setattr(
        "zscope.orchestration.primitive_contract_proposals.propose_contracts",
        lambda *args, **kwargs: (
            list(kwargs.get("existing") or []),
            {"schema": "synthetic", "errors": []},
        ),
    )
    project.post("/api/semantics/declare", {**base(project), "declaration": "none_known"})
    portable_calls = 0
    lookup_calls = 0
    discovered = pd.discover_project_primitives(config, _FullFakeIndex())
    assert portable_calls == 0
    assert lookup_calls == 0
    assert discovered["receipt"]["workflow"]["native_tool"] == tool_snap
    assert discovered["receipt"]["workflow"]["portable_contexts"] == {"b1": "a" * 64}
    assert discovered["receipt"]["workflow"]["lookup_inputs"] == {"b1": "b" * 64}
    assert discovered["receipt"]["evidence_ref"]
    assert sw.native_tool_current(discovered["receipt"]["workflow"]["native_tool"]) is True

    # Mutating the bundled tool mid-discovery must raise SemanticsConflict naming the tool.
    def _mutate_tool_during_proposals(*args, **kwargs):
        launcher.write_bytes(b"#!/bin/sh\nexit 1\n")
        return list(kwargs.get("existing") or []), {"schema": "synthetic", "errors": []}

    monkeypatch.setattr(
        "zscope.orchestration.primitive_contract_proposals.propose_contracts",
        _mutate_tool_during_proposals,
    )
    with pytest.raises(sw.SemanticsConflict, match="native 工具已变化"):
        pd.discover_project_primitives(config, _FullFakeIndex())
    assert sw.native_tool_current(discovered["receipt"]["workflow"]["native_tool"]) is False
