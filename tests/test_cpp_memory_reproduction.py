"""Real Linux 2-TU ASan/UBSan dynamic reproduction and scan.reproduction: auto tests."""

from __future__ import annotations

import json
from pathlib import Path
import subprocess
import sys
from types import SimpleNamespace

import pytest

from cpp_memory_tools import compiler
from test_link_targets import build_project
from test_single_slot_pool import native_index
from zscope.config.config import ConfigLoader
from zscope.core.validation.dynamic_reproduction import (
    DynamicReproductionPolicy,
    dynamic_witness_proof_is_live,
    families_match,
    parse_sanitizer_report,
    release_dynamic_reproduction_authority,
)
from zscope.core.validation.pipeline import ValidationPipeline
from zscope.core.validation.proofs import deterministic_decision_proof
from zscope.core.validation.reproduction_planner import SessionReproductionPlanner
from zscope.core.validation.runner import ValidationRunner, _ValidationWorkerResult
from zscope.retrieval.link_targets import DIRECTORY as LINK_DIRECTORY, receipt_status, record_link

pytestmark = pytest.mark.skipif(
    sys.platform != "linux", reason="controlled dynamic reproduction requires Linux"
)


def _snapshot_tree(root: Path) -> dict[str, bytes]:
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in sorted(root.rglob("*"))
        if path.is_file() and ".zscope_knowledge" not in path.parts
    }


def _session_config(project: Path, artifacts: Path) -> SimpleNamespace:
    return SimpleNamespace(
        project=SimpleNamespace(project_root=project, project_id="two-tu-test"),
        analysis=SimpleNamespace(snapshot_dir=artifacts),
    )


def _v3_config_yaml(project: Path, database: Path, *, reproduction: str | None = None) -> Path:
    scan: dict[str, object] = {"preset": "balanced"}
    if reproduction is not None:
        scan["reproduction"] = reproduction
    doc = {
        "config_version": 3,
        "llms": {
            "default": {
                "base_urls": ["http://localhost/v1"],
                "models": ["unit-model"],
                "api_key": "unit-key",
            }
        },
        "project": {
            "language": "c_cpp",
            "platform": "linux_user",
            "targets": [
                {
                    "id": "app",
                    "compile_commands": str(database.relative_to(project)),
                }
            ],
        },
        "scan": scan,
    }
    path = project / "zscope.yaml"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


def _make_runner(config: object, planner: SessionReproductionPlanner) -> ValidationRunner:
    runner = ValidationRunner.__new__(ValidationRunner)
    runner.config = config  # type: ignore[assignment]
    runner.validation_pipeline = ValidationPipeline(None)
    runner.reproduction_service = planner
    runner._require_current_inputs = lambda: None  # type: ignore[method-assign]
    runner._accumulate_token_metadata = lambda state, meta: None  # type: ignore[method-assign]
    runner._review_enabled = lambda: False  # type: ignore[method-assign]
    runner._record_validator_policy_audit = lambda issue, val_data: None  # type: ignore[method-assign]
    runner.remember_validation_result = lambda issue, status: None  # type: ignore[method-assign]
    runner._update_candidate_ledger = lambda state, issue: None  # type: ignore[method-assign]
    runner._log_validation_outcome = lambda issue, val_data, verdict, score: None  # type: ignore[method-assign]
    runner._evidence_completion_queue = SimpleNamespace(
        complete=lambda *a, **kw: None
    )  # type: ignore[assignment]
    return runner


@pytest.mark.parametrize(
    "sanitizer", ["address", "undefined,bounds,signed-integer-overflow,null,alignment"]
)
def test_clean_two_tu_control(tmp_path: Path, sanitizer: str) -> None:
    project = tmp_path / "project"
    project.mkdir()
    sources = {
        "owner.c": """#include <stdlib.h>
int fill(int *, unsigned);
int main(void) {
    int *values = calloc(4, sizeof(*values));
    if (!values) return 2;
    int ok = fill(values, 4) && values[3] == 6;
    free(values);
    return ok ? 0 : 1;
}
""",
        "fill.c": """int fill(int *values, unsigned count) {
    if (!values || count > 4) return 0;
    for (unsigned i = 0; i < count; ++i) values[i] = (int)i * 2;
    return 1;
}
""",
    }
    _, _, receipt = build_project(project, sources)
    assert receipt_status(receipt) == "current" and len(receipt["members"]) == 2

    binary = tmp_path / "clean"
    subprocess.run(
        [
            compiler(),
            "-g",
            "-O0",
            f"-fsanitize={sanitizer}",
            "-fno-sanitize-recover=all",
            project / "owner.c",
            project / "fill.c",
            "-o",
            binary,
        ],
        check=True,
        capture_output=True,
        timeout=30,
    )
    run = subprocess.run([binary], cwd=tmp_path, text=True, capture_output=True, timeout=10)
    assert run.returncode == 0, run.stderr
    assert not run.stderr
    assert receipt_status(receipt) == "current"


def test_ubsan_report_parsing_and_family_tokens() -> None:
    log = (
        "/repo/math_ops.c:12:14: runtime error: signed integer overflow: "
        "2147483647 + 1 cannot be represented in type 'int'\n"
        "    #0 0x555555555160 in add_one /repo/math_ops.c:12:14\n"
        "    #1 0x5555555551a0 in main /repo/owner.c:6:12\n"
        "SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior /repo/math_ops.c:12:14\n"
        "/repo/ptr.c:8:5: runtime error: load of null pointer of type 'int'\n"
        "/repo/align.c:9:5: runtime error: store to misaligned address 0x1 for type 'int'\n"
        "/repo/bounds.c:14:5: runtime error: load of address 0x2 with insufficient space for an object of type 'int'\n"
        "/repo/bounds.c:19:5: runtime error: store to address 0x3 with insufficient space for an object of type 'int'\n"
        "/repo/bounds.c:24:5: runtime error: index 5 out of bounds for type 'int[4]'\n"
        "/repo/wrap.c:3:7: runtime error: unsigned integer overflow: 1 - 2\n"
        "/repo/zero.c:0:0: runtime error: load of null pointer of type 'int'\n"
    )
    findings = parse_sanitizer_report(log, "ubsan", raw_digest="d" * 64)
    assert [(f.kind, f.access, f.site) for f in findings] == [
        ("signed-integer-overflow", "", "/repo/math_ops.c:12"),
        ("null-pointer-dereference", "read", "/repo/ptr.c:8"),
        ("misaligned-address", "write", "/repo/align.c:9"),
        ("out-of-bounds-read", "read", "/repo/bounds.c:14"),
        ("out-of-bounds-write", "write", "/repo/bounds.c:19"),
        ("out-of-bounds", "", "/repo/bounds.c:24"),
    ]
    assert findings[0].frames == (
        "add_one /repo/math_ops.c:12",
        "main /repo/owner.c:6",
    )
    assert families_match("signed-integer-overflow", "CWE-190")
    assert families_match("signed-integer-overflow", "integer_overflow")
    assert not families_match("signed-integer-overflow", "CWE-416")
    assert families_match("null-pointer-dereference", "CWE-476")
    assert families_match("misaligned-address", "CWE-704")
    assert families_match("out-of-bounds-read", "CWE-125")
    assert not families_match("out-of-bounds-read", "CWE-787")
    assert families_match("out-of-bounds-write", "CWE-787")
    assert not families_match("out-of-bounds-write", "CWE-125")
    assert families_match("out-of-bounds", "CWE-125")
    assert families_match("out-of-bounds", "CWE-787")


@pytest.mark.parametrize("fixed", [False, True])
def test_two_tu_asan_uaf_positive_and_fixed_negative(tmp_path: Path, fixed: bool) -> None:
    project = tmp_path / "project"
    project.mkdir()
    owner_code = (
        "#include <stdlib.h>\n"
        "int read_item(char *buf);\n"
        "int main(void) {\n"
        "    char *p = malloc(4);\n"
        "    if (!p) return 1;\n"
        "    p[0] = 7;\n"
        + (
            "    int v = read_item(p);\n    free(p);\n    return v == 7 ? 0 : 1;\n"
            if fixed
            else "    free(p);\n    return read_item(p);\n"
        )
        + "}\n"
    )
    worker_code = "int read_item(char *buf) {\n    return buf[0];\n}\n"
    database, _, receipt = build_project(
        project, {"owner.c": owner_code, "worker.c": worker_code}
    )
    assert receipt_status(receipt) == "current"
    backend, index = native_index(project, project / "owner.c", database)
    before_tree = _snapshot_tree(project)
    try:
        planner = SessionReproductionPlanner(
            _session_config(project, tmp_path / "artifacts"), index
        )
        issue = {
            "id": "two-tu-uaf",
            "defect_class": "use_after_free",
            "cwe": "CWE-416",
            "severity": "high",
            "location": "worker.c:2",
            "function": "read_item",
            "resource_identity": "buf",
        }
        planner.attempt(issue, DynamicReproductionPolicy(enabled=True))
        assert issue["dynamic_reproduction_attempt"]["status"] == "attempted", issue[
            "dynamic_reproduction_attempt"
        ]
        assert _snapshot_tree(project) == before_tree
        assert receipt_status(receipt) == "current"
        if not fixed:
            assert issue["dynamic_reproduction_outcome"] == "witness_observed"
            assert issue["dynamic_reproduction"]["provider_kind"] == "asan"
            assert issue["dynamic_reproduction"]["confirmation_authority"]["granted"] is True
            proof = deterministic_decision_proof(issue, outcome="confirm")
            assert proof is not None
            assert dynamic_witness_proof_is_live(issue["deterministic_proofs"][0], issue) is True
            decision = ValidationPipeline(None).apply_deterministic_prevalidation(
                issue, {"final_score": 0.9}
            )
            assert decision is not None and issue["candidate_disposition"] == "confirmed"
        else:
            assert issue["dynamic_reproduction_outcome"] == "not_reproduced"
            assert deterministic_decision_proof(issue, outcome="confirm") is None
            assert deterministic_decision_proof(issue, outcome="reject") is None
            assert ValidationPipeline(None).apply_deterministic_prevalidation(issue) is None
    finally:
        release_dynamic_reproduction_authority()
        backend.close()


@pytest.mark.parametrize("fixed", [False, True])
def test_two_tu_asan_heap_oob_positive_and_fixed_negative(tmp_path: Path, fixed: bool) -> None:
    project = tmp_path / "project"
    project.mkdir()
    owner_code = (
        "#include <stdlib.h>\n"
        "void write_slot(char *buf);\n"
        "int main(void) {\n"
        "    char *p = malloc(4);\n"
        "    if (!p) return 1;\n"
        "    write_slot(p);\n"
        "    free(p);\n"
        "    return 0;\n"
        "}\n"
    )
    worker_code = (
        "void write_slot(char *buf) {\n"
        + ("    buf[0] = 1;\n" if fixed else "    buf[8] = 1;\n")
        + "}\n"
    )
    database, _, receipt = build_project(
        project, {"owner.c": owner_code, "worker.c": worker_code}
    )
    assert receipt_status(receipt) == "current"
    backend, index = native_index(project, project / "owner.c", database)
    before_tree = _snapshot_tree(project)
    try:
        planner = SessionReproductionPlanner(
            _session_config(project, tmp_path / "artifacts"), index
        )
        issue = {
            "id": "two-tu-oob",
            "defect_class": "heap_buffer_overflow",
            "cwe": "CWE-787",
            "severity": "high",
            "location": "worker.c:2",
            "function": "write_slot",
            "resource_identity": "buf",
        }
        planner.attempt(issue, DynamicReproductionPolicy(enabled=True))
        assert issue["dynamic_reproduction_attempt"]["status"] == "attempted", issue[
            "dynamic_reproduction_attempt"
        ]
        assert _snapshot_tree(project) == before_tree
        if not fixed:
            assert issue["dynamic_reproduction_outcome"] == "witness_observed"
            assert issue["dynamic_reproduction"]["provider_kind"] == "asan"
            assert issue["dynamic_reproduction"]["confirmation_authority"]["granted"] is True
            assert deterministic_decision_proof(issue, outcome="confirm") is not None
        else:
            assert issue["dynamic_reproduction_outcome"] == "not_reproduced"
            assert deterministic_decision_proof(issue, outcome="confirm") is None
            assert deterministic_decision_proof(issue, outcome="reject") is None
    finally:
        release_dynamic_reproduction_authority()
        backend.close()


@pytest.mark.parametrize("fixed", [False, True])
def test_two_tu_ubsan_signed_overflow_positive_and_fixed_negative(
    tmp_path: Path, fixed: bool
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    owner_code = (
        "#include <limits.h>\n"
        "int add_one(int x);\n"
        "int main(void) {\n"
        "    volatile int start = INT_MAX;\n"
        "    return add_one(start) == INT_MAX ? 0 : 0;\n"
        "}\n"
    )
    math_code = (
        "#include <limits.h>\n"
        "int add_one(int x) {\n"
        + (
            "    if (x >= INT_MAX) return INT_MAX;\n    return x + 1;\n"
            if fixed
            else "    return x + 1;\n"
        )
        + "}\n"
    )
    site_line = 4 if fixed else 3
    database, _, receipt = build_project(
        project, {"owner.c": owner_code, "math_ops.c": math_code}
    )
    assert receipt_status(receipt) == "current"
    backend, index = native_index(project, project / "owner.c", database)
    before_tree = _snapshot_tree(project)
    try:
        planner = SessionReproductionPlanner(
            _session_config(project, tmp_path / "artifacts"), index
        )
        issue = {
            "id": "two-tu-cwe190",
            "defect_class": "integer_overflow",
            "cwe": "CWE-190",
            "severity": "high",
            "location": f"math_ops.c:{site_line}",
            "function": "add_one",
            "resource_identity": "x",
        }
        planner.attempt(issue, DynamicReproductionPolicy(enabled=True))
        assert issue["dynamic_reproduction_attempt"]["status"] == "attempted", issue[
            "dynamic_reproduction_attempt"
        ]
        assert _snapshot_tree(project) == before_tree
        assert receipt_status(receipt) == "current"
        if not fixed:
            assert issue["dynamic_reproduction_outcome"] == "witness_observed"
            assert issue["dynamic_reproduction"]["provider_kind"] == "ubsan"
            assert issue["dynamic_reproduction"]["confirmation_authority"]["granted"] is True
            assert deterministic_decision_proof(issue, outcome="confirm") is not None
            decision = ValidationPipeline(None).apply_deterministic_prevalidation(
                issue, {"final_score": 0.9}
            )
            assert decision is not None and issue["candidate_disposition"] == "confirmed"
            plan = issue["dynamic_reproduction"]["plan"]
            assert any(
                "-fno-sanitize-recover=all" in step["argv"] for step in plan["build"]["steps"]
            )
            assert all(
                not str(arg).startswith(str(project))
                for step in plan["build"]["steps"]
                for i, arg in enumerate(step["argv"])
                if i > 0 and step["argv"][i - 1] == "-o"
            )
        else:
            assert issue["dynamic_reproduction_outcome"] == "not_reproduced"
            assert deterministic_decision_proof(issue, outcome="confirm") is None
            assert deterministic_decision_proof(issue, outcome="reject") is None
            assert ValidationPipeline(None).apply_deterministic_prevalidation(issue) is None
    finally:
        release_dynamic_reproduction_authority()
        backend.close()


def test_two_tu_fail_closed_on_missing_stale_corrupt_and_ambiguous_link_record(
    tmp_path: Path,
) -> None:
    def _make_base(case_dir: Path):
        case_dir.mkdir()
        sources = {
            "owner.c": (
                "#include <limits.h>\n"
                "int add_one(int x);\n"
                "int main(void) { volatile int v = INT_MAX; return add_one(v) == 0 ? 0 : 0; }\n"
            ),
            "math_ops.c": "int add_one(int x) {\n    return x + 1;\n}\n",
        }
        database, command, receipt = build_project(case_dir, sources)
        return database, command, receipt

    def _issue() -> dict[str, object]:
        return {
            "id": "fail-closed-cwe190",
            "defect_class": "integer_overflow",
            "cwe": "CWE-190",
            "severity": "high",
            "location": "math_ops.c:2",
            "function": "add_one",
            "resource_identity": "x",
        }

    # 1. Missing link record -> standalone_program_entry_unavailable
    missing_dir = tmp_path / "missing"
    database, _, _ = _make_base(missing_dir)
    for f in (missing_dir / LINK_DIRECTORY).glob("*.json"):
        f.unlink()
    backend, index = native_index(missing_dir, missing_dir / "owner.c", database)
    try:
        planner = SessionReproductionPlanner(
            _session_config(missing_dir, tmp_path / "art_missing"), index
        )
        issue = _issue()
        planner.attempt(issue, DynamicReproductionPolicy(enabled=True))
        assert issue["dynamic_reproduction_attempt"] == {
            "status": "plan_unavailable",
            "reason": "standalone_program_entry_unavailable",
        }
        assert not planner.artifact_root.exists()
    finally:
        backend.close()

    # 2. Stale other-TU source after recording link -> stale_link_inputs
    stale_dir = tmp_path / "stale"
    database, _, _ = _make_base(stale_dir)
    backend, index = native_index(stale_dir, stale_dir / "owner.c", database)
    try:
        (stale_dir / "owner.c").write_text(
            (stale_dir / "owner.c").read_text(encoding="utf-8") + "/* stale */\n",
            encoding="utf-8",
        )
        planner = SessionReproductionPlanner(
            _session_config(stale_dir, tmp_path / "art_stale"), index
        )
        issue = _issue()
        planner.attempt(issue, DynamicReproductionPolicy(enabled=True))
        assert issue["dynamic_reproduction_attempt"]["status"] == "plan_unavailable"
        assert issue["dynamic_reproduction_attempt"]["reason"] == "stale_link_inputs"
        assert not planner.artifact_root.exists()
    finally:
        backend.close()

    # 3. Corrupted link receipt -> invalid_link_receipt
    corrupt_dir = tmp_path / "corrupt"
    database, _, _ = _make_base(corrupt_dir)
    for f in (corrupt_dir / LINK_DIRECTORY).glob("*.json"):
        f.write_text("{not valid json", encoding="utf-8")
    backend, index = native_index(corrupt_dir, corrupt_dir / "owner.c", database)
    try:
        planner = SessionReproductionPlanner(
            _session_config(corrupt_dir, tmp_path / "art_corrupt"), index
        )
        issue = _issue()
        planner.attempt(issue, DynamicReproductionPolicy(enabled=True))
        assert issue["dynamic_reproduction_attempt"] == {
            "status": "plan_unavailable",
            "reason": "invalid_link_receipt",
        }
        assert not planner.artifact_root.exists()
    finally:
        backend.close()

    # 4. Ambiguous/conflicting link targets (two executables linking math_ops.o) -> ambiguous_link_target
    ambig_dir = tmp_path / "ambig"
    database, command, _ = _make_base(ambig_dir)
    second_cmd = [*command[:-1], str(ambig_dir / "second_app")]
    record_link(ambig_dir, database, second_cmd, directory=ambig_dir)
    backend, index = native_index(ambig_dir, ambig_dir / "owner.c", database)
    try:
        planner = SessionReproductionPlanner(
            _session_config(ambig_dir, tmp_path / "art_ambig"), index
        )
        issue = _issue()
        planner.attempt(issue, DynamicReproductionPolicy(enabled=True))
        assert issue["dynamic_reproduction_attempt"] == {
            "status": "plan_unavailable",
            "reason": "ambiguous_link_target",
        }
        assert not planner.artifact_root.exists()
    finally:
        backend.close()


def test_scan_reproduction_auto_triggers_only_on_unresolved_high_risk_candidates(
    tmp_path: Path,
) -> None:
    project = tmp_path / "project"
    project.mkdir()
    sources = {
        "owner.c": (
            "#include <limits.h>\n"
            "int add_one(int x);\n"
            "int safe_add(int x);\n"
            "int main(void) {\n"
            "    volatile int v = INT_MAX;\n"
            "    return add_one(v) + safe_add(v);\n"
            "}\n"
        ),
        "math_ops.c": (
            "#include <limits.h>\n"
            "int add_one(int x) {\n"
            "    return x + 1;\n"
            "}\n"
            "int safe_add(int x) {\n"
            "    if (x >= INT_MAX) return INT_MAX;\n"
            "    return x + 1;\n"
            "}\n"
        ),
    }
    database, _, receipt = build_project(project, sources)
    assert receipt_status(receipt) == "current"

    # Default config (omitted scan.reproduction) keeps reproduction off.
    default_cfg_path = _v3_config_yaml(project, database)
    default_cfg = ConfigLoader.load(str(default_cfg_path), read_only=True)
    assert default_cfg.analysis.dynamic_reproduction_mode == "off"

    # Explicit scan.reproduction: auto enables dynamic reproduction for c_cpp.
    auto_cfg_path = _v3_config_yaml(project, database, reproduction="auto")
    auto_cfg = ConfigLoader.load(str(auto_cfg_path), read_only=True)
    assert auto_cfg.analysis.dynamic_reproduction_mode == "on"

    # Invalid value fails validation loudly.
    bad_cfg_path = _v3_config_yaml(project, database, reproduction="always")
    with pytest.raises(ValueError, match="scan.reproduction must be one of: off, auto"):
        ConfigLoader.load(str(bad_cfg_path), read_only=True)

    # Restore valid config path before running native index + runner check.
    auto_cfg_path = _v3_config_yaml(project, database, reproduction="auto")
    auto_cfg = ConfigLoader.load(str(auto_cfg_path), read_only=True)
    auto_cfg.analysis.snapshot_dir = str(tmp_path / "artifacts")

    backend, index = native_index(project, project / "owner.c", database)
    try:
        planner = SessionReproductionPlanner(auto_cfg, index)
        runner = _make_runner(auto_cfg, planner)
        assert runner._is_auto_reproduction_mode() is True

        def _apply(issue: dict[str, object], verdict: str) -> dict[str, list[dict[str, object]]]:
            state: dict[str, list[dict[str, object]]] = {"issues": [], "observations": []}
            worker_result = _ValidationWorkerResult(
                index=0,
                raw_issue=issue,
                issue_func=str(issue.get("function") or "add_one"),
                success=True,
                val_data={
                    "verdict": verdict,
                    "confidence_score": 0.55 if verdict == "uncertain" else 0.95,
                    "reasoning": "unit validator outcome",
                    "pass": "investigation_synthesis",
                },
                metadata={},
            )
            runner._apply_validation_worker_result(state, worker_result)
            return state

        # 1. Default-off config never triggers even on unresolved high-risk candidate.
        off_planner = SessionReproductionPlanner(default_cfg, index)
        off_runner = _make_runner(default_cfg, off_planner)
        off_issue = {
            "id": "off-unresolved",
            "defect_class": "integer_overflow",
            "cwe": "CWE-190",
            "severity": "high",
            "location": "math_ops.c:3",
            "function": "add_one",
            "resource_identity": "x",
        }
        off_state: dict[str, list[dict[str, object]]] = {"issues": [], "observations": []}
        off_runner._apply_validation_worker_result(
            off_state,
            _ValidationWorkerResult(
                index=0,
                raw_issue=off_issue,
                issue_func="add_one",
                success=True,
                val_data={"verdict": "uncertain", "confidence_score": 0.5, "reasoning": "uncertain"},
                metadata={},
            ),
        )
        assert "dynamic_reproduction_attempt" not in off_issue
        assert len(off_state["observations"]) == 1 and not off_state["issues"]

        # 2. Low-severity unresolved candidate is NOT attempted under auto.
        low_issue = {
            "id": "low-unresolved",
            "defect_class": "integer_overflow",
            "cwe": "CWE-190",
            "severity": "low",
            "location": "math_ops.c:3",
            "function": "add_one",
            "resource_identity": "x",
        }
        _apply(low_issue, "uncertain")
        assert "dynamic_reproduction_attempt" not in low_issue

        # 3. Non-memory/non-sanitizer unresolved candidate is NOT attempted under auto.
        non_mem_issue = {
            "id": "sql-unresolved",
            "defect_class": "sql_injection",
            "cwe": "CWE-89",
            "severity": "high",
            "location": "math_ops.c:3",
            "function": "add_one",
            "resource_identity": "x",
        }
        _apply(non_mem_issue, "uncertain")
        assert "dynamic_reproduction_attempt" not in non_mem_issue

        # 4. Already-confirmed V1/V3 candidate does NOT invoke dynamic reproduction.
        confirmed_issue = {
            "id": "already-confirmed",
            "defect_class": "integer_overflow",
            "cwe": "CWE-190",
            "severity": "high",
            "location": "math_ops.c:3",
            "function": "add_one",
            "resource_identity": "x",
        }
        orig_has_confirmed = runner.validation_pipeline._has_confirmed_evidence
        runner.validation_pipeline._has_confirmed_evidence = lambda issue, *a, **kw: (
            issue.get("id") == "already-confirmed"
        )  # type: ignore[method-assign]
        try:
            confirmed_state = _apply(confirmed_issue, "verified")
        finally:
            runner.validation_pipeline._has_confirmed_evidence = orig_has_confirmed  # type: ignore[method-assign]
        assert confirmed_issue["candidate_disposition"] == "confirmed"
        assert len(confirmed_state["issues"]) == 1
        assert "dynamic_reproduction_attempt" not in confirmed_issue

        # 5. Unresolved high-risk 2-TU UBSan positive upgrades from needs_review to confirmed!
        positive_issue = {
            "id": "auto-positive",
            "defect_class": "integer_overflow",
            "cwe": "CWE-190",
            "severity": "high",
            "location": "math_ops.c:3",
            "function": "add_one",
            "resource_identity": "x",
        }
        pos_state = _apply(positive_issue, "uncertain")
        assert positive_issue["dynamic_reproduction_attempt"]["status"] == "attempted"
        assert positive_issue["dynamic_reproduction_outcome"] == "witness_observed"
        assert positive_issue["candidate_disposition"] == "confirmed"
        assert positive_issue["proof_provider"] == "dynamic-reproduction:ubsan-runner@1"
        assert len(pos_state["issues"]) == 1 and not pos_state["observations"]
        # Authority was retired at the end of _apply_validation_worker_result.
        assert (
            dynamic_witness_proof_is_live(positive_issue["deterministic_proofs"][0], positive_issue)
            is False
        )

        # 6. Unresolved high-risk 2-TU safe/fixed candidate stays needs_review, NEVER refutes!
        safe_issue = {
            "id": "auto-safe",
            "defect_class": "integer_overflow",
            "cwe": "CWE-190",
            "severity": "high",
            "location": "math_ops.c:7",
            "function": "safe_add",
            "resource_identity": "x",
        }
        # Re-run on a project whose main calls safe_add only so add_one does not crash first.
        safe_project = tmp_path / "safe_project"
        safe_project.mkdir()
        safe_db, _, _ = build_project(
            safe_project,
            {
                "owner.c": (
                    "#include <limits.h>\n"
                    "int safe_add(int x);\n"
                    "int main(void) { volatile int v = INT_MAX; return safe_add(v) == INT_MAX ? 0 : 1; }\n"
                ),
                "math_ops.c": (
                    "#include <limits.h>\n"
                    "int safe_add(int x) {\n"
                    "    if (x >= INT_MAX) return INT_MAX;\n"
                    "    return x + 1;\n"
                    "}\n"
                ),
            },
        )
        safe_cfg = ConfigLoader.load(
            str(_v3_config_yaml(safe_project, safe_db, reproduction="auto")), read_only=True
        )
        safe_cfg.analysis.snapshot_dir = str(tmp_path / "safe_artifacts")
        safe_backend, safe_index = native_index(safe_project, safe_project / "owner.c", safe_db)
        try:
            safe_planner = SessionReproductionPlanner(safe_cfg, safe_index)
            safe_runner = _make_runner(safe_cfg, safe_planner)
            safe_issue["location"] = "math_ops.c:4"
            safe_state: dict[str, list[dict[str, object]]] = {"issues": [], "observations": []}
            safe_runner._apply_validation_worker_result(
                safe_state,
                _ValidationWorkerResult(
                    index=0,
                    raw_issue=safe_issue,
                    issue_func="safe_add",
                    success=True,
                    val_data={
                        "verdict": "uncertain",
                        "confidence_score": 0.55,
                        "reasoning": "uncertain",
                        "pass": "investigation_synthesis",
                    },
                    metadata={},
                ),
            )
            assert safe_issue["dynamic_reproduction_attempt"]["status"] == "attempted"
            assert safe_issue["dynamic_reproduction_outcome"] == "not_reproduced"
            assert safe_issue["candidate_disposition"] == "needs_review"
            assert deterministic_decision_proof(safe_issue, outcome="reject") is None
            assert len(safe_state["observations"]) == 1 and not safe_state["issues"]
        finally:
            safe_backend.close()
    finally:
        release_dynamic_reproduction_authority()
        backend.close()
