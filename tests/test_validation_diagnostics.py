"""Accounting tests on in-memory fixtures, with no model or project scan."""

from contextlib import nullcontext
from dataclasses import replace
from types import SimpleNamespace
import json

import pytest

from zscope.common import io_timing
from zscope.common.cancellation import CancellationToken
from zscope.common.scan_profile import ScanProfile
from zscope.orchestration.parallel_analyzer import ParallelAnalyzer
from zscope.orchestration.validation_diagnostics import checkpoint_hashes, mismatch_reason
from zscope.orchestration.validation_store import ValidationKey, ValidationResult, ValidationRun
from zscope.retrieval.instance_index import InstanceScope
from zscope.semantics.instance_semantics import InstanceSemanticsSnapshot, SemanticsDependencies


def snapshot():
    return InstanceSemanticsSnapshot(
        schema="zscope.instance-semantics.v1",
        authority_policy="builtin_current_automatic_native_confirmed_project.v3",
        scope=InstanceScope("build", "usr", "member"),
        dependencies=SemanticsDependencies("1", "2", "a" * 64, "b" * 64, "c" * 64),
        workbook_sha256="d" * 64,
        effect_payload=b"fixture effect",
        advisory_payload=b"fixture note",
        excluded_rows=(b"excluded",),
        digest="old",
    )


@pytest.mark.parametrize(
    "part,reason",
    [
        ("effective_policy_sha256", "changed_effective_policy"),
        ("business_answers_sha256", "changed_business_answers"),
        ("builtin_payload_sha256", "changed_builtin_payload"),
        ("effect_payload", "changed_effect_payload"),
        ("advisory_payload", "changed_advisory_payload"),
        ("excluded_rows", "changed_excluded_rows"),
        ("workbook_sha256", "changed_workbook"),
        ("scope", "changed_scope"),
    ],
)
def test_digest_diagnostics_only_contain_hashes_and_ignore_history_order(part, reason):
    old = snapshot()
    if hasattr(old.dependencies, part):
        current = replace(old, dependencies=replace(old.dependencies, **{part: "f" * 64}))
    else:
        value = {
            "scope": replace(old.scope, usr="other"),
            "excluded_rows": (),
            "workbook_sha256": "f" * 64,
        }.get(part, b"new")
        current = replace(old, **{part: value})
    key = ValidationKey("uid", "build", "ev", "dec", "ctx", old.digest, "rev", "model")
    row = ValidationResult(key, {}, {}, "", checkpoint_hashes(old, "route", "a" * 64))
    remote = replace(row, key=key._replace(model_identity="other"), diagnostics={})
    diagnostics = checkpoint_hashes(current, "route", "a" * 64)
    assert all(len(value) == 64 and int(value, 16) >= 0 for value in diagnostics.values())
    wanted = key._replace(semantics_digest="new")
    for versions in ([row, remote], [remote, row]):
        assert mismatch_reason(wanted, diagnostics, versions) == reason
    assert mismatch_reason(wanted, diagnostics, [remote]) == "legacy_digest_unavailable"


def test_policy_change_explained_from_previous_attempt_without_logging_payload(tmp_path, caplog):
    caplog.set_level("INFO", logger="zscope.orchestration.parallel_analyzer")
    (tmp_path / "job").mkdir()

    def writer(run_id):
        return ValidationRun(
            tmp_path,
            job_id="job",
            run_id=run_id,
            input_revision="same-input",
            fence=nullcontext,
            report_progress=lambda _: None,
        )

    owner = object.__new__(ParallelAnalyzer)
    owner._cancellation_token = CancellationToken()
    owner._validation_semantics_snapshots = {}
    owner._validation_semantics_receipts = {}
    owner._validation_semantics_fact_receipts = {}
    old = snapshot()
    current = replace(
        old, digest="new", dependencies=replace(old.dependencies, effective_policy_sha256="e" * 64)
    )
    helper = SimpleNamespace(
        validation_runner=SimpleNamespace(checkpoint_model_identity=lambda: "route"),
        _instance_semantics_snapshot=current,
    )
    owner._instance_validation_helper = lambda scope: helper
    issue = dict(
        obligation_uid="uid",
        build_context_id="build",
        evidence_hash="evidence",
        decision_evidence_hash="decision",
        context_signature="context",
        validation_status="rejected",
    )
    first = writer("first")
    first.start(1, [])
    keys, hashes = owner._validation_keys(first, helper, old, [issue])
    first.commit([ValidationResult(keys[id(issue)], issue, {}, "", hashes)])
    second = writer("second")
    assert owner._restore_validation_windows({}, [(old.scope, [issue])], second) == (set(), [])
    summary = json.loads(caplog.messages[-1].split("resume_summary ")[1])
    assert summary["previous_results"] == 1
    assert summary["skip_reasons"] == {"changed_effective_policy": 1}
    assert "fixture effect" not in caplog.text


def test_incomplete_and_stale_groups_are_counted_once_without_changing_reuse(caplog):
    caplog.set_level("INFO", logger="zscope.orchestration.parallel_analyzer")
    owner = object.__new__(ParallelAnalyzer)
    owner._cancellation_token = CancellationToken()
    owner._validation_semantics_snapshots = {}
    owner._validation_semantics_receipts = {}
    owner._validation_semantics_fact_receipts = {}
    checked = []
    runner = SimpleNamespace(
        checkpoint_model_identity=lambda: "fixture",
        checkpoint_feedback_current=lambda issue: checked.append(issue["obligation_uid"]) or False,
    )
    frozen = snapshot()
    helper = SimpleNamespace(validation_runner=runner, _instance_semantics_snapshot=frozen)
    owner._instance_validation_helper = lambda scope: helper
    missing = [{"obligation_uid": "a"}, {"obligation_uid": "b"}]
    group = [{"obligation_uid": key, "build_context_id": "build"} for key in ("c", "d")]
    prior = {}
    run = SimpleNamespace(input_revision="revision", previous_results=lambda: prior)
    keys, hashes = owner._validation_keys(run, helper, frozen, group)
    for issue in group:
        prior[issue["obligation_uid"]] = [ValidationResult(keys[id(issue)], issue, {}, "", hashes)]
    key_a = keys[id(group[0])]._replace(obligation_uid="a")
    prior["a"] = [ValidationResult(key_a, missing[0], {}, "", hashes)]
    groups = [(replace(frozen.scope, identity="other"), missing), (frozen.scope, group)]
    assert owner._restore_validation_windows({}, groups, run) == (set(), [])
    assert checked == ["c"]
    summary = json.loads(caplog.messages[-1].split("resume_summary ")[1])
    assert summary["planned_members"] == 4
    assert summary["skip_reasons"] == {
        "missing_members": 1,
        "incomplete_scope": 1,
        "changed_feedback": 1,
        "scope_member_mismatch": 1,
    }


def test_stage_times_do_not_sum_concurrent_io_as_wall_time(monkeypatch):
    now = [5.0]
    monkeypatch.setattr(io_timing, "time", SimpleNamespace(monotonic=lambda: now[0]))
    profile = ScanProfile()
    io_timing.record_io_timing("search_exec_s", 20, profile)
    timing = io_timing.WindowTiming(profile, 4)
    now[0] += 1
    timing.prepared()
    with timing.phase("wave1_s"):
        now[0] += 4
        profile.seconds["active_validator_workers"] += 12
        io_timing.record_io_timing("search_exec_s", 10, profile)
    now[0] += 1
    with timing.phase("wave2_s"):
        now[0] += 2
        profile.seconds["active_validator_workers"] += 2
    with timing.phase("commit_s"):
        now[0] += 1
    with timing.phase("gc_s"):
        now[0] += 1
    row = timing.payload()
    assert row["wall_s"] == 10 and row["other_s"] == 1
    assert row["wave1_worker_utilization"] == 0.75
    assert row["wave2_worker_utilization"] == 0.25
    assert row["worker_utilization"] == 0.35
    assert row["io_task_seconds"] == {"search_exec_s": {"count": 1, "total_s": 10}}
    assert io_timing.WindowTiming(None, 4).payload()["worker_utilization"] is None
