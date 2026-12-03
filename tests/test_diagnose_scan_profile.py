from pathlib import Path

import pytest

from scripts.diagnose_scan_profile import archived, diagnose, read_json


def test_three_depth_archive_is_read_only():
    archive = (
        Path(__file__).resolve().parents[1] / "docs/reports/benchmarks/20261106-three-depth-review"
    )

    def stamps():
        return {p.name: (p.stat().st_size, p.stat().st_mtime_ns) for p in archive.iterdir()}

    before = stamps()
    result = archived(
        read_json(archive / "metrics.json"), read_json(archive / "usage-breakdown.json")
    )
    assert before == stamps()
    for mode, parallelism, lengths in (
        ("fast", 1.48, 123),
        ("balanced", 1.25, 125),
        ("deep", 0.99, 216),
    ):
        assert result[mode]["effective_llm_parallelism"] == pytest.approx(parallelism, abs=0.005)
        assert result[mode]["llm"]["length_count"] == lengths
        assert result[mode]["llm"]["by_agent_call_kind"] is None


def test_call_latency_and_cost_join_only_on_validation_cluster():
    event = {
        "agent": "validator_agent",
        "call_kind": "initial",
        "validation_cluster_uid": "V1",
        "duration_ms": 100,
        "total_tokens": 55,
        "finish_reason": "length",
    }
    report = {
        "issues": [
            {
                "validation_cluster_uid": "V1",
                "function": "f",
                "rule_id": "R1",
                "candidate_disposition": "confirmed",
                "decision_level": "V1",
            }
        ],
        "metadata": {"scan_wall_seconds": 2.0},
    }
    result = diagnose(
        report, [event, {**event, "duration_ms": 300, "finish_reason": "stop"}], {}, None
    )
    group = result["llm"]["by_agent_call_kind"][0]
    assert (group["p50_ms"], group["p95_ms"], group["length_ratio"]) == (100, 300, 0.5)
    assert result["llm"]["slowest_clusters"][0]["function"] == "f"
    assert result["effective_llm_parallelism"] == 0.2


def test_instance_orchestration_only_counts_residual_wall_time(monkeypatch):
    from types import SimpleNamespace
    from zscope.common import scan_profile

    clock = [0.0]
    monkeypatch.setattr(scan_profile, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    profile = scan_profile.ScanProfile()
    with scan_profile.measure("entry_instance_orchestration_s", profile):
        clock[0] += 2
        with scan_profile.measure("instance_input_checks_s", profile):
            clock[0] += 3
        with scan_profile.measure("static_candidate_pass_s", profile):
            clock[0] += 4
    clock[0] += 1
    result = profile.snapshot({})
    phases = result["phase_timings_seconds"]
    assert result["scan_wall_seconds"] == 10
    assert [
        phases[k]
        for k in (
            "entry_instance_orchestration_s",
            "instance_input_checks_s",
            "static_candidate_pass_s",
            "unaccounted_gap_s",
        )
    ] == [2, 3, 4, 1]
