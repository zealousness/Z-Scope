import json

import pytest

from scripts.render_trial_metrics import (
    TrialMetricsError,
    _read_json,
    _read_jsonl,
    render_trial_metrics,
)
from zscope.reporting.json_io import write_json_atomic


def test_trial_metrics_render_shared_and_legacy_reports_identically(tmp_path):
    run_dir = tmp_path / "trial" / "run-01"
    write_json_atomic(run_dir / "summary.json", {"completed": True, "run_number": 1})
    write_json_atomic(run_dir / "score.json", {})
    report = {
        "issues_by_severity": {"high": 3},
        "issues_by_severity_with_needs_review": {"high": 5},
        "function_results": [{"function": "example", "total_issues": 3}],
    }
    report_path = run_dir / "report.json"
    write_json_atomic(report_path, report)
    _, legacy = render_trial_metrics(run_dir)
    write_json_atomic(report_path, report, shared=True)
    original = report_path.read_bytes()

    assert _read_json(report_path) == report
    _, shared = render_trial_metrics(run_dir)

    assert shared == legacy
    assert report_path.read_bytes() == original


def test_trial_metrics_reject_corrupted_shared_report(tmp_path):
    path = tmp_path / "report.json"
    write_json_atomic(
        path, {"storage_schema": "zscope.shared-json.v1", "root": ["ref", "missing"], "objects": {}}
    )

    with pytest.raises(TrialMetricsError):
        _read_json(path)


def test_trial_metrics_jsonl_preserves_unicode_line_separators(tmp_path):
    path = tmp_path / "conversation.jsonl"
    rows = [
        {"event": "exchange", "content": "before\u2028middle\u2029after"},
        {"event": "session_end", "iterations": 1},
    ]
    path.write_text(
        "\r\n".join(json.dumps(row, ensure_ascii=False) for row in rows) + "\r\n",
        encoding="utf-8",
        newline="",
    )

    assert _read_jsonl(path) == rows


def test_trial_metrics_renders_truth_covered_additional_and_effective_fp_locations(tmp_path):
    run_dir = tmp_path / "trial" / "run-01"
    write_json_atomic(run_dir / "summary.json", {"completed": True, "run_number": 1})
    write_json_atomic(run_dir / "report.json", {"issues_by_severity": {"high": 5}})
    write_json_atomic(
        run_dir / "score.json",
        {
            "report_issue_count": 6,
            "ground_truth_count": 2,
            "true_positives": 1,
            "false_positives_raw": 4,
            "false_positives_effective": 2,
            "duplicate_of_matched_count": 0,
            "truth_covered_additional_count": 2,
            "truth_covered_distinct_anchor_count": 1,
            "false_negatives": 1,
            "recall": 0.5,
            "actionable_precision": 0.3333,
            "actionable_f1": 0.4,
            "actionable_false_discovery_rate": 0.6667,
            "root_cause_precision": 0.3333,
            "false_positive_issue_records": [
                {
                    "candidate_id": "CAND_1",
                    "rule": "rule_alpha",
                    "category": "memory_leak",
                    "file": "src/a.c",
                    "function": "fn_a",
                    "location": "src/a.c:12",
                },
                {
                    "candidate_id": "CAND_2",
                    "rule": "rule_beta",
                    "category": "bounds",
                    "file": "src/b.c",
                    "function": "fn_b",
                    "location": "src/b.c:34",
                },
            ],
            "false_positive_audit": {
                "effective_records": [],
                "overlap_records": [],
                "truth_covered_additional_records": [
                    {
                        "candidate_id": "CAND_3",
                        "rule": "rule_dup",
                        "category": "race",
                        "file": "src/c.c",
                        "function": "fn_c",
                        "location": "src/c.c:56",
                    }
                ],
                "duplicate_of_matched_records": [],
            },
        },
    )

    _, markdown = render_trial_metrics(run_dir)

    assert "同真值重复" in markdown
    assert "跨函数锚点" in markdown
    assert "### 同真值附加重复" in markdown
    assert "fn_a" in markdown and "src/a.c:12" in markdown
    assert "fn_b" in markdown and "src/b.c:34" in markdown
    assert "fn_c" in markdown and "src/c.c:56" in markdown
