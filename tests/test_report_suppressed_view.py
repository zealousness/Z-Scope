from zscope.reporting.assembler import ReportAssembler
from zscope.reporting.report import ReportGenerator
from zscope.reporting.views import build_report_views, findings_for_view


def _item(identifier, disposition, build="build-a"):
    return {
        "id": identifier,
        "validation_cluster_uid": identifier,
        "category": "buffer_overflow",
        "validation_status": {
            "confirmed": "validated",
            "needs_review": "needs_review",
        }.get(disposition, "rejected"),
        "function": "entry",
        "location": "entry.c:9",
        "impact_level": "medium",
        "candidate_disposition": disposition,
        "build_context_id": build,
    }


def test_suppressed_view_keeps_other_views_and_build_identities():
    confirmed = _item("confirmed-a", "confirmed")
    review = _item("review-a", "needs_review")
    baseline = _item("baseline-a", "suppressed_by_human_baseline")
    verified = _item("verified-b", "suppressed_by_review_memory", "build-b")
    for canonical in (True, False):
        legacy = build_report_views([confirmed], [review], canonical_projection=canonical)
        views = build_report_views(
            [confirmed],
            [review],
            canonical_projection=canonical,
            suppressed=[baseline, verified, review, baseline],
        )
        for key in ("default", "with_needs_review"):
            assert views[key] == legacy[key]
        view = views["suppressed"]
        assert view["issue_count"] == 2
        assert view["same_site_baseline_count"] == view["review_memory_verified_count"] == 1
        assert [item["build_context_id"] for item in view["issues"]] == ["build-a", "build-b"]
        assert findings_for_view({"report_views": views}, "suppressed") == [baseline, verified]
        assert findings_for_view({"issues": [confirmed]}, "suppressed") == []


def test_assembler_uses_canonical_suppression_without_promoting_or_counting_it(tmp_path):
    assembler = ReportAssembler(
        ReportGenerator(tmp_path),
        None,
        resolve_issue_locations=lambda rows: None,
        deduplicate_observations=lambda rows: rows,
        metadata_factory=lambda state: {"run_id": "run-phase2"},
    )
    baseline = _item("baseline-a", "suppressed_by_human_baseline")
    verified = _item("verified-b", "suppressed_by_review_memory", "build-b")
    for row in (baseline, verified):
        row["suppression_metadata"] = {"build_context_id": row["build_context_id"]}
    outcomes = [
        {
            "terminal_disposition": row["candidate_disposition"],
            "validation_cluster_uid": row["validation_cluster_uid"],
            "issue": row,
        }
        for row in (baseline, verified)
    ]
    state = {
        "run_id": "run-phase2",
        "entry_func": "entry",
        "issues": [],
        "notes": [],
        "candidate_lifecycle_snapshot": {"outcomes": outcomes},
    }
    report = assembler.build(state).to_dict()
    assert report["issues"] == []
    assert report["report_views"]["default"]["issue_count"] == 0
    assert report["report_views"]["with_needs_review"]["issue_count"] == 0
    rows = report["report_views"]["suppressed"]["issues"]
    assert [row["suppression_metadata"]["build_context_id"] for row in rows] == [
        "build-a",
        "build-b",
    ]
