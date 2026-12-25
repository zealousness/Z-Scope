from pathlib import Path

from zscope.orchestration.parallel_analyzer import ParallelAnalysisResult, ParallelAnalyzer


def test_markdown_report_uses_final_combined_projection(tmp_path: Path) -> None:
    analyzer = object.__new__(ParallelAnalyzer)
    review = {
        "id": "CAND_REVIEW",
        "function": "handle_request",
        "location": "src/request.c:12",
        "category": "reliability",
        "subcategory": "contract",
        "description": "The caller contract is not established.",
        "root_cause": "The input range is unknown.",
        "suggested_fix": "Review the documented precondition.",
        "confidence": 0.5,
        "impact_level": "medium",
        "candidate_disposition": "needs_review",
    }
    analyzer._last_combined_report = {
        "completeness": "complete",
        "summary": {
            "functions_analyzed": 1,
            "functions_failed": 0,
            "total_issues": 0,
            "deferred_entry_count": 0,
        },
        "function_results": [
            {
                "function": "handle_request",
                "entry_identity": "src/request.c::handle_request",
                "verdict": "no_issue_found",
                "duration_seconds": 0.2,
            }
        ],
        "issues": [],
        "metadata": {"audit_observations": [review]},
        "report_views": {
            "with_needs_review": {
                "issues": [review],
                "included_needs_review_count": 1,
            }
        },
    }
    stale_entry_issue = {
        "id": "STALE_ENTRY_ISSUE",
        "description": "This intermediate entry result must not be rendered.",
    }
    results = {
        "handle_request": ParallelAnalysisResult(
            function_name="handle_request",
            verdict="issues_found",
            issues=[stale_entry_issue],
        )
    }

    output = tmp_path / "batch.md"
    content = analyzer.generate_combined_markdown_report(results, output)

    assert output.read_text(encoding="utf-8") == content
    assert "This intermediate entry result must not be rendered." not in content
    assert "- **Audit Observations**: 1" in content
    assert "## Needs Review Findings" in content
    assert "The caller contract is not established." in content
    assert "*No needs_review observations.*" not in content


def test_markdown_report_stratifies_model_rejected_unproven(tmp_path: Path) -> None:
    analyzer = object.__new__(ParallelAnalyzer)
    active_review = {
        "id": "CAND_UNCERTAIN",
        "function": "decode_frame",
        "location": "libavcodec/demo.c:42",
        "category": "buffer_overflow",
        "subcategory": "out_of_bounds",
        "description": "Genuine uncertain bounds check requires human review.",
        "root_cause": "Caller invariant could not be determined.",
        "suggested_fix": "Verify caller validates length.",
        "confidence": 0.6,
        "impact_level": "high",
        "candidate_disposition": "needs_review",
        "validation_status": "needs_review",
        "needs_review_sub_state": "model_uncertain",
    }
    unproven_rejected = {
        "id": "CAND_UNPROVEN_REJ",
        "function": "parse_header",
        "location": "libavcodec/demo.c:120",
        "category": "null_dereference",
        "subcategory": "unchecked_null",
        "rule_id": "clang_cfg_unchecked_null",
        "code_snippet": "int huge_snippet_that_must_not_bloat_markdown = 1;",
        "description": "Static candidate description.",
        "root_cause": "Verbose root cause that should stay in JSON.",
        "suggested_fix": "Verbose fix.",
        "validation_reasoning": "Pointer is guaranteed non-null by allocation path.",
        "confidence": 0.5,
        "impact_level": "medium",
        "candidate_disposition": "needs_review",
        "validation_status": "needs_review",
        "needs_review_sub_state": "model_rejected_unproven",
        "missing_fact_kinds": ["source_sink_reachability", "type_layout"],
    }
    analyzer._last_combined_report = {
        "completeness": "complete",
        "summary": {
            "functions_analyzed": 2,
            "functions_failed": 0,
            "total_issues": 0,
            "deferred_entry_count": 0,
        },
        "function_results": [],
        "issues": [],
        "metadata": {"audit_observations": [active_review, unproven_rejected]},
        "report_views": {
            "with_needs_review": {
                "issues": [active_review, unproven_rejected],
                "included_needs_review_count": 2,
            }
        },
    }

    output = tmp_path / "batch_stratified.md"
    content = analyzer.generate_combined_markdown_report({}, output)

    assert "## Needs Review Findings" in content
    assert "### Model-Rejected Without Deterministic Proof (`model_rejected_unproven`, 1)" in content
    # Active review renders first in full detail; unproven rejection renders later in compact table.
    active_pos = content.index("Genuine uncertain bounds check requires human review.")
    table_pos = content.index("### Model-Rejected Without Deterministic Proof")
    assert active_pos < table_pos
    assert "`CAND_UNPROVEN_REJ`" in content[table_pos:]
    assert "`source_sink_reachability`, `type_layout`" in content[table_pos:]
    assert "Pointer is guaranteed non-null by allocation path." in content[table_pos:]
    assert "huge_snippet_that_must_not_bloat_markdown" not in content

    # Standalone fallback path (without _last_combined_report) must also stratify identically.
    standalone = object.__new__(ParallelAnalyzer)
    results = {
        "decode_frame": ParallelAnalysisResult(
            function_name="decode_frame",
            verdict="no_issue_found",
            audit_observations=[active_review, unproven_rejected],
        )
    }
    fallback_out = tmp_path / "fallback_stratified.md"
    fallback_md = standalone.generate_combined_markdown_report(results, fallback_out)
    assert fallback_md.index("Genuine uncertain bounds check requires human review.") < fallback_md.index(
        "### Model-Rejected Without Deterministic Proof (`model_rejected_unproven`, 1)"
    )
    assert "`CAND_UNPROVEN_REJ`" in fallback_md
    assert "Verbose root cause that should stay in JSON." not in fallback_md
