from __future__ import annotations

import pytest

from zscope.rules.validation_obligations import (
    attach_obligation_binding,
    binding_for_rule,
    builtin_obligation_coverage,
    profile_for_defect_class,
)


def test_every_builtin_rule_has_current_typed_obligation() -> None:
    coverage = builtin_obligation_coverage()

    from zscope.rules.catalog import RuleCatalog
    from collections import Counter

    counts = Counter(rule.language for rule in RuleCatalog.builtin())
    assert coverage["rules_by_language"] == counts
    assert set(counts) == {"java", "c_cpp"}
    assert coverage["bound_rules"] == sum(counts.values())
    assert coverage["missing_rules"] == []
    assert coverage["complete"] is True


def test_exact_local_rule_override_keeps_governed_mechanism_family() -> None:
    binding = binding_for_rule("clang_cfg_refcount_update_after_unlock")

    assert binding is not None
    assert binding.profile.profile_id == "local_path"
    assert binding.profile.mechanism_family == "concurrency"
    assert binding.profile.required_fact_kinds == ()


def test_unknown_rule_does_not_inherit_profile_from_its_name() -> None:
    issue = {
        "rule": "third_party_thread_free_lock_rule",
        "category": "race",
    }

    assert attach_obligation_binding(issue) is None
    assert issue["obligation_profile_status"] == "unsupported"


def test_native_protocol_requires_its_own_path_and_business_evidence() -> None:
    from zscope.core.candidates.decision_facts import required_fact_kinds_for_issue
    from zscope.core.validation.evidence_completion import EvidenceCompletionQueue

    issue = {
        "rule": "zscope.c_cpp.cpp_clang_cfg.object_protocol_path",
        # A producer cannot remove the governed minimum by omitting extensions.
        "obligation_required_fact_kinds": [],
    }
    binding = attach_obligation_binding(issue)
    assert binding is not None
    assert binding.profile.profile_id == "native_object_protocol"
    assert binding.profile.mechanism_family == "state_transition"
    assert set(required_fact_kinds_for_issue(issue)) == {
        "event:protocol_acquisition",
        "event:object_generation",
        "event:feasible_lifecycle_path",
        "event:protocol_observation",
        "event:business_release_requirement",
    }
    issue["obligation_required_fact_kinds"] = ["event:responsibility_endpoint"]
    assert "event:responsibility_endpoint" in required_fact_kinds_for_issue(issue)
    assert EvidenceCompletionQueue.required_resolution_fact_kinds(
        issue, {"missing_fact_request": {"fact_kind": "caller_contract"}}
    ) == ()
    # Ordinary state-transition candidates still need their generic evidence.
    generic = profile_for_defect_class("state_inconsistency")
    assert generic is not None
    assert generic.required_fact_kinds == ("caller_contract", "source_sink_reachability")


def test_binding_is_serialized_for_validator_cache_and_report() -> None:
    issue = {"rule": "clang_cfg_sizeof_index_write", "category": "off_by_one"}

    binding = attach_obligation_binding(issue)

    assert binding is not None
    assert issue["obligation_profile_id"] == "bounds_range"
    assert issue["obligation_binding_uid"] == binding.binding_uid
    assert issue["obligation_rule_revision"] == binding.rule_revision
    assert issue["allowed_missing_fact_kinds"] == [
        "value_range",
        "guard_dominance",
        "type_layout",
        "source_sink_reachability",
    ]
    assert issue["obligation_positive_conditions"] == [
        "source_value_reaches_sink",
        "unsafe_range",
        "guard_insufficient",
    ]
    assert "dominating_guard" in issue["obligation_counterfact_kinds"]


def test_live_candidate_binds_current_rule_for_fresh_validation() -> None:
    issue = {
        "rule": "clang_cfg_sizeof_index_write",
        "rule_revision": 1,
        "category": "off_by_one",
    }

    binding = attach_obligation_binding(issue)
    assert binding and binding.rule_revision == binding_for_rule(issue["rule"]).rule_revision
    assert binding.rule_revision != issue["rule_revision"]


@pytest.mark.parametrize(
    ("rule_id", "expected_profile"),
    [
        ("clang_cfg_refcount_update_after_unlock", "local_path"),
        ("clang_cfg_free_non_owner_pointer_expression", "local_path"),
        ("clang_cfg_global_mapping_unmapped_without_invalidation", "local_path"),
        ("clang_cfg_log_error_path_allocation_not_released", "local_source_centric"),
        ("clang_cfg_parent_release_without_owned_member_cleanup", "local_source_centric"),
        ("global_state_not_restored_on_error", "local_path"),
        ("clang_cfg_shared_resource_freed_without_refcount_protocol", "local_path"),
        ("clang_cfg_active_owner_destroy_without_quiescence", "local_path"),
        ("clang_cfg_free_derived_pointer_alias", "local_path"),
        ("clang_cfg_fd_open_return_without_close", "local_source_centric"),
        ("clang_cfg_heap_thread_argument_owner_not_released", "local_source_centric"),
        ("paired_free_wrapper_omits_dynamic_member", "local_source_centric"),
        ("clang_cfg_return_with_lock_held", "local_path"),
    ],
)
def test_audited_local_path_rules_do_not_request_unrelated_generic_facts(
    rule_id: str,
    expected_profile: str,
) -> None:
    binding = binding_for_rule(rule_id)

    assert binding is not None
    assert binding.profile.profile_id == expected_profile
    assert binding.profile.required_fact_kinds == ()
    assert binding.profile.allowed_missing_fact_kinds == ()


@pytest.mark.parametrize(
    ("rule_id", "expected_profile"),
    [
        ("partial_resource_leak", "resource_lifecycle"),
        ("thread_cache_leak", "resource_lifecycle"),
        ("optimization_resource_lifecycle", "resource_lifecycle"),
        ("check_then_act_race", "concurrency"),
        ("excessive_allocation", "availability"),
        ("fd_allocation_without_limits", "availability"),
        ("unlock_without_lock", "lock_path"),
        ("potential_deadlock", "lock_path"),
    ],
)
def test_rule_families_bind_to_their_actual_mechanism(rule_id: str, expected_profile: str) -> None:
    profile = profile_for_defect_class(rule_id)

    assert profile is not None
    assert profile.profile_id == expected_profile


@pytest.mark.parametrize("category", ["xpath", "cross-site scripting", "log forging", "SQLi"])
def test_joern_web_categories_follow_the_signal_language(category):
    from zscope.core.candidates.backend_signals import joern_rule_match_to_candidate

    match = {
        "rule_id": "provider.rule",
        "category": category,
        "file_path": "App.java",
        "function": "handle",
        "line_number": 7,
    }
    for data, expected in (
        (match, "web_taint_sink"),
        (
            {
                **match,
                "provider": "joern",
                "source": {"expression": "text"},
                "sink": {"operation": "write"},
            },
            "web_taint_sink",
        ),
        ({**match, "file_path": "main.c"}, "taint_sink"),
    ):
        issue = joern_rule_match_to_candidate(data)
        binding = attach_obligation_binding(issue)
        assert binding and binding.profile.profile_id == expected


@pytest.mark.parametrize("case", ["java_extension", "svf_leak", "invalid_release"])
def test_reclassification_binds_the_same_governed_producer(tmp_path, case):
    from test_validation_runner import _nonnative_candidate
    from zscope.rules.validation_obligations import binding_for_issue

    issue, _ = _nonnative_candidate(tmp_path, case)
    original = binding_for_issue(issue)
    issue["validator_category_recheck"] = {"original_category": issue["category"], "category": "use_after_free"}
    issue.update(category="use_after_free", defect_class="use_after_free")
    corrected = binding_for_issue(issue)
    assert original and corrected and corrected.origin == "validator_category_recheck"
    assert corrected.profile.profile_id == "temporal_memory"
    assert corrected.rule_revision == original.rule_revision
    assert corrected.binding_uid != original.binding_uid


@pytest.mark.parametrize("category, profile", [
    ("custom observer", "backend_signal"), ("nonheap free", "invalid_release"),
    ("use after release", "temporal_memory"), ("resource leak", "resource_lifecycle"),
])
def test_joern_signal_uses_category_alias_or_backend_default(category, profile):
    from zscope.core.candidates.backend_signals import joern_rule_match_to_candidate
    from zscope.rules.validation_obligations import binding_for_issue

    issue = joern_rule_match_to_candidate({"category": category, "function": "f", "file_path": "a.c"})
    binding = binding_for_issue(issue)
    assert binding and binding.origin == "backend_signal" and binding.profile.profile_id == profile
