"""Batch 3 regression tests: RecoveryIdentity-bound fast cross-attempt resume.

Covers all three Batch 3 layers and every fail-closed invalidation vector:
1. Verifiable cross-process re-issuance protocol in ``instance_semantics.py``
   (never bypassing ``_ISSUED_SNAPSHOTS``);
2. Persisted frozen ``InstanceSemanticsContext`` bundle save/re-issue and
   fail-closed fallback on tamper / header / workbook / dependency changes;
3. ``RecoveryIdentity``-bound neutral ``PreValidationPlan`` codec,
   ``JobStore.trusted_prevalidation_plan``, ``CandidateLedger`` lossless
   round-trip, and fail-closed rejection of confirmation-authority smuggling
   or any 8-field ``RecoveryIdentity`` drift;
4. Fail-closed SVF fast-resume gate (header edit, bitcode tamper, tool change,
   config fingerprint change, DB generation change).
"""

from __future__ import annotations

import gzip
import hashlib
import json
from dataclasses import asdict, replace
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict

import pytest

from zscope.orchestration.candidates import CandidateLedger, CandidateRegistrar
from zscope.orchestration.jobs.instance_results import CurrentAttempt, RecoveryIdentity
from zscope.orchestration.jobs.prevalidation_plan import (
    PREVALIDATION_PLAN_EVENT_KIND,
    PreValidationPlanAccepted,
    PreValidationPlanMiss,
    PreValidationPlanPayload,
    PreparedPreValidationPlan,
    prepare_prevalidation_plan,
    recovery_identity_to_dict,
    verify_prevalidation_plan,
)
from zscope.orchestration.jobs.store import JobStore
from zscope.retrieval.build_llvm import BitcodeBuilder
from zscope.retrieval.instance_index import InstanceScope
from zscope.retrieval.knowledge_db import KnowledgeDB
from zscope.retrieval.svf_analyzer import SvfAnalyzer
from zscope.semantics.instance_semantics import (
    AUTHORITY_POLICY,
    FrozenJSON,
    FrozenWorkbookRows,
    INSTANCE_SEMANTICS_SCHEMA,
    SemanticsDependencies,
    SemanticsUnavailable,
    _InstanceInputAdmission,
    _canonical_bytes,
    _issue_instance_input_admission,
    _verify_factory_issued,
    builtin_semantics_fingerprint,
    reissue_instance_semantics_snapshot,
    serialize_instance_semantics_snapshot,
)


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sample_recovery_identity(**overrides: Any) -> RecoveryIdentity:
    base = dict(
        job_id="job_test_batch3",
        input_revision="a" * 64,
        plan_fingerprint="b" * 64,
        versions=(
            ("candidate_decision_context", "zscope.decision-context.v3.3"),
            ("candidate_schema", "zscope.candidate.v3.5"),
        ),
        registry_digest="c" * 64,
        semantics_policy="builtin_current_automatic_native_confirmed_project.v3",
        semantics_digest="d" * 64,
        dependency_digest="e" * 64,
    )
    base.update(overrides)
    return RecoveryIdentity(**base)  # type: ignore[arg-type]


def _build_neutral_ledger_and_payload(
    *,
    identity: RecoveryIdentity,
    producer_run_id: str = "run_1",
    scan_depth: str = "balanced",
) -> tuple[CandidateLedger, PreValidationPlanPayload]:
    ledger = CandidateLedger(project_id="proj", project_root="/tmp/proj", revision="rev1")
    registrar = CandidateRegistrar(
        ledger,
        project_id="proj",
        project_root="/tmp/proj",
        revision="rev1",
        run_id=producer_run_id,
    )
    scope = InstanceScope(
        build_context_id="build_a",
        usr="c:@F@foo",
        identity="build_a::c:@F@foo",
        source="/tmp/proj/foo.c",
        function_names=("foo",),
    )
    registrar.register_issues(
        [
            {
                "id": "CAND_1",
                "rule_id": "CLANG_CFG_NULL_DEREF",
                "category": "null_deref",
                "defect_class": "null_deref",
                "severity": "high",
                "description": "possible null deref",
                "build_context_id": scope.build_context_id,
                "validation_scope_identity": scope.identity,
                "function": "foo",
                "file": "/tmp/proj/foo.c",
                "line": 12,
                "source": {"function": "foo", "file": "/tmp/proj/foo.c", "line": 10},
                "sink": {"function": "foo", "file": "/tmp/proj/foo.c", "line": 12, "usr": scope.usr},
                "evidence_pack": {
                    "build_context_id": scope.build_context_id,
                    "validation_scope_identity": scope.identity,
                    "candidate_source": "clang_ast_cfg",
                },
            }
        ],
        source="clang_ast_cfg",
        default_entry_identity="foo::/tmp/proj/foo.c",
    )
    records = ledger.export_all_pending_records()
    assert len(records) == 1
    entry_result = {
        "function_name": "foo",
        "verdict": "clean",
        "entry_identity": "foo::/tmp/proj/foo.c",
        "entry_file_path": "/tmp/proj/foo.c",
        "entry_signature": "void foo(void)",
        "issues": [],
        "audit_observations": [],
        "suppressed": [],
        "candidate_terminal_states": [],
        "error": None,
        "duration_seconds": 0.12,
        "entry_budget_seconds": None,
        "entry_budget_exceeded": False,
        "entry_budget_overrun_seconds": 0.0,
        "budget_exhaustion_policy": "observe",
        "context_tokens": 0,
        "cumulative_prompt_tokens": 0,
        "cumulative_completion_tokens": 0,
        "cumulative_total_tokens": 0,
        "diff_focus": None,
        "metadata": {"fast_static": True},
        "build_context_id": scope.build_context_id,
        "usr": scope.usr,
        "instance_identity": scope.identity,
        "instance_scope_report": None,
        "instance_collection": {"schema": "zscope.instance-collection-closure.v1"},
        "execution_completeness": "complete",
        "scan_outcome": "clean",
    }
    payload = PreValidationPlanPayload(
        producer_run_id=producer_run_id,
        identity=identity,
        scan_depth=scan_depth,
        planned_identities=(scope.identity,),
        ledger_meta={"project_id": "proj", "project_root": "/tmp/proj", "revision": "rev1"},
        records=records,
        entry_results={f"foo::{scope.identity}": entry_result},
        instance_scopes_by_build={scope.build_context_id: [scope.to_payload()]},
        fast_static_scan_state={"schema": "zscope.fast-static-scan.v1", "enabled": True, "activated": True},
        fast_project_scope_gaps=[],
        entry_hydration_gaps=[],
    )
    return ledger, payload


def test_reissue_instance_semantics_snapshot_verifiable_and_fail_closed(tmp_path):
    """Re-issuance mints into _ISSUED_SNAPSHOTS only after all live checks pass."""
    from zscope.semantics.instance_semantics import (
        InstanceSemanticsSnapshot,
        _effect_payload_dict,
        _register_issued,
        _snapshot_digest,
        _compile_workbook_advisory,
    )

    std_hdr = tmp_path / "stdio.h"
    std_hdr.write_text("int printf(const char *, ...);\n", encoding="utf-8")

    scope = InstanceScope(
        build_context_id="build_1",
        usr="c:@F@main",
        identity="build_1::c:@F@main",
        source=str(tmp_path / "main.c"),
        function_names=("main",),
    )
    fp = builtin_semantics_fingerprint()
    deps = SemanticsDependencies(
        compiler_version=fp["compiler_version"],
        standard_api_version=fp["standard_api_version"],
        builtin_payload_sha256=fp["builtin_payload_sha256"],
        business_answers_sha256="1" * 64,
        effective_policy_sha256="2" * 64,
    )
    workbook = FrozenWorkbookRows(
        workbook_sha256="3" * 64,
        external_rows=(),
        paired_rows=(),
        other_advisory_rows=(),
        project_document=FrozenJSON(b"{}"),
    )
    ctx = {"build_context_id": "build_1", "command": {"file": str(tmp_path / "main.c")}}
    facts = {"complete": True, "build_context_id": "build_1", "function_identity": {"usr": scope.usr, "build_context_id": "build_1"}}
    admission = _issue_instance_input_admission(scope=scope, context=ctx, program_facts=facts)

    effect_dict = _effect_payload_dict(
        denied=(),
        origins={},
        standard_declaration_files=[std_hdr],
        project_contracts=(),
    )
    effect_bytes = _canonical_bytes(effect_dict)
    advisory_payload, excluded_rows = _compile_workbook_advisory(workbook)
    digest = _snapshot_digest(
        scope=scope,
        dependencies=deps,
        workbook_sha256=workbook.workbook_sha256,
        effect_payload=effect_bytes,
        advisory_payload=advisory_payload,
        excluded_rows=excluded_rows,
    )
    original = _register_issued(
        InstanceSemanticsSnapshot(
            schema=INSTANCE_SEMANTICS_SCHEMA,
            authority_policy=AUTHORITY_POLICY,
            scope=scope,
            dependencies=deps,
            workbook_sha256=workbook.workbook_sha256,
            effect_payload=effect_bytes,
            advisory_payload=advisory_payload,
            excluded_rows=excluded_rows,
            digest=digest,
        )
    )
    ctx_sha = _sha256_hex(bytes(admission.context_receipt))
    facts_sha = _sha256_hex(bytes(admission.program_facts))
    rec, eff_sha, raw_eff = serialize_instance_semantics_snapshot(
        original, context_receipt_sha256=ctx_sha, program_facts_sha256=facts_sha
    )
    assert eff_sha == _sha256_hex(raw_eff)

    # 1. Valid verifiable re-issuance succeeds and registers into _ISSUED_SNAPSHOTS.
    fresh_admission = _issue_instance_input_admission(scope=scope, context=ctx, program_facts=facts)
    reissued = reissue_instance_semantics_snapshot(
        rec,
        effect_payload_bytes=raw_eff,
        scope=scope,
        workbook=workbook,
        dependencies=deps,
        _input_admission=fresh_admission,
    )
    assert isinstance(reissued, InstanceSemanticsSnapshot)
    assert reissued is not original
    assert reissued.digest == original.digest
    _verify_factory_issued(reissued)

    # 2. Forged (unissued) _InstanceInputAdmission must fail closed.
    forged_admission = _InstanceInputAdmission(
        scope_identity=scope.identity,
        build_context_id=scope.build_context_id,
        context_receipt=fresh_admission.context_receipt,
        program_facts=fresh_admission.program_facts,
    )
    res_forged = reissue_instance_semantics_snapshot(
        rec,
        effect_payload_bytes=raw_eff,
        scope=scope,
        workbook=workbook,
        dependencies=deps,
        _input_admission=forged_admission,
    )
    assert isinstance(res_forged, SemanticsUnavailable)
    assert res_forged.reason == "instance_input_admission_invalid"

    # 3. Mutated program_facts (source edit) must fail closed.
    changed_facts = dict(facts, extra_line=42)
    changed_adm = _issue_instance_input_admission(scope=scope, context=ctx, program_facts=changed_facts)
    res_facts = reissue_instance_semantics_snapshot(
        rec,
        effect_payload_bytes=raw_eff,
        scope=scope,
        workbook=workbook,
        dependencies=deps,
        _input_admission=changed_adm,
    )
    assert isinstance(res_facts, SemanticsUnavailable)
    assert res_facts.reason == "persisted_native_inputs_mismatch"

    # 4. Mutated project_semantics.yaml (workbook_sha256) must fail closed.
    changed_wb = replace(workbook, workbook_sha256="9" * 64)
    res_wb = reissue_instance_semantics_snapshot(
        rec,
        effect_payload_bytes=raw_eff,
        scope=scope,
        workbook=changed_wb,
        dependencies=deps,
        _input_admission=fresh_admission,
    )
    assert isinstance(res_wb, SemanticsUnavailable)

    # 5. Mutated business_answers_sha256 / effective_policy_sha256 must fail closed.
    changed_deps = replace(deps, business_answers_sha256="f" * 64)
    res_deps = reissue_instance_semantics_snapshot(
        rec,
        effect_payload_bytes=raw_eff,
        scope=scope,
        workbook=workbook,
        dependencies=changed_deps,
        _input_admission=fresh_admission,
    )
    assert isinstance(res_deps, SemanticsUnavailable)
    assert res_deps.reason == "persisted_dependencies_mismatch"

    # 6. Tampered digest must fail closed.
    bad_rec = dict(rec, digest="0" * 64)
    res_dig = reissue_instance_semantics_snapshot(
        bad_rec,
        effect_payload_bytes=raw_eff,
        scope=scope,
        workbook=workbook,
        dependencies=deps,
        _input_admission=fresh_admission,
    )
    assert isinstance(res_dig, SemanticsUnavailable)
    assert res_dig.reason == "persisted_snapshot_digest_mismatch"

    # 7. Mutated standard header on disk must fail closed immediately.
    std_hdr.write_text("int printf(const char *, ...); /* edited */\n", encoding="utf-8")
    res_hdr = reissue_instance_semantics_snapshot(
        rec,
        effect_payload_bytes=raw_eff,
        scope=scope,
        workbook=workbook,
        dependencies=deps,
        _input_admission=fresh_admission,
    )
    assert isinstance(res_hdr, SemanticsUnavailable)
    assert res_hdr.reason == "persisted_standard_headers_not_current"


def test_prevalidation_plan_roundtrip_and_8field_recovery_identity_invalidation(tmp_path):
    """Bound receipt + prevalidation plan restores losslessly and invalidates on any 8-field drift."""
    store_path = tmp_path / "jobs.db"
    run1_dir = (tmp_path / "job_test_batch3" / "run_1").resolve()
    run2_dir = (tmp_path / "job_test_batch3" / "run_2").resolve()
    run1_dir.mkdir(parents=True)
    run2_dir.mkdir(parents=True)

    store = JobStore(store_path)
    store.initialize()
    store.create_job(
        {
            "job_id": "job_test_batch3",
            "run_id": "run_1",
            "revision": 1,
            "input_revision": "a" * 64,
            "status": "running",
            "phase": "analyzing_instances",
            "created_at": "2026-12-12T00:00:00Z",
            "started_at": "2026-12-12T00:00:00Z",
            "updated_at": "2026-12-12T00:00:00Z",
            "scan_depth": "balanced",
            "config_path": str(tmp_path / "zscope.yaml"),
            "config_sha256": "f" * 64,
            "project_root": str(tmp_path),
            "project_id": "proj",
            "working_directory": str(tmp_path),
            "run_dir": str(run1_dir),
            "owner_pid": 12345,
            "owner_token": "tok_1",
        }
    )

    identity = _sample_recovery_identity()
    orig_ledger, payload = _build_neutral_ledger_and_payload(identity=identity, producer_run_id="run_1")
    prepared = prepare_prevalidation_plan(payload, producer_run_dir=run1_dir)
    assert isinstance(prepared, PreparedPreValidationPlan)
    assert prepared.artifact_path.is_file()

    # Stray file without bound receipt MUST NOT be trusted.
    attempt2 = CurrentAttempt(
        job_id="job_test_batch3",
        run_id="run_1",
        owner_token="tok_1",
        input_revision="a" * 64,
        run_dir=run1_dir,
    )
    assert store.trusted_prevalidation_plan(current=attempt2, expected=identity) is None

    # Publish bound SQL receipt.
    store.append_bound_event(
        "job_test_batch3",
        run_id="run_1",
        owner_token="tok_1",
        kind=PREVALIDATION_PLAN_EVENT_KIND,
        message="persisted plan",
        data={
            "job_id": identity.job_id,
            "producer_run_id": "run_1",
            "input_revision": identity.input_revision,
            "plan_fingerprint": identity.plan_fingerprint,
            "artifact_path": str(prepared.artifact_path),
            "content_sha256": prepared.content_sha256,
            "compressed_sha256": prepared.compressed_sha256,
            "raw_byte_count": prepared.raw_byte_count,
            "compressed_byte_count": prepared.compressed_byte_count,
            "recovery_identity_digest": prepared.recovery_identity_digest,
            "recovery_identity": recovery_identity_to_dict(identity),
            "record_count": prepared.record_count,
            "entry_result_count": prepared.entry_result_count,
        },
        expected_input_revision=identity.input_revision,
    )

    # Simulate Attempt 2 (new run_id, new owner_token, same job_id + input_revision).
    with store._write() as conn:
        conn.execute(
            "UPDATE jobs SET run_id=?, run_dir=?, owner_token=? WHERE job_id=?",
            ("run_2", str(run2_dir), "tok_2", "job_test_batch3"),
        )
    current2 = CurrentAttempt(
        job_id="job_test_batch3",
        run_id="run_2",
        owner_token="tok_2",
        input_revision="a" * 64,
        run_dir=run2_dir,
    )

    # Exact RecoveryIdentity matches and verifies losslessly.
    receipt = store.trusted_prevalidation_plan(current=current2, expected=identity)
    assert receipt is not None
    assert receipt.producer_run_id == "run_1"
    admitted = verify_prevalidation_plan(
        receipt,
        expected=identity,
        expected_scan_depth="balanced",
        expected_planned_identities=payload.planned_identities,
    )
    assert isinstance(admitted, PreValidationPlanAccepted)

    # Restoring into a fresh empty open CandidateLedger reproduces the exact record.
    restored_ledger = CandidateLedger(project_id="proj", project_root="/tmp/proj", revision="rev1")
    count = restored_ledger.restore_all_pending_records(admitted.payload.records)
    assert count == 1
    orig_rec = list(orig_ledger.records())[0]
    rest_rec = list(restored_ledger.records())[0]
    assert rest_rec.candidate_uid == orig_rec.candidate_uid
    assert rest_rec.obligation_uid == orig_rec.obligation_uid
    assert rest_rec.validation_cluster_uid == orig_rec.validation_cluster_uid
    assert rest_rec.evidence_hash == orig_rec.evidence_hash
    assert rest_rec.decision_evidence_hash == orig_rec.decision_evidence_hash
    assert rest_rec.context_signature == orig_rec.context_signature
    assert rest_rec.disposition == ""
    assert rest_rec.validation_attempt_count == 0

    # Mutating ANY of the 8 RecoveryIdentity fields MUST fail closed!
    drifts = [
        replace(identity, job_id="other_job"),
        replace(identity, input_revision="9" * 64),
        replace(identity, plan_fingerprint="9" * 64),
        replace(
            identity,
            versions=(
                ("candidate_decision_context", "zscope.decision-context.v3.2"),
                ("candidate_schema", "zscope.candidate.v3.5"),
            ),
        ),
        replace(identity, registry_digest="9" * 64),
        replace(identity, semantics_policy="other.policy.v1"),
        replace(identity, semantics_digest="9" * 64),
        replace(identity, dependency_digest="9" * 64),
    ]
    for drifted in drifts:
        assert store.trusted_prevalidation_plan(current=current2, expected=drifted) is None
        miss = verify_prevalidation_plan(
            receipt,
            expected=drifted,
            expected_scan_depth="balanced",
            expected_planned_identities=payload.planned_identities,
        )
        assert isinstance(miss, PreValidationPlanMiss)

    # Scan depth mismatch fails closed.
    assert isinstance(
        verify_prevalidation_plan(
            receipt,
            expected=identity,
            expected_scan_depth="fast",
            expected_planned_identities=payload.planned_identities,
        ),
        PreValidationPlanMiss,
    )

    # Planned identities mismatch fails closed.
    assert isinstance(
        verify_prevalidation_plan(
            receipt,
            expected=identity,
            expected_scan_depth="balanced",
            expected_planned_identities=("other_scope_id",),
        ),
        PreValidationPlanMiss,
    )

    # Tampering a single byte in the .json.gz artifact fails closed.
    tampered = bytearray(prepared.artifact_path.read_bytes())
    tampered[-1] ^= 0xFF
    prepared.artifact_path.write_bytes(bytes(tampered))
    miss_tamper = verify_prevalidation_plan(
        receipt,
        expected=identity,
        expected_scan_depth="balanced",
        expected_planned_identities=payload.planned_identities,
    )
    assert isinstance(miss_tamper, PreValidationPlanMiss)
    assert miss_tamper.reason == "prevalidation_plan_compressed_sha256_mismatch"


def test_prevalidation_plan_rejects_confirmation_authority_smuggling_and_deep(tmp_path):
    """Any smuggled verdict, confirmation authority, or deep mode fails closed."""
    run_dir = (tmp_path / "run_1").resolve()
    run_dir.mkdir(parents=True)
    identity = _sample_recovery_identity()

    # 1. Deep scan depth rejected.
    _, deep_payload = _build_neutral_ledger_and_payload(identity=identity, scan_depth="deep")
    miss_deep = prepare_prevalidation_plan(deep_payload, producer_run_dir=run_dir)
    assert isinstance(miss_deep, PreValidationPlanMiss)
    assert "unsupported_depth" in miss_deep.reason

    # 2. Smuggled confirmed validation_status inside a record ticket rejected.
    _, payload = _build_neutral_ledger_and_payload(identity=identity)
    payload.records[0]["record"]["ticket"]["evidence"]["validation_status"] = "confirmed"
    miss_conf = prepare_prevalidation_plan(payload, producer_run_dir=run_dir)
    assert isinstance(miss_conf, PreValidationPlanMiss)
    assert "confirmation_authority" in miss_conf.reason

    # 3. Smuggled decision_proof inside entry_results rejected.
    _, payload2 = _build_neutral_ledger_and_payload(identity=identity)
    k0 = next(iter(payload2.entry_results))
    payload2.entry_results[k0]["metadata"]["decision_proof"] = {"verdict": "confirmed"}
    miss_proof = prepare_prevalidation_plan(payload2, producer_run_dir=run_dir)
    assert isinstance(miss_proof, PreValidationPlanMiss)
    assert "confirmation_authority" in miss_proof.reason

    # 4. Non-empty issues list in entry_results rejected.
    _, payload3 = _build_neutral_ledger_and_payload(identity=identity)
    k0 = next(iter(payload3.entry_results))
    payload3.entry_results[k0]["issues"] = [{"id": "ISSUE_1"}]
    miss_issue = prepare_prevalidation_plan(payload3, producer_run_dir=run_dir)
    assert isinstance(miss_issue, PreValidationPlanMiss)
    assert "not_neutral" in miss_issue.reason


def test_svf_fast_resume_verifies_headers_bitcode_and_fails_closed(tmp_path, monkeypatch):
    """SVF fast-resume reuses unchanged materialized data and invalidates on header/bitcode/tool edits."""
    project = tmp_path / "proj"
    project.mkdir()
    src = project / "foo.c"
    hdr = project / "foo.h"
    src.write_text('#include "foo.h"\nint foo(void){return X;}\n', encoding="utf-8")
    hdr.write_text("#define X 1\n", encoding="utf-8")
    cc_path = project / "compile_commands.json"
    cc_path.write_text(
        json.dumps([{"directory": str(project), "file": str(src), "arguments": ["clang", "-c", str(src)]}]),
        encoding="utf-8",
    )

    db = KnowledgeDB(str(project / ".zscope_knowledge" / "code_knowledge.db"))
    analyzer = SvfAnalyzer(db=db)
    builder = BitcodeBuilder(source_root=project, compile_commands_path=cc_path)
    out_dir = builder.output_dir
    out_dir.mkdir(parents=True, exist_ok=True)

    tu_bc = out_dir / "tu_foo.o.bc"
    tu_bc.write_bytes(b"BC_TU_BYTES")
    merged_bc = out_dir / "merged_default.bc"
    merged_bc.write_bytes(b"BC_MERGED_BYTES")

    cp_dir = out_dir / "tu-checkpoints"
    cp_dir.mkdir(exist_ok=True)
    cp_path = cp_dir / "foo.json"
    cp_payload = {
        "schema": "zscope.tu-checkpoint.v1",
        "entry": {
            "dependencies_complete": True,
            "dependencies": {
                str(src.resolve()): _sha256_hex(src.read_bytes()),
                str(hdr.resolve()): _sha256_hex(hdr.read_bytes()),
            },
        },
    }
    cp_path.write_text(json.dumps(cp_payload), encoding="utf-8")

    manifest_path = out_dir / "bitcode_manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "bitcode": {
                    str(tu_bc.resolve()): {
                        "bitcode_hash": _sha256_hex(tu_bc.read_bytes()),
                        "checkpoint": str(cp_path.resolve()),
                        "checkpoint_hash": _sha256_hex(cp_path.read_bytes()),
                        "dependencies_complete": True,
                    }
                }
            }
        ),
        encoding="utf-8",
    )
    report_path = out_dir / "svf_run_report.json"
    report_path.write_text(json.dumps({"schema": "zscope.svf-run.v1"}), encoding="utf-8")

    builder._linked_inputs_by_path[str(merged_bc.resolve())] = [tu_bc.resolve()]
    monkeypatch.setattr(builder, "_tool_identity", lambda: {"llvm-link": "v1"})
    monkeypatch.setattr(analyzer, "_materialization_current", lambda _root: True)

    analyzer._save_fast_resume_receipt(
        builder=builder,
        bc_paths={"default": merged_bc},
        cache_fingerprint="fp_123",
        artifact_fingerprint="art_456",
        budget_skips=[],
        bitcode_complete=True,
    )

    # 1. Exact unchanged inputs -> fast resume hits!
    assert analyzer._try_fast_resume_svf(builder=builder, project_root=project, cache_fingerprint="fp_123") is True

    # 2. Config / compile_commands / entry list change (cache_fingerprint) -> miss!
    assert analyzer._try_fast_resume_svf(builder=builder, project_root=project, cache_fingerprint="fp_other") is False

    # 3. Header file edited on disk -> miss!
    hdr.write_text("#define X 2\n", encoding="utf-8")
    assert analyzer._try_fast_resume_svf(builder=builder, project_root=project, cache_fingerprint="fp_123") is False
    hdr.write_text("#define X 1\n", encoding="utf-8")
    assert analyzer._try_fast_resume_svf(builder=builder, project_root=project, cache_fingerprint="fp_123") is True

    # 4. Bitcode tampered -> miss!
    merged_bc.write_bytes(b"BC_MERGED_TAMPERED")
    assert analyzer._try_fast_resume_svf(builder=builder, project_root=project, cache_fingerprint="fp_123") is False
    merged_bc.write_bytes(b"BC_MERGED_BYTES")
    assert analyzer._try_fast_resume_svf(builder=builder, project_root=project, cache_fingerprint="fp_123") is True

    # 5. Tool binary identity changed -> miss!
    monkeypatch.setattr(builder, "_tool_identity", lambda: {"llvm-link": "v2"})
    assert analyzer._try_fast_resume_svf(builder=builder, project_root=project, cache_fingerprint="fp_123") is False
    monkeypatch.setattr(builder, "_tool_identity", lambda: {"llvm-link": "v1"})

    # 6. DB generation bumped -> miss!
    db.set_metadata("svf_db_generation", str(db.get_svf_db_generation() + 1))
    assert analyzer._try_fast_resume_svf(builder=builder, project_root=project, cache_fingerprint="fp_123") is False
    db.close()


@pytest.mark.parametrize("job_runtime", [False, True])
@pytest.mark.parametrize("miss", ["corrupt_gzip", "changed_facts"])
def test_frozen_semantics_bundle_cache_reissue_and_tamper_fallback(
    tmp_path, monkeypatch, job_runtime, miss
):
    """After a same-key cache miss, one fresh publication restores verifiable reuse."""
    from contextlib import nullcontext
    from types import MappingProxyType
    from zscope.orchestration import instance_semantics_context as isc
    from zscope.retrieval.code_index import CodeIndex, _JobRuntimeOutputs
    from zscope.semantics.instance_semantics import (
        InstanceSemanticsSnapshot,
        _compile_workbook_advisory,
        _effect_payload_dict,
        _register_issued,
        _snapshot_digest,
    )

    project = tmp_path / "proj"
    project.mkdir()
    std_hdr = project / "std.h"
    std_hdr.write_text("int f(void);\n", encoding="utf-8")
    sem_path = project / "zscope.semantics.yaml"
    sem_path.write_text("schema: zscope.project-semantics.v1\ninterfaces: []\n", encoding="utf-8")

    fake_index = object.__new__(CodeIndex)
    fake_index.project_root = project
    fake_index._job_runtime_outputs = None
    declared = []
    if job_runtime:
        runtime = object.__new__(_JobRuntimeOutputs)
        runtime._index = fake_index
        runtime._active = True
        runtime._store_path = sem_path
        runtime._store_identity = runtime._physical_store()
        runtime.writer = nullcontext
        runtime._declare = declared.append
        fake_index._job_runtime_outputs = runtime

    scope = InstanceScope(
        build_context_id="b1",
        usr="c:@F@foo",
        identity="b1::c:@F@foo",
        source=str(project / "foo.c"),
        function_names=("foo",),
    )
    fp = builtin_semantics_fingerprint()
    deps = SemanticsDependencies(
        compiler_version=fp["compiler_version"],
        standard_api_version=fp["standard_api_version"],
        builtin_payload_sha256=fp["builtin_payload_sha256"],
        business_answers_sha256="1" * 64,
        effective_policy_sha256="2" * 64,
    )
    workbook = FrozenWorkbookRows(
        workbook_sha256="3" * 64,
        external_rows=(),
        paired_rows=(),
        other_advisory_rows=(),
        project_document=FrozenJSON(b"{}"),
    )
    ctx_row = {"build_context_id": "b1", "command": {"file": str(project / "foo.c")}}
    facts = {"complete": True, "build_context_id": "b1", "function_identity": {"usr": scope.usr, "build_context_id": "b1"}}
    adm1 = _issue_instance_input_admission(scope=scope, context=ctx_row, program_facts=facts)

    effect_bytes = _canonical_bytes(_effect_payload_dict((), {}, [std_hdr], ()))
    advisory_payload, excluded_rows = _compile_workbook_advisory(workbook)
    digest = _snapshot_digest(
        scope=scope,
        dependencies=deps,
        workbook_sha256=workbook.workbook_sha256,
        effect_payload=effect_bytes,
        advisory_payload=advisory_payload,
        excluded_rows=excluded_rows,
    )
    snap = _register_issued(
        InstanceSemanticsSnapshot(
            schema=INSTANCE_SEMANTICS_SCHEMA,
            authority_policy=AUTHORITY_POLICY,
            scope=scope,
            dependencies=deps,
            workbook_sha256=workbook.workbook_sha256,
            effect_payload=effect_bytes,
            advisory_payload=advisory_payload,
            excluded_rows=excluded_rows,
            digest=digest,
        )
    )
    ctx_obj = isc.InstanceSemanticsContext(
        config=SimpleNamespace(),
        code_index=fake_index,
        workbook_path=sem_path,
        workbook=workbook,
        dependencies=deps,
        native_input_receipts=MappingProxyType({scope.identity: bytes(adm1.context_receipt)}),
        scopes=MappingProxyType({scope.identity: scope}),
        snapshots=MappingProxyType({scope.identity: snap}),
        unavailable=MappingProxyType({}),
        effective_project_document=FrozenJSON(b"{}"),
        project_semantics_rebind=MappingProxyType({}),
    )
    cache_key = isc._semantics_cache_key(
        dependencies=deps,
        workbook=workbook,
        allow_unbound_primitive_proposals=False,
        scopes=[scope],
    )

    def save():
        current = _issue_instance_input_admission(scope=scope, context=ctx_row, program_facts=facts)
        isc._save_frozen_context_cache(
            code_index=fake_index,
            context=ctx_obj,
            cache_key=cache_key,
            pre_facts_sha256={scope.identity: _sha256_hex(bytes(current.program_facts))},
            allow_unbound_primitive_proposals=False,
        )

    save()
    bundle_path = isc._semantics_cache_path(fake_index, cache_key)
    assert bundle_path is not None and bundle_path.is_file()

    monkeypatch.setattr(isc, "_freeze_authority", lambda *_a, **_k: workbook)
    monkeypatch.setattr(isc, "current_dependencies", lambda _cfg: deps)
    monkeypatch.setattr(
        isc,
        "_batch_input_admissions",
        lambda _idx, _scopes: (
            {scope.identity: _issue_instance_input_admission(scope=scope, context=ctx_row, program_facts=facts)},
            {},
        ),
    )

    def load():
        return isc._try_reissue_frozen_context(
            config=SimpleNamespace(),
            code_index=fake_index,
            authority_path=sem_path,
            workbook=workbook,
            dependencies=deps,
            scopes=[scope],
            allow_unbound_primitive_proposals=False,
            cache_key=cache_key,
        )

    reissued = load()
    assert reissued is not None
    assert reissued.manifest_digest() == ctx_obj.manifest_digest()
    _verify_factory_issued(reissued.snapshots[scope.identity])

    if miss == "corrupt_gzip":
        raw_bytes = bytearray(bundle_path.read_bytes())
        raw_bytes[-1] ^= 0xAA
        bundle_path.write_bytes(bytes(raw_bytes))
    else:
        facts["revision"] = 2
    assert load() is None
    save()
    repaired = load()
    assert repaired is not None
    _verify_factory_issued(repaired.snapshots[scope.identity])
    if job_runtime:
        # Both successful publications register the exact temporary and
        # recheck both names immediately before replacing the bundle.
        assert len(declared) == 8
        assert declared[1] != declared[5]
        for i in (0, 4):
            temporary = declared[i + 1]
            assert temporary.parent == bundle_path.parent and temporary.match(".bundle-*.tmp")
            assert declared[i : i + 4] == [bundle_path, temporary, bundle_path, temporary]
    else:
        assert not declared
    assert not list(bundle_path.parent.glob(".bundle-*.tmp"))


def test_parallel_analyzer_prevalidation_plan_export_and_fast_restore(tmp_path, monkeypatch):
    """ParallelAnalyzer exports neutral batch and restores it without running fast-static."""
    from zscope.config.function_entry import FunctionEntry
    from zscope.orchestration.jobs.prevalidation_plan import TrustedPreValidationPlanReceipt
    from zscope.orchestration.jobs.scan_work import InstanceWorkHandlers
    from zscope.orchestration.parallel_analyzer import (
        InstanceWorkBatch,
        ParallelAnalysisResult,
        ParallelAnalyzer,
    )

    project = tmp_path / "proj"
    project.mkdir()
    src = project / "foo.c"
    src.write_text("void foo(void) {}\n", encoding="utf-8")
    run1_dir = (tmp_path / "job_test_batch3" / "run_1").resolve()
    run1_dir.mkdir(parents=True)

    scope = InstanceScope(
        build_context_id="build_a",
        usr="c:@F@foo",
        identity="build_a::c:@F@foo",
        source=str(src),
        function_names=("foo",),
    )
    entry = FunctionEntry(function_name="foo", file_path=str(src), signature="void foo(void)")
    identity = _sample_recovery_identity()
    orig_ledger, sample_payload = _build_neutral_ledger_and_payload(identity=identity)
    # Align source path and scope identity in the sample record.
    rec = list(orig_ledger.records())[0]

    cfg = SimpleNamespace(
        project=SimpleNamespace(project_id="proj", project_root=project, language="c_cpp"),
        scan=SimpleNamespace(depth="balanced"),
        analysis=SimpleNamespace(validation_cache_entries=64),
        concurrency=SimpleNamespace(validator_workers=2, investigator_workers=1),
    )
    owner = object.__new__(ParallelAnalyzer)
    owner.base_config = cfg
    owner.max_workers = 2
    owner._parent_cancellation_token = None
    owner._instance_semantics_context = SimpleNamespace(manifest_digest=lambda: identity.semantics_digest)
    owner._candidate_ledger = orig_ledger
    owner._instance_scopes_by_build = {scope.build_context_id: [scope]}
    owner._fast_static_scan_state = {"schema": "zscope.fast-static-scan.v1", "enabled": True, "activated": True}
    owner._fast_project_scope_gaps = []
    owner._entry_hydration_gaps = []
    owner.require_current_instance_inputs = lambda: None  # type: ignore[method-assign]

    plan = SimpleNamespace(instances=[SimpleNamespace(identity=scope.identity, build_context_id=scope.build_context_id, usr=scope.usr, source=scope.source, function_names=("foo",))])
    batch = InstanceWorkBatch(owner, plan=plan, scoped_entries=[(entry, scope)])
    res_key = owner._scoped_result_key(entry, scope)
    batch.results[res_key] = ParallelAnalysisResult(
        function_name="foo",
        verdict="clean",
        entry_identity=entry.identity_key(project),
        entry_file_path=str(src),
        entry_signature="void foo(void)",
        build_context_id=scope.build_context_id,
        usr=scope.usr,
        instance_identity=scope.identity,
        instance_collection={"schema": "zscope.instance-collection-closure.v1"},
        execution_completeness="complete",
        scan_outcome="clean",
    )
    batch.settled_instances.add(scope.identity)
    batch.executed_instances.add(scope.identity)

    exported = owner.export_prevalidation_plan(batch, recovery=identity, producer_run_id="run_1")
    assert isinstance(exported, PreValidationPlanPayload)
    prepared = prepare_prevalidation_plan(exported, producer_run_dir=run1_dir)
    assert isinstance(prepared, PreparedPreValidationPlan)

    receipt = TrustedPreValidationPlanReceipt(
        seq=1,
        job_id=identity.job_id,
        producer_run_id="run_1",
        run_dir=run1_dir,
        input_revision=identity.input_revision,
        plan_fingerprint=identity.plan_fingerprint,
        artifact_path=prepared.artifact_path,
        content_sha256=prepared.content_sha256,
        compressed_sha256=prepared.compressed_sha256,
        compressed_byte_count=prepared.compressed_byte_count,
        recovery_identity_digest=prepared.recovery_identity_digest,
    )
    admitted = verify_prevalidation_plan(
        receipt,
        expected=identity,
        expected_scan_depth="balanced",
        expected_planned_identities=[scope.identity],
    )
    assert isinstance(admitted, PreValidationPlanAccepted)

    # Restore on Attempt 2's fresh ParallelAnalyzer; fast-static MUST NOT run.
    owner2 = object.__new__(ParallelAnalyzer)
    owner2.base_config = cfg
    owner2.max_workers = 2
    owner2._parent_cancellation_token = None
    owner2._active_batch_thread = None
    owner2._closed = False
    owner2._instance_semantics_context = SimpleNamespace(manifest_digest=lambda: identity.semantics_digest)
    owner2._validation_semantics_snapshots = {}
    owner2._validation_semantics_receipts = {}
    owner2._validation_semantics_fact_receipts = {}
    owner2._validation_authority_context = None
    owner2._validation_authority = None
    owner2._validation_contracts_by_build = {}
    owner2._begin_llm_usage_batch = lambda: None  # type: ignore[method-assign]
    owner2.freeze_instance_semantics = lambda _plan: None  # type: ignore[method-assign]
    owner2._current_instance_entries = lambda _plan: [(entry, scope)]  # type: ignore[method-assign]
    owner2.require_current_instance_inputs = lambda: None  # type: ignore[method-assign]
    owner2._run_scoped_fast_static_pass = lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("fast-static must be skipped"))  # type: ignore[method-assign]

    restored_batch = owner2.open_restored_prevalidation_batch(plan, admitted)
    try:
        assert restored_batch.settled_instances == {scope.identity}
        assert restored_batch.restored_instances == {scope.identity}
        assert restored_batch.executed_instances == set()
        assert len(list(owner2._candidate_ledger.records())) == 1
        assert list(owner2._candidate_ledger.records())[0].obligation_uid == rec.obligation_uid

        handlers = InstanceWorkHandlers(
            plan=plan,
            analyzer=owner2,
            run_dir=tmp_path / "run_2",
            input_revision=identity.input_revision,
            job_id=identity.job_id,
            run_id="run_2",
            owner_token="tok_2",
            plan_fingerprint=identity.plan_fingerprint,
            preloaded_batch=restored_batch,
            preloaded_recovery=identity,
            restored_prevalidation_plan=True,
            restored_plan_producer_run_id="run_1",
        )
        summary = handlers.recovery_summary
        assert summary["prevalidation_plan_restored"] is True
        assert summary["restored_instances"] == 1
        assert summary["executed_instances"] == 0
        assert summary["restored_from_run_ids"] == ["run_1"]
    finally:
        owner2.abandon_instance_batch(restored_batch)


def test_adaptive_svf_heap_limit_stable_across_available_memory_jitter(tmp_path, monkeypatch):
    """Auto svf_heap_limit_mb must not jitter with routine MemAvailable changes."""
    import yaml
    from zscope.config.config import ConfigLoader
    from zscope.orchestration import adaptive_spec

    from zscope.web.projects import ProjectLibrary

    root = tmp_path / "proj"
    root.mkdir()
    (root / "compile_commands.json").write_text(
        json.dumps([{"file": f"f{i}.c", "directory": str(root), "command": f"cc -c f{i}.c"} for i in range(160)]),
        encoding="utf-8",
    )
    ProjectLibrary(tmp_path / "recent.json").create(
        {
            "directory": str(root),
            "language": "c_cpp",
            "compile_commands": "compile_commands.json",
            "model": "m",
            "base_url": "http://localhost:1/v1",
            "api_key": "k",
        }
    )
    cfg_path = root / "zscope.yaml"
    monkeypatch.setattr(adaptive_spec.shutil, "which", lambda name: name)

    # Routine MemAvailable jitter on a 32 GiB host (13.3 GiB vs 18.7 GiB vs 24.1 GiB)
    # must yield the exact same auto svf_heap_limit_mb so SVF fast-resume never misses.
    seen_heaps = []
    for avail_gib in (13.3, 18.7, 24.1):
        avail = int(avail_gib * (1 << 30))
        limits = {
            "cpu_count": 12,
            "memory_limit_bytes": 32 << 30,
            "available_memory_bytes": avail,
            "task_memory_budget_bytes": int(avail * 0.75),
        }
        monkeypatch.setattr(adaptive_spec, "resource_limits", lambda _l=limits: _l)
        spec = adaptive_spec.AdaptiveSpecPlanner().plan(ConfigLoader.load(str(cfg_path), read_only=True))
        assert spec.state == "ready"
        assert spec.workers["svf_workers"] >= 1
        seen_heaps.append(spec.heap_limit_mb)
    assert seen_heaps == [8192, 8192, 8192]

    # When live task_memory_budget drops below 8192 MiB (e.g. sibling process using RAM),
    # auto heap steps down cleanly to a quantized 1024 MiB tier so svf_workers stays >= 1.
    tight_avail = 9 << 30  # task budget ~ 6.75 GiB -> quantized step 6144 MiB
    tight_limits = {
        "cpu_count": 12,
        "memory_limit_bytes": 32 << 30,
        "available_memory_bytes": tight_avail,
        "task_memory_budget_bytes": int(tight_avail * 0.75),
    }
    monkeypatch.setattr(adaptive_spec, "resource_limits", lambda: tight_limits)
    tight_spec = adaptive_spec.AdaptiveSpecPlanner().plan(ConfigLoader.load(str(cfg_path), read_only=True))
    assert tight_spec.state == "ready"
    assert tight_spec.heap_limit_mb == 6144
    assert tight_spec.workers["svf_workers"] >= 1


def test_semantics_cache_key_is_order_independent():
    """_semantics_cache_key must not miss due to scope list ordering."""
    from zscope.orchestration.instance_semantics_context import _semantics_cache_key
    from zscope.semantics.instance_semantics import (
        FrozenJSON,
        FrozenWorkbookRows,
        SemanticsDependencies,
    )

    deps = SemanticsDependencies(
        compiler_version="v1",
        standard_api_version="v1",
        builtin_payload_sha256="1" * 64,
        business_answers_sha256="2" * 64,
        effective_policy_sha256="3" * 64,
    )
    wb = FrozenWorkbookRows(
        workbook_sha256="4" * 64,
        external_rows=(),
        paired_rows=(),
        other_advisory_rows=(),
        project_document=FrozenJSON(b"{}"),
    )
    s1 = InstanceScope(
        build_context_id="b1",
        usr="c:@F@foo",
        source="/tmp/a.c",
        function_names=("foo",),
        identity="id_a",
    )
    s2 = InstanceScope(
        build_context_id="b2",
        usr="c:@F@bar",
        source="/tmp/b.c",
        function_names=("bar",),
        identity="id_b",
    )
    k1 = _semantics_cache_key(
        dependencies=deps,
        workbook=wb,
        allow_unbound_primitive_proposals=False,
        scopes=[s1, s2],
    )
    k2 = _semantics_cache_key(
        dependencies=deps,
        workbook=wb,
        allow_unbound_primitive_proposals=False,
        scopes=[s2, s1],
    )
    assert k1 == k2


@pytest.mark.parametrize("encoding", ["raw", "compressed"])
def test_plan_limit_skip_reaches_job_detail_and_mcp(tmp_path, monkeypatch, caplog, encoding):
    from test_scan_schedules import real_service
    from zscope.mcp.assistant import AssistantProvider
    from zscope.orchestration.jobs import prevalidation_plan as codec
    from zscope.orchestration.jobs.scan_work import InstanceWorkHandlers
    from zscope.web.projects import ProjectLibrary

    monkeypatch.setenv("HOME", str(tmp_path))
    _, engine, _ = real_service(tmp_path)
    started = engine.start(request_id="limit-test").payload["job"]
    store = engine._locate_store()
    job = store.get_job(started["job_id"])
    identity = _sample_recovery_identity(job_id=job["job_id"], input_revision=job["input_revision"])
    _, payload = _build_neutral_ledger_and_payload(identity=identity, producer_run_id=job["run_id"])
    raw, compressed, *_ = codec._encode_prevalidation_plan(payload)
    size = len(raw if encoding == "raw" else compressed)
    key = f"_MAX_{encoding.upper()}_BYTES"
    monkeypatch.setattr(codec, key, size)
    exact = prepare_prevalidation_plan(payload, producer_run_dir=tmp_path / "exact")
    assert isinstance(exact, PreparedPreValidationPlan)
    monkeypatch.setattr(codec, key, size - 1)
    handlers = InstanceWorkHandlers(
        plan=SimpleNamespace(), run_dir=job["run_dir"], store_path=store.db_path,
        job_id=job["job_id"], run_id=job["run_id"], owner_token=job["owner_token"],
        plan_fingerprint=identity.plan_fingerprint, input_revision=identity.input_revision,
        preloaded_recovery=identity,
        analyzer=SimpleNamespace(
            export_prevalidation_plan=lambda *a, **kw: payload, _instance_semantics_context=None,
        ),
    )
    monkeypatch.setattr(handlers, "_require_current_recovery", lambda: None)
    handlers._publish_prevalidation_plan(SimpleNamespace())
    detail = engine.detail(job["job_id"]).payload["job"]
    warning = detail["prevalidation_plan"]
    assert warning["status"] == "skipped"
    assert warning["reason"] == f"prevalidation_plan_{encoding}_bytes_exceeded"
    assert warning["limit_bytes"] == size - 1 and warning["observed_bytes"] == size
    assert warning["fallback"] == "standard_recovery"
    assert warning["message"] in caplog.text
    assert not list((Path(job["run_dir"]) / codec.PREVALIDATION_ARTIFACT_DIR).glob("*"))
    assert store.latest_event(job["job_id"], run_id=job["run_id"], kind=PREVALIDATION_PLAN_EVENT_KIND) is None
    provider = AssistantProvider(ProjectLibrary(tmp_path / "projects.json"))
    try:
        project = provider.library.open(str(tmp_path / "zscope.yaml"))["project"]
        status = provider.call_tool("scan.status", {"project_id": project["project_id"], "job_id": job["job_id"]})
        assert status["prevalidation_plan"] == warning
    finally:
        provider.close()


def test_streaming_prevalidation_plan_matches_in_memory_encoder_byte_for_byte(tmp_path: Path):
    """Streaming iterencode+GzipFile must produce identical bytes/digests and leave no staging temps."""
    from zscope.orchestration.jobs import prevalidation_plan as codec

    identity = _sample_recovery_identity()
    _ledger, payload = _build_neutral_ledger_and_payload(identity=identity)
    raw, compressed, expected_raw_sha, expected_comp_sha, expected_manifest = (
        codec._encode_prevalidation_plan(payload)
    )
    run_dir = tmp_path / "run_stream"
    prepared = prepare_prevalidation_plan(payload, producer_run_dir=run_dir)
    assert isinstance(prepared, PreparedPreValidationPlan)
    assert prepared.content_sha256 == expected_raw_sha
    assert prepared.compressed_sha256 == expected_comp_sha
    assert prepared.raw_byte_count == len(raw)
    assert prepared.compressed_byte_count == len(compressed)
    assert prepared.record_count == expected_manifest["record_count"]
    assert prepared.artifact_path.read_bytes() == compressed
    plan_dir = run_dir / codec.PREVALIDATION_ARTIFACT_DIR
    assert list(plan_dir.glob(".plan-*.tmp")) == []


def test_export_all_pending_records_no_deepcopy_and_no_mutation(tmp_path: Path):
    """Both detach=True and detach=False must preserve ticket.evidence and produce identical wire output."""
    from copy import deepcopy

    identity = _sample_recovery_identity()
    ledger, _payload = _build_neutral_ledger_and_payload(identity=identity)
    record = next(iter(ledger._records.values()))
    record.ticket.evidence["nested_ast_blob"] = {"nodes": [1, 2, 3]}
    evidence_before = deepcopy(record.ticket.evidence)

    detached = ledger.export_all_pending_records(detach=True)
    shallow = ledger.export_all_pending_records(detach=False)
    assert detached == shallow
    assert record.ticket.evidence == evidence_before
    # Shallow view must share nested evidence subtrees to avoid multi-GB clones.
    assert (
        shallow[0]["record"]["ticket"]["evidence"]["nested_ast_blob"]
        is record.ticket.evidence["nested_ast_blob"]
    )
    assert (
        detached[0]["record"]["ticket"]["evidence"]["nested_ast_blob"]
        is not record.ticket.evidence["nested_ast_blob"]
    )
