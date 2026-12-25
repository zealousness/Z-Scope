"""Freeze and recheck the dependencies of a bounded instance semantic batch.

This owns no inference or persisted authority. The immutable factory output is
admitted only while the current workbook, policies and exact native inputs still
match. A saved snapshot is never itself evidence that those inputs are current.
"""

from __future__ import annotations

import gzip
import hashlib
import json
import logging
import time
from dataclasses import asdict, dataclass, is_dataclass
from contextlib import nullcontext
from functools import cached_property
from importlib.resources import files
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping, Sequence

import yaml

from ..config.user_config_workbook import UserConfigWorkbook
from ..config.project_semantics import (
    ProjectSemanticsStore,
    compiled_project_contracts,
    empty_project_semantics,
    rebind_project_semantics,
)
from ..retrieval import indexing_identity
from ..retrieval.build_context import context_input_status
from ..retrieval.code_index import CodeIndex, _JobRuntimeOutputs, _publish_semantics_cache
from ..retrieval.instance_index import InstanceScope, ScopedCodeIndex, wrap_scoped_code_index
from ..semantics.instance_semantics import (
    FrozenJSON,
    FrozenWorkbookRows,
    _InstanceInputAdmission,
    _issue_instance_input_admission,
    InstanceSemanticsSnapshot,
    SemanticsDependencies,
    SemanticsUnavailable,
    _is_sha256_hex,
    authorized_standard_headers_current,
    builtin_semantics_fingerprint,
    build_instance_semantics,
    compose_linked_automatic_templates,
    reissue_instance_semantics_snapshot,
    serialize_instance_semantics_snapshot,
)
from .jobs.scheduler_hook import check_job_binding

SEMANTICS_POLICY = "builtin_current_automatic_native_confirmed_project.v3"
SEMANTICS_CACHE_SCHEMA = "zscope.instance-semantics-cache.v1"
logger = logging.getLogger(__name__)


def canonical_bytes(value: Any) -> bytes:
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def _digest(value: Any) -> str:
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def semantics_manifest_digest(snapshots: Mapping[str, InstanceSemanticsSnapshot]) -> str:
    return _digest(
        [
            {"scope": snapshot.scope.to_payload(), "digest": snapshot.digest}
            for _identity, snapshot in sorted(snapshots.items())
        ]
    )


def _policy_json(value: Any) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        return _policy_json(asdict(value))
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, dict):
        return {str(key): _policy_json(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_policy_json(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return sorted((_policy_json(item) for item in value), key=canonical_bytes)
    if value is None or isinstance(value, (str, int, float, bool)):
        return value
    raise ValueError("instance_semantics_unverifiable_policy")


def freeze_workbook(path: Path) -> FrozenWorkbookRows:
    """Use a fresh reader and compare bytes around the complete row projection.

    The product workbook reader caches by mtime/size. A fresh object prevents a
    same-size, same-mtime edit from pairing old cached rows with a new digest.
    A missing workbook is legitimate empty input; unreadable input is an error.
    """
    before = path.read_bytes() if path.exists() else None
    reader = UserConfigWorkbook(path)
    external = reader.list_external_functions()
    paired = reader.list_paired_functions()
    all_rows = reader.read_rows()
    other = [
        {"sheet": sheet, **row}
        for sheet, rows in sorted(all_rows.items())
        if sheet not in {"resource", "lock"}
        for row in rows
    ]
    after = path.read_bytes() if path.exists() else None
    if before != after:
        raise ValueError("instance_semantics_workbook_changed_during_freeze")
    return FrozenWorkbookRows(
        workbook_sha256=(
            _digest({"missing": True}) if before is None else hashlib.sha256(before).hexdigest()
        ),
        external_rows=tuple(FrozenJSON(canonical_bytes(row)) for row in external),
        paired_rows=tuple(FrozenJSON(canonical_bytes(row)) for row in paired),
        other_advisory_rows=tuple(FrozenJSON(canonical_bytes(row)) for row in other),
    )


def freeze_project_semantics(
    path: Path,
    *,
    allow_unbound_primitive_proposals: bool = False,
) -> FrozenWorkbookRows:
    """Freeze the one YAML authority file without granting pending rows effects."""

    path = Path(path)
    before = path.read_bytes()
    store = ProjectSemanticsStore(path)
    document = store.read(allow_unbound_primitive_proposals=allow_unbound_primitive_proposals)
    from ..config.project_semantics import runtime_semantics

    document = runtime_semantics(document)
    after = path.read_bytes()
    if before != after:
        raise ValueError("instance_semantics_project_file_changed_during_freeze")
    confirmed = [dict(row) for row in document["interfaces"] if row.get("status") == "confirmed"]
    pairs = store.list_paired_functions(
        allow_unbound_primitive_proposals=allow_unbound_primitive_proposals
    )
    other = [
        *({"sheet": "dispatcher", **dict(row)} for row in document["dispatchers"]),
        *(
            {"sheet": "pointer_targets", **dict(row)}
            for row in document["function_pointer_bindings"]
        ),
    ]
    return FrozenWorkbookRows(
        workbook_sha256=hashlib.sha256(before).hexdigest(),
        external_rows=tuple(FrozenJSON(canonical_bytes(row)) for row in confirmed),
        paired_rows=tuple(FrozenJSON(canonical_bytes(row)) for row in pairs),
        other_advisory_rows=tuple(FrozenJSON(canonical_bytes(row)) for row in other),
        project_document=FrozenJSON(canonical_bytes(document)),
    )


def _authority_matches(
    path: Path,
    expected: FrozenWorkbookRows,
    *,
    allow_unbound_primitive_proposals: bool = False,
) -> bool:
    """Verify authority file bytes match the frozen snapshot without reparsing unchanged YAML."""
    if path.suffix.lower() == ".xlsx":
        return freeze_workbook(path) == expected
    try:
        raw = path.read_bytes()
    except OSError:
        return False
    if hashlib.sha256(raw).hexdigest() == expected.workbook_sha256:
        return True
    return (
        freeze_project_semantics(
            path,
            allow_unbound_primitive_proposals=allow_unbound_primitive_proposals,
        )
        == expected
    )


def _freeze_authority(
    path: Path,
    *,
    allow_unbound_primitive_proposals: bool = False,
) -> FrozenWorkbookRows:
    # Compatibility for historical unit fixtures and the explicit migration
    # reader only.  Product scan callers pass ``semantics_path`` and therefore
    # never execute workbook-backed semantics.
    return (
        freeze_workbook(path)
        if path.suffix.lower() == ".xlsx"
        else freeze_project_semantics(
            path,
            allow_unbound_primitive_proposals=allow_unbound_primitive_proposals,
        )
    )


def current_dependencies(config: Any) -> SemanticsDependencies:
    from ..semantics import contracts, defaults, standard_api
    from ..rules.catalog import serialize_effective_rules
    from ..rules.extensions import preflight_rules
    from .jobs.scan_work import _business_answers_digest

    raw_defaults = files("zscope.semantics").joinpath(defaults.DEFAULT_SEMANTICS_FILE).read_bytes()
    fresh_defaults = yaml.safe_load(raw_defaults) or {}
    if fresh_defaults != defaults.load_default_semantics_data():
        raise ValueError("instance_semantics_cached_defaults_not_current")
    answers = _business_answers_digest(config)
    if answers is None:
        raise ValueError("instance_semantics_business_answers_unverifiable")
    compiler = str(contracts.CONTRACT_COMPILER_VERSION)
    api_version = str(standard_api.STANDARD_API_VERSION)
    if not compiler or not api_version:
        raise ValueError("instance_semantics_versions_unverifiable")
    builtin = builtin_semantics_fingerprint()
    if builtin["compiler_version"] != compiler or builtin["standard_api_version"] != api_version:
        raise ValueError("instance_semantics_loaded_compiler_not_current")
    effective = preflight_rules(config)
    extension_inputs: dict[str, str] = {}
    for source in effective.provenance.extension_sources:
        components = (
            (source,)
            if source.get("kind") == "yaml_pack"
            else source.get("implementation_components", ())
        )
        if not components:
            raise ValueError("instance_semantics_extension_inputs_unverifiable")
        for component in components:
            raw_path = component.get("path")
            if not raw_path or component.get("kind") not in {"yaml_pack", "source_file"}:
                raise ValueError("instance_semantics_extension_inputs_unverifiable")
            path = Path(str(raw_path))
            digest = hashlib.sha256(path.read_bytes()).hexdigest()
            if digest != component.get("sha256"):
                raise ValueError("instance_semantics_extension_inputs_not_current")
            extension_inputs[str(path)] = digest
    return SemanticsDependencies(
        compiler_version=compiler,
        standard_api_version=api_version,
        builtin_payload_sha256=builtin["builtin_payload_sha256"],
        business_answers_sha256=answers,
        effective_policy_sha256=_digest(
            {
                "semantics": SEMANTICS_POLICY,
                "defaults_sha256": hashlib.sha256(raw_defaults).hexdigest(),
                "compiler_sources": {
                    name: hashlib.sha256(
                        files("zscope.semantics").joinpath(name).read_bytes()
                    ).hexdigest()
                    for name in (
                        "contracts.py",
                        "c_linux_catalog.py",
                        "posix_issue8_manifest.py",
                        "standard_api.py",
                        "defaults.py",
                        "instance_semantics.py",
                        "automatic.py",
                        "resource_discovery.py",
                        "resource_protocols.py",
                        "single_slot_pool.py",
                        "pool_protocols.py",
                        "handle_protocols.py",
                        "native_wrappers.py",
                        "contract_compiler.py",
                        "contract_review.py",
                        "contract_conditions.py",
                        "build_scope.py",
                        "call_context.py",
                    )
                },
                "instance_execution_sources": {
                    name: hashlib.sha256(files("zscope").joinpath(name).read_bytes()).hexdigest()
                    for name in (
                        "core/analysis/analyzer.py",
                        "core/validation/runner.py",
                        "core/validation/claims.py",
                        "core/validation/pipeline.py",
                        "agents/validator_agent/agent.py",
                        "rules/validation_obligations.py",
                        "orchestration/hierarchical_discovery.py",
                        "core/candidates/pipeline.py",
                        "core/candidates/regex.py",
                        "core/candidates/graph.py",
                        "core/candidates/clang_ast_cfg.py",
                        "core/candidates/function_facts.py",
                        "core/candidates/cpp_domains/resource_lifecycle.py",
                        "core/candidates/cpp_domains/concurrency_shared_state.py",
                        "core/candidates/cpp_domains/memory_bounds_integer.py",
                        "core/candidates/cpp_domains/protocol_ownership_logic.py",
                        "core/candidates/cpp_domains/typed_resources.py",
                        "core/candidates/cpp_domains/shared_access.py",
                        "orchestration/parallel_analyzer.py",
                        "orchestration/fast_static_build.py",
                        "orchestration/fast_static_routes.py",
                        "orchestration/fast_static_worker.py",
                        "orchestration/candidates.py",
                        "orchestration/candidate_envelope.py",
                        "orchestration/subagents.py",
                        "orchestration/instance_semantics_context.py",
                        "orchestration/scan_session.py",
                        "orchestration/jobs/scan_work.py",
                        "orchestration/jobs/instance_results.py",
                        "orchestration/jobs/prevalidation_plan.py",
                        "orchestration/jobs/store.py",
                        "orchestration/jobs/session_scheduler.py",
                        "orchestration/jobs/scheduler_hook.py",
                        "retrieval/code_index.py",
                        "retrieval/indexing_identity.py",
                        "retrieval/clang_batch.py",
                        "retrieval/build_context.py",
                        "retrieval/instance_index.py",
                        "retrieval/unified_backend.py",
                        "semantics/instance_semantics.py",
                        "semantics/models.py",
                        "semantics/contracts.py",
                        "semantics/contract_conditions.py",
                        "semantics/c_linux_catalog.py",
                        "semantics/posix_issue8_manifest.py",
                        "semantics/defaults.py",
                        "semantics/standard_api.py",
                        "config/project_semantics.py",
                        "rules/catalog.py",
                        "rules/implementation.py",
                        "rules/qualification.py",
                        "rules/extensions.py",
                        "rules/engine.py",
                    )
                },
                "analysis": _policy_json(config.analysis),
                "scan": _policy_json(config.scan),
                "agents": _policy_json(config.project.agents),
                **_rule_policy_semantics(config.rules, serialize_effective_rules(effective)),
                "extension_inputs": extension_inputs,
                "rule_sources": {
                    name: hashlib.sha256(
                        files("zscope.rules").joinpath(name).read_bytes()
                    ).hexdigest()
                    for name in ("builtin_catalog.yaml", "qualification_registry.yaml")
                },
            }
        ),
    )


def _rule_policy_semantics(
    config_rules: Any, serialized_rules: Mapping[str, Any]
) -> dict[str, Any]:
    """Keep rule definitions and provenance while excluding pure enabled/disabled lists.

    Changing ``rules.enabled_ids`` or ``rules.disabled_ids`` already mutates
    ``input_revision`` and ``plan_fingerprint`` (revoking old reports and
    regenerating candidates). Excluding pure selection state here lets
    unaffected validation obligations reuse their completed verdicts.
    """

    rule_config = _policy_json(config_rules)
    if isinstance(rule_config, dict):
        rule_config = {
            key: value
            for key, value in rule_config.items()
            if key not in {"enabled_ids", "disabled_ids"}
        }
    rules_payload = _policy_json(serialized_rules)
    if isinstance(rules_payload, dict):
        excluded_top = {"effective_sha256", "summary", "enabled_ids", "disabled", "unavailable"}
        cleaned: dict[str, Any] = {
            key: value for key, value in rules_payload.items() if key not in excluded_top
        }
        raw_warnings = cleaned.get("warnings")
        if isinstance(raw_warnings, list):
            cleaned["warnings"] = [
                warning
                for warning in raw_warnings
                if not str(warning).startswith(("rules.disabled_ids:", "rules.enabled_ids:"))
            ]
        raw_rows = cleaned.get("rules")
        if isinstance(raw_rows, list):
            cleaned["rules"] = [
                (
                    {
                        k: v
                        for k, v in row.items()
                        if k not in {"effective_status", "effective_reason"}
                    }
                    if isinstance(row, dict)
                    else row
                )
                for row in raw_rows
            ]
        rules_payload = cleaned
    return {"rule_config": rule_config, "rules": rules_payload}


def _native_inputs_current(context: Mapping[str, Any]) -> bool:
    """Recheck emitting bytes and the existing bounded physical-header trust.

    Tool/loader identities are separate from BuildContext.dependencies. Never
    execute a recorded command, query a loader, or cache a previous digest here.
    The accepted S01 verifier remains the sole physical glibc trust policy.
    """
    from ..retrieval.clang_fact_storage import PROTOCOL

    tool = context.get("tool")
    if not isinstance(tool, Mapping):
        return False
    capability, binary = tool.get("capability"), tool.get("binary")
    if (
        not isinstance(capability, Mapping)
        or capability.get("protocol") not in {"zscope.clang-facts.v2", PROTOCOL}
        or (capability.get("protocol") == PROTOCOL and capability.get("dictionary_version") != 1)
        or capability.get("target_origin_version") != 1
        or not isinstance(binary, Mapping)
        or "unverified_loader_run" in binary
    ):
        return False
    libraries = binary.get("shared_libraries")
    if not isinstance(libraries, dict):
        return False
    # An explicit empty map is the factory's supported static-tool identity;
    # an absent map or an unknown member can never stand in for that receipt.
    from ..retrieval.build_context import active_input_validator

    validator = active_input_validator(context)
    digest_of = validator.file_digest if validator is not None else indexing_identity.file_digest
    identities = [(binary.get("path"), binary.get("sha256")), *libraries.items()]
    validated: list[tuple[str, str]] = []
    for path, digest in identities:
        if (
            not isinstance(path, str)
            or not Path(path).is_absolute()
            or not isinstance(digest, str)
            or not _is_sha256_hex(digest)
        ):
            return False
        validated.append((path, digest))
    pass_cache = indexing_identity._ACTIVE_PASS_CACHE.get()
    uncached = [
        path
        for path, _digest in validated
        if (pass_cache is None or path not in pass_cache.files)
        and (validator is None or path not in validator._files)
    ]
    if len(uncached) > 2:
        from concurrent.futures import ThreadPoolExecutor

        file_digest_fn = indexing_identity.file_digest
        with ThreadPoolExecutor(
            max_workers=min(4, len(uncached)), thread_name_prefix="zscope-native-digest"
        ) as pool:
            computed = dict(
                zip(uncached, pool.map(lambda item: file_digest_fn(Path(item)), uncached))
            )
        if pass_cache is not None:
            pass_cache.files.update(computed)
        for path, digest in validated:
            actual = computed[path] if path in computed else digest_of(Path(path))
            if actual != digest:
                return False
    else:
        for path, digest in validated:
            if digest_of(Path(path)) != digest:
                return False
    dependencies = context.get("dependencies")
    if not isinstance(dependencies, Mapping):
        return False
    return True


def exact_inputs_current(
    index: ScopedCodeIndex, scope: InstanceScope, *, expected_receipt: bytes | None = None
) -> bool:
    """Re-read native bytes/trust, CDB, commands, searches and dependencies."""
    try:
        if index.scope != scope:
            return False
        contexts = index.get_build_contexts(scope.source)
        if len(contexts) != 1:
            return False
        if expected_receipt is not None and canonical_bytes(contexts) != expected_receipt:
            return False
        context = contexts[0]
        if (
            context.get("build_context_id") != scope.build_context_id
            or not _native_inputs_current(context)
            or index.dependencies_current_status() != "current"
            or context_input_status(
                context,
                validator=(
                    runtime.validator(context)
                    if isinstance(
                        runtime := getattr(index.base_index(), "_job_runtime_outputs", None),
                        _JobRuntimeOutputs,
                    )
                    and runtime._active
                    else None
                ),
            )
            != "current"
        ):
            return False
        # Read the underlying exact facts again: the facade's navigation probe
        # can be cached and cannot authorize a later consumption by itself.
        facts = index.base_index().get_function_program_facts(
            scope.usr, scope.source, build_context_id=scope.build_context_id
        )
        if not isinstance(facts, dict) or facts.get("complete") is not True:
            return False
        identity = facts.get("function_identity")
        return bool(
            isinstance(identity, dict)
            and facts.get("build_context_id") == scope.build_context_id
            and identity.get("build_context_id") == scope.build_context_id
            and identity.get("usr") == scope.usr
        )
    except Exception:
        # Missing, unreadable or malformed current input is an admission miss,
        # including errors while checking physical paths or namespace probes.
        return False


def _batch_input_admissions(
    code_index: Any, scopes: Sequence[InstanceScope]
) -> tuple[dict[str, _InstanceInputAdmission], dict[str, str]]:
    runtime = code_index._job_runtime_outputs if isinstance(code_index, CodeIndex) else None
    active = runtime if isinstance(runtime, _JobRuntimeOutputs) and runtime._active else None
    # A fresh validation snapshot must use the same bound output namespace as
    # require_current(). Ordinary directory census would mistake this job's
    # newly registered queue/checkpoint files for changed compiler inputs.
    with active.checked_read() if active is not None else nullcontext():
        return _batch_input_admissions_bound(code_index, scopes, active)


def _batch_input_admissions_bound(
    code_index: Any, scopes: Sequence[InstanceScope], runtime: _JobRuntimeOutputs | None
) -> tuple[dict[str, _InstanceInputAdmission], dict[str, str]]:
    """Validate shared build inputs once and exact function identities once.

    A fresh invocation is one admission boundary.  Callers run it before and
    after snapshot construction; no result is persisted or reused across
    boundaries.
    """

    admissions: dict[str, _InstanceInputAdmission] = {}
    failures: dict[str, str] = {}
    builds = {scope.build_context_id for scope in scopes if scope.build_context_id}
    try:
        getter = getattr(code_index, "get_build_context", None)
        if callable(getter) and len(builds) <= 32:
            contexts = {
                build: dict(row)
                for build in builds
                if isinstance(row := getter(build), Mapping)
                and row.get("build_context_id") == build
            }
        else:
            contexts = {
                str(row.get("build_context_id")): dict(row)
                for row in code_index.get_build_contexts()
                if isinstance(row, Mapping) and row.get("build_context_id") in builds
            }
    except Exception:
        return {}, {scope.identity: "build_context_inventory_unavailable" for scope in scopes}

    validators: dict[str, indexing_identity.InputValidator] = {}
    build_status: dict[str, str] = {}
    native_status: dict[str, bool] = {}
    tool_status: dict[str, bool] = {}
    context_receipts_by_build: dict[str, FrozenJSON] = {}
    for build in sorted(builds):
        check_job_binding()
        if runtime is not None and not runtime.native_current({build}):
            build_status[build] = "native_inputs_not_current"
            continue
        context = contexts.get(build)
        if context is None:
            build_status[build] = "unknown_build_context"
            continue
        excluded = context.get("search_excludes", [])
        validator_key = indexing_identity.digest_json(excluded)
        validator = (
            runtime.validator(context)
            if runtime is not None
            else validators.setdefault(
                validator_key,
                indexing_identity.InputValidator(Path(path) for path in excluded),
            )
        )
        build_status[build] = context_input_status(context, validator=validator)
        tool_key = indexing_identity.digest_json(context.get("tool") or {})
        if tool_key not in tool_status:
            tool_status[tool_key] = _native_inputs_current(context)
        native_status[build] = tool_status[tool_key]

    from ..semantics.instance_semantics import _canonical_bytes as _canon_frozen_json

    for scope in scopes:
        check_job_binding()
        context = contexts.get(scope.build_context_id)
        status = build_status.get(scope.build_context_id, "unknown_build_context")
        if context is None or status != "current":
            failures[scope.identity] = f"context_inputs_not_current:{status}"
            continue
        if not native_status.get(scope.build_context_id, False):
            failures[scope.identity] = "native_inputs_not_current"
            continue
        try:
            facts = code_index.get_function_program_facts(
                scope.usr,
                scope.source,
                build_context_id=scope.build_context_id,
            )
        except Exception:
            failures[scope.identity] = "entry_program_facts_unavailable"
            continue
        identity = facts.get("function_identity") if isinstance(facts, Mapping) else None
        if not (
            isinstance(facts, Mapping)
            and facts.get("complete") is True
            and facts.get("build_context_id") == scope.build_context_id
            and isinstance(identity, Mapping)
            and identity.get("build_context_id") == scope.build_context_id
            and identity.get("usr") == scope.usr
        ):
            failures[scope.identity] = "entry_identity_unverified"
            continue
        shared_receipt = context_receipts_by_build.get(scope.build_context_id)
        if shared_receipt is None:
            shared_receipt = _canon_frozen_json([dict(context)])
            context_receipts_by_build[scope.build_context_id] = shared_receipt
        admissions[scope.identity] = _issue_instance_input_admission(
            scope=scope,
            context=context,
            program_facts=facts,
            _context_receipt=shared_receipt,
        )
    return admissions, failures


def _stream_post_freeze_verification(
    code_index: Any,
    snapshots: dict[str, InstanceSemanticsSnapshot],
    native_input_receipts: dict[str, bytes],
    pre_facts_sha256: Mapping[str, str],
) -> dict[str, str]:
    """Stream post-freeze input verification without retaining all program facts in memory."""
    runtime = code_index._job_runtime_outputs if isinstance(code_index, CodeIndex) else None
    active = runtime if isinstance(runtime, _JobRuntimeOutputs) and runtime._active else None
    removed: dict[str, str] = {}
    with active.checked_read() if active is not None else nullcontext():
        try:
            contexts = {
                str(row.get("build_context_id") or ""): dict(row)
                for row in code_index.get_build_contexts()
                if isinstance(row, Mapping) and str(row.get("build_context_id") or "")
            }
        except Exception:
            for identity in list(snapshots):
                snapshots.pop(identity, None)
                native_input_receipts.pop(identity, None)
                removed[identity] = "build_context_inventory_unavailable"
            return removed

        validators: dict[str, indexing_identity.InputValidator] = {}
        build_status: dict[str, str] = {}
        native_status: dict[str, bool] = {}
        tool_status: dict[str, bool] = {}
        receipt_bytes_by_build: dict[str, bytes] = {}
        needed_builds = sorted(
            {snap.scope.build_context_id for snap in snapshots.values() if snap.scope.build_context_id}
        )
        for build in needed_builds:
            check_job_binding()
            if active is not None and not active.native_current({build}):
                build_status[build] = "native_inputs_not_current"
                continue
            context = contexts.get(build)
            if context is None:
                build_status[build] = "unknown_build_context"
                continue
            excluded = context.get("search_excludes", [])
            validator_key = indexing_identity.digest_json(excluded)
            validator = (
                active.validator(context)
                if active is not None
                else validators.setdefault(
                    validator_key,
                    indexing_identity.InputValidator(Path(path) for path in excluded),
                )
            )
            build_status[build] = context_input_status(context, validator=validator)
            tool_key = indexing_identity.digest_json(context.get("tool") or {})
            if tool_key not in tool_status:
                tool_status[tool_key] = _native_inputs_current(context)
            native_status[build] = tool_status[tool_key]
            if build_status[build] == "current" and native_status[build]:
                receipt_bytes_by_build[build] = canonical_bytes([context])

        for identity in list(snapshots):
            check_job_binding()
            scope = snapshots[identity].scope
            build = scope.build_context_id
            status = build_status.get(build, "unknown_build_context")
            if build not in contexts or status != "current":
                snapshots.pop(identity, None)
                native_input_receipts.pop(identity, None)
                removed[identity] = f"context_inputs_not_current:{status}"
                continue
            if not native_status.get(build, False):
                snapshots.pop(identity, None)
                native_input_receipts.pop(identity, None)
                removed[identity] = "native_inputs_not_current"
                continue
            if receipt_bytes_by_build.get(build) != native_input_receipts.get(identity):
                snapshots.pop(identity, None)
                native_input_receipts.pop(identity, None)
                removed[identity] = "instance_semantics_exact_inputs_changed_during_freeze"
                continue
            try:
                facts = code_index.get_function_program_facts(
                    scope.usr,
                    scope.source,
                    build_context_id=build,
                )
            except Exception:
                snapshots.pop(identity, None)
                native_input_receipts.pop(identity, None)
                removed[identity] = "entry_program_facts_unavailable"
                continue
            fact_id = facts.get("function_identity") if isinstance(facts, Mapping) else None
            if not (
                isinstance(facts, Mapping)
                and facts.get("complete") is True
                and facts.get("build_context_id") == build
                and isinstance(fact_id, Mapping)
                and fact_id.get("build_context_id") == build
                and fact_id.get("usr") == scope.usr
            ):
                snapshots.pop(identity, None)
                native_input_receipts.pop(identity, None)
                removed[identity] = "entry_identity_unverified"
                continue
            if hashlib.sha256(canonical_bytes(dict(facts))).hexdigest() != pre_facts_sha256.get(
                identity
            ):
                snapshots.pop(identity, None)
                native_input_receipts.pop(identity, None)
                removed[identity] = "instance_semantics_exact_inputs_changed_during_freeze"
    return removed


@dataclass(frozen=True)
class InstanceSemanticsContext:
    config: Any
    code_index: Any
    workbook_path: Path
    workbook: FrozenWorkbookRows
    dependencies: SemanticsDependencies
    native_input_receipts: Mapping[str, bytes]
    scopes: Mapping[str, InstanceScope]
    snapshots: Mapping[str, InstanceSemanticsSnapshot]
    unavailable: Mapping[str, str]
    effective_project_document: FrozenJSON
    project_semantics_rebind: Mapping[str, Any]

    def snapshot(self, scope: InstanceScope) -> InstanceSemanticsSnapshot:
        """Return the frozen value after an enclosing batch currentness gate.

        This performs identity checks only.  Filesystem/native currency is
        deliberately handled by :meth:`require_all` at batch boundaries so a
        300-function project does not re-walk the same include namespace for
        every function and every semantic lookup.
        """

        snapshot = self.snapshots.get(scope.identity)
        if snapshot is None:
            raise ValueError(self.unavailable.get(scope.identity, "instance_semantics_missing"))
        if snapshot.scope != scope:
            raise ValueError("instance_semantics_scope_changed")
        return snapshot

    def is_frozen(self, snapshot: InstanceSemanticsSnapshot) -> bool:
        return self.snapshots.get(snapshot.scope.identity) is snapshot

    @cached_property
    def snapshots_by_build(self) -> Mapping[str, tuple[InstanceSemanticsSnapshot, ...]]:
        groups: dict[str, list[InstanceSemanticsSnapshot]] = {}
        for snapshot in self.snapshots.values():
            groups.setdefault(snapshot.scope.build_context_id, []).append(snapshot)
        return MappingProxyType({build: tuple(values) for build, values in groups.items()})

    def _import_inputs(self, builds: set[str] | None) -> tuple[set[str], set[str]]:
        cached_auto: dict[str, tuple[frozenset[str], frozenset[str]]] | None = getattr(
            self, "_auto_import_inputs_by_build", None
        )
        if cached_auto is None:
            cached_auto = {}
            for snapshot in self.snapshots.values():
                build = snapshot.scope.build_context_id
                if build in cached_auto:
                    continue
                automatic = json.loads(bytes(snapshot.effect_payload)).get(
                    "automatic_derivation", {}
                )
                auto_links = frozenset(automatic.get("link_target_ids", ()))
                auto_defs = frozenset(
                    producer
                    for row in automatic.get("contracts", ())
                    if (producer := row.get("verification", {}).get("definition_build_context_id"))
                )
                cached_auto[build] = (auto_defs, auto_links)
            object.__setattr__(self, "_auto_import_inputs_by_build", cached_auto)
        cached_rebind: (
            tuple[
                dict[str, tuple[frozenset[str], frozenset[str]]],
                frozenset[str],
                frozenset[str],
            ]
            | None
        ) = getattr(self, "_rebind_import_inputs", None)
        if cached_rebind is None:
            by_consumer_defs: dict[str, set[str]] = {}
            by_consumer_links: dict[str, set[str]] = {}
            all_defs: set[str] = set()
            all_links: set[str] = set()
            for row in self.project_semantics_rebind.get("contracts", ()):
                if not isinstance(row, Mapping):
                    continue
                row_defs = frozenset(row.get("definition_build_context_ids", ()))
                row_links = frozenset(row.get("link_target_ids", ()))
                all_defs.update(row_defs)
                all_links.update(row_links)
                for consumer in row.get("consumer_build_context_ids", ()):
                    # Same-TU definitions (e.g. header macros or static inline
                    # functions compiled locally into every TU that includes the
                    # header) are verified by that consumer build's own header
                    # and BuildContext dependencies rather than pulling in every
                    # other unrelated TU that also includes the header.
                    if consumer not in row_defs:
                        if row_defs:
                            by_consumer_defs.setdefault(consumer, set()).update(row_defs)
                        if row_links:
                            by_consumer_links.setdefault(consumer, set()).update(row_links)
                    elif row_links:
                        by_consumer_links.setdefault(consumer, set()).update(row_links)
            per_consumer: dict[str, tuple[frozenset[str], frozenset[str]]] = {}
            for consumer in by_consumer_defs.keys() | by_consumer_links.keys():
                per_consumer[consumer] = (
                    frozenset(by_consumer_defs.get(consumer, ())),
                    frozenset(by_consumer_links.get(consumer, ())),
                )
            cached_rebind = (per_consumer, frozenset(all_defs), frozenset(all_links))
            object.__setattr__(self, "_rebind_import_inputs", cached_rebind)
        per_consumer, all_rebind_defs, all_rebind_links = cached_rebind
        definitions: set[str] = set()
        links: set[str] = set()
        if builds is None:
            definitions.update(all_rebind_defs)
            links.update(all_rebind_links)
            for auto_defs, auto_links in cached_auto.values():
                definitions.update(auto_defs)
                links.update(auto_links)
        else:
            for build in builds:
                rebind_entry = per_consumer.get(build)
                if rebind_entry is not None:
                    definitions.update(rebind_entry[0])
                    links.update(rebind_entry[1])
                entry = cached_auto.get(build)
                if entry is not None:
                    definitions.update(entry[0])
                    links.update(entry[1])
        return definitions, links

    def _links_current(self, link_ids: set[str], *, db_stamp: Any = None) -> bool:
        if not link_ids:
            return True
        linked = None
        cached_links = getattr(self, "_cached_links", None)
        if db_stamp is not None and cached_links is not None and cached_links[0] == db_stamp:
            linked = cached_links[1]
        if linked is None:
            linked_factory = getattr(self.code_index, "linked_targets", None)
            linked = linked_factory() if callable(linked_factory) else None
            if db_stamp is not None and linked is not None:
                object.__setattr__(self, "_cached_links", (db_stamp, linked))
        current_links = getattr(linked, "current_many", None)
        if callable(current_links):
            return bool(current_links(sorted(link_ids)))
        current_link = getattr(linked, "current", None)
        return bool(
            callable(current_link) and all(current_link(link_id) for link_id in sorted(link_ids))
        )

    def is_current(self, snapshot: InstanceSemanticsSnapshot) -> bool:
        """No caller-supplied booleans or old cached dependency success."""
        expected = self.snapshots.get(snapshot.scope.identity)
        if expected is not snapshot:
            return False
        try:
            # Imported effects depend on definition builds as well as the
            # caller. Recheck the whole frozen batch, including native tools
            # and authorized system declarations in those producer builds.
            build = snapshot.scope.build_context_id
            definitions, link_ids = self._import_inputs({build})
            if definitions - {build} or link_ids:
                self.require_all({build})
                return True
            runtime = (
                self.code_index._job_runtime_outputs
                if isinstance(self.code_index, CodeIndex)
                else None
            )
            runtime_active = isinstance(runtime, _JobRuntimeOutputs) and runtime._active
            if runtime_active:
                assert runtime is not None
                with runtime.binding():
                    pass
                if not runtime.native_current({build}):
                    return False
            if current_dependencies(self.config) != self.dependencies:
                return False
            if not _authority_matches(self.workbook_path, self.workbook):
                return False
            receipt = self.native_input_receipts.get(snapshot.scope.identity)
            if receipt is None:
                return False
            scoped = wrap_scoped_code_index(self.code_index, snapshot.scope)
            if not (
                exact_inputs_current(scoped, snapshot.scope, expected_receipt=receipt)
                and authorized_standard_headers_current(snapshot)
            ):
                return False
            if runtime_active:
                assert runtime is not None
                if not runtime.native_current({build}):
                    return False
                with runtime.binding():
                    pass
            return True
        except Exception:
            return False

    def require_all(self, builds: set[str] | None = None) -> None:
        """Revalidate one frozen manifest with shared per-batch input caches.

        Common policy, YAML and link inputs are checked once.  Build input
        validators are shared for contexts with the same search exclusions;
        each function still re-reads its exact current native fact identity.
        A later publication boundary calls this method again with fresh
        validators, so edits during analysis fail closed.
        """

        try:
            definitions, link_ids = self._import_inputs(builds)
            if builds is not None:
                builds = builds | definitions
            runtime = (
                self.code_index._job_runtime_outputs
                if isinstance(self.code_index, CodeIndex)
                else None
            )
            runtime_active = isinstance(runtime, _JobRuntimeOutputs) and runtime._active
            # Never hold a single jobs.db BEGIN IMMEDIATE lock across the entire
            # multi-thousand-build verification pass (that starves the owner
            # heartbeat).  Check the live attempt binding at entry and exit; any
            # enclosing writer()/sql_writer() transaction is still borrowed
            # transparently by binding().
            if runtime_active:
                assert runtime is not None
                with runtime.binding():
                    pass
                if not runtime.native_current(builds):
                    raise ValueError("instance_semantics_native_membership_changed")
            db_stamp = runtime._db_mutation_stamp() if runtime_active and runtime is not None else None
            if current_dependencies(self.config) != self.dependencies:
                raise ValueError("instance_semantics_dependencies_changed")
            if not _authority_matches(self.workbook_path, self.workbook):
                raise ValueError("instance_semantics_project_file_changed")
            from ..retrieval.build_context import input_validation_pass
            from ..semantics.instance_semantics import (
                _strict_json_loads,
                _verify_factory_issued,
                _verify_snapshot,
            )

            with input_validation_pass():
                if not self._links_current(link_ids, db_stamp=db_stamp):
                    raise ValueError("instance_semantics_link_inputs_changed")

                by_build = self.snapshots_by_build
                needed_builds = set(by_build) if builds is None else builds.intersection(by_build)
                snapshots = (
                    self.snapshots.values() if builds is None
                    else (snapshot for build in sorted(needed_builds) for snapshot in by_build[build])
                )
                # A concurrent reader must never see a new stamp paired with
                # the previous generation's contexts or verified identities.
                cached_stamp, known_contexts, known_ids = getattr(
                    self, "_require_all_cache", (None, {}, set())
                )
                cached_contexts: dict[str, Mapping[str, Any]] = (
                    known_contexts
                    if db_stamp is not None and db_stamp == cached_stamp
                    else {}
                )
                cached_identities: set[str] = (
                    known_ids
                    if db_stamp is not None and db_stamp == cached_stamp
                    else set()
                )
                cached_std_headers: dict[bytes, tuple[tuple[Path, str], ...]] = getattr(
                    self, "_require_all_std_headers", {}
                )
                missing_builds = needed_builds - cached_contexts.keys()
                contexts: dict[str, Mapping[str, Any]] = {
                    bid: cached_contexts[bid] for bid in needed_builds if bid in cached_contexts
                }
                if missing_builds:
                    single_getter = getattr(self.code_index, "get_build_context", None)
                    if callable(single_getter):
                        for bid in missing_builds:
                            row = single_getter(bid)
                            if isinstance(row, Mapping):
                                contexts[bid] = row
                    else:
                        for row in self.code_index.get_build_contexts():
                            if isinstance(row, Mapping):
                                bid = str(row.get("build_context_id") or "")
                                if bid in missing_builds:
                                    contexts[bid] = row

                validators: dict[str, indexing_identity.InputValidator] = {}
                context_statuses: dict[str, str] = {}
                native_statuses: dict[str, bool] = {}
                tool_statuses: dict[str, bool] = {}
                header_statuses: dict[bytes, bool] = {}
                receipt_bytes_by_build: dict[str, bytes] = {}
                newly_verified_identities: set[str] = set()
                for snapshot in snapshots:
                    if not self.is_frozen(snapshot):
                        raise ValueError("instance_semantics_snapshot_replaced")
                    scope = snapshot.scope
                    build = scope.build_context_id
                    context = contexts.get(build)
                    receipt = self.native_input_receipts.get(scope.identity)
                    if context is None:
                        raise ValueError("instance_semantics_native_receipt_changed")
                    if scope.identity not in cached_identities:
                        if build not in receipt_bytes_by_build:
                            receipt_bytes_by_build[build] = canonical_bytes([context])
                        if receipt != receipt_bytes_by_build[build]:
                            raise ValueError("instance_semantics_native_receipt_changed")

                    if build not in native_statuses:
                        if not isinstance(context.get("dependencies"), Mapping):
                            native_statuses[build] = False
                        else:
                            tool_key = indexing_identity.digest_json(context.get("tool") or {})
                            if tool_key not in tool_statuses:
                                tool_statuses[tool_key] = _native_inputs_current(context)
                            native_statuses[build] = tool_statuses[tool_key]
                    if not native_statuses[build]:
                        raise ValueError("instance_semantics_native_tool_changed")

                    if build not in context_statuses:
                        if runtime_active and runtime is not None:
                            validator = runtime.validator(context)
                        else:
                            excluded = context.get("search_excludes", [])
                            validator_key = indexing_identity.digest_json(excluded)
                            validator = validators.setdefault(
                                validator_key,
                                indexing_identity.InputValidator(Path(path) for path in excluded),
                            )
                        context_statuses[build] = context_input_status(context, validator=validator)
                    if context_statuses[build] != "current":
                        raise ValueError("instance_semantics_build_context_changed")

                    if scope.identity not in cached_identities:
                        facts = self.code_index.get_function_program_facts(
                            scope.usr,
                            scope.source,
                            build_context_id=build,
                        )
                        identity = facts.get("function_identity") if isinstance(facts, dict) else None
                        if not (
                            isinstance(facts, dict)
                            and facts.get("complete") is True
                            and facts.get("build_context_id") == build
                            and isinstance(identity, dict)
                            and identity.get("build_context_id") == build
                            and identity.get("usr") == scope.usr
                        ):
                            raise ValueError("instance_semantics_function_identity_changed")
                        newly_verified_identities.add(scope.identity)

                    header_key = bytes(snapshot.effect_payload)
                    if header_key not in header_statuses:
                        _verify_factory_issued(snapshot)
                        header_pairs = cached_std_headers.get(header_key)
                        if header_pairs is None:
                            _verify_snapshot(snapshot)
                            parsed_payload = _strict_json_loads(snapshot.effect_payload)
                            raw_headers = parsed_payload.get("standard_declaration_files")
                            if not isinstance(raw_headers, dict):
                                raise ValueError("instance_semantics_standard_headers_changed")
                            pairs_list: list[tuple[Path, str]] = []
                            for raw_path, digest_val in raw_headers.items():
                                path_obj = Path(str(raw_path))
                                if (
                                    not path_obj.is_absolute()
                                    or not isinstance(digest_val, str)
                                    or not _is_sha256_hex(digest_val)
                                ):
                                    raise ValueError("instance_semantics_standard_headers_changed")
                                pairs_list.append((path_obj, digest_val))
                            header_pairs = tuple(pairs_list)
                            cached_std_headers[header_key] = header_pairs
                        ok_headers = all(
                            indexing_identity.pass_file_digest(path_obj) == digest_val
                            for path_obj, digest_val in header_pairs
                        )
                        header_statuses[header_key] = ok_headers
                    if not header_statuses[header_key]:
                        raise ValueError("instance_semantics_standard_headers_changed")
            if runtime_active:
                assert runtime is not None
                if not runtime.native_current(builds):
                    raise ValueError("instance_semantics_native_membership_changed")
                with runtime.binding():
                    pass
            object.__setattr__(self, "_require_all_std_headers", cached_std_headers)
            if db_stamp is not None:
                if db_stamp != cached_stamp:
                    object.__setattr__(
                        self, "_require_all_cache",
                        (db_stamp, dict(contexts), set(newly_verified_identities)),
                    )
                else:
                    cached_contexts.update(contexts)
                    cached_identities.update(newly_verified_identities)
        except Exception as exc:
            if isinstance(exc, ValueError) and str(exc) == "instance_semantics_not_current":
                raise
            raise ValueError("instance_semantics_not_current") from exc

    def require(self, scope: InstanceScope) -> InstanceSemanticsSnapshot:
        snapshot = self.snapshots.get(scope.identity)
        if snapshot is None:
            raise ValueError(self.unavailable.get(scope.identity, "instance_semantics_missing"))
        if snapshot.scope != scope or not self.is_current(snapshot):
            raise ValueError("instance_semantics_not_current")
        return snapshot

    def manifest_digest(self) -> str:
        return self._manifest_digest

    @cached_property
    def _manifest_digest(self) -> str:
        return semantics_manifest_digest(self.snapshots)

    @cached_property
    def recovery_dependency_digest(self) -> str:
        return _digest({
            "semantics_dependencies": asdict(self.dependencies),
            "project_semantics_sha256": self.workbook.workbook_sha256,
            "scopes": [scope.to_payload() for _identity, scope in sorted(self.scopes.items())],
        })


def _semantics_cache_key(
    *,
    dependencies: SemanticsDependencies,
    workbook: FrozenWorkbookRows,
    allow_unbound_primitive_proposals: bool,
    scopes: Sequence[InstanceScope],
) -> str:
    return _digest(
        {
            "schema": SEMANTICS_CACHE_SCHEMA,
            "dependencies": asdict(dependencies),
            "workbook_sha256": workbook.workbook_sha256,
            "allow_unbound_primitive_proposals": bool(allow_unbound_primitive_proposals),
            "scopes": [
                scope.to_payload() for scope in sorted(scopes, key=lambda item: item.identity)
            ],
        }
    )


def _semantics_cache_path(code_index: Any, cache_key: str) -> Path | None:
    if not isinstance(code_index, CodeIndex):
        return None
    root = getattr(code_index, "project_root", None)
    if root is None:
        return None
    project_root = Path(root)
    if not project_root.is_dir():
        return None
    from ..common.layout import knowledge_dir

    return knowledge_dir(project_root) / "semantics_cache" / f"bundle_{cache_key[:24]}.json.gz"


def _collect_linked_inputs_from_context(
    snapshots: Mapping[str, InstanceSemanticsSnapshot],
    project_rebind: Mapping[str, Any],
) -> tuple[set[str], set[str]]:
    definitions: set[str] = set()
    link_ids: set[str] = set()
    for row in project_rebind.get("contracts", ()):
        if isinstance(row, Mapping):
            definitions.update(str(b) for b in row.get("definition_build_context_ids", ()) if b)
            link_ids.update(str(l) for l in row.get("link_target_ids", ()) if l)
    seen_effects: set[bytes] = set()
    for snap in snapshots.values():
        raw_effect = bytes(snap.effect_payload)
        if raw_effect in seen_effects:
            continue
        seen_effects.add(raw_effect)
        try:
            payload = json.loads(raw_effect)
        except Exception:
            continue
        automatic = payload.get("automatic_derivation") if isinstance(payload, Mapping) else None
        if not isinstance(automatic, Mapping):
            continue
        link_ids.update(str(l) for l in automatic.get("linked_target_ids", ()) if l)
        for contract in automatic.get("contracts", ()):
            if isinstance(contract, Mapping):
                ver = contract.get("verification")
                if isinstance(ver, Mapping) and ver.get("definition_build_context_id"):
                    definitions.add(str(ver["definition_build_context_id"]))
    return definitions, link_ids


def _save_frozen_context_cache(
    *,
    code_index: Any,
    context: InstanceSemanticsContext,
    cache_key: str,
    pre_facts_sha256: Mapping[str, str],
    allow_unbound_primitive_proposals: bool,
) -> None:
    """Persist a verifiable semantics bundle for cross-process re-issuance.

    Persistence is strictly best-effort and carries zero ambient authority: on
    resume every snapshot must pass ``reissue_instance_semantics_snapshot``
    against freshly verified live ``CodeIndex`` native admissions, workbook,
    dependencies, link targets and on-disk standard headers.
    """
    target = _semantics_cache_path(code_index, cache_key)
    if target is None:
        return
    try:
        effects_by_sha: dict[str, str] = {}
        serialized_snapshots: dict[str, dict[str, Any]] = {}
        for identity, snap in sorted(context.snapshots.items()):
            receipt = context.native_input_receipts.get(identity)
            facts_sha = pre_facts_sha256.get(identity)
            if receipt is None or not facts_sha:
                return
            ctx_sha = hashlib.sha256(receipt).hexdigest()
            rec, eff_sha, eff_bytes = serialize_instance_semantics_snapshot(
                snap,
                context_receipt_sha256=ctx_sha,
                program_facts_sha256=facts_sha,
            )
            serialized_snapshots[identity] = rec
            if eff_sha not in effects_by_sha:
                effects_by_sha[eff_sha] = eff_bytes.decode("utf-8")

        def_builds, link_ids = _collect_linked_inputs_from_context(
            context.snapshots, context.project_semantics_rebind
        )
        scope_builds = {s.build_context_id for s in context.scopes.values()}
        extra_builds = sorted(def_builds - scope_builds)
        extra_build_receipts: dict[str, str] = {}
        if extra_builds:
            all_contexts = {
                str(row.get("build_context_id") or ""): dict(row)
                for row in code_index.get_build_contexts()
                if isinstance(row, Mapping) and row.get("build_context_id")
            }
            for bid in extra_builds:
                ctx_row = all_contexts.get(bid)
                if ctx_row is None:
                    return
                extra_build_receipts[bid] = hashlib.sha256(canonical_bytes([ctx_row])).hexdigest()

        body = {
            "schema": SEMANTICS_CACHE_SCHEMA,
            "cache_key": cache_key,
            "workbook_sha256": context.workbook.workbook_sha256,
            "allow_unbound_primitive_proposals": bool(allow_unbound_primitive_proposals),
            "dependencies": asdict(context.dependencies),
            "effective_project_document": json.loads(bytes(context.effective_project_document)),
            "project_semantics_rebind": dict(context.project_semantics_rebind),
            "link_ids": sorted(link_ids),
            "extra_build_receipts": extra_build_receipts,
            "effects_by_sha": effects_by_sha,
            "snapshots": serialized_snapshots,
            "unavailable": dict(context.unavailable),
        }
        body_bytes = canonical_bytes(body)
        envelope = {
            "schema": SEMANTICS_CACHE_SCHEMA,
            "bundle_sha256": hashlib.sha256(body_bytes).hexdigest(),
            "body": body,
        }
        compressed = gzip.compress(canonical_bytes(envelope), compresslevel=1, mtime=0)
        runtime = code_index._job_runtime_outputs if isinstance(code_index, CodeIndex) else None
        if isinstance(runtime, _JobRuntimeOutputs) and runtime._active:
            runtime.write_semantics_cache(target, compressed)
        else:
            _publish_semantics_cache(target, compressed)
    except Exception:
        logger.debug("Semantics bundle persistence skipped", exc_info=True)


def _try_reissue_frozen_context(
    *,
    config: Any,
    code_index: Any,
    authority_path: Path,
    workbook: FrozenWorkbookRows,
    dependencies: SemanticsDependencies,
    scopes: Sequence[InstanceScope],
    allow_unbound_primitive_proposals: bool,
    cache_key: str,
) -> InstanceSemanticsContext | None:
    """Attempt verifiable cross-process re-issuance of a persisted semantics bundle."""
    target = _semantics_cache_path(code_index, cache_key)
    if target is None or not target.is_file() or target.is_symlink():
        if target is not None:
            logger.info(
                "[freeze-semantics] cache miss (bundle_absent key=%s); running full freeze",
                cache_key[:16],
            )
        return None
    started = time.monotonic()

    def _miss(reason: str) -> InstanceSemanticsContext | None:
        logger.info(
            "[freeze-semantics] cache miss (%s key=%s elapsed=%.2fs); running full freeze",
            reason,
            cache_key[:16],
            time.monotonic() - started,
        )
        return None

    try:
        raw_gz = target.read_bytes()
        raw_json = gzip.decompress(raw_gz)
        del raw_gz
        envelope = json.loads(raw_json)
        del raw_json
        if (
            not isinstance(envelope, dict)
            or envelope.get("schema") != SEMANTICS_CACHE_SCHEMA
            or not isinstance(envelope.get("body"), dict)
        ):
            return _miss("envelope_malformed")
        body = envelope["body"]
        if hashlib.sha256(canonical_bytes(body)).hexdigest() != envelope.get("bundle_sha256"):
            return _miss("bundle_sha256_mismatch")
        if (
            body.get("schema") != SEMANTICS_CACHE_SCHEMA
            or body.get("cache_key") != cache_key
            or body.get("workbook_sha256") != workbook.workbook_sha256
            or bool(body.get("allow_unbound_primitive_proposals")) != bool(allow_unbound_primitive_proposals)
            or body.get("dependencies") != asdict(dependencies)
        ):
            return _miss("bundle_header_mismatch")
        effects_raw = body.get("effects_by_sha")
        persisted_snaps = body.get("snapshots")
        persisted_unavail = body.get("unavailable")
        link_ids = body.get("link_ids")
        extra_receipts = body.get("extra_build_receipts")
        if (
            not isinstance(effects_raw, dict)
            or not isinstance(persisted_snaps, dict)
            or not isinstance(persisted_unavail, dict)
            or not isinstance(link_ids, list)
            or not isinstance(extra_receipts, dict)
            or not isinstance(body.get("effective_project_document"), dict)
            or not isinstance(body.get("project_semantics_rebind"), dict)
        ):
            return _miss("bundle_fields_malformed")
        expected_ids = {scope.identity for scope in scopes}
        if len(expected_ids) != len(scopes):
            return _miss("duplicate_scope_identities")
        if set(persisted_snaps.keys()) | set(persisted_unavail.keys()) != expected_ids:
            return _miss("scope_set_mismatch")
        if set(persisted_snaps.keys()) & set(persisted_unavail.keys()):
            return _miss("scope_overlap_invalid")

        from ..retrieval.build_context import input_validation_pass
        from ..semantics.instance_semantics import (
            _builtin_effect_data,
            _compile_workbook_advisory,
            builtin_semantics_fingerprint,
        )

        snapshots: dict[str, InstanceSemanticsSnapshot] = {}
        native_input_receipts: dict[str, bytes] = {}
        unavailable: dict[str, str] = {}
        receipt_bytes_by_build: dict[str, bytes] = {}
        verified_effects: dict[str, FrozenJSON] = {}
        compiled_advisory = _compile_workbook_advisory(workbook)
        builtin_fp = builtin_semantics_fingerprint()
        builtin_data = _builtin_effect_data()

        with input_validation_pass():
            if link_ids:
                linked_factory = getattr(code_index, "linked_targets", None)
                linked = linked_factory() if callable(linked_factory) else None
                current_links = getattr(linked, "current_many", None)
                if callable(current_links):
                    if not current_links(sorted(str(x) for x in link_ids)):
                        return _miss("linked_targets_not_current")
                else:
                    current_link = getattr(linked, "current", None)
                    if not (callable(current_link) and all(current_link(str(x)) for x in link_ids)):
                        return _miss("linked_targets_not_current")

            if extra_receipts:
                all_contexts = {
                    str(row.get("build_context_id") or ""): dict(row)
                    for row in code_index.get_build_contexts()
                    if isinstance(row, Mapping) and row.get("build_context_id")
                }
                validators: dict[str, indexing_identity.InputValidator] = {}
                for bid, expected_sha in extra_receipts.items():
                    ctx_row = all_contexts.get(str(bid))
                    if ctx_row is None:
                        return _miss("extra_build_missing")
                    if hashlib.sha256(canonical_bytes([ctx_row])).hexdigest() != expected_sha:
                        return _miss("extra_build_receipt_mismatch")
                    excluded = ctx_row.get("search_excludes", [])
                    vkey = indexing_identity.digest_json(excluded)
                    validator = validators.setdefault(
                        vkey,
                        indexing_identity.InputValidator(Path(p) for p in excluded),
                    )
                    if context_input_status(ctx_row, validator=validator) != "current":
                        return _miss("extra_build_not_current")
                    if not _native_inputs_current(ctx_row):
                        return _miss("extra_build_native_not_current")

            admissions, admission_failures = _batch_input_admissions(code_index, scopes)
            for scope in scopes:
                check_job_binding()
                if scope.identity in persisted_unavail:
                    if scope.identity in admissions:
                        return _miss("unavailable_scope_now_available")
                    unavailable[scope.identity] = admission_failures.get(
                        scope.identity, str(persisted_unavail[scope.identity])
                    )
                    continue
                admission = admissions.pop(scope.identity, None)
                if admission is None:
                    return _miss(
                        f"admission_failed:{admission_failures.get(scope.identity, 'unknown')}"
                    )
                rec = persisted_snaps.get(scope.identity)
                if not isinstance(rec, dict):
                    return _miss("snapshot_record_malformed")
                eff_sha = str(rec.get("effect_sha256") or "")
                eff_text = effects_raw.get(eff_sha)
                if not isinstance(eff_text, str):
                    return _miss("effect_payload_missing")
                reissued = reissue_instance_semantics_snapshot(
                    rec,
                    effect_payload_bytes=eff_text.encode("utf-8"),
                    scope=scope,
                    workbook=workbook,
                    dependencies=dependencies,
                    _input_admission=admission,
                    _verified_effects=verified_effects,
                    _compiled_advisory=compiled_advisory,
                    _builtin_fingerprint=builtin_fp,
                    _builtin_data=builtin_data,
                )
                if isinstance(reissued, SemanticsUnavailable):
                    return _miss(f"reissue_rejected:{reissued.reason}")
                snapshots[scope.identity] = reissued
                receipt_bytes = receipt_bytes_by_build.get(scope.build_context_id)
                if receipt_bytes is None:
                    receipt_bytes = bytes(admission.context_receipt)
                    receipt_bytes_by_build[scope.build_context_id] = receipt_bytes
                native_input_receipts[scope.identity] = receipt_bytes

        if (
            _freeze_authority(
                authority_path,
                allow_unbound_primitive_proposals=allow_unbound_primitive_proposals,
            )
            != workbook
            or current_dependencies(config) != dependencies
        ):
            return _miss("authority_or_dependencies_changed_during_reissue")

        context = InstanceSemanticsContext(
            config=config,
            code_index=code_index,
            workbook_path=authority_path,
            workbook=workbook,
            dependencies=dependencies,
            native_input_receipts=MappingProxyType(native_input_receipts),
            scopes=MappingProxyType({scope.identity: scope for scope in scopes}),
            snapshots=MappingProxyType(snapshots),
            unavailable=MappingProxyType(unavailable),
            effective_project_document=FrozenJSON(
                canonical_bytes(body["effective_project_document"])
            ),
            project_semantics_rebind=MappingProxyType(dict(body["project_semantics_rebind"])),
        )
        logger.info(
            "[freeze-semantics] fast-reissued scopes=%d unavailable=%d elapsed=%.2fs",
            len(snapshots),
            len(unavailable),
            time.monotonic() - started,
        )
        return context
    except Exception:
        logger.debug("Fast semantics re-issuance missed; falling back to full freeze", exc_info=True)
        return None


def freeze_instance_context(
    *,
    config: Any,
    code_index: Any,
    workbook_path: Path | None = None,
    semantics_path: Path | None = None,
    scopes: Sequence[InstanceScope],
    allow_unbound_primitive_proposals: bool = False,
    progress: Any = None,
) -> InstanceSemanticsContext:
    raw_authority_path = semantics_path or workbook_path
    if raw_authority_path is None:
        raise ValueError("instance_semantics_project_file_missing")
    authority_path = Path(raw_authority_path)
    workbook = _freeze_authority(
        authority_path,
        allow_unbound_primitive_proposals=allow_unbound_primitive_proposals,
    )
    dependencies = current_dependencies(config)
    cache_key = _semantics_cache_key(
        dependencies=dependencies,
        workbook=workbook,
        allow_unbound_primitive_proposals=allow_unbound_primitive_proposals,
        scopes=scopes,
    )
    reissued_context = _try_reissue_frozen_context(
        config=config,
        code_index=code_index,
        authority_path=authority_path,
        workbook=workbook,
        dependencies=dependencies,
        scopes=scopes,
        allow_unbound_primitive_proposals=allow_unbound_primitive_proposals,
        cache_key=cache_key,
    )
    check_job_binding()
    if reissued_context is not None:
        runtime = code_index._job_runtime_outputs if isinstance(code_index, CodeIndex) else None
        if isinstance(runtime, _JobRuntimeOutputs):
            runtime.activate(reissued_context)
            try:
                runtime.require_current()
            except ValueError as exc:
                raise ValueError("instance_semantics_runtime_activation_not_current") from exc
        return reissued_context
    original_project_document = json.loads(bytes(workbook.project_document))
    # Historical unit fixtures still exercise the explicitly non-product XLSX
    # compatibility reader.  They have no project-semantics authority at all,
    # so represent that absence with the strict empty v1 document before the
    # common rebind path.  Product scan callers always pass ``semantics_path``
    # and cannot use this compatibility branch.
    if authority_path.suffix.lower() == ".xlsx" and not original_project_document:
        original_project_document = empty_project_semantics()
    from ..retrieval.build_context import input_validation_pass

    started = time.monotonic()
    with input_validation_pass():
        effective_project_document, project_rebind = rebind_project_semantics(
            original_project_document,
            project_root=Path(config.project.project_root),
            target_id=str(getattr(config.project, "target_id", "") or ""),
            code_index=code_index,
            allow_unbound_primitive_proposals=allow_unbound_primitive_proposals,
        )
    logger.info(
        "[freeze-semantics] rebind completed scopes=%d contracts=%d elapsed=%.2fs",
        len(scopes),
        len(project_rebind.get("contracts", ())),
        time.monotonic() - started,
    )
    # Rebind is deliberately capable of producing a safe partial registry.
    # A missing observed link record revokes contracts for the unclosed caller
    # BuildContexts while retaining exact same-TU/current-link variants.  The
    # audit remains ``ready=false`` (and therefore blocks formal qualification),
    # but it must not invalidate builtin semantics or every local analysis
    # unit in the scan.
    from ..config.project_semantics import (
        enrich_derived_interface_pairs,
        runtime_semantics,
        validate_project_semantics,
    )

    prepared_project_document = validate_project_semantics(
        runtime_semantics(dict(effective_project_document))
    )
    prepared_project_document["interfaces"] = enrich_derived_interface_pairs(
        prepared_project_document["interfaces"]
    )
    contracts_by_build = {
        build: compiled_project_contracts(
            effective_project_document,
            build_context_id=build,
            _prepared_document=prepared_project_document,
        )
        for build in {str(scope.build_context_id) for scope in scopes if scope.build_context_id}
    }

    snapshots: dict[str, InstanceSemanticsSnapshot] = {}
    native_input_receipts: dict[str, bytes] = {}
    unavailable: dict[str, str] = {}
    pre_facts_sha256: dict[str, str] = {}
    receipt_bytes_by_build: dict[str, bytes] = {}
    source_cache: dict[Path, str] = {}
    bytes_cache: dict[Path, bytes] = {}
    fragment_cache: dict[tuple[Any, ...], tuple[str, int, int]] = {}
    with input_validation_pass():
        t_adm = time.monotonic()
        admissions, admission_failures = _batch_input_admissions(code_index, scopes)
        logger.info(
            "[freeze-semantics] pre-admissions ok=%d fail=%d elapsed=%.2fs",
            len(admissions),
            len(admission_failures),
            time.monotonic() - t_adm,
        )
        t_build = time.monotonic()
        templates_by_build: dict[str, InstanceSemanticsSnapshot] = {}
        total_scopes = len(scopes)
        for index, scope in enumerate(scopes, start=1):
            check_job_binding()
            if scope.identity in snapshots or scope.identity in unavailable:
                raise ValueError("instance_semantics_duplicate_instance_identity")
            if progress is not None and (index == 1 or index == total_scopes or index % 25 == 0):
                progress(
                    "discovering_wrappers",
                    phase="freezing_semantics",
                    processed=index,
                    total=total_scopes,
                )
            if total_scopes >= 200 and (index % 500 == 0 or index == total_scopes):
                logger.info(
                    "[freeze-semantics] built %d/%d scopes (%d builds) elapsed=%.2fs",
                    index,
                    total_scopes,
                    len(templates_by_build),
                    time.monotonic() - t_build,
                )
            scoped = wrap_scoped_code_index(code_index, scope)
            admission = admissions.pop(scope.identity, None)
            if admission is None:
                unavailable[scope.identity] = admission_failures.get(
                    scope.identity, "instance_semantics_exact_inputs_not_current"
                )
                continue
            try:
                value = build_instance_semantics(
                    scope=scope,
                    scoped_index=scoped,
                    workbook=workbook,
                    dependencies=dependencies,
                    project_contracts_override=contracts_by_build.get(scope.build_context_id, []),
                    _input_admission=admission,
                    _build_template=templates_by_build.get(scope.build_context_id),
                    _source_cache=source_cache,
                    _bytes_cache=bytes_cache,
                    _fragment_cache=fragment_cache,
                )
            except Exception:
                unavailable[scope.identity] = "instance_semantics_freeze_unverifiable"
                continue
            if isinstance(value, SemanticsUnavailable):
                unavailable[scope.identity] = value.reason
            else:
                snapshots[scope.identity] = value
                receipt_bytes = receipt_bytes_by_build.get(scope.build_context_id)
                if receipt_bytes is None:
                    receipt_bytes = bytes(admission.context_receipt)
                    receipt_bytes_by_build[scope.build_context_id] = receipt_bytes
                native_input_receipts[scope.identity] = receipt_bytes
                pre_facts_sha256[scope.identity] = hashlib.sha256(
                    admission.program_facts
                ).hexdigest()
                templates_by_build.setdefault(scope.build_context_id, value)
    source_cache.clear()
    bytes_cache.clear()
    fragment_cache.clear()
    admissions.clear()
    if (
        _freeze_authority(
            authority_path,
            allow_unbound_primitive_proposals=allow_unbound_primitive_proposals,
        )
        != workbook
        or current_dependencies(config) != dependencies
    ):
        raise ValueError("instance_semantics_dependencies_changed_during_freeze")
    with input_validation_pass():
        t_post = time.monotonic()
        post_removed = _stream_post_freeze_verification(
            code_index, snapshots, native_input_receipts, pre_facts_sha256
        )
        unavailable.update(post_removed)
        logger.info(
            "[freeze-semantics] post-verify ok=%d removed=%d elapsed=%.2fs",
            len(snapshots),
            len(post_removed),
            time.monotonic() - t_post,
        )
        t_link = time.monotonic()
        snapshots = compose_linked_automatic_templates(snapshots, code_index)
        logger.info(
            "[freeze-semantics] compose_linked_automatic_templates elapsed=%.2fs total=%.2fs",
            time.monotonic() - t_link,
            time.monotonic() - started,
        )
    context = InstanceSemanticsContext(
        config=config,
        code_index=code_index,
        workbook_path=authority_path,
        workbook=workbook,
        dependencies=dependencies,
        native_input_receipts=MappingProxyType(native_input_receipts),
        scopes=MappingProxyType({scope.identity: scope for scope in scopes}),
        snapshots=MappingProxyType(snapshots),
        unavailable=MappingProxyType(unavailable),
        effective_project_document=FrozenJSON(canonical_bytes(effective_project_document)),
        project_semantics_rebind=MappingProxyType(project_rebind),
    )
    runtime = code_index._job_runtime_outputs if isinstance(code_index, CodeIndex) else None
    if isinstance(runtime, _JobRuntimeOutputs):
        # All original strict raw/S01 checks have finished before the live
        # factory allowance can be activated under the exact owner binding.
        runtime.activate(context)
        try:
            runtime.require_current()
        except ValueError as exc:
            raise ValueError("instance_semantics_runtime_activation_not_current") from exc
    _save_frozen_context_cache(
        code_index=code_index,
        context=context,
        cache_key=cache_key,
        pre_facts_sha256=pre_facts_sha256,
        allow_unbound_primitive_proposals=allow_unbound_primitive_proposals,
    )
    return context
