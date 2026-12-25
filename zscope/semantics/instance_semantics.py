"""Exact-instance builtin, current native-derived and confirmed project effects.

Builtin effects come from the packaged contracts and the current translation
unit's native call declarations. A system header may provide an inline body or
a platform-specific signature. A project definition overrides its builtin.
Unobserved endpoints remain available as partners of observed acquisitions.

* **Manual advisory* **Manual advisory context**, name/file/signature-level descriptions from
  non-inferred workbook rows, filtered through each sheet's real selector
  (pointer ``scope`` glob, dispatcher/lifecycle ``file_path`` glob, function
  intent name/file equality).  They render with
  ``authority=name_only_advisory`` and never enter ``LocalPatternSemantics``
  role maps, ``ContractRegistry``, api pairs or any executable overlay.
  Self-reported builtin source, USR, ``confirmed`` status, ``effect_strength``
  or saved verification in those rows remain workbook content and grant
  nothing.

Every workbook row whose source is inferred is excluded, with the row bytes
and an explicit exclusion reason preserved in ``excluded_rows`` — including
rows whose build/USR look exact or whose saved verification looks valid.
This does not exclude the factory's own deterministic native wrapper closure:
it is recomputed from current exact-build bodies and authorized builtin roots,
without reading saved model proposals or granting workbook rows authority.
Confirmed project YAML effects remain separately rebound to their current
identities. They are never seeds for the independent automatic closure.

Snapshots are **factory-issued objects**: :func:`build_instance_semantics`
derives every effect byte from the packaged catalog plus the pinned build's
own receipts and registers the issued object in a process-local issuer
registry.  :func:`materialize_effect_semantics` and :func:`advisory_context`
accept only objects the factory actually issued in this process — a
reconstructed, ``dataclasses.replace``d or otherwise forged snapshot with a
self-consistently recomputed digest is rejected, not merely re-validated
structurally.  Denial travels with the data: the effect payload carries the
per-root origin map and deny set, the materialized ``LocalPatternSemantics``
excludes denied roots from contracts, pairs and role buckets, and the
returned overlay carries ``shadowed_symbols``/``symbol_origins`` while
omitting denied executable content.  Together with the coordinator-owned
``merge_overlay`` shadow pruning (R25 shared dependency), overlay-only
consumers that merge this overlay into an empty or default registry keep
the denial in role buckets and at every guarded query; preseeded raw pairs
staying visible through ``releases``/``acquires`` on such a registry remain
guarded by ``allows`` at the effect-consuming call sites.

:func:`build_instance_semantics` binds the exact ``InstanceScope`` through a
real :class:`~zscope.retrieval.instance_index.ScopedCodeIndex` and never falls
back to name navigation.  Currency is not ``dependencies_current_status()``
alone: the pinned build record must also pass the full
:func:`zscope.retrieval.build_context.context_input_status` verification
(compilation database, command identity, include-search directories, include
probes) and the pinned entry must hold a complete exact native program-facts
receipt.  Unknown or stale dependencies return ``SemanticsUnavailable``.

This module wires no consumer; the coordinator owns all Analyzer/Validator
integration, plan/checkpoint identity and settlement boundaries, the shared
``merge_overlay``/raw-consumer seam and the rebinding of default checker
names into raw consumers.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import threading
import weakref
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import (
    Any,
    Dict,
    Iterable,
    List,
    Literal,
    Mapping,
    NewType,
    Optional,
    Sequence,
    Tuple,
    Union,
)

from ..retrieval.compiler_compat import expand_arguments
from ..retrieval.build_context import context_input_status
from ..retrieval.instance_index import InstanceScope, ScopedCodeIndex
from ..retrieval.indexing_identity import file_digest
from .contracts import (
    CONTRACT_COMPILER_VERSION,
    ApiContract,
    ApiPair,
    SymbolIdentity,
)
from .defaults import (
    default_local_pattern_semantics,
    default_overlay_models,
    load_default_semantics_data,
)
from .models import (
    CATEGORY_BY_ATTR,
    DEFAULT_SEMANTICS_SOURCE,
    MERGE_ATTRS,
    LocalPatternSemantics,
)
from .standard_api import STANDARD_API_VERSION
from .c_linux_catalog import CATALOG_VERSION, VERIFIED_STANDARD_ABI
from .user_config_context import parse_user_config_list, user_config_scope_matches

INSTANCE_SEMANTICS_SCHEMA: Literal["zscope.instance-semantics.v1"] = "zscope.instance-semantics.v1"
AUTHORITY_POLICY: Literal["builtin_current_automatic_native_confirmed_project.v3"] = (
    "builtin_current_automatic_native_confirmed_project.v3"
)
#: Manual rows never carry more than name/file/signature-level authority.
ADVISORY_AUTHORITY = "name_only_advisory"
#: Uniform exclusion reason recorded with every excluded inferred row.
INFERRED_EXCLUSION_REASON = "inferred_row_excluded_by_authority_policy"

# Native declaration origins for this translation unit.
ORIGIN_SYSTEM_RECEIPT = "system_header_call_receipt"
ORIGIN_PROJECT_DEFINED = "project_defined_in_build"
ORIGIN_AMBIGUOUS_IDENTITY = "ambiguous_or_unverifiable_identity"
ORIGIN_NON_SYSTEM_RECEIPT = "non_system_origin_receipt"
ORIGIN_NO_RECEIPT = "no_origin_receipt"
ORIGIN_QUERY_FAILED = "origin_query_failed"
ORIGIN_ABI_UNPROVEN = "no_verifiable_standard_abi"
ORIGIN_SIGNATURE_MISMATCH = "standard_signature_mismatch"
ORIGIN_IDENTITY_MISMATCH = "native_identity_mismatch"
ORIGIN_USER_INCLUDE_DECLARATION = "user_include_declaration"
ORIGIN_UNVERIFIABLE_COMMAND = "unverifiable_command_include_paths"
ORIGIN_STANDARD_SOURCE_UNPROVEN = "no_verified_standard_declaration_source"
_SHADOW_ORIGINS = {
    ORIGIN_PROJECT_DEFINED,
    ORIGIN_NON_SYSTEM_RECEIPT,
    ORIGIN_USER_INCLUDE_DECLARATION,
}


FrozenJSON = NewType("FrozenJSON", bytes)

JSONValue = Union[None, bool, int, float, str, List["JSONValue"], Dict[str, "JSONValue"]]

_SHA256_HEX = re.compile(r"\A[0-9a-f]{64}\Z")
_IDENTIFIER = re.compile(r"\b[A-Za-z_]\w*\b")


# ── Frozen input and snapshot shapes (frozen R23 typed contract) ──


@dataclass(frozen=True)
class FrozenWorkbookRows:
    """Workbook rows frozen as canonical immutable bytes.

    ``external_rows`` mirror ``list_external_functions`` rows, ``paired_rows``
    mirror ``list_paired_functions`` rows and ``other_advisory_rows`` hold the
    remaining advisory sheets (pointer targets, dispatchers, module lifecycle,
    function intents).  ``workbook_sha256`` binds the workbook file the rows
    were read from; the rows themselves are the frozen content.
    """

    workbook_sha256: str
    external_rows: Tuple[FrozenJSON, ...]
    paired_rows: Tuple[FrozenJSON, ...]
    other_advisory_rows: Tuple[FrozenJSON, ...]
    # Canonical zscope.project-semantics.v1 document.  The historical class
    # name/three projections remain temporarily to avoid duplicating every
    # evidence renderer; scanners populate this field from YAML, never XLSX.
    project_document: FrozenJSON = FrozenJSON(b"{}")


@dataclass(frozen=True)
class SemanticsDependencies:
    """Dependency fingerprint the snapshot is only valid for.

    ``compiler_version``, ``standard_api_version`` and
    ``builtin_payload_sha256`` are verified against the current packaged
    factory by :func:`build_instance_semantics`; a mismatched value is stale
    and returns unavailable.  ``business_answers_sha256`` and
    ``effective_policy_sha256`` are bound into the snapshot digest — the
    caller computes them from the current business answers and effective
    policy and re-verifies them at analysis/validation/persistence
    boundaries; this module cannot re-derive them.
    """

    compiler_version: str
    standard_api_version: str
    builtin_payload_sha256: str
    business_answers_sha256: str
    effective_policy_sha256: str


@dataclass(frozen=True)
class InstanceSemanticsSnapshot:
    """Immutable per-instance semantics: builtin effects plus manual advisory.

    ``effect_payload`` and ``advisory_payload`` are canonical UTF-8 bytes;
    ``excluded_rows`` preserves each excluded inferred row together with its
    exclusion reason.  ``digest`` covers the scope, the dependency
    fingerprint, the workbook digest and every payload digest, so any change
    to inputs, builtin defaults, manual rows or excluded rows invalidates the
    snapshot identity (and with it plan checkpoints and per-instance results).

    Only :func:`build_instance_semantics` issues usable snapshot objects;
    consumers must treat any other construction as untrusted data.
    """

    schema: Literal["zscope.instance-semantics.v1"]
    authority_policy: Literal["builtin_current_automatic_native_confirmed_project.v3"]
    scope: InstanceScope
    dependencies: SemanticsDependencies
    workbook_sha256: str
    effect_payload: FrozenJSON
    advisory_payload: FrozenJSON
    excluded_rows: Tuple[FrozenJSON, ...]
    digest: str


@dataclass(frozen=True)
class SemanticsUnavailable:
    """Why no instance semantics could be frozen; never a silent fallback."""

    reason: str


@dataclass(frozen=True)
class _InstanceInputAdmission:
    """Factory-issued proof that one exact scope passed a batch input gate.

    The expensive filesystem/native checks are performed by the coordinator
    once per BuildContext.  This token carries the exact context and function
    fact bytes admitted at that boundary, so the snapshot factory can avoid
    re-walking the same include namespace for every function without accepting
    a caller-supplied boolean.
    """

    scope_identity: str
    build_context_id: str
    context_receipt: FrozenJSON
    program_facts: FrozenJSON


# ── Canonical JSON bytes ──


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_sha256_hex(value: str) -> bool:
    return bool(_SHA256_HEX.match(value))


def _validate_json_value(value: Any, *, where: str = "value") -> None:
    if value is None or isinstance(value, (bool, str)):
        return
    if isinstance(value, int):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError(f"{where}: non-finite float is not JSON data")
        return
    if isinstance(value, list):
        for index, item in enumerate(value):
            _validate_json_value(item, where=f"{where}[{index}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise ValueError(f"{where}: JSON object keys must be strings")
            _validate_json_value(item, where=f"{where}.{key}")
        return
    raise ValueError(f"{where}: unsupported JSON value type {type(value).__name__}")


def _canonical_bytes(value: JSONValue) -> FrozenJSON:
    _validate_json_value(value)
    return FrozenJSON(
        json.dumps(
            value,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            allow_nan=False,
        ).encode("utf-8")
    )


def _strict_json_loads(data: bytes) -> Any:
    """Decode canonical bytes strictly: duplicate keys and NaN are errors."""

    def object_pairs(pairs: List[Tuple[str, Any]]) -> Dict[str, Any]:
        result: Dict[str, Any] = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate JSON object key {key!r}")
            result[key] = value
        return result

    def parse_constant(name: str) -> Any:
        raise ValueError(f"non-finite JSON constant {name!r}")

    return json.loads(
        data.decode("utf-8"),
        object_pairs_hook=object_pairs,
        parse_constant=parse_constant,
    )


def freeze_workbook_rows(
    *,
    workbook_sha256: str,
    external_rows: Iterable[Mapping[str, Any]] = (),
    paired_rows: Iterable[Mapping[str, Any]] = (),
    other_advisory_rows: Iterable[Mapping[str, Any]] = (),
) -> FrozenWorkbookRows:
    """Freeze live workbook row lists into canonical immutable bytes.

    Rows must be plain JSON values; non-finite floats, non-string keys or
    other non-JSON values raise ``ValueError`` instead of being silently
    coerced.  Classification into manual/inferred happens later, at snapshot
    build time, from the frozen bytes.
    """

    def freeze(rows: Iterable[Mapping[str, Any]]) -> Tuple[FrozenJSON, ...]:
        return tuple(_canonical_bytes(dict(row)) for row in rows)

    return FrozenWorkbookRows(
        workbook_sha256=str(workbook_sha256),
        external_rows=freeze(external_rows),
        paired_rows=freeze(paired_rows),
        other_advisory_rows=freeze(other_advisory_rows),
    )


# ── Factory issuance boundary (R24 S01-R24-P1-01) ──

# Snapshots are authority-bearing objects, and a frozen dataclass plus a
# recomputable digest only proves integrity, never provenance.  The factory
# registers every object it actually issues, keyed by identity; consumers
# reject anything else — including value-identical reconstructions — instead
# of trusting caller-supplied labels or digests.
_ISSUED_SNAPSHOTS: "weakref.WeakValueDictionary[int, InstanceSemanticsSnapshot]" = (
    weakref.WeakValueDictionary()
)
_ISSUED_INPUT_ADMISSIONS: "weakref.WeakValueDictionary[int, _InstanceInputAdmission]" = (
    weakref.WeakValueDictionary()
)
_ISSUER_LOCK = threading.Lock()


def _register_issued(snapshot: InstanceSemanticsSnapshot) -> InstanceSemanticsSnapshot:
    with _ISSUER_LOCK:
        _ISSUED_SNAPSHOTS[id(snapshot)] = snapshot
    return snapshot


def _verify_factory_issued(snapshot: InstanceSemanticsSnapshot) -> None:
    with _ISSUER_LOCK:
        issued = _ISSUED_SNAPSHOTS.get(id(snapshot)) is snapshot
    if not issued:
        raise ValueError(
            "instance semantics snapshot was not issued by build_instance_semantics "
            "in this process; reconstructed or forged snapshots grant nothing"
        )


def _issue_instance_input_admission(
    *,
    scope: InstanceScope,
    context: Mapping[str, Any],
    program_facts: Mapping[str, Any],
    _context_receipt: FrozenJSON | None = None,
) -> _InstanceInputAdmission:
    """Mint an exact admission only after the coordinator's batch verifier.

    This intentionally remains private to the semantics coordinator.  The
    factory additionally rechecks the token identity, scope and canonical
    native bytes before using it.
    """

    receipt = (
        _context_receipt
        if _context_receipt is not None
        else _canonical_bytes([dict(context)])
    )
    admission = _InstanceInputAdmission(
        scope_identity=scope.identity,
        build_context_id=scope.build_context_id,
        context_receipt=receipt,
        program_facts=_canonical_bytes(dict(program_facts)),
    )
    with _ISSUER_LOCK:
        _ISSUED_INPUT_ADMISSIONS[id(admission)] = admission
    return admission


def _verify_input_admission(admission: _InstanceInputAdmission, scope: InstanceScope) -> None:
    with _ISSUER_LOCK:
        issued = _ISSUED_INPUT_ADMISSIONS.get(id(admission)) is admission
    if (
        not issued
        or admission.scope_identity != scope.identity
        or admission.build_context_id != scope.build_context_id
    ):
        raise ValueError("instance semantics input admission was not factory issued")


# ── Packaged builtin payload (the only effect authority) ──


def _sorted_canonical(rows: Iterable[Any]) -> List[Any]:
    def key(row: Any) -> str:
        return json.dumps(
            row, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
        )

    return [row for _, row in sorted(((key(row), row) for row in rows), key=lambda item: item[0])]


@lru_cache(maxsize=1)
def _builtin_effect_data() -> Dict[str, Any]:
    """The packaged builtin payload data; the returned value is read-only."""

    semantics = default_local_pattern_semantics()
    overlay = default_overlay_models()
    roles: Dict[str, Dict[str, List[str]]] = {}
    for attr in MERGE_ATTRS:
        bucket = getattr(semantics, attr)
        roles[attr] = {
            str(name): [str(source) for source in sources] for name, sources in bucket.items()
        }
    contracts = _sorted_canonical(contract.to_dict() for contract in semantics.contracts.contracts)
    pairs = _sorted_canonical(pair.to_dict() for pair in semantics.contracts.pairs)
    checker_models = {
        "resource_models": [dict(row) for row in overlay.get("resource_models") or []],
        "lock_models": [dict(row) for row in overlay.get("lock_models") or []],
    }
    described = {str((row.get("symbol") or {}).get("name") or "") for row in contracts}
    for names_by_attr in roles.values():
        described.update(str(name) for name in names_by_attr)
    for row in pairs:
        for endpoint in ("acquire", "release"):
            described.add(str((row.get(endpoint) or {}).get("name") or ""))
    for rows in checker_models.values():
        described.update(str(row.get("name") or "") for row in rows if isinstance(row, dict))
    # Checker-only packaged roots (defaults.yaml ``checker_roles``) never
    # appear in contracts/roles/pairs/models, but they are executable names
    # for raw-bucket checkers, so they belong to the deny universe too.
    checker_only: set = set()
    checker_roles = load_default_semantics_data().get("checker_roles")
    for names in (checker_roles or {}).values():
        checker_only.update(str(name) for name in (names or []) if str(name))
    checker_only -= described
    checker_only.discard("")
    return {
        "type_aliases": dict(semantics.type_aliases),
        "roles": roles,
        "contracts": contracts,
        "pairs": pairs,
        "checker_models": checker_models,
        "checker_only_roots": sorted(checker_only),
    }


def builtin_semantics_fingerprint() -> Dict[str, str]:
    """Current packaged builtin identity for building ``SemanticsDependencies``.

    ``builtin_payload_sha256`` digests the exact packaged builtin payload
    data (aliases, roles, contracts, pairs, checker models and the
    checker-only deny-universe roots) that :func:`build_instance_semantics`
    embeds into every snapshot, so a caller can construct the dependency
    fingerprint the factory will accept.
    """

    data = _builtin_effect_data()
    verified_abi_payload: Dict[str, JSONValue] = {
        str(name): str(signature) for name, signature in VERIFIED_STANDARD_ABI.items()
    }
    payload = _canonical_bytes(
        {
            "type_aliases": data["type_aliases"],
            "roles": data["roles"],
            "contracts": data["contracts"],
            "pairs": data["pairs"],
            "checker_models": data["checker_models"],
            "checker_only_roots": data["checker_only_roots"],
            "c_linux_catalog_version": CATALOG_VERSION,
            "verified_standard_abi": verified_abi_payload,
        }
    )
    return {
        "compiler_version": CONTRACT_COMPILER_VERSION,
        "standard_api_version": STANDARD_API_VERSION,
        "c_linux_catalog_version": CATALOG_VERSION,
        "builtin_payload_sha256": _sha256_hex(payload),
    }


def _effect_payload_dict(
    denied: Iterable[str],
    origins: Mapping[str, str],
    standard_declaration_files: Iterable[Path] = (),
    project_contracts: Iterable[Mapping[str, Any]] = (),
    digest_file: Any = None,
) -> Dict[str, Any]:
    hidden = set(denied)
    data = _builtin_effect_data()
    models = {
        key: [
            dict(row)
            for row in rows
            if isinstance(row, dict)
            and origins.get(str(row.get("name") or "")) == ORIGIN_SYSTEM_RECEIPT
        ]
        for key, rows in data["checker_models"].items()
    }
    hash_file = digest_file if callable(digest_file) else file_digest
    return {
        "schema": INSTANCE_SEMANTICS_SCHEMA,
        "authority_policy": AUTHORITY_POLICY,
        "builtin_source": DEFAULT_SEMANTICS_SOURCE,
        "compiler_version": CONTRACT_COMPILER_VERSION,
        "standard_api_version": STANDARD_API_VERSION,
        "c_linux_catalog_version": CATALOG_VERSION,
        "type_aliases": data["type_aliases"],
        "roles": data["roles"],
        "contracts": data["contracts"],
        "pairs": data["pairs"],
        "checker_models": models,
        "checker_only_roots": data["checker_only_roots"],
        "shadowed_symbols": sorted(hidden),
        "symbol_origins": {str(name): str(status) for name, status in origins.items()},
        "standard_declaration_files": {
            str(path): hash_file(path) for path in sorted(set(standard_declaration_files))
        },
        "project_contracts": [dict(row) for row in project_contracts],
    }


def _effect_payload(
    denied: Iterable[str],
    origins: Mapping[str, str],
    standard_declaration_files: Iterable[Path] = (),
    project_contracts: Iterable[Mapping[str, Any]] = (),
    digest_file: Any = None,
) -> FrozenJSON:
    return _canonical_bytes(
        _effect_payload_dict(
            denied,
            origins,
            standard_declaration_files,
            project_contracts=project_contracts,
            digest_file=digest_file,
        )
    )


def _builtin_root_universe() -> List[str]:
    """Every packaged executable root name that must carry an origin status.

    The universe spans contract symbols, role buckets, pair endpoints,
    checker model names and the checker-only packaged roots (``delete``,
    ``bcopy`` style): a root without proven origin is denied, so the deny set
    reaches raw-bucket checkers exactly as far as the executable catalog.
    """

    data = _builtin_effect_data()
    names = {str((row.get("symbol") or {}).get("name") or "") for row in data["contracts"]}
    for names_by_attr in data["roles"].values():
        names.update(str(name) for name in names_by_attr)
    for row in data["pairs"]:
        for endpoint in ("acquire", "release"):
            names.add(str((row.get(endpoint) or {}).get("name") or ""))
    for rows in data["checker_models"].values():
        names.update(str(row.get("name") or "") for row in rows if isinstance(row, dict))
    names.update(str(name) for name in data["checker_only_roots"])
    names.discard("")
    return sorted(names)


# ── Exact-scope currency (scoped queries only) ──


def _pinned_context_record(
    scoped_index: ScopedCodeIndex, scope: InstanceScope
) -> Optional[Dict[str, Any]]:
    try:
        get_one = getattr(scoped_index, "get_build_context", None)
        if callable(get_one) and scope.build_context_id:
            one = get_one(scope.build_context_id)
            if isinstance(one, dict) and str(one.get("build_context_id") or "") == scope.build_context_id:
                return dict(one)
        contexts = scoped_index.get_build_contexts()
    except Exception:
        return None
    for context in contexts if isinstance(contexts, list) else []:
        if not isinstance(context, dict):
            continue
        if str(context.get("build_context_id") or "") == scope.build_context_id:
            return dict(context)
    return None


def _entry_receipt_problem(
    scoped_index: ScopedCodeIndex,
    scope: InstanceScope,
    *,
    admitted_facts: Mapping[str, Any] | None = None,
) -> str:
    """Whether the pinned entry holds a complete exact native receipt."""

    if not scope.usr:
        return "unknown_entry_usr"
    facts: Mapping[str, Any]
    if admitted_facts is None:
        try:
            facts = scoped_index.get_function_program_facts(scope.usr, scope.source)
        except Exception:
            return "entry_program_facts_unavailable"
    else:
        facts = admitted_facts
    if not isinstance(facts, Mapping) or not facts.get("complete"):
        reason = str(facts.get("reason") or "") if isinstance(facts, Mapping) else ""
        return reason or "instance_facts_incomplete"
    identity = facts.get("function_identity")
    identity = identity if isinstance(identity, Mapping) else {}
    if (
        str(facts.get("build_context_id") or "") != scope.build_context_id
        or str(identity.get("build_context_id") or "") != scope.build_context_id
        or str(identity.get("usr") or "") != scope.usr
    ):
        return "entry_identity_unverified"
    return ""


# ── Per-root builtin origin (R24 S01-R24-P1-03) ──


def _call_origin_receipts(
    scoped_index: ScopedCodeIndex, scope: InstanceScope
) -> List[Tuple[str, Dict[str, Any]]]:
    """Exact-context native call receipts of the pinned build, by target name.

    The receipts come from the content-bound exact-context store — the same
    store the scoped facade serves its per-instance member facts from — keyed
    by the pinned build context id.  No navigation projection, project-wide
    traversal or unscoped classification is involved.  Each target carries
    the native ``is_system_header`` origin flag recorded by the actual
    compilation; a missing or falsy flag is never treated as system.
    """

    base = scoped_index.base_index()
    getter = getattr(base, "get_compilation_facts", None)
    if not callable(getter) or not scope.build_context_id:
        return []
    rows: Any
    try:
        rows = getter(scope.build_context_id, kinds=("call",))
    except TypeError:
        try:
            rows = [
                row
                for row in (getter(scope.build_context_id) or [])
                if isinstance(row, dict) and row.get("kind") == "call"
            ]
        except Exception:
            return []
    except Exception:
        return []
    receipts: List[Tuple[str, Dict[str, Any]]] = []
    for row in rows or []:
        if not isinstance(row, dict):
            continue
        target = row.get("target")
        if not isinstance(target, dict):
            continue
        name = str(target.get("qualified_name") or target.get("name") or "")
        if name:
            name = name.removeprefix("::")
            if name.startswith("std::"):
                name = name[5:].removeprefix("__1::").removeprefix("__cxx11::")
            receipts.append((name, target))
    return receipts


def _user_include_roots(
    command: Mapping[str, Any], lookups: Mapping[str, Any] | None = None
) -> list[Path]:
    """Explicit project include paths can also be supplied via a response file."""
    directory = Path(str(command.get("directory") or "."))
    roots = set()
    lookups = lookups or {}
    args = list(command.get("arguments") or [])
    try:
        args = expand_arguments(args, directory)
    except (OSError, ValueError):
        pass  # Direct include paths and the observed declaration still apply.
    sysroot = (directory / str(lookups.get("sysroot") or "/")).resolve()
    for i, argument in enumerate(args):
        if argument in {"--sysroot", "-isysroot"} and i + 1 < len(args):
            sysroot = (directory / args[i + 1]).resolve()
        elif argument.startswith("--sysroot=") or (argument.startswith("-isysroot") and argument != "-isysroot"):
            value = argument.removeprefix("--sysroot=").removeprefix("-isysroot").lstrip("=")
            sysroot = (directory / value).resolve()
    prefixes = {Path("/"), sysroot}
    system_roots = {
        (root / suffix).resolve()
        for root in prefixes for suffix in ("usr/include", "usr/local/include")
    }
    if lookups.get("resource_directory"):
        system_roots.add((Path(lookups["resource_directory"]) / "include").resolve())
    toolchain_include = re.compile(
        r"usr/(?:(?:lib(?:64)?/gcc/[^/]+/[^/]+/include(?:-fixed)?)|"
        r"(?:lib/clang/[^/]+/include)|(?:[\w.]+(?:-[\w.]+){1,3}/include))(?:/|$)"
    )
    flags = ("-isystem-after", "-isystem", "-iquote", "-idirafter", "-I")
    index = 0
    while index < len(args):
        argument = args[index]
        index += 1
        flag = next((item for item in flags if argument.startswith(item)), None)
        if flag is None:
            continue
        value = argument[len(flag) :]
        if not value and index < len(args):
            value = args[index]
            index += 1
        path = (
            sysroot / value[2:] if value.startswith("=/") else directory / value.lstrip("=")
        ).resolve()
        if value and path.is_dir() and not any(path.is_relative_to(root) for root in system_roots):
            if not any(
                path.is_relative_to(root) and toolchain_include.match(path.relative_to(root).as_posix())
                for root in prefixes
            ):
                roots.add(path)
    return sorted(roots)


def _builtin_origin_status(
    scoped_index: ScopedCodeIndex,
    name: str,
    receipts: list[dict[str, Any]],
    project_roots: set[Path],
    standard_files: set[Path],
    defined_symbols: set[str] | None = None,
) -> str:
    """Classify just this symbol using the declarations observed by Clang."""
    if defined_symbols is not None and name not in defined_symbols:
        facts: dict[str, Any] = {"functions": [], "reason": "function_identity_not_found"}
    else:
        try:
            facts = scoped_index.get_function_program_facts(name, "")
        except Exception:
            facts = {}
    for body in facts.get("functions") or []:
        location = (body.get("owner") or {}).get("file") or (body.get("location") or {}).get("file")
        if location and any(
            Path(location).resolve().is_relative_to(root) for root in project_roots
        ):
            return ORIGIN_PROJECT_DEFINED
    if not receipts:
        if facts.get("reason") not in {None, "", "function_identity_not_found"}:
            return ORIGIN_AMBIGUOUS_IDENTITY
        return ORIGIN_NO_RECEIPT
    headers = set()
    for target in receipts:
        declared = str((target.get("declaration") or {}).get("file") or "")
        header = Path(declared)
        if target.get("is_system_header") is not True:
            return (
                ORIGIN_PROJECT_DEFINED
                if target.get("has_definition")
                else ORIGIN_NON_SYSTEM_RECEIPT
            )
        if not header.is_absolute():
            return ORIGIN_STANDARD_SOURCE_UNPROVEN
        header = header.resolve()
        if any(header.is_relative_to(root) for root in project_roots):
            return (
                ORIGIN_PROJECT_DEFINED
                if target.get("has_definition")
                else ORIGIN_USER_INCLUDE_DECLARATION
            )
        if not header.is_file():
            return ORIGIN_STANDARD_SOURCE_UNPROVEN
        headers.add(header)
    standard_files.update(headers)
    return ORIGIN_SYSTEM_RECEIPT


# ── Snapshot assembly and verification ──


def _row_is_inferred(row: Mapping[str, Any]) -> bool:
    """Workbook inference marker, mirroring the workbook's own classification."""

    if str(row.get("source") or "").startswith("inferred"):
        return True
    intents = str(row.get("intents") or "")
    return intents.lstrip().startswith("[inferred:")


def _snapshot_digest(
    *,
    scope: InstanceScope,
    dependencies: SemanticsDependencies,
    workbook_sha256: str,
    effect_payload: FrozenJSON,
    advisory_payload: FrozenJSON,
    excluded_rows: Tuple[FrozenJSON, ...],
) -> str:
    value = _canonical_bytes(
        {
            "schema": INSTANCE_SEMANTICS_SCHEMA,
            "authority_policy": AUTHORITY_POLICY,
            "scope": scope.to_payload(),
            "dependencies": {
                "compiler_version": dependencies.compiler_version,
                "standard_api_version": dependencies.standard_api_version,
                "builtin_payload_sha256": dependencies.builtin_payload_sha256,
                "business_answers_sha256": dependencies.business_answers_sha256,
                "effective_policy_sha256": dependencies.effective_policy_sha256,
            },
            "workbook_sha256": workbook_sha256,
            "effect_sha256": _sha256_hex(effect_payload),
            "advisory_sha256": _sha256_hex(advisory_payload),
            "excluded_row_sha256": [_sha256_hex(row) for row in excluded_rows],
        }
    )
    return _sha256_hex(value)


def _verify_snapshot(snapshot: InstanceSemanticsSnapshot) -> None:
    """Fail closed unless the factory issued exactly this snapshot object.

    Provenance comes first: only objects minted by
    :func:`build_instance_semantics` in this process carry authority, so a
    reconstructed snapshot with forged content — even with a self-consistently
    recomputed digest and genuine labels — is rejected before any payload is
    parsed.  The digest and label checks remain as integrity boundaries.
    """

    if snapshot.schema != INSTANCE_SEMANTICS_SCHEMA:
        raise ValueError("instance semantics schema mismatch")
    if snapshot.authority_policy != AUTHORITY_POLICY:
        raise ValueError("instance semantics authority policy mismatch")
    _verify_factory_issued(snapshot)
    expected = _snapshot_digest(
        scope=snapshot.scope,
        dependencies=snapshot.dependencies,
        workbook_sha256=snapshot.workbook_sha256,
        effect_payload=snapshot.effect_payload,
        advisory_payload=snapshot.advisory_payload,
        excluded_rows=snapshot.excluded_rows,
    )
    if expected != snapshot.digest:
        raise ValueError("instance semantics digest mismatch")


class _WorkbookAdvisoryError(ValueError):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@lru_cache(maxsize=8)
def _compile_workbook_advisory(
    workbook: FrozenWorkbookRows,
) -> Tuple[FrozenJSON, Tuple[FrozenJSON, ...]]:
    """Compile the immutable workbook advisory payload once per frozen workbook.

    All scopes in a scan share the same immutable ``FrozenWorkbookRows``; sharing
    the resulting immutable ``FrozenJSON`` avoids duplicating multi-megabyte
    advisory bytes across thousands of ``InstanceSemanticsSnapshot`` instances.
    """
    try:
        external = [_strict_json_loads(row) for row in workbook.external_rows]
        paired = [_strict_json_loads(row) for row in workbook.paired_rows]
        other = [_strict_json_loads(row) for row in workbook.other_advisory_rows]
    except ValueError as exc:
        raise _WorkbookAdvisoryError("workbook_row_not_canonical_json") from exc
    for row in (*external, *paired, *other):
        if not isinstance(row, dict):
            raise _WorkbookAdvisoryError("workbook_row_not_an_object")

    manual_external: List[JSONValue] = []
    manual_paired: List[JSONValue] = []
    manual_other: List[JSONValue] = []
    excluded_rows: List[FrozenJSON] = []
    for group, manual_target in (
        (external, manual_external),
        (paired, manual_paired),
        (other, manual_other),
    ):
        for row in group:
            if _row_is_inferred(row):
                excluded_rows.append(
                    _canonical_bytes(
                        {
                            "reason": INFERRED_EXCLUSION_REASON,
                            "authority_policy": AUTHORITY_POLICY,
                            "row": row,
                        }
                    )
                )
            else:
                manual_target.append(row)

    advisory_payload = _canonical_bytes(
        {
            "schema": INSTANCE_SEMANTICS_SCHEMA,
            "authority_policy": AUTHORITY_POLICY,
            "advisory_authority": ADVISORY_AUTHORITY,
            "native_instance_verified": False,
            "builtin_source_authority": "packaged_factory_only",
            "external_functions": manual_external,
            "paired_functions": manual_paired,
            "other_advisory": manual_other,
            "excluded_inferred_count": len(excluded_rows),
            "exclusion_reason": INFERRED_EXCLUSION_REASON,
        }
    )
    return advisory_payload, tuple(excluded_rows)


def build_instance_semantics(
    *,
    scope: InstanceScope,
    scoped_index: ScopedCodeIndex,
    workbook: FrozenWorkbookRows,
    dependencies: SemanticsDependencies,
    project_contracts_override: Sequence[Mapping[str, Any]] | None = None,
    _input_admission: _InstanceInputAdmission | None = None,
    _build_template: InstanceSemanticsSnapshot | None = None,
    _source_cache: dict[Path, str] | None = None,
    _bytes_cache: dict[Path, bytes] | None = None,
    _fragment_cache: dict[tuple[Any, ...], tuple[str, int, int]] | None = None,
) -> Union[InstanceSemanticsSnapshot, SemanticsUnavailable]:
    """Freeze builtin effects and manual advisory for one exact instance.

    Returns ``SemanticsUnavailable`` — never a name-navigation fallback — when
    the scope is not exact, the scoped index does not bind this exact scope,
    the pinned build is not current under the full context-input verification,
    the entry lacks a complete exact native receipt, or the dependency
    fingerprint does not match the current packaged builtin factory.  Builtin
    roots without positive in-build system-origin evidence are denied inside
    the snapshot (not turned into an unavailable) so the denial and its
    diagnostics travel with the instance.
    """

    if not isinstance(scoped_index, ScopedCodeIndex):
        return SemanticsUnavailable("scoped_index_required")
    if not isinstance(workbook, FrozenWorkbookRows):
        return SemanticsUnavailable("frozen_workbook_rows_required")
    if not isinstance(dependencies, SemanticsDependencies):
        return SemanticsUnavailable("semantics_dependencies_required")
    if not scope.build_context_id or not scope.usr or not scope.identity:
        return SemanticsUnavailable("inexact_instance_scope")
    if scoped_index.scope != scope:
        return SemanticsUnavailable("scope_mismatch")

    # -- currency: dependency digests plus the full context-input check ----
    admitted_facts: Mapping[str, Any] | None = None
    if _input_admission is None:
        status = scoped_index.dependencies_current_status()
        if status != "current":
            return SemanticsUnavailable(f"dependencies_not_current:{status}")
        pinned = _pinned_context_record(scoped_index, scope)
        if pinned is None:
            return SemanticsUnavailable("unknown_build_context")
        input_status = context_input_status(pinned)
        if input_status != "current":
            return SemanticsUnavailable(f"context_inputs_not_current:{input_status}")
    else:
        pinned = _pinned_context_record(scoped_index, scope)
        if pinned is None:
            return SemanticsUnavailable("unknown_build_context")
        try:
            _verify_input_admission(_input_admission, scope)
            if _canonical_bytes([pinned]) != _input_admission.context_receipt:
                return SemanticsUnavailable("admitted_build_context_changed")
            decoded_facts = _strict_json_loads(_input_admission.program_facts)
            if not isinstance(decoded_facts, Mapping):
                return SemanticsUnavailable("admitted_program_facts_malformed")
            admitted_facts = decoded_facts
        except Exception:
            return SemanticsUnavailable("instance_input_admission_invalid")

    # -- exact native entry receipt ---------------------------------------
    problem = _entry_receipt_problem(scoped_index, scope, admitted_facts=admitted_facts)
    if problem:
        return SemanticsUnavailable(f"entry_receipt_unavailable:{problem}")

    # -- dependency fingerprint must name the current packaged builtin ----
    for label, value in (
        ("builtin_payload_sha256", dependencies.builtin_payload_sha256),
        ("business_answers_sha256", dependencies.business_answers_sha256),
        ("effective_policy_sha256", dependencies.effective_policy_sha256),
    ):
        if not _is_sha256_hex(value):
            return SemanticsUnavailable(f"invalid_dependency_digest:{label}")
    if not _is_sha256_hex(workbook.workbook_sha256):
        return SemanticsUnavailable("invalid_workbook_digest")
    fingerprint = builtin_semantics_fingerprint()
    if dependencies.compiler_version != fingerprint["compiler_version"]:
        return SemanticsUnavailable("stale_compiler_version")
    if dependencies.standard_api_version != fingerprint["standard_api_version"]:
        return SemanticsUnavailable("stale_standard_api_version")
    if dependencies.builtin_payload_sha256 != fingerprint["builtin_payload_sha256"]:
        return SemanticsUnavailable("stale_builtin_payload")

    # -- workbook rows: strict decode, then manual advisory vs excluded ---
    try:
        advisory_payload, excluded_rows = _compile_workbook_advisory(workbook)
    except _WorkbookAdvisoryError as exc:
        return SemanticsUnavailable(exc.reason)

    from ..config.project_semantics import compiled_project_contracts, empty_project_semantics

    try:
        if project_contracts_override is not None:
            project_contracts = [dict(row) for row in project_contracts_override]
        else:
            project_document = _strict_json_loads(workbook.project_document)
            if project_document == {}:
                project_document = empty_project_semantics()
            project_contracts = compiled_project_contracts(
                project_document, build_context_id=scope.build_context_id
            )
    except Exception:
        return SemanticsUnavailable("project_semantics_compile_failed")
    if _build_template is None:
        # Builtin/project authority is a property of the exact BuildContext,
        # not of the entry function that happens to consume it.  The
        # coordinator computes this payload once for a build and supplies the
        # factory-issued template for the remaining exact function instances.
        receipts = _call_origin_receipts(scoped_index, scope)
        command = pinned.get("command") or {}
        project_roots = set(_user_include_roots(command, pinned.get("include_lookups")))
        project_roots.add(
            Path(
                getattr(scoped_index.base_index(), "project_root", None)
                or Path(scope.source).parent
            ).resolve()
        )
        # A quoted project include can refer to a sibling directory via "../".
        # Its pragma may still mark the vendor header as a system header.
        for query in (pinned.get("include_lookups") or {}).get("queries", []):
            including = Path(str(query.get("including_file") or query.get("including") or ""))
            target = query.get("target_file")
            if (
                target
                and query.get("angled") is False
                and including.is_absolute()
                and any(including.is_relative_to(root) for root in project_roots)
            ):
                project_roots.add(Path(target).resolve())
        grouped: dict[str, list[dict[str, Any]]] = {}
        for symbol, target in receipts:
            grouped.setdefault(symbol, []).append(target)
        standard_files: set[Path] = set()
        defined_symbols: set[str] | None = None
        base_index = scoped_index.base_index()
        backend = getattr(base_index, "_backend", None)
        backend = getattr(backend, "_clang", None) or backend
        db = getattr(backend, "_db", None)
        conn = getattr(db, "_conn", None) if db is not None else None
        if conn is not None and scoped_index._context_status() == "current":
            try:
                defined_symbols = {
                    str(row[0])
                    for row in conn.execute(
                        "SELECT DISTINCT symbol FROM compilation_facts "
                        "WHERE context_id=? AND kind='program_function'",
                        (scope.build_context_id,),
                    )
                    if row[0]
                }
            except Exception:
                defined_symbols = None
        origins = {
            name: _builtin_origin_status(
                scoped_index,
                name,
                grouped.get(name, []),
                project_roots,
                standard_files,
                defined_symbols=defined_symbols,
            )
            for name in _builtin_root_universe()
        }
        denied = sorted(name for name, status in origins.items() if status in _SHADOW_ORIGINS)
        from ..retrieval.build_context import active_input_validator
        from .automatic import derive_build_payload

        validator = active_input_validator(pinned)
        automatic_payload = _effect_payload_dict(
            denied,
            origins,
            standard_files,
            project_contracts=project_contracts,
            digest_file=validator.file_digest if validator is not None else None,
        )
        # An explicit review applies to its exact compiled definition. Also
        # withhold dependents by excluding the definition before the worklist.
        excluded_cache = getattr(workbook, "_excluded_usrs_by_build", None)
        if excluded_cache is None:
            by_build_excluded: dict[str, set[str]] = {}
            for entry in _strict_json_loads(workbook.project_document).get("interfaces", []):
                if entry.get("status") not in {"rejected", "stale"}:
                    continue
                for variant in entry.get("variants", []):
                    v_build = variant.get("build_context_id")
                    v_usr = variant.get("usr")
                    if v_build and v_usr:
                        by_build_excluded.setdefault(str(v_build), set()).add(str(v_usr))
            excluded_cache = {k: frozenset(v) for k, v in by_build_excluded.items()}
            try:
                object.__setattr__(workbook, "_excluded_usrs_by_build", excluded_cache)
            except (AttributeError, TypeError):
                pass
        excluded_usrs = excluded_cache.get(scope.build_context_id, frozenset())
        automatic_payload["automatic_derivation"] = derive_build_payload(
            scoped_index,
            automatic_payload,
            excluded_usrs=excluded_usrs,
            source_cache=_source_cache,
            bytes_cache=_bytes_cache,
            fragment_cache=_fragment_cache,
        )
        # The whole TU, including non-entry wrappers, belongs to this build.
        # Recheck its current dependencies after reading/deriving their bodies.
        if context_input_status(pinned) != "current":
            return SemanticsUnavailable("automatic_inputs_changed_during_derivation")
        effect_payload = _canonical_bytes(automatic_payload)
    else:
        try:
            _verify_snapshot(_build_template)
            template_payload = _strict_json_loads(_build_template.effect_payload)
            if (
                _build_template.scope.build_context_id != scope.build_context_id
                or _build_template.dependencies != dependencies
                or _build_template.workbook_sha256 != workbook.workbook_sha256
                or not isinstance(template_payload, Mapping)
                or template_payload.get("project_contracts")
                != [dict(row) for row in project_contracts]
            ):
                return SemanticsUnavailable("instance_build_template_mismatch")
            effect_payload = _build_template.effect_payload
        except Exception:
            return SemanticsUnavailable("instance_build_template_invalid")

    return _register_issued(
        InstanceSemanticsSnapshot(
            schema=INSTANCE_SEMANTICS_SCHEMA,
            authority_policy=AUTHORITY_POLICY,
            scope=scope,
            dependencies=dependencies,
            workbook_sha256=workbook.workbook_sha256,
            effect_payload=effect_payload,
            advisory_payload=advisory_payload,
            excluded_rows=tuple(excluded_rows),
            digest=_snapshot_digest(
                scope=scope,
                dependencies=dependencies,
                workbook_sha256=workbook.workbook_sha256,
                effect_payload=effect_payload,
                advisory_payload=advisory_payload,
                excluded_rows=tuple(excluded_rows),
            ),
        )
    )


def serialize_instance_semantics_snapshot(
    snapshot: InstanceSemanticsSnapshot,
    *,
    context_receipt_sha256: str,
    program_facts_sha256: str,
) -> Tuple[Dict[str, Any], str, bytes]:
    """Serialize a factory-issued snapshot for verifiable cross-process re-issuance.

    Returns ``(metadata_record, effect_sha256, effect_payload_bytes)`` so a
    caller can deduplicate identical build-level ``effect_payload`` blobs across
    scopes.  Requires ``snapshot`` to have been factory-issued in this process.
    """
    _verify_snapshot(snapshot)
    if not _is_sha256_hex(context_receipt_sha256) or not _is_sha256_hex(program_facts_sha256):
        raise ValueError("invalid_native_receipt_digest")
    effect_bytes = bytes(snapshot.effect_payload)
    effect_sha = _sha256_hex(effect_bytes)
    record: Dict[str, Any] = {
        "schema": snapshot.schema,
        "authority_policy": snapshot.authority_policy,
        "scope": snapshot.scope.to_payload(),
        "dependencies": {
            "compiler_version": snapshot.dependencies.compiler_version,
            "standard_api_version": snapshot.dependencies.standard_api_version,
            "builtin_payload_sha256": snapshot.dependencies.builtin_payload_sha256,
            "business_answers_sha256": snapshot.dependencies.business_answers_sha256,
            "effective_policy_sha256": snapshot.dependencies.effective_policy_sha256,
        },
        "workbook_sha256": snapshot.workbook_sha256,
        "effect_sha256": effect_sha,
        "digest": snapshot.digest,
        "context_receipt_sha256": context_receipt_sha256,
        "program_facts_sha256": program_facts_sha256,
    }
    return record, effect_sha, effect_bytes


def reissue_instance_semantics_snapshot(
    persisted: Mapping[str, Any],
    *,
    effect_payload_bytes: bytes,
    scope: InstanceScope,
    workbook: FrozenWorkbookRows,
    dependencies: SemanticsDependencies,
    _input_admission: _InstanceInputAdmission,
    _verified_effects: Optional[Dict[str, FrozenJSON]] = None,
    _compiled_advisory: Optional[Tuple[FrozenJSON, Tuple[FrozenJSON, ...]]] = None,
    _builtin_fingerprint: Optional[Mapping[str, Any]] = None,
    _builtin_data: Optional[Mapping[str, Any]] = None,
) -> Union[InstanceSemanticsSnapshot, SemanticsUnavailable]:
    """Verifiable re-issuance protocol for persisted snapshots across processes.

    Never bypasses ``_ISSUED_SNAPSHOTS``: the caller must supply a live
    process-local ``_InstanceInputAdmission`` minted by the coordinator's batch
    verifier against the current ``CodeIndex``.  This factory verifies:
    1. Live ``_input_admission`` provenance and exact scope/build match;
    2. Exact SHA-256 match of live ``context_receipt`` and ``program_facts``;
    3. Exact match of ``dependencies`` against the live packaged builtin factory;
    4. Exact match of ``workbook.workbook_sha256`` and fresh re-derivation of
       ``advisory_payload`` / ``excluded_rows`` from the live ``workbook``;
    5. Canonical ``effect_payload`` structure, builtin package fields, and live
       on-disk SHA-256 of every referenced standard declaration header;
    6. Exact recomputed snapshot SHA-256 ``digest`` equality.

    Only after all six checks pass does this function register the snapshot into
    ``_ISSUED_SNAPSHOTS``.  Any mismatch returns ``SemanticsUnavailable``.
    """
    if not isinstance(persisted, Mapping):
        return SemanticsUnavailable("persisted_snapshot_malformed")
    if not isinstance(workbook, FrozenWorkbookRows):
        return SemanticsUnavailable("frozen_workbook_rows_required")
    if not isinstance(dependencies, SemanticsDependencies):
        return SemanticsUnavailable("semantics_dependencies_required")
    if not isinstance(_input_admission, _InstanceInputAdmission):
        return SemanticsUnavailable("instance_input_admission_required")
    if not scope.build_context_id or not scope.usr or not scope.identity:
        return SemanticsUnavailable("inexact_instance_scope")
    try:
        _verify_input_admission(_input_admission, scope)
    except Exception:
        return SemanticsUnavailable("instance_input_admission_invalid")

    live_ctx_sha = _sha256_hex(bytes(_input_admission.context_receipt))
    live_facts_sha = _sha256_hex(bytes(_input_admission.program_facts))
    if (
        persisted.get("context_receipt_sha256") != live_ctx_sha
        or persisted.get("program_facts_sha256") != live_facts_sha
    ):
        return SemanticsUnavailable("persisted_native_inputs_mismatch")

    if (
        persisted.get("schema") != INSTANCE_SEMANTICS_SCHEMA
        or persisted.get("authority_policy") != AUTHORITY_POLICY
        or persisted.get("scope") != scope.to_payload()
        or persisted.get("workbook_sha256") != workbook.workbook_sha256
    ):
        return SemanticsUnavailable("persisted_snapshot_coordinate_mismatch")

    for label, value in (
        ("builtin_payload_sha256", dependencies.builtin_payload_sha256),
        ("business_answers_sha256", dependencies.business_answers_sha256),
        ("effective_policy_sha256", dependencies.effective_policy_sha256),
    ):
        if not _is_sha256_hex(value):
            return SemanticsUnavailable(f"invalid_dependency_digest:{label}")
    if not _is_sha256_hex(workbook.workbook_sha256):
        return SemanticsUnavailable("invalid_workbook_digest")
    fingerprint = (
        _builtin_fingerprint
        if _builtin_fingerprint is not None
        else builtin_semantics_fingerprint()
    )
    if dependencies.compiler_version != fingerprint["compiler_version"]:
        return SemanticsUnavailable("stale_compiler_version")
    if dependencies.standard_api_version != fingerprint["standard_api_version"]:
        return SemanticsUnavailable("stale_standard_api_version")
    if dependencies.builtin_payload_sha256 != fingerprint["builtin_payload_sha256"]:
        return SemanticsUnavailable("stale_builtin_payload")

    expected_deps = {
        "compiler_version": dependencies.compiler_version,
        "standard_api_version": dependencies.standard_api_version,
        "builtin_payload_sha256": dependencies.builtin_payload_sha256,
        "business_answers_sha256": dependencies.business_answers_sha256,
        "effective_policy_sha256": dependencies.effective_policy_sha256,
    }
    if persisted.get("dependencies") != expected_deps:
        return SemanticsUnavailable("persisted_dependencies_mismatch")

    if not isinstance(effect_payload_bytes, bytes) or not effect_payload_bytes:
        return SemanticsUnavailable("persisted_effect_payload_missing")
    effect_sha = _sha256_hex(effect_payload_bytes)
    if persisted.get("effect_sha256") != effect_sha:
        return SemanticsUnavailable("persisted_effect_sha_mismatch")

    effect_payload: Optional[FrozenJSON] = (
        _verified_effects.get(effect_sha) if _verified_effects is not None else None
    )
    if effect_payload is None:
        try:
            decoded_effect = _strict_json_loads(FrozenJSON(effect_payload_bytes))
        except Exception:
            return SemanticsUnavailable("persisted_effect_payload_malformed")
        if not isinstance(decoded_effect, dict):
            return SemanticsUnavailable("persisted_effect_payload_not_object")
        if _canonical_bytes(decoded_effect) != effect_payload_bytes:
            return SemanticsUnavailable("persisted_effect_payload_noncanonical")
        builtin_data = (
            _builtin_data if _builtin_data is not None else _builtin_effect_data()
        )
        if (
            decoded_effect.get("schema") != INSTANCE_SEMANTICS_SCHEMA
            or decoded_effect.get("authority_policy") != AUTHORITY_POLICY
            or decoded_effect.get("builtin_source") != DEFAULT_SEMANTICS_SOURCE
            or decoded_effect.get("compiler_version") != CONTRACT_COMPILER_VERSION
            or decoded_effect.get("standard_api_version") != STANDARD_API_VERSION
            or decoded_effect.get("c_linux_catalog_version") != CATALOG_VERSION
            or decoded_effect.get("type_aliases") != builtin_data["type_aliases"]
            or decoded_effect.get("roles") != builtin_data["roles"]
            or decoded_effect.get("contracts") != builtin_data["contracts"]
            or decoded_effect.get("pairs") != builtin_data["pairs"]
            or decoded_effect.get("checker_only_roots") != builtin_data["checker_only_roots"]
        ):
            return SemanticsUnavailable("persisted_effect_builtin_mismatch")
        headers = decoded_effect.get("standard_declaration_files")
        if not isinstance(headers, dict):
            return SemanticsUnavailable("persisted_standard_headers_missing")
        from ..retrieval import indexing_identity

        for raw_path, digest in headers.items():
            path = Path(str(raw_path))
            if (
                not path.is_absolute()
                or not isinstance(digest, str)
                or not _is_sha256_hex(digest)
                or indexing_identity.pass_file_digest(path) != digest
            ):
                return SemanticsUnavailable("persisted_standard_headers_not_current")
        effect_payload = FrozenJSON(effect_payload_bytes)
        if _verified_effects is not None:
            _verified_effects[effect_sha] = effect_payload

    if _compiled_advisory is not None:
        advisory_payload, excluded_rows = _compiled_advisory
    else:
        try:
            advisory_payload, excluded_rows = _compile_workbook_advisory(workbook)
        except _WorkbookAdvisoryError as exc:
            return SemanticsUnavailable(exc.reason)

    expected_digest = _snapshot_digest(
        scope=scope,
        dependencies=dependencies,
        workbook_sha256=workbook.workbook_sha256,
        effect_payload=effect_payload,
        advisory_payload=advisory_payload,
        excluded_rows=tuple(excluded_rows),
    )
    if persisted.get("digest") != expected_digest:
        return SemanticsUnavailable("persisted_snapshot_digest_mismatch")

    return _register_issued(
        InstanceSemanticsSnapshot(
            schema=INSTANCE_SEMANTICS_SCHEMA,
            authority_policy=AUTHORITY_POLICY,
            scope=scope,
            dependencies=dependencies,
            workbook_sha256=workbook.workbook_sha256,
            effect_payload=effect_payload,
            advisory_payload=advisory_payload,
            excluded_rows=tuple(excluded_rows),
            digest=expected_digest,
        )
    )


# ── Consumer-side materialization ──


def compose_linked_automatic_templates(
    snapshots: Mapping[str, InstanceSemanticsSnapshot], code_index: Any
) -> dict[str, InstanceSemanticsSnapshot]:
    """Export a native wrapper proof through an exact cross-TU definition.

    Definition and consumer BuildContexts remain distinct. A template is not
    authority for a link: resolve the actual definition and compare its native
    body digest before issuing the consumer projection. No project YAML effect
    or caller-supplied contract is a seed.
    """
    from copy import deepcopy
    from dataclasses import replace
    from .automatic import AUTOMATIC_SOURCE
    from .contracts import digest

    result = dict(snapshots)
    by_build: dict[str, InstanceSemanticsSnapshot] = {}
    for snapshot in snapshots.values():
        _verify_snapshot(snapshot)
        by_build.setdefault(snapshot.scope.build_context_id, snapshot)
    linked_factory = getattr(code_index, "linked_targets", None)
    linked = linked_factory() if callable(linked_factory) else None
    if len(by_build) < 2 or linked is None or not callable(getattr(linked, "resolve", None)):
        return result
    exports: dict[str, dict[str, list[dict[str, Any]]]] = {}
    exported_usr_counts: dict[str, int] = {}
    for build, snapshot in by_build.items():
        payload = _strict_json_loads(snapshot.effect_payload)
        exports[build] = {}
        for row in payload["automatic_derivation"]["contracts"]:
            # Only original local proofs can be exported. Never re-export a
            # previous consumer projection as though it were a definition.
            if not row["verification"].get("definition_build_context_id"):
                usr = row["symbol"]["usr"]
                if usr not in exports[build]:
                    exported_usr_counts[usr] = exported_usr_counts.get(usr, 0) + 1
                exports[build].setdefault(usr, []).append(row)
    all_exported_usrs = set(exported_usr_counts)
    if all_exported_usrs and callable(getattr(linked, "preload_definition_builds", None)):
        linked.preload_definition_builds(all_exported_usrs)
    contexts = (
        {c["build_context_id"]: c for c in code_index.get_build_contexts()}
        if all_exported_usrs
        else {}
    )
    backend = getattr(code_index, "_backend", None)
    backend = getattr(backend, "_clang", None) or backend
    native_db = getattr(backend, "_db", None)
    has_native_call_table = native_db is not None
    bulk_called_by_build: dict[str, set[str]] | None = None
    if all_exported_usrs and has_native_call_table:
        from ..retrieval.knowledge_db import KnowledgeDB

        if isinstance(native_db, KnowledgeDB):
            try:
                conn = native_db._conn
                build_list = sorted(by_build)
                bulk_called_by_build = {b: set() for b in build_list}
                blob_target_cache: dict[str, str] = {}
                for offset in range(0, len(build_list), 400):
                    chunk = build_list[offset : offset + 400]
                    ph = ",".join("?" for _ in chunk)
                    sql = (
                        "SELECT f.context_id, f.blob_id, f.data, b.encoding, b.raw_bytes, b.payload "
                        "FROM compilation_facts f LEFT JOIN fact_blobs b ON b.blob_id=f.blob_id "
                        f"WHERE f.context_id IN ({ph}) AND f.kind='call'"
                    )
                    for db_row in conn.execute(sql, chunk):
                        cid = str(db_row["context_id"] or "")
                        blob_id = str(db_row["blob_id"] or "")
                        if blob_id and blob_id in blob_target_cache:
                            target_usr = blob_target_cache[blob_id]
                        else:
                            hydrated = native_db.hydrate_fact_row(db_row)
                            target_usr = str((hydrated.get("target") or {}).get("usr") or "")
                            if blob_id:
                                blob_target_cache[blob_id] = target_usr
                        if target_usr and target_usr in all_exported_usrs:
                            bulk_called_by_build[cid].add(target_usr)
            except Exception:
                bulk_called_by_build = None
    checked: set[str] = set()
    updated: dict[str, FrozenJSON] = {}
    for build, snapshot in by_build.items():
        payload = _strict_json_loads(snapshot.effect_payload)
        automatic = payload["automatic_derivation"]
        imports: list[dict[str, Any]] = []
        gaps: list[dict[str, str]] = []
        foreign_exported_usrs = {
            usr
            for usr in all_exported_usrs
            if exported_usr_counts[usr] > (1 if usr in exports[build] else 0)
        }
        if not foreign_exported_usrs:
            automatic["linked_imports"] = 0
            automatic["link_gaps"] = []
            automatic["link_target_ids"] = []
            automatic["scope"] = "exact_build_native_bodies_and_resolved_exports"
            updated[build] = _canonical_bytes(payload)
            continue
        called: set[str] = set()
        try:
            if bulk_called_by_build is not None:
                called = bulk_called_by_build.get(build, set())
            elif has_native_call_table:
                call_rows = code_index.get_compilation_facts(build, kinds=("call",))
                called = {
                    str((row.get("target") or {}).get("usr") or "")
                    for row in call_rows
                    if isinstance(row, Mapping)
                }
            else:
                functions = code_index.get_compilation_facts(build, kinds=("program_function",))
                called = {
                    str((event.get("callee") or {}).get("usr") or "")
                    for body in functions
                    for event in body.get("events", [])
                    if event.get("event_kind") == "call"
                }
        except (OSError, ValueError, KeyError) as exc:
            called = set()
            gaps.append({"reason": "caller_inventory_unavailable", "detail": str(exc)})
        for usr in sorted(called & foreign_exported_usrs):
            resolved = linked.resolve(build, usr)
            if not resolved.get("complete"):
                gaps.append(
                    {
                        "usr": usr,
                        "reason": str(resolved.get("reason") or "linked_definition_unclosed"),
                    }
                )
                continue
            definition = str(resolved.get("build_context_id") or "")
            rows = exports.get(definition, {}).get(usr, [])
            bodies = resolved.get("functions") or []
            link_id = str((resolved.get("link_target") or {}).get("target_id") or "")
            resolution = resolved.get("link_resolution") or "observed"
            if definition == build or not rows or len(bodies) != 1:
                continue
            if not link_id and resolution != "unique_project_usr_fallback":
                continue
            if definition not in checked:
                if (
                    definition not in contexts
                    or context_input_status(contexts[definition]) != "current"
                    or not authorized_standard_headers_current(by_build[definition])
                ):
                    gaps.append({"usr": usr, "reason": "automatic_link_definition_not_current"})
                    continue
                checked.add(definition)
            for original in rows:
                if original["verification"].get("native_input_hash") != digest(bodies[0]):
                    gaps.append({"usr": usr, "reason": "automatic_link_native_body_changed"})
                    continue
                row = deepcopy(original)
                row["symbol"]["build_context_id"] = build
                row["source"] = AUTOMATIC_SOURCE
                row["verification"].update(
                    definition_build_context_id=definition,
                    definition_snapshot_digest=by_build[definition].digest,
                    link_target_ids=list(
                        (resolved.get("link_target") or {}).get("target_ids")
                        or ([link_id] if link_id else [])
                    ),
                    link_resolution=resolution,
                    linked_projection=True,
                )
                imports.append(row)
        imported_symbols = {
            (r["verification"]["definition_build_context_id"], r["symbol"]["usr"]): r["symbol"]
            for r in imports
        }
        for row in imports:
            for peer in row.get("pairs", ()):
                current = imported_symbols.get((peer.get("build_context_id"), peer.get("usr")))
                if current:
                    peer.update(current)
        automatic["contracts"] = _sorted_canonical([*automatic["contracts"], *imports])
        automatic["linked_imports"] = len(imports)
        automatic["link_gaps"] = gaps
        automatic["link_target_ids"] = sorted(
            {v for r in imports for v in r["verification"]["link_target_ids"]}
        )
        automatic["scope"] = "exact_build_native_bodies_and_resolved_exports"
        updated[build] = _canonical_bytes(payload)
    for identity, snapshot in snapshots.items():
        payload = updated[snapshot.scope.build_context_id]
        result[identity] = _register_issued(
            replace(
                snapshot,
                effect_payload=payload,
                digest=_snapshot_digest(
                    scope=snapshot.scope,
                    dependencies=snapshot.dependencies,
                    workbook_sha256=snapshot.workbook_sha256,
                    effect_payload=payload,
                    advisory_payload=snapshot.advisory_payload,
                    excluded_rows=snapshot.excluded_rows,
                ),
            )
        )
    return result


def _pair_from_row(row: Mapping[str, Any]) -> Optional[ApiPair]:
    acquire = row.get("acquire")
    release = row.get("release")
    if not isinstance(acquire, Mapping) or not isinstance(release, Mapping):
        return None
    return ApiPair(
        SymbolIdentity.from_value(acquire),
        SymbolIdentity.from_value(release),
        row.get("conditions") or [],
        str(row.get("source") or ""),
        row.get("evidence") or [],
    )


def _validate_effect_payload(payload: Any) -> None:
    if not isinstance(payload, dict):
        raise ValueError("effect payload is not a JSON object")
    if payload.get("schema") != INSTANCE_SEMANTICS_SCHEMA:
        raise ValueError("effect payload schema mismatch")
    if payload.get("authority_policy") != AUTHORITY_POLICY:
        raise ValueError("effect payload authority policy mismatch")
    if payload.get("builtin_source") != DEFAULT_SEMANTICS_SOURCE:
        raise ValueError("effect payload builtin source mismatch")
    aliases = payload.get("type_aliases")
    if not isinstance(aliases, dict) or not all(
        isinstance(alias, str) and isinstance(base, str) for alias, base in aliases.items()
    ):
        raise ValueError("effect payload type aliases malformed")
    roles = payload.get("roles")
    if not isinstance(roles, dict):
        raise ValueError("effect payload roles malformed")
    for attr, names in roles.items():
        if attr not in CATEGORY_BY_ATTR or not isinstance(names, dict):
            raise ValueError(f"effect payload role bucket {attr!r} malformed")
        for name, sources in names.items():
            if not isinstance(name, str) or not isinstance(sources, list) or not sources:
                raise ValueError(f"effect payload role {attr}:{name!r} malformed")
            if any(source != DEFAULT_SEMANTICS_SOURCE for source in sources):
                raise ValueError("effect payload role source is not packaged builtin")
    contracts = payload.get("contracts")
    if not isinstance(contracts, list) or not contracts:
        raise ValueError("effect payload contracts malformed")
    for row in contracts:
        if not isinstance(row, dict) or str(row.get("source") or "") != DEFAULT_SEMANTICS_SOURCE:
            raise ValueError("effect payload contract is not packaged builtin")
    pairs = payload.get("pairs")
    if not isinstance(pairs, list):
        raise ValueError("effect payload pairs malformed")
    for row in pairs:
        if not isinstance(row, dict) or str(row.get("source") or "") != DEFAULT_SEMANTICS_SOURCE:
            raise ValueError("effect payload pair is not packaged builtin")
    shadowed = payload.get("shadowed_symbols")
    if not isinstance(shadowed, list) or not all(isinstance(name, str) for name in shadowed):
        raise ValueError("effect payload shadowed symbols malformed")
    origins = payload.get("symbol_origins")
    if not isinstance(origins, dict) or not all(
        isinstance(name, str) and isinstance(status, str) for name, status in origins.items()
    ):
        raise ValueError("effect payload symbol origins malformed")
    headers = payload.get("standard_declaration_files")
    if not isinstance(headers, dict) or not all(
        isinstance(path, str) and isinstance(digest, str) and _is_sha256_hex(digest)
        for path, digest in headers.items()
    ):
        raise ValueError("effect payload standard declaration files malformed")
    checker_only = payload.get("checker_only_roots")
    if not isinstance(checker_only, list) or not all(
        isinstance(name, str) for name in checker_only
    ):
        raise ValueError("effect payload checker-only roots malformed")
    models = payload.get("checker_models")
    if not isinstance(models, dict) or not all(
        key in models and isinstance(models[key], list)
        for key in ("resource_models", "lock_models")
    ):
        raise ValueError("effect payload checker models malformed")
    project_contracts = payload.get("project_contracts")
    if not isinstance(project_contracts, list):
        raise ValueError("effect payload project contracts malformed")
    for row in project_contracts:
        if not isinstance(row, dict):
            raise ValueError("effect payload project contract is not an object")
        source = str(row.get("source") or "")
        if not (
            source.startswith("inferred:project_semantics:")
            or source.startswith("project_semantics:external_model:")
        ):
            raise ValueError("effect payload project contract has invalid authority")
        symbol = row.get("symbol")
        if (
            not isinstance(symbol, dict)
            or not symbol.get("name")
            or not symbol.get("usr")
            or not symbol.get("build_context_id")
        ):
            raise ValueError("effect payload project contract identity is inexact")
    from .automatic import AUTOMATIC_SOURCE, AUTOMATIC_VERSION

    automatic = payload.get("automatic_derivation")
    if not isinstance(automatic, dict) or automatic.get("schema") != AUTOMATIC_VERSION:
        raise ValueError("effect payload automatic derivation missing")
    if not isinstance(automatic.get("contracts"), list):
        raise ValueError("effect payload automatic contracts malformed")
    for row in automatic["contracts"]:
        contract = ApiContract.from_row({"contract": row}) if isinstance(row, dict) else None
        if (
            contract is None
            or contract.source != AUTOMATIC_SOURCE
            or not contract.symbol.usr
            or not contract.symbol.build_context_id
            or not contract.effects_trusted
            or contract.verification.get("automatic_version") != AUTOMATIC_VERSION
            or contract.verification.get("authority") != "native_current"
            or contract.verification.get("identity_verified") is not True
            or not contract.verification.get("native_input_hash")
            or not (
                contract.verification.get("proof_dependencies")
                or (
                    contract.verification.get("method") == "source_protocol"
                    and contract.verification.get("discovery_origin") == "independent_protocol"
                    and contract.verification.get("domain_record_usr")
                    and contract.resource_domain
                    and contract.pairs
                    and all(contract.verification.get("protocol_peers", {}).get(peer.usr)
                            for peer in contract.pairs)
                )
            )
        ):
            raise ValueError("effect payload automatic contract has invalid authority")


def _payload_catalog_names(payload: Mapping[str, Any]) -> set:
    """The full packaged root universe a payload must carry origins for."""

    names = {str((row.get("symbol") or {}).get("name") or "") for row in payload["contracts"]}
    for names_by_attr in payload["roles"].values():
        names.update(str(name) for name in names_by_attr)
    for row in payload["pairs"]:
        for endpoint in ("acquire", "release"):
            names.add(str((row.get(endpoint) or {}).get("name") or ""))
    for rows in payload["checker_models"].values():
        names.update(str(row.get("name") or "") for row in rows if isinstance(row, dict))
    names.update(str(name) for name in payload["checker_only_roots"])
    names.discard("")
    return names


def materialize_effect_semantics(
    snapshot: InstanceSemanticsSnapshot,
) -> Tuple[LocalPatternSemantics, Dict[str, JSONValue]]:
    """Rebuild independent effect semantics from the factory-issued payload.

    Every call constructs a fresh ``LocalPatternSemantics`` with its own
    ``ContractRegistry`` from the snapshot's canonical bytes — consumers never
    share mutable registries, role maps or pair lists.  Denied roots are
    excluded from the local contracts, pairs and role buckets entirely, and
    the shadow set is installed so the existing ``add_api`` and
    ``ContractRegistry.find`` guards keep denying them at every query.  The
    returned overlay carries ``shadowed_symbols``/``symbol_origins`` and omits
    denied executable contracts, pairs and checker models, so overlay-only
    consumers that merge it into an empty or default registry keep the
    denial at every guarded query.  A snapshot that the factory did not
    issue in this process — or whose digest or labels do not verify — raises
    ``ValueError``; it never materializes a partial guess.
    """

    return _materialize_effect_payload(snapshot.scope, _effect_payload_for_static_worker(snapshot))


def _effect_payload_for_static_worker(snapshot: InstanceSemanticsSnapshot) -> FrozenJSON:
    """Export only the effects of a verified snapshot over the private spawn pipe."""
    _verify_snapshot(snapshot)
    return snapshot.effect_payload


def _materialize_effect_payload(
    scope: InstanceScope, effect_payload: FrozenJSON
) -> Tuple[LocalPatternSemantics, Dict[str, JSONValue]]:
    """Decode verified effects in the owning scan or its trusted static worker."""
    payload = _strict_json_loads(effect_payload)
    _validate_effect_payload(payload)

    shadowed = {str(name) for name in payload["shadowed_symbols"]}
    origins = {str(name): str(status) for name, status in payload["symbol_origins"].items()}
    catalog = _payload_catalog_names(payload)
    if set(origins) != catalog:
        raise ValueError("effect payload origin map does not cover the packaged catalog")
    derived_denied = {name for name, status in origins.items() if status in _SHADOW_ORIGINS}
    if shadowed != derived_denied:
        raise ValueError("effect payload deny set is inconsistent with its origin receipts")

    semantics = LocalPatternSemantics()
    # This registry is reconstructed from one factory-issued instance
    # snapshot, so its ambient lookup scope is that exact BuildContext.  A
    # number of consumers first make a restricted defensive copy before they
    # bind an individual call context.  Leaving the registry unscoped there
    # made those copies discard every exact project contract (their symbols
    # correctly carry a build id) while retaining build-less builtin roots.
    # The call-site USR check remains mandatory in ``find_for_call``; this
    # binding only makes the already-authorized records visible to the
    # instance consumer and never turns an unknown build into a wildcard.
    semantics.contracts.build_context_id = scope.build_context_id
    semantics.type_aliases.update(
        {str(alias): str(base) for alias, base in payload["type_aliases"].items()}
    )
    # The shadow set is installed first: the replayed add_api below keeps the
    # existing guard that a denied builtin name never enters a role bucket,
    # and denied contracts/pairs/models are excluded outright so no consumer
    # query — guarded or raw — can regain them from this object.
    semantics.contracts.shadowed_symbols = shadowed
    for row in payload["contracts"]:
        contract = ApiContract.from_row(
            {"contract": row, "kind": row.get("role"), "source": row.get("source")}
        )
        if contract is None or contract.source != DEFAULT_SEMANTICS_SOURCE:
            raise ValueError("effect payload contract is not packaged builtin")
        if origins.get(contract.symbol.name) != ORIGIN_SYSTEM_RECEIPT:
            continue
        semantics.contracts.add(contract)
    automatic_contracts: list[ApiContract] = []
    for row in payload["automatic_derivation"]["contracts"]:
        contract = ApiContract.from_row({"contract": row})
        if contract is None or contract.symbol.build_context_id != scope.build_context_id:
            raise ValueError("effect payload automatic contract crossed build contexts")
        automatic_contracts.append(contract)
    project_contracts: list[ApiContract] = []
    from .automatic import align_project_identities

    for row in align_project_identities(
        payload["automatic_derivation"]["contracts"], payload["project_contracts"]
    ):
        contract = ApiContract.from_row(
            {"contract": row, "kind": row.get("role"), "source": row.get("source")}
        )
        if contract is None:
            raise ValueError("effect payload project contract did not compile")
        if contract.symbol.build_context_id != scope.build_context_id:
            raise ValueError("effect payload project contract crossed build contexts")
        project_contracts.append(contract)
    from .automatic import pair_native_wrappers

    overridden = {c.symbol for c in project_contracts}
    for contract in pair_native_wrappers(automatic_contracts, overridden):
        semantics.contracts.add(contract)
    semantics.contracts.replace_slots(project_contracts)
    for attr, names in payload["roles"].items():
        for name, sources in names.items():
            if origins.get(name) != ORIGIN_SYSTEM_RECEIPT:
                continue
            for source in sources:
                semantics.add_api(CATEGORY_BY_ATTR[attr], str(name), source)
    for row in payload["pairs"]:
        pair = _pair_from_row(row)
        if pair is None or pair.source != DEFAULT_SEMANTICS_SOURCE:
            raise ValueError("effect payload pair is not packaged builtin")
        if (
            pair.acquire.name in shadowed
            or pair.release.name in shadowed
            or ORIGIN_SYSTEM_RECEIPT
            not in (origins.get(pair.acquire.name), origins.get(pair.release.name))
        ):
            continue
        if pair not in semantics.contracts.pairs:
            semantics.contracts.pairs.append(pair)
    # Registry.add already maintains the surviving effect's directed edges.
    # Re-adding edges from replaced automatic contracts here would resurrect
    # a pairing the explicit configuration overrode.
    for contract in semantics.contracts.contracts:
        if contract.source == DEFAULT_SEMANTICS_SOURCE:
            continue
        semantics.add_api(contract.role, contract.symbol.name, contract.source)

    from .automatic import configuration_requirements

    overlay: Dict[str, Any] = {
        "builtin_source": DEFAULT_SEMANTICS_SOURCE,
        "contract_version": semantics.contracts.version,
        "shadowed_symbols": sorted(shadowed),
        "symbol_origins": dict(origins),
        "standard_declaration_files": dict(payload["standard_declaration_files"]),
        "api_contracts": [contract.to_dict() for contract in semantics.contracts.contracts],
        # Keep the executable project subset explicit in the immutable
        # consumer overlay.  ``api_contracts`` intentionally contains both
        # builtin and project contracts; callers that report project
        # authorization must not have to infer authority again from a mixed
        # registry (and must not mistake a confirmed-but-unbound YAML row for
        # an authorized instance contract).
        "project_contracts": [contract.to_dict() for contract in project_contracts],
        "automatic_contracts": [contract.to_dict() for contract in automatic_contracts],
        "automatic_derivation": dict(payload["automatic_derivation"]),
        "configuration_requirements": configuration_requirements(
            [c.to_dict() for c in project_contracts], [c.to_dict() for c in automatic_contracts]
        ),
        "api_pairs": [pair.to_dict() for pair in semantics.contracts.pairs],
        "macro_models": [],
        "resource_models": [dict(row) for row in payload["checker_models"]["resource_models"]],
        "lock_models": [dict(row) for row in payload["checker_models"]["lock_models"]],
        "project_semantics": {
            "contracts": len(project_contracts),
            "assumptions": sum(
                1
                for contract in project_contracts
                if str(contract.source).startswith("project_semantics:external_model:")
            ),
            "contract_ids": sorted(
                str(contract.verification.get("project_semantics_id") or "")
                for contract in project_contracts
            ),
        },
    }
    return semantics, overlay


def authorized_standard_headers_current(snapshot: InstanceSemanticsSnapshot) -> bool:
    """Recheck physical trust and content for every authorized system header."""

    try:
        _verify_snapshot(snapshot)
        payload = _strict_json_loads(snapshot.effect_payload)
        headers = payload.get("standard_declaration_files")
        if not isinstance(headers, dict):
            return False
        for raw_path, digest in headers.items():
            path = Path(str(raw_path))
            if (
                not path.is_absolute()
                or not isinstance(digest, str)
                or not _is_sha256_hex(digest)
                or file_digest(path) != digest
            ):
                return False
        return True
    except Exception:
        return False


# ── Scoped manual advisory rendering ──


def _advisory_row_kind(row: Mapping[str, Any]) -> str:
    """The workbook sheet a frozen advisory row belongs to.

    An explicit ``sheet`` tag wins when it names a known sheet; otherwise the
    row's own field shapes decide.  An unrecognized shape renders only under
    the conservative generic selector.
    """

    sheet = str(row.get("sheet") or "").strip().lower()
    if sheet in {"pointer_targets", "dispatcher", "module_lifecycle", "function_intents"}:
        return sheet
    if "pointer_location" in row:
        return "pointer_targets"
    if "dispatcher_name" in row:
        return "dispatcher"
    if "intents" in row or "caller_constraints" in row or "concurrency_group" in row:
        return "function_intents"
    if "symbol_name" in row and (
        "needs_finit" in row or "error_path_cleanup_required" in row or "kind" in row
    ):
        return "module_lifecycle"
    return ""


def _other_advisory_row_applies(
    kind: str,
    row: Mapping[str, Any],
    *,
    function_name: str,
    identifiers: set,
    source_text: str,
    file_path: str,
) -> bool:
    """Each sheet keeps its own real selector; foreign files never render.

    Pointer targets select on their ``scope`` glob plus pointer/target
    relevance, dispatchers and module-lifecycle rows on their ``file_path``
    glob plus their name/pair relevance, and function intents on exact
    symbol-name and file equality — mirroring the selectors the legacy
    user-config context already applies per sheet.
    """

    if kind == "pointer_targets":
        scope = str(row.get("scope") or "*")
        if not user_config_scope_matches(scope, file_path):
            return False
        location = str(row.get("pointer_location") or "")
        targets = set(parse_user_config_list(row.get("target_functions")))
        return (
            bool(location)
            and (location in source_text or location in identifiers)
            or bool(targets & identifiers)
        )
    if kind == "dispatcher":
        selector = str(row.get("file_path") or "*")
        if not user_config_scope_matches(selector, file_path):
            return False
        names = (
            str(row.get("dispatcher_name") or ""),
            str(row.get("handler_name") or ""),
            str(row.get("pair") or ""),
        )
        return any(name and name in identifiers for name in names)
    if kind == "module_lifecycle":
        selector = str(row.get("file_path") or "*")
        if not user_config_scope_matches(selector, file_path):
            return False
        members = (str(row.get("symbol_name") or ""), str(row.get("pair") or ""))
        return any(name and name in identifiers for name in members)
    if kind == "function_intents":
        if str(row.get("symbol_name") or "") != str(function_name or ""):
            return False
        row_file = str(row.get("file_path") or "")
        return not row_file or row_file == file_path
    # Unknown shape: every explicit file selector must match and some
    # identifier must intersect; ambiguous rows stay out of the context.
    for key in ("scope", "file_path"):
        selector = str(row.get(key) or "")
        if selector and not user_config_scope_matches(selector, file_path):
            return False
    tokens = {
        token
        for value in row.values()
        if isinstance(value, str)
        for token in _IDENTIFIER.findall(value)
    }
    return bool(tokens & identifiers)


def advisory_context(
    snapshot: InstanceSemanticsSnapshot,
    *,
    function_name: str,
    source_text: str,
    file_path: str,
) -> str:
    """Render the manual advisory context for one scoped entry.

    Only manual (non-inferred) workbook rows that the current function
    actually references — and whose sheet selector matches this entry's file —
    are rendered, and every section is labeled
    ``authority=name_only_advisory``: these are human descriptions, not
    native instance verification, and self-reported builtin source, USR,
    verification, ``confirmed`` status or ``effect_strength`` grant no
    executable contract, pair role or obligation discharge.  Excluded
    inferred rows appear only as an exclusion diagnostic, never as advisory
    or executable content.
    """

    _verify_snapshot(snapshot)
    payload = _strict_json_loads(snapshot.advisory_payload)
    if not isinstance(payload, dict) or payload.get("advisory_authority") != ADVISORY_AUTHORITY:
        raise ValueError("advisory payload authority mismatch")

    identifiers = set(_IDENTIFIER.findall(str(source_text or "")))
    identifiers.add(str(function_name or ""))
    text = str(source_text or "")
    parts: List[str] = []

    external_lines: List[str] = []
    for row in payload.get("external_functions") or []:
        if not isinstance(row, dict):
            continue
        name = str(row.get("func_name") or row.get("symbol_name") or "")
        if not name or name not in identifiers:
            continue
        fields = [
            str(row.get(field) or "").strip()
            for field in ("description", "memory_behavior", "concurrency_behavior", "contract")
        ]
        details = ", ".join(field for field in fields if field)
        origin = str(row.get("source") or "").strip()
        suffix = f" (workbook source: {origin})" if origin else ""
        external_lines.append(f"  {name}: {details}{suffix}" if details else f"  {name}{suffix}")
    if external_lines:
        parts.append(
            "[Instance manual advisory - authority=name_only_advisory]\n"
            "Workbook manual descriptions only; not native instance verification; "
            "self-reported source/USR/verification/confirmed/effect_strength grant no "
            "executable contract, pair role or obligation discharge.\n" + "\n".join(external_lines)
        )

    pair_lines: List[str] = []
    for row in payload.get("paired_functions") or []:
        if not isinstance(row, dict):
            continue
        acquire = str(row.get("acquire_func") or "")
        release = str(row.get("release_func") or "")
        if acquire not in identifiers and release not in identifiers:
            continue
        description = str(row.get("description") or "").strip()
        suffix = f" ({description})" if description else ""
        pair_lines.append(f"  {row.get('category', 'pair')}: {acquire} -> {release}{suffix}")
    if pair_lines:
        parts.append(
            "[Instance manual advisory pairs - authority=name_only_advisory]\n"
            "Manual pair descriptions only; no executable pair, role or release "
            "authorization is manufactured from them.\n" + "\n".join(pair_lines)
        )

    other_lines: List[str] = []
    for row in payload.get("other_advisory") or []:
        if not isinstance(row, dict):
            continue
        kind = _advisory_row_kind(row)
        if not _other_advisory_row_applies(
            kind,
            row,
            function_name=function_name,
            identifiers=identifiers,
            source_text=text,
            file_path=file_path,
        ):
            continue
        rendered = ", ".join(
            f"{key}={row[key]}"
            for key in sorted(row)
            if key != "source" and str(row.get(key) or "").strip()
        )
        if rendered:
            prefix = f"[{kind}] " if kind else ""
            other_lines.append(f"  {prefix}{rendered}")
    if other_lines:
        parts.append(
            "[Instance manual advisory rows - authority=name_only_advisory]\n"
            "Manual per-sheet rows only, filtered by their own file/scope/name "
            "selectors; never native instance verification.\n" + "\n".join(other_lines)
        )

    excluded_count = 0
    raw_count = payload.get("excluded_inferred_count")
    if isinstance(raw_count, int) and raw_count > 0:
        excluded_count = raw_count
    if excluded_count:
        parts.append(
            f"[Excluded inferred workbook rows: {excluded_count}]\n"
            f"  All inferred rows are excluded by authority policy {AUTHORITY_POLICY}; "
            "exact-looking build/USR equality or saved verification does not authorize "
            "inferred effects in this slice."
        )
    return "\n".join(parts)
