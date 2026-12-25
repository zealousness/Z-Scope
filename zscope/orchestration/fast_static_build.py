"""Shared per-translation-unit work for scoped static discovery."""

from __future__ import annotations

import gzip
import hashlib
import json
import os
import re
import tempfile
import time
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from typing import (
    AbstractSet,
    Any,
    Callable,
    Dict,
    Iterable,
    Iterator,
    List,
    Mapping,
    Optional,
    Sequence,
    Set,
    Tuple,
    cast,
)

from ..common.cancellation import CancellationError, CancellationToken
from ..config.function_entry import FunctionEntry
from ..core.analysis.analyzer import Analyzer
from ..core.candidates.adapters import (
    clang_native_matcher_candidates_from_program_facts,
    dedupe_rule_candidates,
    merge_unified_evidence_candidates,
)
from ..core.candidates.clang_ast_cfg import ClangAstCfgCandidateGenerator
from ..core.candidates.cpp_domains.compiled_structure import bind_window_effects
from ..core.candidates.function_facts import (
    FunctionFactSummary,
    LinkedAccessScopes,
    StatusCalleeFacts,
    function_source_fragment,
    numbered_source_fragment,
)
from ..core.candidates.graph import GraphCandidateGenerator
from ..core.candidates.regex import RegexCandidateGenerator
from ..retrieval.build_context import semantic_build_context_id
from ..retrieval.indexing_identity import atomic_json, digest_json
from ..retrieval.instance_index import InstanceScope, wrap_scoped_code_index
from ..semantics.compiler_fingerprint import compiler_structure
from ..semantics.instance_semantics import ORIGIN_SYSTEM_RECEIPT
from ..semantics.models import LocalPatternSemantics

_UNLINKED_NEW_FACTORY = re.compile(
    r"\breturn\s+new\s+[A-Za-z_]\w*(?:::[A-Za-z_]\w*)*(?:\s*<[^;>]+>)?\s*\("
)
_UNLINKED_LOCAL_RETURN = re.compile(r"\breturn\s+[A-Za-z_]\w*\s*;")
_UNLINKED_NULL_FIELD_GUARD = re.compile(
    r"\bif\s*\(\s*[A-Za-z_]\w*\s*\.\s*[A-Za-z_]\w*\s*==\s*(?:NULL|nullptr|0)\s*\)"
)
_FAST_STATIC_CACHE_SCHEMA = "zscope.fast-static-cache.v15"
_FAST_STATIC_CACHE_DIRECTORY = (".zscope", "knowledge", "fast-static", "v15")
_FAST_STATIC_CACHE_MAX_BYTES = 16 * 1024 * 1024
_FAST_STATIC_BUILD_CACHE_MAX_COMPRESSED_BYTES = 16 * 1024 * 1024
_FAST_STATIC_BUILD_CACHE_MAX_DECOMPRESSED_BYTES = 64 * 1024 * 1024
_SAFE_BUILD_CACHE_ID = re.compile(r"^[A-Za-z0-9._-]{4,128}$")


def _referenced_callee_identities(fact_summary: FunctionFactSummary) -> Tuple[Set[str], Set[str]]:
    """Collect callee names and USRs actually referenced inside ``fact_summary``."""
    names: Set[str] = set()
    usrs: Set[str] = set()
    facts_view = fact_summary.facts_view()
    if not isinstance(facts_view, Mapping):
        return names, usrs
    for fn in facts_view.get("functions") or ():
        if not isinstance(fn, Mapping):
            continue
        for ev in fn.get("events") or ():
            if not isinstance(ev, Mapping):
                continue
            callee = ev.get("callee")
            if isinstance(callee, Mapping):
                if callee.get("name"):
                    names.add(str(callee["name"]))
                if callee.get("usr"):
                    usrs.add(str(callee["usr"]))
        mb = fn.get("memory_bounds")
        if isinstance(mb, Mapping):
            for call in mb.get("calls") or ():
                if not isinstance(call, Mapping):
                    continue
                if call.get("callee"):
                    names.add(str(call["callee"]))
                if call.get("callee_usr"):
                    usrs.add(str(call["callee_usr"]))
    return names, usrs


def _build_agnostic_contracts_digest(
    contracts_registry: Any,
    *,
    referenced_names: Optional[AbstractSet[str]] = None,
    referenced_usrs: Optional[AbstractSet[str]] = None,
) -> str:
    """Hash active semantic contracts relevant to one function, independent of TU ``build_context_id``."""
    contracts = getattr(contracts_registry, "contracts", None)
    if not contracts:
        return ""
    filter_active = referenced_names is not None or referenced_usrs is not None
    names_set = referenced_names or ()
    usrs_set = referenced_usrs or ()
    rows = []
    for c in contracts:
        structural = c.structural() if hasattr(c, "structural") else {}
        if isinstance(structural, dict):
            sym = structural.get("symbol")
            if filter_active and isinstance(sym, dict):
                sym_name = str(sym.get("name") or "")
                sym_usr = str(sym.get("usr") or "")
                if sym_name not in names_set and sym_usr not in usrs_set:
                    continue
            if isinstance(sym, dict) and "build_context_id" in sym:
                structural = {
                    **structural,
                    "symbol": {k: v for k, v in sym.items() if k != "build_context_id"},
                }
            rows.append(structural)
    rows.sort(key=lambda item: json.dumps(item, sort_keys=True, ensure_ascii=False, default=str))
    return digest_json(rows)


def _semantic_function_fingerprint(
    fact_summary: FunctionFactSummary,
    build_context: Mapping[str, Any],
    semantics_digest: str,
    *,
    has_cross_tu_context: bool = False,
) -> str:
    """Compiled semantic fingerprint for one function independent of TU ``-o`` or includer."""
    if has_cross_tu_context:
        return ""
    facts_view = fact_summary.facts_view()
    if not isinstance(facts_view, Mapping) or facts_view.get("complete") is not True:
        return ""
    functions = facts_view.get("functions") or []
    if len(functions) != 1:
        return ""
    # Strip `incoming_calls` (includer TU callers) so identical header `static inline`
    # functions compiled with the same macros/types/CFG share one fingerprint across TUs.
    body_only = [
        {k: v for k, v in fn.items() if k != "incoming_calls"}
        if isinstance(fn, Mapping)
        else fn
        for fn in functions
    ]
    payload = {
        "schema": "zscope.function-semantic-fingerprint.v1",
        "file": str(fact_summary.file_path or "").replace("\\", "/"),
        "function": str(fact_summary.function or ""),
        "structure": compiler_structure(
            {
                "functions": body_only,
                "accesses": facts_view.get("accesses") or [],
                "events": facts_view.get("events") or [],
                "object_scopes": facts_view.get("object_scopes") or [],
            }
        ),
        "target": dict(build_context.get("target") or {})
        if isinstance(build_context, Mapping)
        else {},
        "semantics_digest": str(semantics_digest or ""),
    }
    return digest_json(payload)


def _is_header_function_path(impl_file: str, tu_source: str) -> bool:
    norm_impl = str(impl_file or "").replace("\\", "/").lower()
    if norm_impl.endswith((".h", ".hpp", ".hh", ".hxx", ".inc", ".inl")):
        return True
    norm_tu = str(tu_source or "").replace("\\", "/").lower()
    return bool(norm_impl and norm_tu and norm_impl != norm_tu)


def _attach_semantic_equivalence_metadata(
    issues: Sequence[Dict[str, Any]],
    *,
    semantic_ctx_id: str,
    fn_fingerprint: str,
    is_header: bool,
) -> None:
    if not issues:
        return
    for issue in issues:
        pack = issue.setdefault("evidence_pack", {})
        if not isinstance(pack, dict):
            continue
        if semantic_ctx_id:
            issue["semantic_context_id"] = semantic_ctx_id
            pack["semantic_context_id"] = semantic_ctx_id
        if fn_fingerprint:
            pack["semantic_function_fingerprint"] = fn_fingerprint
        if is_header:
            pack["is_header_function"] = True


def _integer_or_zero(value: Any) -> int:
    """Preserve the runtime's permissive metadata coercion with a typed edge."""

    return int(value or 0)


def _fast_analysis_unit_id(*parts: str) -> str:
    material = json.dumps(
        ["zscope.fast-static-scan.v1", *[str(part or "") for part in parts]],
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return hashlib.sha256(material).hexdigest()


def _read_fast_static_cache(
    path: Path,
    *,
    cache_key: str,
    build_context_id: str,
    unit_kind: str,
    unit_identity: str,
) -> Optional[List[Dict[str, Any]]]:
    try:
        if path.is_symlink() or not path.is_file():
            return None
        if path.stat().st_size > _FAST_STATIC_CACHE_MAX_BYTES:
            return None
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, ValueError, TypeError):
        return None
    if not isinstance(payload, dict):
        return None
    if (
        payload.get("schema") != _FAST_STATIC_CACHE_SCHEMA
        or payload.get("cache_key") != cache_key
        or payload.get("build_context_id") != build_context_id
        or payload.get("unit_kind") != unit_kind
        or payload.get("unit_identity") != unit_identity
    ):
        return None
    candidates = payload.get("candidates")
    if not isinstance(candidates, list) or any(
        not isinstance(candidate, dict) for candidate in candidates
    ):
        return None
    return [deepcopy(candidate) for candidate in candidates]


def _write_fast_static_cache(
    path: Path,
    *,
    cache_key: str,
    build_context_id: str,
    unit_kind: str,
    unit_identity: str,
    candidates: Sequence[Mapping[str, Any]],
) -> None:
    atomic_json(
        path,
        {
            "schema": _FAST_STATIC_CACHE_SCHEMA,
            "cache_key": cache_key,
            "build_context_id": build_context_id,
            "unit_kind": unit_kind,
            "unit_identity": unit_identity,
            "candidates": [deepcopy(dict(candidate)) for candidate in candidates],
        },
    )


class _BuildFastStaticCache:
    """Compact per-build gzipped cache bundle avoiding per-function file explosion.

    Large C/C++ repositories can easily evaluate hundreds of inline header
    functions per translation unit across thousands of builds. Storing all
    function entries and the graph entry for one ``build_context_id`` in a
    single sharded ``builds/<shard>/<build_context_id>.json.gz`` bundle avoids
    creating millions of 300-byte ext4 files while keeping each spawn worker
    completely lock-free on its own build context.
    """

    def __init__(
        self,
        cache_root: Optional[Path],
        build_context_id: str,
        *,
        bundle_path: Optional[Path] = None,
        functions: Optional[Dict[str, Tuple[str, List[Dict[str, Any]]]]] = None,
        graph: Optional[Tuple[str, str, List[Dict[str, Any]]]] = None,
        loaded_from_bundle: bool = False,
        corrupt_bundle: bool = False,
    ) -> None:
        self.cache_root = cache_root
        self.build_context_id = build_context_id
        self.bundle_path = bundle_path
        self.functions: Dict[str, Tuple[str, List[Dict[str, Any]]]] = functions or {}
        self.graph: Optional[Tuple[str, str, List[Dict[str, Any]]]] = graph
        self.loaded_from_bundle = loaded_from_bundle
        self.corrupt_bundle = corrupt_bundle
        self.dirty = False

    @staticmethod
    def _bundle_path(cache_root: Path, build_context_id: str) -> Optional[Path]:
        safe_id = (
            build_context_id
            if _SAFE_BUILD_CACHE_ID.fullmatch(build_context_id)
            else hashlib.sha256(build_context_id.encode("utf-8")).hexdigest()
        )
        builds_dir = cache_root / "builds"
        shard_dir = builds_dir / safe_id[:2]
        path = shard_dir / f"{safe_id}.json.gz"
        for node in (builds_dir, shard_dir, path):
            if node.exists() and node.is_symlink():
                return None
        return path

    @classmethod
    def open(cls, cache_root: Optional[Path], build_context_id: str) -> "_BuildFastStaticCache":
        if cache_root is None:
            return cls(None, build_context_id)
        bundle_path = cls._bundle_path(cache_root, build_context_id)
        if bundle_path is None:
            return cls(cache_root, build_context_id, corrupt_bundle=True)
        if not bundle_path.exists():
            return cls(cache_root, build_context_id, bundle_path=bundle_path)
        try:
            if bundle_path.is_symlink() or not bundle_path.is_file():
                return cls(cache_root, build_context_id, bundle_path=bundle_path, corrupt_bundle=True)
            if bundle_path.stat().st_size > _FAST_STATIC_BUILD_CACHE_MAX_COMPRESSED_BYTES:
                return cls(cache_root, build_context_id, bundle_path=bundle_path, corrupt_bundle=True)
            with gzip.open(bundle_path, "rb") as handle:
                raw = handle.read(_FAST_STATIC_BUILD_CACHE_MAX_DECOMPRESSED_BYTES + 1)
            if len(raw) > _FAST_STATIC_BUILD_CACHE_MAX_DECOMPRESSED_BYTES:
                return cls(cache_root, build_context_id, bundle_path=bundle_path, corrupt_bundle=True)
            payload = json.loads(raw.decode("utf-8"))
        except (OSError, UnicodeError, ValueError, TypeError, EOFError):
            return cls(cache_root, build_context_id, bundle_path=bundle_path, corrupt_bundle=True)
        if (
            not isinstance(payload, dict)
            or payload.get("schema") != _FAST_STATIC_CACHE_SCHEMA
            or payload.get("build_context_id") != build_context_id
        ):
            return cls(cache_root, build_context_id, bundle_path=bundle_path, corrupt_bundle=True)
        raw_functions = payload.get("functions")
        if not isinstance(raw_functions, dict):
            return cls(cache_root, build_context_id, bundle_path=bundle_path, corrupt_bundle=True)
        functions: Dict[str, Tuple[str, List[Dict[str, Any]]]] = {}
        for unit_id, entry in raw_functions.items():
            if (
                not isinstance(unit_id, str)
                or not isinstance(entry, list)
                or len(entry) != 2
                or not isinstance(entry[0], str)
                or not isinstance(entry[1], list)
                or any(not isinstance(item, dict) for item in entry[1])
            ):
                continue
            functions[unit_id] = (entry[0], entry[1])
        graph: Optional[Tuple[str, str, List[Dict[str, Any]]]] = None
        raw_graph = payload.get("graph")
        if (
            isinstance(raw_graph, list)
            and len(raw_graph) == 3
            and isinstance(raw_graph[0], str)
            and isinstance(raw_graph[1], str)
            and isinstance(raw_graph[2], list)
            and all(isinstance(item, dict) for item in raw_graph[2])
        ):
            graph = (raw_graph[0], raw_graph[1], raw_graph[2])
        return cls(
            cache_root,
            build_context_id,
            bundle_path=bundle_path,
            functions=functions,
            graph=graph,
            loaded_from_bundle=True,
        )

    def get_function(self, unit_identity: str, cache_key: str) -> Tuple[Optional[List[Dict[str, Any]]], bool]:
        entry = self.functions.get(unit_identity)
        if entry is not None and entry[0] == cache_key:
            return [deepcopy(candidate) for candidate in entry[1]], False
        if not self.loaded_from_bundle and self.cache_root is not None:
            legacy_path = self.cache_root / f"{cache_key}.json"
            findings = _read_fast_static_cache(
                legacy_path,
                cache_key=cache_key,
                build_context_id=self.build_context_id,
                unit_kind="function",
                unit_identity=unit_identity,
            )
            if findings is not None:
                self.put_function(unit_identity, cache_key, findings)
                return findings, False
            if legacy_path.exists():
                return None, True
        return None, False

    def put_function(
        self, unit_identity: str, cache_key: str, candidates: Sequence[Mapping[str, Any]]
    ) -> None:
        self.functions[unit_identity] = (
            cache_key,
            [deepcopy(dict(candidate)) for candidate in candidates],
        )
        self.dirty = True

    def get_graph(self, unit_identity: str, cache_key: str) -> Tuple[Optional[List[Dict[str, Any]]], bool]:
        if (
            self.graph is not None
            and self.graph[0] == unit_identity
            and self.graph[1] == cache_key
        ):
            return [deepcopy(candidate) for candidate in self.graph[2]], False
        if not self.loaded_from_bundle and self.cache_root is not None:
            legacy_path = self.cache_root / f"graph-{cache_key}.json"
            findings = _read_fast_static_cache(
                legacy_path,
                cache_key=cache_key,
                build_context_id=self.build_context_id,
                unit_kind="graph",
                unit_identity=unit_identity,
            )
            if findings is not None:
                self.put_graph(unit_identity, cache_key, findings)
                return findings, False
            if legacy_path.exists():
                return None, True
        return None, False

    def put_graph(
        self, unit_identity: str, cache_key: str, candidates: Sequence[Mapping[str, Any]]
    ) -> None:
        self.graph = (
            unit_identity,
            cache_key,
            [deepcopy(dict(candidate)) for candidate in candidates],
        )
        self.dirty = True

    def save(self) -> None:
        if not self.dirty or self.bundle_path is None:
            return
        parent = self.bundle_path.parent
        parent.mkdir(parents=True, exist_ok=True)
        if parent.is_symlink() or (self.bundle_path.exists() and self.bundle_path.is_symlink()):
            raise OSError("fast-static build cache path is a symlink")
        payload: Dict[str, Any] = {
            "schema": _FAST_STATIC_CACHE_SCHEMA,
            "build_context_id": self.build_context_id,
            "functions": {
                unit_id: [cache_key, candidates]
                for unit_id, (cache_key, candidates) in self.functions.items()
            },
        }
        if self.graph is not None:
            payload["graph"] = [self.graph[0], self.graph[1], self.graph[2]]
        encoded = json.dumps(
            payload,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        compressed = gzip.compress(encoded, compresslevel=1)
        fd, tmp_name = tempfile.mkstemp(
            prefix=f".{self.bundle_path.stem}.",
            suffix=".tmp",
            dir=str(parent),
        )
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(compressed)
            os.replace(tmp_name, self.bundle_path)
            self.dirty = False
            self.loaded_from_bundle = True
        finally:
            if os.path.exists(tmp_name):
                try:
                    os.unlink(tmp_name)
                except OSError:
                    pass


def fast_static_cache_root(project_root: Path) -> Tuple[Optional[Path], str]:
    """Return a project-contained cache root without following symlinks.

    Cache availability is never evidence authority.  An unwritable or
    redirected cache therefore makes the run cold instead of weakening
    candidate identity or failing the scan.
    """

    try:
        root = Path(project_root).resolve()
        cursor = root
        for part in _FAST_STATIC_CACHE_DIRECTORY:
            cursor = cursor / part
            if cursor.exists() and cursor.is_symlink():
                return None, "cache_path_symlink"
        cursor.mkdir(parents=True, exist_ok=True)
        resolved = cursor.resolve()
        resolved.relative_to(root)
        return resolved, ""
    except (OSError, RuntimeError, ValueError) as exc:
        return None, f"cache_root_unavailable:{type(exc).__name__}"


def source_is_in_project(project_root: Path, source: str) -> bool:
    if not source:
        return False
    try:
        root = Path(project_root).resolve()
        path = Path(source)
        if not path.is_absolute():
            path = root / path
        path.resolve().relative_to(root)
        return True
    except (OSError, ValueError, RuntimeError):
        return False


def _semantic_contract_observation_rows(events: Iterable[Any]) -> List[Dict[str, Any]]:
    """Compact exact call-site contract resolutions for post-score diagnosis."""

    rows: Dict[str, Dict[str, Any]] = {}
    for value in events:
        if not isinstance(value, Mapping):
            continue
        symbol_value = value.get("symbol")
        symbol = symbol_value if isinstance(symbol_value, Mapping) else {}
        verification_value = value.get("verification")
        verification = verification_value if isinstance(verification_value, Mapping) else {}
        row = {
            "name": str(symbol.get("name") or ""),
            "usr": str(symbol.get("usr") or ""),
            "role": str(value.get("role") or ""),
            "applicability": str(value.get("applicability") or "unknown"),
            "effects_trusted": bool(value.get("effects_trusted")),
            "source": str(value.get("source") or ""),
            "project_semantics_id": str(verification.get("project_semantics_id") or ""),
            "build_context_id": str(value.get("build_context_id") or ""),
            "call_ordinal": int(value.get("call_ordinal") or 0),
        }
        identity = json.dumps(row, ensure_ascii=False, sort_keys=True)
        rows[identity] = row
    return [rows[key] for key in sorted(rows)]


def _semantic_contract_reference_rows(
    context: Mapping[str, Any], registry: Any
) -> List[Dict[str, Any]]:
    """Exact contract-bearing callees referenced by one native function body.

    This is deliberately weaker than :func:`trace_calls`: a current native
    CallExpr/macro-reference receipt proves that the interface occurs in the
    function, but it does not prove a path guard or that the effect applies.
    Keeping the two observations separate lets the post-score audit distinguish
    an interface-discovery gap from the conservative source parser stopping at
    a loop or switch without granting execution semantics from a name match.
    """

    from ..semantics.build_scope import context_build_id, context_symbol_usr

    facts_value = context.get("program_facts")
    facts = facts_value if isinstance(facts_value, Mapping) else {}
    if facts.get("complete") is not True or facts.get("reason"):
        return []
    build_context_id = context_build_id(context)
    caller_usr = context_symbol_usr(context)
    if not build_context_id or not caller_usr:
        return []
    scoped = registry.for_context(context)
    references: Dict[tuple[str, str, str], Dict[str, Any]] = {}

    def add(name: str, usr: str, kind: str, line: Any = 0) -> None:
        if not name or not usr:
            return
        for contract in scoped.find_for_call(name, usr=usr):
            role = str(contract.role or "")
            verification = (
                contract.verification if isinstance(contract.verification, Mapping) else {}
            )
            row = {
                "name": name,
                "usr": usr,
                "role": role,
                "effects_trusted": bool(contract.effects_trusted),
                "source": str(contract.source or ""),
                "project_semantics_id": str(verification.get("project_semantics_id") or ""),
                "build_context_id": build_context_id,
                "reference_kind": kind,
                "line": int(line or 0),
            }
            references[(usr, role, kind)] = row

    bodies = [
        body
        for body in facts.get("functions", []) or []
        if isinstance(body, Mapping) and body.get("complete") is True
    ]
    if len(bodies) == 1:
        owner_value = bodies[0].get("owner")
        owner = owner_value if isinstance(owner_value, Mapping) else {}
        if str(owner.get("usr") or "") == caller_usr:
            for event in bodies[0].get("events", []) or []:
                if not isinstance(event, Mapping) or event.get("event_kind") != "call":
                    continue
                callee_value = event.get("callee")
                callee = callee_value if isinstance(callee_value, Mapping) else {}
                location_value = event.get("location")
                location = location_value if isinstance(location_value, Mapping) else {}
                add(
                    str(callee.get("name") or ""),
                    str(callee.get("usr") or ""),
                    "call",
                    location.get("line"),
                )

    for value in facts.get("referenced_macros", []) or []:
        if not isinstance(value, Mapping):
            continue
        identity_value = value.get("function_identity")
        identity = identity_value if isinstance(identity_value, Mapping) else {}
        if (
            str(identity.get("usr") or "") != caller_usr
            or str(identity.get("build_context_id") or "") != build_context_id
        ):
            continue
        add(
            str(value.get("name") or value.get("qualified_name") or ""),
            str(value.get("usr") or ""),
            "macro_reference",
            value.get("line"),
        )
    return [references[key] for key in sorted(references)]


def _semantic_contract_trace_status(context: Mapping[str, Any], registry: Any) -> str:
    """Report whether the path-aware source trace covered the whole body."""

    from ..semantics.contract_compiler import read_source_facts

    facts = read_source_facts(context, registry.for_context(context))
    return "complete" if facts.complete else "source_parser_incomplete"


def build_telemetry() -> Dict[str, Any]:
    return {
        "local_analysis_executions": 0,
        "local_engine_executions": {
            "cpp_clang_cfg": 0,
            "cpp_regex": 0,
            "cpp_graph_view": 0,
            "cpp_clang_matcher": 0,
            "extension_provider": 0,
        },
        "duplicate_local_executions": 0,
        "unique_graph_units": 0,
        "graph_analysis_units": 0,
        "backend_analysis_units": 0,
        "link_group_graph_units": 0,
        "link_group_scc_count": 0,
        "analysis_units": [],
        "semantic_authorization": {
            "authorized": 0,
            "authorized_identities": [],
            "rejected_by_reason": {},
            "rejected_identities": [],
            "project_contracts_authorized": 0,
            "project_authorized_identities": [],
            "by_build_context": {},
            "wrapper_contracts_authorized": 0,
            "wrapper_authorized_identities": [],
            "wrapper_rejected_by_reason": {},
            "wrapper_rejected_identities": [],
            "wrapper_fixed_point_passes": 0,
            "link_group_projected_contracts": 0,
            "link_group_projected_identities": [],
        },
        "cache": {
            "cold_misses": 0,
            "hot_hits": 0,
            "local_cold_misses": 0,
            "local_hot_hits": 0,
            "graph_cold_misses": 0,
            "graph_hot_hits": 0,
            "invalid_entries": 0,
            "write_failures": 0,
            "reused_candidate_count": 0,
        },
        "rule_execution": {
            "executed_functions": 0,
            "executed_by_rule": {},
            "cache_reused_by_rule": {},
            "emitted_by_rule": {},
            "skipped_with_reason": {},
            "declared_fact_prerequisites": {},
        },
        "planning_gaps": [],
        "timings_seconds": {},
    }


def merge_build_telemetry(state: Dict[str, Any], delta: Mapping[str, Any]) -> None:
    """Apply the per-build counters and records in the owner's commit order."""
    for key, value in delta.items():
        if key not in state:
            state[key] = value
        elif isinstance(value, dict):
            merge_build_telemetry(state[key], value)
        elif isinstance(value, list):
            state[key].extend(value)
        elif isinstance(value, bool):
            state[key] |= value
        else:
            state[key] += value


def unlinked_occurrences(
    runtime: Mapping[str, Any],
) -> Iterator[Tuple[Tuple[str, str, str], Any, Mapping[str, Any], InstanceScope]]:
    for view, facts in runtime["prepared_graph_views"]:
        scope = runtime["scopes_by_usr"].get(view.usr)
        if isinstance(scope, InstanceScope):
            yield (str(view.name), str(view.file_path), str(view.signature)), view, facts, scope


def maybe_unlinked_factory_view(view: Any) -> bool:
    if "::" in str(view.name or ""):
        return True
    text = "\n".join(line.text for line in view.lines)
    return "return" in text and bool(
        _UNLINKED_NEW_FACTORY.search(text)
        or (_UNLINKED_LOCAL_RETURN.search(text) and _UNLINKED_NULL_FIELD_GUARD.search(text))
    )


@dataclass
class CandidateGroup:
    kind: str
    findings: List[Dict[str, Any]]
    function: str = ""


def _reachability(rows: Sequence[Mapping[str, Any]]) -> Dict[str, Any]:
    value = {
        "status": "reachable" if rows else "unknown",
        "reachable": True if rows else None,
        "entries": sorted({str(row["entry_identity"]) for row in rows}),
        "call_paths": [list(row["call_path"]) for row in rows],
    }
    if not rows:
        value["coverage_gap"] = "entry_path_not_closed_in_current_graph"
    return value


class FastStaticBuildRunner:
    def __init__(
        self,
        *,
        config: Any,
        code_index: Any,
        state: Dict[str, Any],
        cache_root: Optional[Path],
        materialize: Callable[[InstanceScope], Any],
        make_helper: Callable[[InstanceScope], Analyzer],
        cancellation_token: CancellationToken,
        collect_routes: Callable[..., Dict[str, List[Dict[str, Any]]]],
        record_build_failure: Callable[[str, Exception], None],
        linked_graph_builds: Set[str],
        link_receipts_by_build: Mapping[str, Sequence[Mapping[str, Any]]],
        linked_factory: Any,
    ) -> None:
        self.base_config = config
        self.code_index = code_index
        self.state = state
        self.cache_root = cache_root
        self.materialize = materialize
        self.make_helper = make_helper
        self._cancellation_token = cancellation_token
        self.collect_routes = collect_routes
        self.record_build_failure = record_build_failure
        self.linked_graph_builds = linked_graph_builds
        self.link_receipts_by_build = link_receipts_by_build
        self.linked_factory = linked_factory
        self.effective_rules = config.effective_rules
        self.local_rule_ids = sorted(
            rule.descriptor.id
            for rule in self.effective_rules.rules
            if rule.state == "enabled"
            and rule.descriptor.engine in {"cpp_regex", "cpp_clang_cfg", "cpp_clang_matcher"}
        )
        self.validation_scopes: Dict[str, List[InstanceScope]] = {}
        self.prepared_builds: Set[str] = set()
        self.observed_system_interfaces: Set[str] = set()
        self.seen_units: Set[str] = set()
        self.shared_source_cache: Dict[Path, str] = {}
        self.shared_bytes_cache: Dict[Path, bytes] = {}
        self.missing_impl_keys: Set[Tuple[str, str]] = set()
        self.unit_manifest: Dict[str, Dict[str, Any]] = {}
        self.used_status_link_targets: Dict[str, Set[str]] = {}

    def _fast_static_cache_identity(
        self,
        *,
        build_context_id: str,
        function_scope: InstanceScope,
        wrapper_context: Mapping[str, Any],
        build_context: Mapping[str, Any],
        semantic_overlay: Mapping[str, Any],
        callee_digests: Optional[Mapping[str, Any]] = None,
    ) -> str:
        effective = getattr(self.base_config, "effective_rules", None)
        provenance = getattr(effective, "provenance", None)
        payload = {
            "schema": _FAST_STATIC_CACHE_SCHEMA,
            "build_context_id": build_context_id,
            "usr": function_scope.usr,
            "source": function_scope.source,
            "function": wrapper_context.get("func_name"),
            "signature": wrapper_context.get("signature"),
            "start_line": wrapper_context.get("start_line"),
            "end_line": wrapper_context.get("end_line"),
            "source_text": wrapper_context.get("code"),
            "status_callee_facts": callee_digests or {},
            # Program facts carry the current AST/CFG/type/macro/native input
            # receipts.  The context adds compiler, target, dependency and
            # native tool identity, so a different compile variant cannot hit.
            "program_facts": wrapper_context.get("program_facts"),
            "build_context": dict(build_context),
            "effective_rules_sha256": str(getattr(provenance, "effective_sha256", "") or ""),
            "runtime_analysis": vars(self.base_config.analysis),
            # Only the instance materialized overlay is authoritative here;
            # workbook/model proposals are not allowed into this fast path.
            "semantic_overlay": dict(semantic_overlay),
        }
        material = json.dumps(
            payload,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
        return hashlib.sha256(material).hexdigest()

    def _fast_static_graph_cache_identity(
        self,
        *,
        build_context_id: str,
        build_context: Mapping[str, Any],
        function_cache_keys: Sequence[str],
        semantic_overlay: Mapping[str, Any],
        link_receipts: Sequence[Mapping[str, Any]],
    ) -> str:
        effective = getattr(self.base_config, "effective_rules", None)
        provenance = getattr(effective, "provenance", None)
        payload = {
            "schema": _FAST_STATIC_CACHE_SCHEMA,
            "unit_kind": "graph",
            "build_context_id": build_context_id,
            "build_context": dict(build_context),
            "function_cache_keys": sorted(str(item) for item in function_cache_keys),
            "semantic_overlay": dict(semantic_overlay),
            "link_receipts": [dict(item) for item in link_receipts],
            "effective_rules_sha256": str(getattr(provenance, "effective_sha256", "") or ""),
            "runtime_analysis": vars(self.base_config.analysis),
        }
        material = json.dumps(
            payload,
            sort_keys=True,
            ensure_ascii=False,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
        return hashlib.sha256(material).hexdigest()

    @staticmethod
    def _compile_fast_native_wrapper_contracts(
        *,
        build_context_id: str,
        semantics: LocalPatternSemantics,
        overlay: Dict[str, Any],
        functions: Sequence[
            Tuple[
                InstanceScope,
                Dict[str, Any],
                Dict[str, Any],
                str,
                FunctionFactSummary,
            ]
        ],
    ) -> Dict[str, Any]:
        """Publish verified native or source-composed effects for the current build."""
        from ..semantics.contract_compiler import _combine_wrapper_contracts
        from ..semantics.contracts import ApiContract, code_tokens, digest
        from ..semantics.native_wrappers import infer_native_wrapper

        accepted: Set[str] = set()
        rejected_identities: Dict[str, Dict[str, Any]] = {}
        authorized_identities: Dict[str, Dict[str, Any]] = {}
        passes = 0
        for _ in range(max(1, len(functions))):
            passes += 1
            changed = False
            for scope, _impl, context, unit_id, _fact_summary in functions:
                try:
                    inference = infer_native_wrapper(context, semantics.contracts)
                    wrapper_rows = _combine_wrapper_contracts(
                        context, semantics.contracts, inference
                    )
                except Exception as exc:
                    reason = f"compiler_error:{type(exc).__name__}"
                    identity = f"{build_context_id}:{scope.usr}"
                    rejected_identities[identity] = {
                        "analysis_unit_id": unit_id,
                        "build_context_id": build_context_id,
                        "usr": scope.usr,
                        "function": str(context.get("func_name") or ""),
                        "file": str(context.get("file_path") or scope.source or ""),
                        "reasons": [reason],
                    }
                    continue
                if inference["reasons"]:
                    identity = f"{build_context_id}:{scope.usr}"
                    reasons = sorted({str(value) for value in inference["reasons"] if value})
                    rejected_identities[identity] = {
                        "analysis_unit_id": unit_id,
                        "build_context_id": build_context_id,
                        "usr": scope.usr,
                        "function": str(context.get("func_name") or ""),
                        "file": str(context.get("file_path") or scope.source or ""),
                        "reasons": reasons,
                    }
                native_rows = []
                for row in wrapper_rows:
                    if not isinstance(row, dict):
                        continue
                    symbol = row.get("symbol")
                    if isinstance(symbol, dict) and not symbol.get("usr"):
                        row = dict(row, symbol={**symbol, "usr": scope.usr})
                    verification = row.get("verification")
                    verification = verification if isinstance(verification, dict) else {}
                    source_composed = (
                        verification.get("method") == "source_composition"
                        and verification.get("source_hash") == digest(code_tokens(context["code"]))
                        and verification.get("mapping_verified") is True
                    )
                    contract = ApiContract.from_row({"contract": row})
                    if contract is None:
                        identity = f"{build_context_id}:{scope.usr}"
                        rejected_identities[identity] = {
                            "analysis_unit_id": unit_id,
                            "build_context_id": build_context_id,
                            "usr": scope.usr,
                            "function": str(context.get("func_name") or ""),
                            "file": str(context.get("file_path") or scope.source or ""),
                            "reasons": ["contract_decode_failed"],
                        }
                        continue
                    evidence = contract.evidence if isinstance(contract.evidence, list) else []
                    exact_receipt = any(
                        isinstance(item, dict)
                        and str(item.get("function_usr") or "") == scope.usr
                        and str(item.get("build_context_id") or "") == build_context_id
                        and bool(item.get("native_input_hash"))
                        for item in evidence
                    )
                    if (
                        contract.symbol.build_context_id != build_context_id
                        or contract.symbol.usr != scope.usr
                        or not (source_composed or exact_receipt)
                        or not contract.effects_trusted
                    ):
                        identity = f"{build_context_id}:{scope.usr}"
                        rejected_identities[identity] = {
                            "analysis_unit_id": unit_id,
                            "build_context_id": build_context_id,
                            "usr": scope.usr,
                            "function": str(context.get("func_name") or ""),
                            "file": str(context.get("file_path") or scope.source or ""),
                            "reasons": ["native_receipt_not_exact"],
                        }
                        continue
                    # Structurally equivalent wrappers remain distinct native
                    # authorities.  For example ``_safe_malloc`` and
                    # ``_str_dup`` are both allocator contracts, but consumers
                    # must be authorized against the exact wrapper USR in the
                    # current BuildContext.
                    native_rows.append((contract, f"{scope.usr}:{digest(contract.structural())}"))
                for contract, identity in native_rows:
                    if identity in accepted:
                        continue
                    semantics.contracts.add(contract)
                    semantics.add_api(contract.role, contract.symbol.name, contract.source)
                    accepted.add(identity)
                    wrapper_identity = f"{build_context_id}:{scope.usr}"
                    authorized_identities[wrapper_identity] = {
                        "analysis_unit_id": unit_id,
                        "build_context_id": build_context_id,
                        "usr": scope.usr,
                        "function": str(context.get("func_name") or ""),
                        "file": str(context.get("file_path") or scope.source or ""),
                        "role": contract.role,
                    }
                    rejected_identities.pop(wrapper_identity, None)
                    changed = True
            if not changed:
                break
        overlay["contract_version"] = semantics.contracts.version
        overlay["api_contracts"] = [
            contract.to_dict() for contract in semantics.contracts.contracts
        ]
        overlay["api_pairs"] = [pair.to_dict() for pair in semantics.contracts.pairs]
        rejected_by_reason: Dict[str, int] = {}
        for record in rejected_identities.values():
            for reason in record.get("reasons") or []:
                rejected_by_reason[str(reason)] = rejected_by_reason.get(str(reason), 0) + 1
        return {
            "authorized": len(authorized_identities),
            "authorized_identities": list(authorized_identities.values()),
            "rejected_by_reason": dict(sorted(rejected_by_reason.items())),
            "rejected_identities": list(rejected_identities.values()),
            "fixed_point_passes": passes,
        }

    def representative_entry(
        self,
        build_context_id: str,
        entries_for_build: Sequence[Tuple[FunctionEntry, InstanceScope]],
        representative_scope: InstanceScope,
    ) -> Tuple[FunctionEntry, str]:
        if entries_for_build:
            representative_entry = entries_for_build[0][0]
            representative_identity = representative_entry.identity_key(
                self.base_config.project.project_root
            )
        else:
            representative_entry = FunctionEntry(
                str((representative_scope.function_names or (representative_scope.usr,))[0]),
                file_path=representative_scope.source or None,
            )
            representative_identity = f"__project_static__:{build_context_id}"
        return representative_entry, representative_identity

    def prepare(
        self,
        build_context_id: str,
        entries_for_build: Sequence[Tuple[FunctionEntry, InstanceScope]],
        representative_scope: InstanceScope,
    ) -> Optional[Dict[str, Any]]:
        self._cancellation_token.raise_if_cancelled()
        state = self.state
        build_started = time.monotonic()
        representative_entry, representative_identity = self.representative_entry(
            build_context_id, entries_for_build, representative_scope
        )
        try:
            semantics, overlay = self.materialize(representative_scope)
            scoped_index = wrap_scoped_code_index(self.code_index, representative_scope)
            build_contexts = list(scoped_index.get_build_contexts() or [])
            if len(build_contexts) != 1:
                raise RuntimeError("scoped_build_context_missing_or_ambiguous")
            build_context = dict(build_contexts[0])
            inventory_getter = getattr(scoped_index, "list_function_instances", None)
            function_scopes = list(inventory_getter() or []) if callable(inventory_getter) else []
            inventory = {
                (scope.build_context_id, scope.usr): scope
                for scope in function_scopes
                if scope.build_context_id and scope.usr
            }
            for _entry, scope in entries_for_build:
                inventory.setdefault((scope.build_context_id, scope.usr), scope)
            project_scopes = [
                scope
                for scope in inventory.values()
                if source_is_in_project(self.base_config.project.project_root, scope.source)
            ]
            project_scopes.sort(key=lambda scope: (scope.source, scope.usr, scope.identity))
            if not project_scopes:
                raise RuntimeError("scoped_function_inventory_empty")
            validation_scopes = self.validation_scopes.setdefault(build_context_id, [])
            known_validation_scope_ids = {scope.identity for scope in validation_scopes}
            for function_scope in project_scopes:
                if function_scope.identity not in known_validation_scope_ids:
                    validation_scopes.append(function_scope)
                    known_validation_scope_ids.add(function_scope.identity)

            helper = self.make_helper(representative_scope)
            origins = overlay.get("symbol_origins") if isinstance(overlay, dict) else {}
            if isinstance(origins, dict):
                for symbol_identity, reason in origins.items():
                    text_reason = str(reason or "")
                    if text_reason == ORIGIN_SYSTEM_RECEIPT:
                        state["semantic_authorization"]["authorized"] += 1
                        state["semantic_authorization"]["authorized_identities"].append(
                            {
                                "build_context_id": build_context_id,
                                "symbol_identity": str(symbol_identity),
                                "origin": text_reason,
                            }
                        )
                    else:
                        rejected = state["semantic_authorization"]["rejected_by_reason"]
                        rejected[text_reason or "unknown"] = (
                            rejected.get(text_reason or "unknown", 0) + 1
                        )
                        state["semantic_authorization"]["rejected_identities"].append(
                            {
                                "build_context_id": build_context_id,
                                "symbol_identity": str(symbol_identity),
                                "reason": text_reason or "unknown",
                            }
                        )
            raw_project_contract_rows = (
                overlay.get("project_contracts", []) if isinstance(overlay, dict) else []
            )
            project_contract_rows = (
                raw_project_contract_rows if isinstance(raw_project_contract_rows, list) else []
            )
            for project_contract in project_contract_rows:
                if not isinstance(project_contract, dict):
                    continue
                raw_symbol = project_contract.get("symbol")
                symbol = raw_symbol if isinstance(raw_symbol, dict) else {}
                raw_verification = project_contract.get("verification")
                verification = raw_verification if isinstance(raw_verification, dict) else {}
                state["semantic_authorization"]["project_authorized_identities"].append(
                    {
                        "build_context_id": build_context_id,
                        "project_semantics_id": str(verification.get("project_semantics_id") or ""),
                        "name": str(symbol.get("name") or ""),
                        "usr": str(symbol.get("usr") or ""),
                        "role": str(project_contract.get("role") or ""),
                        "authority": str(verification.get("authority") or ""),
                    }
                )

            function_names = {
                str(scope.function_names[0])
                for scope in project_scopes
                if scope.function_names and str(scope.function_names[0])
            }
            routes = self.collect_routes(entries_for_build, function_names)

            local_started = time.monotonic()
            function_work: List[
                Tuple[
                    InstanceScope,
                    Dict[str, Any],
                    Dict[str, Any],
                    str,
                    FunctionFactSummary,
                ]
            ] = []
            for function_scope in project_scopes:
                unit_id = _fast_analysis_unit_id(build_context_id, function_scope.usr)
                if unit_id in self.seen_units:
                    state["duplicate_local_executions"] += 1
                    continue
                self.seen_units.add(unit_id)
                function = str(
                    (function_scope.function_names or (representative_entry.function_name,))[0]
                )
                function_index = wrap_scoped_code_index(self.code_index, function_scope)
                try:
                    program_facts = function_index.get_function_program_facts(
                        function_scope.usr,
                        function_scope.source,
                        build_context_id=build_context_id,
                        cache_copy=False,
                    )
                except TypeError:
                    program_facts = function_index.get_function_program_facts(
                        function_scope.usr,
                        function_scope.source,
                        build_context_id=build_context_id,
                    )
                bodies = (
                    [
                        value
                        for value in program_facts.get("functions", []) or []
                        if isinstance(value, Mapping)
                    ]
                    if isinstance(program_facts, Mapping)
                    else []
                )
                exact_bodies = []
                for body in bodies:
                    owner_value = body.get("owner")
                    owner = owner_value if isinstance(owner_value, Mapping) else {}
                    callable_val = body.get("callable")
                    callable_info = callable_val if isinstance(callable_val, Mapping) else {}
                    body_usr = str(callable_info.get("usr") or owner.get("usr") or "")
                    if body_usr == function_scope.usr:
                        exact_bodies.append(body)
                if (
                    not isinstance(program_facts, Mapping)
                    or program_facts.get("complete") is not True
                    or len(exact_bodies) != 1
                    or exact_bodies[0].get("complete") is not True
                ):
                    reason = str(
                        (program_facts.get("reason") if isinstance(program_facts, Mapping) else "")
                        or "program_facts_incomplete"
                    )
                    state["planning_gaps"].append(
                        {
                            "build_context_id": build_context_id,
                            "analysis_unit_id": unit_id,
                            "usr": function_scope.usr,
                            "reason": reason,
                        }
                    )
                    program_facts = {
                        "complete": False,
                        "build_context_id": build_context_id,
                        "reason": reason,
                        "function_identity": {
                            "build_context_id": build_context_id,
                            "usr": function_scope.usr,
                        },
                        "functions": [],
                    }
                body = exact_bodies[0] if len(exact_bodies) == 1 else {}
                owner_value = body.get("owner")
                owner = owner_value if isinstance(owner_value, Mapping) else {}
                callable_value = body.get("callable")
                callable_row = callable_value if isinstance(callable_value, Mapping) else {}
                code, start_line, end_line = function_source_fragment(
                    body,
                    source_cache=self.shared_source_cache,
                    bytes_cache=self.shared_bytes_cache,
                )
                if not code.strip():
                    miss_key = (function, str(function_scope.source or ""))
                    if miss_key not in self.missing_impl_keys:
                        source_impl = function_index.get_function_impl(
                            function,
                            file_path=function_scope.source,
                            max_lines=None,
                            include_context=False,
                        )
                        if (
                            not source_impl
                            or source_impl.get("truncated")
                            or not source_impl.get("code")
                        ):
                            source_impl = self.code_index.get_function_impl(
                                function,
                                file_path=function_scope.source,
                                max_lines=None,
                                include_context=False,
                            )
                            if (
                                source_impl
                                and owner.get("line")
                                and not (
                                    int(source_impl.get("start_line") or 0)
                                    <= owner["line"]
                                    <= int(source_impl.get("end_line") or 0)
                                )
                            ):
                                source_impl = None
                        if source_impl and not source_impl.get("truncated"):
                            code = re.sub(
                                r"(?m)^\s*\d+\s*\| ?", "", str(source_impl.get("code") or "")
                            )
                            start_line = int(source_impl.get("start_line") or 1)
                            end_line = start_line + len(code.splitlines()) - 1
                        else:
                            self.missing_impl_keys.add(miss_key)
                if not code.strip():
                    skipped_manifest = {
                        "schema_version": "zscope.function-fact-summary.v1",
                        "analysis_unit_id": unit_id,
                        "build_context_id": build_context_id,
                        "usr": function_scope.usr,
                        "function": function,
                        "file": str(owner.get("file") or function_scope.source),
                        "execution_status": "skipped_with_reason",
                        "skip_reason": "function_source_unavailable",
                        "candidate_count": 0,
                        "executed_rule_ids": [],
                    }
                    state["analysis_units"].append(skipped_manifest)
                    self.unit_manifest[unit_id] = skipped_manifest
                    state["planning_gaps"].append(
                        {
                            "build_context_id": build_context_id,
                            "analysis_unit_id": unit_id,
                            "usr": function_scope.usr,
                            "reason": "function_source_unavailable",
                        }
                    )
                    continue
                native_name = str(
                    callable_row.get("qualified_name")
                    or callable_row.get("name")
                    or owner.get("name")
                    or function
                )
                source_file = str(owner.get("file") or function_scope.source)
                numbered_code = numbered_source_fragment(code, start_line=start_line)
                impl = {
                    "func_name": native_name,
                    "index_name": native_name,
                    "file": source_file,
                    "signature": str(
                        callable_row.get("canonical_signature")
                        or callable_row.get("signature")
                        or ""
                    ),
                    "code": numbered_code,
                    "start_line": start_line,
                    "end_line": end_line,
                    "is_static": not bool(callable_row.get("external_linkage", True)),
                    "is_macro": False,
                    "truncated": False,
                    "source_authority": "native_program_function",
                }
                if isinstance(program_facts, Mapping):
                    for native_function in program_facts.get("functions", []) or []:
                        if not isinstance(native_function, Mapping):
                            continue
                        for event in native_function.get("events", []) or []:
                            if not isinstance(event, Mapping):
                                continue
                            callee = event.get("callee")
                            if (
                                not isinstance(callee, Mapping)
                                or callee.get("is_system_header") is not True
                            ):
                                continue
                            system_name = str(
                                callee.get("name") or callee.get("qualified_name") or ""
                            ).strip()
                            if system_name:
                                self.observed_system_interfaces.add(system_name)
                fact_summary = FunctionFactSummary.create(
                    analysis_unit_id=unit_id,
                    build_context_id=build_context_id,
                    usr=function_scope.usr,
                    function=function,
                    file_path=str(impl.get("file") or function_scope.source),
                    source=code,
                    program_facts=(program_facts if isinstance(program_facts, Mapping) else {}),
                    copy_facts=False,
                )
                wrapper_context = {
                    "func_name": function,
                    "index_name": str(impl.get("index_name") or function),
                    "file_path": str(impl.get("file") or function_scope.source),
                    "start_line": _integer_or_zero(impl.get("start_line")),
                    "end_line": _integer_or_zero(impl.get("end_line")),
                    "signature": str(impl.get("signature") or ""),
                    "is_static": bool(impl.get("is_static")),
                    "is_macro": False,
                    "code": str(impl.get("code") or ""),
                    "project_root": str(self.base_config.project.project_root),
                    "build_context_id": build_context_id,
                    "program_facts": program_facts,
                }
                function_work.append((function_scope, impl, wrapper_context, unit_id, fact_summary))
                planned_manifest = {
                    **fact_summary.manifest(),
                    "execution_status": "planned",
                    "candidate_count": 0,
                    "executed_rule_ids": [],
                }
                state["analysis_units"].append(planned_manifest)
                self.unit_manifest[unit_id] = planned_manifest

            wrapper_summary = self._compile_fast_native_wrapper_contracts(
                build_context_id=build_context_id,
                semantics=semantics,
                overlay=overlay,
                functions=function_work,
            )
            semantic_state = state["semantic_authorization"]
            semantic_state["wrapper_contracts_authorized"] += int(wrapper_summary["authorized"])
            semantic_state["wrapper_authorized_identities"].extend(
                dict(value)
                for value in wrapper_summary.get("authorized_identities") or []
                if isinstance(value, dict)
            )
            semantic_state["wrapper_fixed_point_passes"] += int(
                wrapper_summary["fixed_point_passes"]
            )
            wrapper_rejected = semantic_state["wrapper_rejected_by_reason"]
            for reason, count in wrapper_summary["rejected_by_reason"].items():
                wrapper_rejected[reason] = wrapper_rejected.get(reason, 0) + int(count)
            semantic_state["wrapper_rejected_identities"].extend(
                dict(value)
                for value in wrapper_summary.get("rejected_identities") or []
                if isinstance(value, dict)
            )

            graph_view_builder = GraphCandidateGenerator(
                scoped_index,
                semantics,
                semantic_overlay=overlay,
                rule_policy=self.base_config.effective_rules.policy,
                restrict_to_semantics=True,
            )
            prepared_graph_views: List[Tuple[Any, Dict[str, Any]]] = []
            for function_scope, impl, _context, _unit_id, fact_summary in function_work:
                function = str(
                    (function_scope.function_names or (representative_entry.function_name,))[0]
                )
                exact_facts = fact_summary.facts_view()
                if not exact_facts.get("complete"):
                    continue
                view = graph_view_builder.prepare_function_view(
                    function,
                    impl,
                    program_facts=exact_facts,
                )
                if view is None:
                    raise RuntimeError(f"graph_view_unavailable:{function_scope.identity}")
                if view.identity != (build_context_id, function_scope.usr):
                    raise RuntimeError(f"graph_view_owner_mismatch:{function_scope.identity}")
                prepared_graph_views.append((view, exact_facts))

            prepared_at = time.monotonic()
            self.prepared_builds.add(build_context_id)
            return {
                "build_prepare_seconds": prepared_at - build_started,
                "local_prepare_seconds": prepared_at - local_started,
                "build_context": build_context,
                "scoped_index": scoped_index,
                "representative_entry": representative_entry,
                "routes": routes,
                "function_work": function_work,
                "helper": helper,
                "semantics": semantics,
                "overlay": overlay,
                "function_names": set(function_names),
                "scopes_by_usr": {scope.usr: scope for scope in project_scopes},
                "representative_scope": representative_scope,
                "representative_identity": representative_identity,
                "function_cache_keys": [],
                "prepared_graph_views": prepared_graph_views,
            }
        except CancellationError:
            raise
        except Exception as exc:
            self.record_build_failure(build_context_id, exc)
            return None

    def execute_unlinked(
        self,
        build: str,
        runtime: Dict[str, Any],
        planning_gap_usrs: Iterable[str],
        *,
        defer_attribution: bool = False,
    ) -> Optional[List[CandidateGroup]]:
        gaps = set(planning_gap_usrs)
        gaps.update(
            gap["usr"]
            for gap in self.state["planning_gaps"]
            if gap.get("build_context_id") == build and gap.get("usr")
        )
        return self.execute_local(
            build,
            runtime,
            access_peers=LinkedAccessScopes((), (), {build}),
            exact_callees=StatusCalleeFacts(
                (row[4] for row in runtime["function_work"]),
                link_targets=(),
                link_diagnostics=(),
                healthy_builds={build},
                gap_usrs_by_build={build: gaps},
            ),
            lock_registries={build: runtime["semantics"].contracts},
            defer_attribution=defer_attribution,
        )

    def execute_local(
        self,
        build_context_id: str,
        runtime: Dict[str, Any],
        *,
        access_peers: LinkedAccessScopes,
        exact_callees: StatusCalleeFacts,
        lock_registries: Dict[str, Any],
        defer_attribution: bool = False,
    ) -> Optional[List[CandidateGroup]]:
        state = self.state
        self._cancellation_token.raise_if_cancelled()
        execution_started = time.monotonic()
        try:
            representative_entry = runtime["representative_entry"]
            representative_scope = runtime["representative_scope"]
            function_work = runtime["function_work"]
            representative_identity = runtime["representative_identity"]
            build_context = runtime["build_context"]
            scoped_index = runtime["scoped_index"]
            helper = runtime["helper"]
            semantics = runtime["semantics"]
            overlay = runtime["overlay"]
            groups: List[CandidateGroup] = []
            annotated: List[Dict[str, Any]] = []
            runtime["annotated_candidates"] = annotated

            def emit(group: CandidateGroup) -> None:
                if defer_attribution:
                    if group.findings:
                        groups.append(group)
                else:
                    annotated.extend(self._annotate_group(runtime, group))

            consumed_targets: set[str] = set()
            self.used_status_link_targets[build_context_id] = consumed_targets
            summaries_by_usr = {owner.usr: summary for owner, _, _, _, summary in function_work}
            function_cache_keys: List[str] = runtime["function_cache_keys"]
            build_cache = _BuildFastStaticCache.open(self.cache_root, build_context_id)
            if build_cache.corrupt_bundle:
                state["cache"]["invalid_entries"] += 1
            tu_generator: Optional[ClangAstCfgCandidateGenerator] = None
            tu_regex_generator: Optional[RegexCandidateGenerator] = None
            for (
                function_scope,
                impl,
                _wrapper_context,
                unit_id,
                fact_summary,
            ) in function_work:
                self._cancellation_token.raise_if_cancelled()
                function = str(
                    (function_scope.function_names or (representative_entry.function_name,))[0]
                )
                linked_scopes, access_target_ids = access_peers.for_function(fact_summary)
                effects, lock_target_ids = bind_window_effects(
                    fact_summary.program_facts, linked_scopes, exact_callees, lock_registries
                )
                access_context: dict[str, Any] = {}
                if linked_scopes:
                    access_context["linked_access_scopes"] = linked_scopes
                if effects:
                    access_context["window_effects"] = effects
                if access_context:
                    _wrapper_context = {
                        **_wrapper_context,
                        "program_facts": {**fact_summary.program_facts, **access_context},
                    }
                consumed_targets.update(access_target_ids | lock_target_ids)
                consumed_targets.update(exact_callees.used_target_ids(fact_summary))
                cache_key = self._fast_static_cache_identity(
                    callee_digests=exact_callees.dependencies(fact_summary),
                    build_context_id=build_context_id,
                    function_scope=function_scope,
                    wrapper_context=_wrapper_context,
                    build_context=build_context,
                    semantic_overlay=overlay,
                )
                function_cache_keys.append(cache_key)
                findings, invalid_legacy = build_cache.get_function(
                    function_scope.usr, cache_key
                )
                cache_hit = findings is not None
                semantic_contract_events: List[Dict[str, Any]] = []
                semantic_contract_references: List[Dict[str, Any]] = []
                semantic_contract_trace_status = "unavailable"
                if findings is None:
                    if invalid_legacy:
                        state["cache"]["invalid_entries"] += 1

                    def current_function_facts(
                        name: str, file_path: str = "", *, build_context_id: str = ""
                    ) -> Dict[str, Any]:
                        if build_context_id and build_context_id != fact_summary.build_context_id:
                            return cast(
                                Dict[str, Any],
                                self.code_index.get_function_program_facts(
                                    name, file_path, build_context_id=build_context_id
                                ),
                            )
                        if name == function and (
                            not file_path
                            or file_path
                            in {
                                fact_summary.file_path,
                                str(impl.get("file") or function_scope.source),
                            }
                        ):
                            current: Dict[str, Any] = fact_summary.facts_view()
                            current.update(access_context)
                            return current
                        summary = summaries_by_usr.get(name)
                        if summary is None:
                            by_name = [
                                s
                                for s in summaries_by_usr.values()
                                if s.function == name
                                and (not file_path or s.file_path == file_path)
                            ]
                            summary = by_name[0] if len(by_name) == 1 else None
                        if summary is None:
                            return {
                                "complete": False,
                                "reason": "callee_not_in_build",
                                "functions": [],
                            }
                        return dict(summary.facts_view())

                    if callable(self.linked_factory):
                        setattr(current_function_facts, "linked_targets", self.linked_factory)
                    if tu_generator is None:
                        tu_generator = ClangAstCfgCandidateGenerator(
                            program_facts_provider=current_function_facts,
                            semantics=semantics,
                            semantic_overlay=overlay,
                            tooling_evidence_provider=helper._clang_tooling_evidence_for,
                            rule_policy=self.base_config.effective_rules.policy,
                            restrict_to_semantics=True,
                        )
                    else:
                        tu_generator.program_facts_provider = current_function_facts
                        tu_generator.program_facts = {}
                        tu_generator.last_object_protocol_path = {}
                        tu_generator.last_semantic_events = []
                        setattr(tu_generator, "_cached_intrinsics_facts", None)
                    generator = tu_generator
                    findings = generator.generate_issues(
                        function,
                        str(impl.get("code") or ""),
                        str(impl.get("file") or function_scope.source),
                        allowed_skills=None,
                    )
                    if tu_regex_generator is None:
                        tu_regex_generator = RegexCandidateGenerator(
                            program_facts_provider=current_function_facts,
                            callee_facts_provider=exact_callees,
                            semantics=semantics,
                            rule_policy=self.base_config.effective_rules.policy,
                            restrict_to_semantics=True,
                        )
                    else:
                        tu_regex_generator.program_facts_provider = current_function_facts
                        tu_regex_generator.program_facts = {}
                        tu_regex_generator.last_semantic_events = []
                        setattr(tu_regex_generator, "_cached_intrinsics_facts", None)
                    regex_generator = tu_regex_generator
                    findings.extend(
                        regex_generator.generate_issues(
                            function,
                            str(impl.get("code") or ""),
                            str(impl.get("file") or function_scope.source),
                            allowed_skills=None,
                        )
                    )
                    state["local_engine_executions"]["cpp_clang_cfg"] += 1
                    state["local_engine_executions"]["cpp_regex"] += 1
                    semantic_contract_events = _semantic_contract_observation_rows(
                        generator.last_semantic_events
                    )
                    semantic_contract_references = _semantic_contract_reference_rows(
                        _wrapper_context, semantics.contracts
                    )
                    semantic_contract_trace_status = _semantic_contract_trace_status(
                        _wrapper_context, semantics.contracts
                    )
                    findings.extend(
                        clang_native_matcher_candidates_from_program_facts(
                            function,
                            str(impl.get("file") or function_scope.source),
                            fact_summary.facts_view(),
                            generator.semantics,
                            restrict_to_semantics=True,
                            rule_policy=self.base_config.effective_rules.policy,
                        )
                    )
                    findings.extend(
                        helper._clang_tooling_matcher_candidates_from_evidence(
                            function,
                            str(impl.get("file") or function_scope.source),
                            helper._clang_tooling_evidence_for(
                                func_name=function,
                                file_path=str(impl.get("file") or function_scope.source),
                                start_line=_integer_or_zero(impl.get("start_line")),
                                end_line=_integer_or_zero(impl.get("end_line")),
                            ),
                            rule_policy=self.base_config.effective_rules.policy,
                        )
                    )
                    state["local_engine_executions"]["cpp_clang_matcher"] += 1
                    extension_state = {
                        "entry_func": function,
                        "entry_identity": representative_identity,
                        "impl_result": impl,
                        "engine_capabilities": {},
                        "failed_deterministic_work": [],
                    }
                    findings.extend(helper._detect_extension_rule_candidates(extension_state))
                    state["local_engine_executions"]["extension_provider"] += 1
                    findings = helper._apply_candidate_validation_budget(
                        dedupe_rule_candidates(findings)
                    )
                    state["cache"]["cold_misses"] += 1
                    state["cache"]["local_cold_misses"] += 1
                    state["local_analysis_executions"] += 1
                    state["rule_execution"]["executed_functions"] += 1
                    if self.cache_root is not None:
                        build_cache.put_function(function_scope.usr, cache_key, findings)
                else:
                    state["cache"]["hot_hits"] += 1
                    state["cache"]["local_hot_hits"] += 1
                    state["cache"]["reused_candidate_count"] += len(findings)
                    try:
                        semantic_contract_events = _semantic_contract_observation_rows(
                            semantics.contracts.trace_calls(_wrapper_context)
                        )
                        semantic_contract_references = _semantic_contract_reference_rows(
                            _wrapper_context, semantics.contracts
                        )
                        semantic_contract_trace_status = _semantic_contract_trace_status(
                            _wrapper_context, semantics.contracts
                        )
                    except (KeyError, TypeError, ValueError) as exc:
                        semantic_contract_trace_status = f"unavailable:{type(exc).__name__}"
                manifest = self.unit_manifest.get(unit_id)
                if manifest is not None:
                    manifest["execution_status"] = "cache_reused" if cache_hit else "executed"
                    manifest["candidate_count"] = len(findings)
                    manifest["executed_rule_ids"] = list(self.local_rule_ids)
                    manifest["semantic_contract_trace_status"] = semantic_contract_trace_status
                    manifest["semantic_contract_events"] = semantic_contract_events
                    manifest["semantic_contract_references"] = semantic_contract_references
                if not cache_hit:
                    executed = state["rule_execution"]["executed_by_rule"]
                    for rule_state in self.effective_rules.rules:
                        if rule_state.state != "enabled":
                            continue
                        if rule_state.descriptor.engine not in {
                            "cpp_regex",
                            "cpp_clang_cfg",
                            "cpp_clang_matcher",
                        }:
                            continue
                        rule_id = rule_state.descriptor.id
                        executed[rule_id] = executed.get(rule_id, 0) + 1
                else:
                    reused = state["rule_execution"]["cache_reused_by_rule"]
                    for rule_state in self.effective_rules.rules:
                        if rule_state.state != "enabled":
                            continue
                        if rule_state.descriptor.engine not in {
                            "cpp_regex",
                            "cpp_clang_cfg",
                            "cpp_clang_matcher",
                        }:
                            continue
                        rule_id = rule_state.descriptor.id
                        reused[rule_id] = reused.get(rule_id, 0) + 1
                semantic_ctx_id = semantic_build_context_id(build_context)
                fn_fingerprint = ""
                is_header_fn = False
                if findings:
                    ref_names, ref_usrs = _referenced_callee_identities(fact_summary)
                    sem_contracts_digest = _build_agnostic_contracts_digest(
                        semantics.contracts,
                        referenced_names=ref_names,
                        referenced_usrs=ref_usrs,
                    )
                    fn_fingerprint = _semantic_function_fingerprint(
                        fact_summary,
                        build_context,
                        sem_contracts_digest,
                        has_cross_tu_context=bool(linked_scopes or effects),
                    )
                    is_header_fn = _is_header_function_path(
                        str(impl.get("file") or fact_summary.file_path or ""),
                        str(representative_scope.source or ""),
                    )
                for issue in findings:
                    issue["build_context_id"] = build_context_id
                    issue["analysis_unit_id"] = unit_id
                    issue["validation_scope_identity"] = function_scope.identity
                    issue["fast_static_scan_v1"] = True
                _attach_semantic_equivalence_metadata(
                    findings,
                    semantic_ctx_id=semantic_ctx_id,
                    fn_fingerprint=fn_fingerprint,
                    is_header=is_header_fn,
                )
                emit(CandidateGroup("local", findings, function))
            state["timings_seconds"][f"{build_context_id}:local"] = round(
                runtime["local_prepare_seconds"] + (time.monotonic() - execution_started), 4
            )

            graph_started = time.monotonic()
            graph_unit_id = _fast_analysis_unit_id(build_context_id, "graph")
            graph_delegated = build_context_id in self.linked_graph_builds
            graph_cache_key = self._fast_static_graph_cache_identity(
                build_context_id=build_context_id,
                build_context=build_context,
                function_cache_keys=function_cache_keys,
                semantic_overlay=overlay,
                link_receipts=self.link_receipts_by_build.get(build_context_id, ()),
            )
            graph_findings: Optional[List[Dict[str, Any]]]
            if graph_delegated:
                graph_findings, graph_invalid_legacy = [], False
            else:
                graph_findings, graph_invalid_legacy = build_cache.get_graph(
                    graph_unit_id, graph_cache_key
                )
            graph_cache_hit = not graph_delegated and graph_findings is not None
            if graph_findings is None:
                if graph_invalid_legacy:
                    state["cache"]["invalid_entries"] += 1
                graph_generator = GraphCandidateGenerator(
                    scoped_index,
                    semantics,
                    semantic_overlay=overlay,
                    rule_policy=self.base_config.effective_rules.policy,
                    restrict_to_semantics=True,
                )
                graph_findings = graph_generator.generate_for_prepared_views(
                    runtime["prepared_graph_views"],
                    include_view_rules=True,
                    include_batch_rules=True,
                    collect_semantic_events=False,
                )
                graph_findings = dedupe_rule_candidates(graph_findings)
                state["graph_analysis_units"] += 1
                state["cache"]["cold_misses"] += 1
                state["cache"]["graph_cold_misses"] += 1
                if self.cache_root is not None:
                    build_cache.put_graph(graph_unit_id, graph_cache_key, graph_findings)
            else:
                state["cache"]["hot_hits"] += 1
                state["cache"]["graph_hot_hits"] += 1
                state["cache"]["reused_candidate_count"] += len(graph_findings)
            if not graph_delegated:
                state["unique_graph_units"] += 1
                semantic_ctx_id = semantic_build_context_id(build_context)
                sem_digest = (
                    _build_agnostic_contracts_digest(semantics.contracts)
                    if graph_findings
                    else ""
                )
                graph_fn_fps: Dict[str, Tuple[str, bool]] = {}
                for issue in graph_findings:
                    issue["build_context_id"] = build_context_id
                    issue["analysis_unit_id"] = graph_unit_id
                    owner_usr = issue.get("function_usr")
                    owner_scope = runtime["scopes_by_usr"].get(owner_usr)
                    if owner_scope is None:
                        raise ValueError("missing graph candidate owner")
                    issue["validation_scope_identity"] = owner_scope.identity
                    issue["fast_static_scan_v1"] = True
                    fp_key = str(owner_usr or "")
                    if fp_key not in graph_fn_fps:
                        owner_summary = summaries_by_usr.get(fp_key)
                        if owner_summary is not None:
                            ref_names, ref_usrs = _referenced_callee_identities(owner_summary)
                            owner_sem_digest = _build_agnostic_contracts_digest(
                                semantics.contracts,
                                referenced_names=ref_names,
                                referenced_usrs=ref_usrs,
                            )
                            fp = _semantic_function_fingerprint(
                                owner_summary, build_context, owner_sem_digest
                            )
                        else:
                            fp = ""
                        is_hdr = _is_header_function_path(
                            str(
                                (owner_summary.file_path if owner_summary is not None else "")
                                or issue.get("file_path")
                                or issue.get("file")
                                or ""
                            ),
                            str(representative_scope.source or ""),
                        )
                        graph_fn_fps[fp_key] = (fp, is_hdr)
                    fn_fp, is_hdr = graph_fn_fps[fp_key]
                    _attach_semantic_equivalence_metadata(
                        [issue],
                        semantic_ctx_id=semantic_ctx_id,
                        fn_fingerprint=fn_fp,
                        is_header=is_hdr,
                    )
                emit(CandidateGroup("graph", graph_findings))
                graph_rule_counter = state["rule_execution"][
                    "cache_reused_by_rule" if graph_cache_hit else "executed_by_rule"
                ]
                graph_rule_ids: List[str] = []
                for rule_state in self.effective_rules.rules:
                    if (
                        rule_state.state == "enabled"
                        and rule_state.descriptor.engine == "cpp_graph"
                    ):
                        rule_id = rule_state.descriptor.id
                        graph_rule_ids.append(rule_id)
                        graph_rule_counter[rule_id] = graph_rule_counter.get(rule_id, 0) + 1
                state["analysis_units"].append(
                    {
                        "analysis_unit_id": graph_unit_id,
                        "build_context_id": build_context_id,
                        "usr": "",
                        "file": str(representative_scope.source or ""),
                        "function": "__translation_unit_graph__",
                        "execution_status": ("cache_reused" if graph_cache_hit else "executed"),
                        "candidate_count": len(graph_findings),
                        "executed_rule_ids": sorted(graph_rule_ids),
                    }
                )
            state["timings_seconds"][f"{build_context_id}:graph"] = round(
                time.monotonic() - graph_started, 4
            )

            if build_cache.dirty:
                try:
                    build_cache.save()
                except (OSError, TypeError, ValueError):
                    state["cache"]["write_failures"] += 1

            runtime["execution_seconds"] = time.monotonic() - execution_started
            return groups
        except CancellationError:
            raise
        except Exception as exc:
            self.record_build_failure(build_context_id, exc)
            return None

    @staticmethod
    def _annotate_group(runtime: Mapping[str, Any], group: CandidateGroup) -> List[Dict[str, Any]]:
        helper: Analyzer = runtime["helper"]
        routes = runtime["routes"]
        identity = runtime["representative_identity"]
        if group.kind == "local":
            reachability = _reachability(routes.get(group.function, []))
            entries = reachability["entries"]
            paths = reachability["call_paths"]
            for issue in group.findings:
                issue["reachability_attribution"] = reachability
                issue["entry_identity"] = entries[0] if entries else identity
                issue["call_path"] = list(paths[0]) if paths else []
            return helper._annotate_candidate_issues(
                group.findings,
                checker=helper._local_candidate_checker(),
                path_kind="fast_project_function_static",
            )
        reachability = _reachability(
            [row for function in sorted(routes) for row in routes[function]]
        )
        for issue in group.findings:
            issue["reachability_attribution"] = reachability
            issue["entry_identity"] = identity
        return helper._annotate_candidate_issues(
            group.findings,
            checker=helper._graph_candidate_checker(),
            path_kind="fast_project_graph_static",
        )

    def finish(
        self, build_context_id: str, runtime: Dict[str, Any], groups: List[CandidateGroup]
    ) -> Optional[List[Dict[str, Any]]]:
        self._cancellation_token.raise_if_cancelled()
        state = self.state
        finish_started = time.monotonic()
        try:
            helper = runtime["helper"]
            representative_scope = runtime["representative_scope"]
            representative_entry = runtime["representative_entry"]
            representative_identity = runtime["representative_identity"]
            function_names = runtime["function_names"]
            routes = runtime["routes"]
            raw_for_build: List[Dict[str, Any]] = runtime.get("annotated_candidates", [])
            graph_reachability = _reachability(
                [row for function in sorted(routes) for row in routes[function]]
            )
            for group in groups:
                raw_for_build.extend(self._annotate_group(runtime, group))
            backend_started = time.monotonic()
            backend_state = {
                "entry_func": representative_entry.function_name,
                "entry_identity": representative_identity,
                "impl_result": {},
                "engine_capabilities": {},
                "failed_deterministic_work": [],
            }
            backend_findings = helper._detect_instance_backend_signals(
                backend_state,
                entry_func=representative_entry.function_name,
                reachable_funcs=set(function_names),
            )
            backend_unit_id = _fast_analysis_unit_id(build_context_id, "backend")
            for issue in backend_findings:
                issue["build_context_id"] = build_context_id
                issue["analysis_unit_id"] = backend_unit_id
                issue["validation_scope_identity"] = representative_scope.identity
                issue["reachability_attribution"] = graph_reachability
                issue["entry_identity"] = representative_identity
                issue["fast_static_scan_v1"] = True
            raw_for_build.extend(
                helper._annotate_candidate_issues(
                    dedupe_rule_candidates(backend_findings),
                    checker=helper._backend_signal_checker(),
                    path_kind="backend_signal",
                )
            )
            state["backend_analysis_units"] += 1
            state["analysis_units"].append(
                {
                    "analysis_unit_id": backend_unit_id,
                    "build_context_id": build_context_id,
                    "usr": "",
                    "file": str(representative_scope.source or ""),
                    "function": "__backend_signals__",
                    "execution_status": "executed",
                    "candidate_count": len(backend_findings),
                    "executed_rule_ids": sorted(
                        {
                            str(issue.get("rule_id") or issue.get("rule") or "")
                            for issue in backend_findings
                            if str(issue.get("rule_id") or issue.get("rule") or "")
                        }
                    ),
                }
            )
            state["timings_seconds"][f"{build_context_id}:backend"] = round(
                time.monotonic() - backend_started, 4
            )
            capabilities = helper._engine_capabilities()
            degraded_units: List[Dict[str, Any]] = []
            for name, details in capabilities.items():
                if not isinstance(details, dict):
                    continue
                capability_status = str(details.get("status") or "").lower()
                detail = str(details.get("detail") or "").lower()
                degraded = capability_status in {
                    "partial",
                    "degraded",
                    "failed",
                    "interrupted",
                    "unavailable",
                    "fallback",
                }
                if (
                    name == "svf_taint_query"
                    and capability_status == "excluded"
                    and detail
                    and not detail.startswith("complete:")
                ):
                    degraded = True
                if degraded:
                    degraded_units.append(
                        {
                            "engine": str(name),
                            "status": capability_status or "unknown",
                            "reason": str(details.get("reason") or ""),
                            "detail": str(details.get("detail") or ""),
                        }
                    )
            state["backend_health"]["by_build_context"][build_context_id] = {
                "degraded": bool(degraded_units),
                "units": degraded_units,
            }
            state["backend_health"]["degraded_units"].extend(
                {"build_context_id": build_context_id, **item} for item in degraded_units
            )
            state["backend_health"]["degraded"] = bool(state["backend_health"]["degraded_units"])

            state["candidate_funnel"]["raw"] += len(raw_for_build)
            merged = merge_unified_evidence_candidates(
                raw_for_build,
                enabled=helper._candidate_backend_profile() == "unified",
            )
            merged = dedupe_rule_candidates(merged)
            state["candidate_funnel"]["dedup"] += len(merged)
            emitted = state["rule_execution"]["emitted_by_rule"]
            for issue in merged:
                rule_id = str(issue.get("rule_id") or issue.get("rule") or "")
                if rule_id:
                    emitted[rule_id] = emitted.get(rule_id, 0) + 1
            state["timings_seconds"][f"{build_context_id}:total"] = round(
                runtime["build_prepare_seconds"]
                + runtime["execution_seconds"]
                + (time.monotonic() - finish_started),
                4,
            )
            state["completed_build_contexts"].append(build_context_id)
            return merged
        except CancellationError:
            raise
        except Exception as exc:
            self.record_build_failure(build_context_id, exc)
            return None
