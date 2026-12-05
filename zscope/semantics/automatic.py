"""Current-build, deterministic wrapper closure independent of project YAML.

Only compiler-backed effects rooted in this build's authorized builtin APIs
enter the closure. Missing bodies and unsupported composition are diagnostics,
not requests to trust a name or declarations that the function has no effects.
"""

from __future__ import annotations

from collections import defaultdict, deque
from copy import deepcopy
from pathlib import Path
from typing import Any, Mapping

from .contracts import ApiContract, ApiPair, ContractRegistry, SymbolIdentity, digest
from .native_wrappers import Unsupported, infer_native_forwarder, infer_native_wrapper

AUTOMATIC_VERSION = "zscope.automatic-native-semantics.v1"
AUTOMATIC_SOURCE = "inferred:automatic_native"


def pair_native_wrappers(
    contracts: list[ApiContract], overridden: set[SymbolIdentity]
) -> list[ApiContract]:
    """Publish native-proven wrapper pairs at both ends of each directed edge."""
    from dataclasses import replace

    def transparent_targets(contract: ApiContract) -> set[SymbolIdentity]:
        return {contract.symbol} | {
            SymbolIdentity.from_value(d["symbol"])
            for d in contract.delegates
            if d.get("transparent") and d.get("symbol")
        }

    release_targets: dict[SymbolIdentity, set[int]] = defaultdict(set)
    release_peers: dict[SymbolIdentity, set[int]] = defaultdict(set)
    for index, release in enumerate(contracts):
        if release.role == "deallocator" and release.symbol not in overridden:
            for target in transparent_targets(release):
                release_targets[target].add(index)
            for peer in release.pairs:
                release_peers[peer].add(index)
    peers: dict[int, set[SymbolIdentity]] = defaultdict(set)
    for index, acquire in enumerate(contracts):
        if (
            acquire.role not in {"allocator", "calloc", "reallocator"}
            or acquire.symbol in overridden
        ):
            continue
        matches = {i for peer in acquire.pairs for i in release_targets.get(peer, ())}
        matches.update(
            i for target in transparent_targets(acquire) for i in release_peers.get(target, ())
        )
        for i in matches:
            release = contracts[i]
            if acquire.resource_family and acquire.resource_family == release.resource_family:
                peers[index].add(release.symbol)
                peers[i].add(acquire.symbol)
    return [
        (
            replace(c, pairs=tuple(sorted(set(c.pairs) | peers[i], key=lambda p: p.key)))
            if i in peers
            else c
        )
        for i, c in enumerate(contracts)
    ]


def align_project_identities(
    automatic_rows: list[dict[str, Any]], project_rows: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Use one native display identity for an already admitted exact symbol.

    YAML selectors use project-relative paths; native definitions use absolute
    paths. Those are not overloads when both have the same nonempty USR and
    exact BuildContext. This operates only on factory-admitted contracts and
    does not loosen general Registry resolution or unknown-build matching.
    """
    symbols: dict[tuple[str, str], dict[str, Any]] = {}
    for row in automatic_rows:
        symbol = row["symbol"]
        key = (str(symbol.get("build_context_id") or ""), str(symbol.get("usr") or ""))
        if all(key):
            if key in symbols and symbols[key] != symbol:
                raise ValueError("automatic_native_symbol_ambiguous")
            symbols[key] = symbol
    result = deepcopy(project_rows)
    for row in result:
        for symbol in [row["symbol"], *row.get("pairs", [])]:
            if not isinstance(symbol, dict):
                continue
            key = (str(symbol.get("build_context_id") or ""), str(symbol.get("usr") or ""))
            native = symbols.get(key)
            if native and native.get("name") == symbol.get("name"):
                symbol.update(native)
    return result


def configuration_requirements(
    project_rows: list[dict[str, Any]], automatic_rows: list[dict[str, Any]]
) -> dict[str, Any]:
    """Exact effect equivalence only; object coverage is not guard equivalence."""

    def boundary(c: ApiContract) -> tuple[Any, ...]:
        return c.symbol, c.role, c.carrier

    def proposition(c: ApiContract) -> dict[str, Any]:
        value = c.structural()
        # Delegation/evidence identifies a proof, not the effect proposition.
        value.pop("delegates", None)
        value.pop("status", None)
        value["effect_cases"] = sorted(value["effect_cases"], key=digest)
        return value

    automatic = [c for r in automatic_rows if (c := ApiContract.from_row({"contract": r}))]
    rows = []
    for raw in align_project_identities(automatic_rows, project_rows):
        contract = ApiContract.from_row({"contract": raw})
        if contract is None:
            continue
        matches = [c for c in automatic if boundary(c) == boundary(contract)]
        equivalent = any(proposition(c) == proposition(contract) for c in matches)
        differences = (
            sorted(
                {
                    key
                    for c in matches
                    for key, value in proposition(contract).items()
                    if value != proposition(c).get(key)
                }
            )
            if not equivalent
            else []
        )
        rows.append(
            {
                "project_semantics_id": str(
                    contract.verification.get("project_semantics_id") or ""
                ),
                "name": contract.symbol.name,
                "usr": contract.symbol.usr,
                "build_context_id": contract.symbol.build_context_id,
                "role": contract.role,
                "carrier": raw.get("carrier"),
                "status": (
                    "automatically_equivalent"
                    if equivalent
                    else ("boundary_derived_contract_differs" if matches else "automatic_gap")
                ),
                "removal_proven": equivalent,
                "differing_fields": differences,
            }
        )
    return {
        "schema": "zscope.configuration-requirements.v1",
        "rows": rows,
        "minimum_proven": False,
        "scope": "exact_current_contract_equivalence",
        "note": "A derivation gap does not prove a declaration is necessary; native bodies may be analyzed directly. Candidate and consumer ablation is required.",
    }


def derive_automatic_contracts(
    contexts: Mapping[str, Mapping[str, Any]], registry: ContractRegistry
) -> dict[str, Any]:
    """Compute a dependency worklist once per exact build; no model calls."""
    from .contract_review import proof_key

    registry = deepcopy(registry)
    # Project declarations are deliberately not seeds. This measures what can
    # be omitted from configuration, not what a configured assumption implies.
    registry.contracts = [c for c in registry.contracts if c.source == "builtin_defaults"]
    registry.pairs = [p for p in registry.pairs if p.source == "builtin_defaults"]
    dependents: dict[str, set[str]] = defaultdict(set)
    for usr, context in contexts.items():
        for body in (context.get("program_facts") or {}).get("functions", []):
            for event in body.get("events", []):
                if event.get("event_kind") == "call":
                    dependents[str((event.get("callee") or {}).get("usr") or "")].add(usr)
    queue = deque(sorted(contexts))
    queued = set(queue)
    contracts: dict[str, dict[str, Any]] = {}
    units: dict[str, dict[str, Any]] = {}
    attempts = 0
    while queue:
        usr = queue.popleft()
        queued.remove(usr)
        context = contexts[usr]
        attempts += 1
        native = infer_native_wrapper(context, registry)
        rows = [
            r
            for r in native["contracts"]
            if r["verification"]["checker"] in {"native_wrapper_value_flow.v2", "native_transparent_forwarder.v1"}
        ]
        reasons = list(native["reasons"])
        try:
            if not any(row["verification"]["checker"] == "native_transparent_forwarder.v1" for row in rows):
                rows.extend(infer_native_forwarder(context, registry))
        except Unsupported as exc:
            reasons.append(str(exc))
        added = False
        known = {proof_key(c) for c in registry.contracts if c.effects_trusted}
        accepted = []
        for raw in rows:
            raw = deepcopy(raw)
            raw["source"] = AUTOMATIC_SOURCE
            verification = raw["verification"]
            dependencies = set(verification.get("proof_dependencies", []))
            symbol = raw["symbol"]
            if (
                symbol.get("usr") != usr
                or symbol.get("build_context_id") != registry.build_context_id
                or not dependencies
                or not dependencies <= known
                or not verification.get("native_input_hash")
            ):
                reasons.append("automatic_dependency_or_identity_unclosed")
                continue
            verification.update(
                automatic_version=AUTOMATIC_VERSION,
                identity_verified=True,
                authority="native_current",
            )
            parsed = ApiContract.from_row({"contract": raw})
            if not parsed or not parsed.effects_trusted:
                continue
            key = proof_key(parsed)
            accepted.append(key)
            if key in contracts:
                continue
            contracts[key] = raw
            registry.add(parsed)
            known.add(key)
            added = True
        units[usr] = {
            "usr": usr,
            "name": str(context.get("func_name") or ""),
            "build_context_id": registry.build_context_id,
            "contract_keys": sorted(set(accepted)),
            "status": "derived" if accepted else "not_derived",
            "reasons": sorted(set(reasons)) if not accepted else [],
        }
        if added:
            for caller in sorted(dependents[usr] - queued):
                queue.append(caller)
                queued.add(caller)
    return {
        "schema": AUTOMATIC_VERSION,
        "contracts": [contracts[k] for k in sorted(contracts)],
        "units": [units[k] for k in sorted(units)],
        "derivation_attempts": attempts,
        "llm_calls": 0,
        "scope": "same_exact_build_native_bodies",
        "complete_coverage_proven": False,
    }


def derive_build_payload(scoped_index: Any, payload: Mapping[str, Any]) -> dict[str, Any]:
    """Called only by the snapshot factory after current-build admission."""
    from ..core.candidates.function_facts import function_source_fragment
    from ..retrieval.build_context import program_facts_result

    build = scoped_index.scope.build_context_id
    registry = ContractRegistry(build_context_id=build)
    registry.shadowed_symbols = set(payload["shadowed_symbols"])
    for raw in payload["contracts"]:
        contract = ApiContract.from_row({"contract": raw})
        if contract and contract.symbol.name not in registry.shadowed_symbols:
            registry.add(contract)
    for raw in payload["pairs"]:
        acquire, release = SymbolIdentity.from_value(raw["acquire"]), SymbolIdentity.from_value(
            raw["release"]
        )
        if not ({acquire.name, release.name} & registry.shadowed_symbols):
            registry.pairs.append(ApiPair(acquire, release, source="builtin_defaults"))
    bodies: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for body in scoped_index._context_rows(("program_function",)):
        usr = str((body.get("owner") or {}).get("usr") or "")
        if usr:
            bodies[usr].append(body)
    contexts = {}
    gaps = []
    sources: dict[Path, str] = {}
    for usr, rows in bodies.items():
        if len(rows) != 1 or not rows[0].get("complete"):
            gaps.append({"usr": usr, "reason": "automatic_native_body_ambiguous_or_incomplete"})
            continue
        body = rows[0]
        owner = body.get("owner") or {}
        code, _, _ = function_source_fragment(body, source_cache=sources)
        if not code:
            gaps.append({"usr": usr, "reason": "automatic_current_source_unavailable"})
            continue
        facts = program_facts_result([body])
        facts.update(
            build_context_id=build, function_identity={"usr": usr, "build_context_id": build}
        )
        contexts[usr] = {
            "func_name": owner.get("name"),
            "file_path": owner.get("file"),
            "code": code,
            "signature": (body.get("callable") or {}).get("canonical_signature", ""),
            "program_facts": facts,
        }
    result = derive_automatic_contracts(contexts, registry)
    result["inventory_gaps"] = gaps or (
        [] if bodies else [{"reason": "automatic_native_inventory_unavailable"}]
    )
    return result
