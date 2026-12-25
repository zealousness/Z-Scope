"""Caller-visible API contracts shared by modeling, workbooks and detectors.

Names are lookup keys, never evidence for a role. Pair edges are directed: a
shared release endpoint does not make two acquisition protocols interchangeable.
"""

from __future__ import annotations

from copy import deepcopy
from functools import cached_property
import hashlib
import json
import re
from dataclasses import asdict, dataclass, field
from typing import Any, Iterable, Mapping
from .contract_conditions import evaluate, legacy_predicate
from ..reporting.shared_objects import dataclass_dict

CONTRACT_SCHEMA_VERSION = "zscope.api-contract.v5"
# v26: SymbolIdentity carries the native USR of the exact compiled symbol and
# the select chain resolves it (see find/find_for_call/match_call).  Caches
# keyed on the v25 identity or compiler output cannot authorize records that
# predate USR precision.
# v27: Address predicates require exact caller address facts; old inference
# that substituted a slot's stored value cannot authorize derived contracts.
# v31: A reviewed MAY effect remains possible under a satisfied guard; it
# cannot discharge obligations through call applicability or transitions.
# v32: Paired call effects require both endpoint identities in the active build.
# v33: Single-slot retention requires a native receiver and representable return statuses.
CONTRACT_COMPILER_VERSION = "zscope.contract-compiler.v33"
ROLES = frozenset(
    {
        "allocator",
        "calloc",
        "reallocator",
        "deallocator",
        "lock",
        "unlock",
        "copy",
        "io_acquire",
        "io_release",
        "send_sink",
        "recv_source",
        "format_sink",
        "command_sink",
        "callback_register",
        "ownership_transfer",
        "reference_retention",
        "lock_init",
        "lock_destroy",
        "lock_state",
        "lock_wait",
        "condition_init",
        "condition_destroy",
        "condition_signal",
        "thread_create",
        "thread_release",
        "standard_operation",
    }
)
ACQUIRE_ROLES = frozenset(
    {"allocator", "calloc", "reallocator", "lock", "io_acquire", "thread_create"}
)
RELEASE_ROLES = frozenset({"deallocator", "unlock", "io_release", "thread_release"})


def _origin(source: str) -> str:
    if source.startswith("inferred"):
        return "inferred"
    return "builtin" if source == "builtin_defaults" else "manual"


def digest(value: Any) -> str:
    return hashlib.sha256(
        json.dumps(
            value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str
        ).encode()
    ).hexdigest()


def expand_api_pattern(pattern: str, semantics: Any) -> str:
    """Extend legacy call-shaped regexes using explicitly configured roles.

    The builtin spelling selects the protocol slot in a detector. Project
    names come exclusively from the published semantics, never suffix guesses.
    """
    slots = {
        "malloc": "allocators",
        "calloc": "calloc_allocators",
        "realloc": "reallocators",
        "free": "deallocators",
        "recv": "recv_sources",
        "send": "send_sinks",
        "pthread_mutex_lock": "lock_apis",
        "pthread_mutex_unlock": "unlock_apis",
        "system": "command_sinks",
    }
    if r"\s*\(" not in pattern:
        return pattern

    def replace(match: re.Match[str]) -> str:
        name = match[0]
        names = set(getattr(semantics, slots[name], {})) | {name}
        names = {
            n
            for n in names
            if n not in semantics.contracts.shadowed_symbols
            or any(c.effects_trusted for c in semantics.contracts.find(n))
        }
        role = {"malloc": "allocator", "calloc": "calloc", "realloc": "reallocator"}.get(name)
        if role:
            names = return_acquisition_names(semantics, names, role)
        if not names:
            return "(?!)"
        return "(?:" + "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True)) + ")"

    return re.sub(r"(?<![A-Za-z_])(?:" + "|".join(slots) + r")(?![A-Za-z_])", replace, pattern)


def return_acquisition_names(semantics: Any, names: Iterable[str], role: str) -> set[str]:
    """Call-result patterns cannot model globals or output-parameter objects."""
    result = set()
    for name in names:
        contracts = [c for c in semantics.contracts.find(name) if c.role == role]
        if name in semantics.contracts.shadowed_symbols and not contracts:
            continue
        # Legacy explicit role collections use the historical return binding.
        if not contracts or any(
            c.effects_trusted and c.carrier.kind == "return" for c in contracts
        ):
            result.add(name)
    return result


_CODE_TOKEN_PATTERN = r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*[\s\S]*?\*/|[A-Za-z_$]\w*|\d+(?:\.\d+)?|>>=|<<=|->\*|::|->|\+\+|--|&&|\|\||==|!=|<=|>=|<<|>>|\S'


def code_tokens(code: str, *, numbered_lines: bool = True) -> list[str]:
    """Ignore whitespace/comments without modifying string literals or tokens."""
    if numbered_lines:
        code = re.sub(r"(?m)^\s*\d+\s*\| ?", "", code)
    code = re.sub(r"\\\r?\n", "", code)
    return [
        token
        for token in re.findall(_CODE_TOKEN_PATTERN, code)
        if not token.startswith(("//", "/*"))
    ]


@dataclass(frozen=True, order=True)
class SymbolIdentity:
    name: str
    file_path: str = ""
    signature: str = ""
    symbol_type: str = "function"
    build_context_id: str = ""
    # Native USR of the exact compiled symbol, established only through the
    # compiler chain from verified program facts.  Empty means the identity is
    # name-level (builtin standard roots, legacy records); it is never a
    # wildcard that matches any USR-bearing query.
    usr: str = ""

    @property
    def key(self) -> str:
        return json.dumps(asdict(self), sort_keys=True, separators=(",", ":"))

    @classmethod
    def from_value(cls, value: Any, **defaults: Any) -> "SymbolIdentity":
        if isinstance(value, str):
            value = {"name": value}
        data = dict(defaults)
        data.update(value if isinstance(value, dict) else {})
        return cls(
            str(data.get("name") or data.get("symbol_name") or data.get("func_name") or ""),
            str(data.get("file_path") or "").replace("\\", "/"),
            " ".join(code_tokens(str(data.get("signature") or ""))),
            str(data.get("symbol_type") or "function"),
            str(data.get("build_context_id") or ""),
            str(data.get("usr") or ""),
        )


@dataclass(frozen=True)
class ObjectBinding:
    """A caller object: return, argument, output_argument, or global."""

    kind: str = "unknown"
    argument_index: int | None = None
    member_path: str = ""
    global_name: str = ""
    address_of: bool = False

    @classmethod
    def from_value(cls, value: Any, role: str = "") -> "ObjectBinding":
        if isinstance(value, str):
            value = {"kind": value}
        if not isinstance(value, dict):
            # Legacy explicitly configured roles have the documented C carrier.
            value = {
                "kind": (
                    "return"
                    if role in {"allocator", "calloc", "reallocator", "io_acquire"}
                    else "argument"
                ),
                "argument_index": 0,
            }
        kind = str(value.get("kind") or "unknown")
        kind = {
            "arg": "argument",
            "out_param": "output_argument",
            "out_argument": "output_argument",
            "return_value": "return",
            "global_object": "global",
        }.get(kind, kind)
        index = value.get("argument_index", value.get("index"))
        return cls(
            kind,
            int(index) if isinstance(index, int) and index >= 0 else None,
            str(value.get("member_path") or ""),
            str(value.get("global_name") or value.get("name") or ""),
            value.get("address_of", kind == "global" and role in {"lock", "unlock"}) is True,
        )

    def resolve(self, arguments: list[str], returned: str = "") -> str:
        if self.kind == "return":
            obj = returned
        elif self.kind == "global":
            obj = self.global_name
        elif self.kind in {"argument", "output_argument"} and self.argument_index is not None:
            if self.argument_index >= len(arguments):
                return ""
            obj = arguments[self.argument_index].strip()
        else:
            return ""
        tokens = code_tokens(obj)
        from .contract_compiler import _pointer_identity_value, unparen

        tokens = _pointer_identity_value(tokens)
        if tokens[:1] in (["&"], ["*"]):
            tokens = [tokens[0], *unparen(tokens[1:])]
        while tokens[:2] in (["&", "*"], ["*", "&"]):
            tokens = unparen(tokens[2:])
        if not tokens:
            return ""
        member = self.member_path
        if member.startswith("->") and tokens[:1] == ["&"]:
            tokens = unparen(tokens[1:])
            member = "." + member[2:]
        elif self.kind == "output_argument" and not member:
            tokens = unparen(tokens[1:]) if tokens[:1] == ["&"] else ["*", *tokens]
        if self.address_of:
            tokens = unparen(tokens[1:]) if tokens[:1] == ["*"] and not member else ["&", *tokens]
        return "".join(tokens) + member


def semantic_model_unit_uid(context: Mapping[str, Any]) -> str:
    """Run-scoped audit identity shared by model calls and published snapshots.

    Deliberately name/build-level: snapshot projections drop program facts, so
    the uid must stay stable across that roundtrip.  Native-USR precision
    lives on the contract identities (SymbolIdentity) and their select chain,
    not on this audit uid.
    """
    from .build_scope import context_build_id

    symbol = SymbolIdentity.from_value(
        {},
        name=context.get("func_name", ""),
        file_path=context.get("file_path", ""),
        signature=context.get("signature", ""),
        symbol_type="macro" if context.get("is_macro") else "function",
        build_context_id=context_build_id(context),
    )
    return "semantic:" + digest(symbol.key)[:24]


@dataclass(frozen=True)
class ApiPair:
    acquire: SymbolIdentity
    release: SymbolIdentity
    conditions: Any = field(default_factory=list)
    source: str = ""
    evidence: Any = field(default_factory=list)

    def structural(self) -> dict[str, Any]:
        return {
            "acquire": vars(self.acquire).copy(),
            "release": vars(self.release).copy(),
            "conditions": self.conditions,
        }

    def to_dict(self) -> dict[str, Any]:
        return dataclass_dict(self)


PROJECT_EFFECT_ALIASES = {
    "lock_acquire": "lock", "lock_release": "unlock", "rwlock_read_lock": "lock",
    "rwlock_write_lock": "lock", "rwlock_unlock": "unlock", "pure_log": "format_sink",
}


def canonical_effect(role: str, effect: Mapping, signature: str = "") -> tuple[str, dict]:
    value = effect.get("protocol")
    protocol = dict(value) if isinstance(value, Mapping) else {}
    if role in {"rwlock_read_lock", "rwlock_write_lock"}:
        protocol.setdefault("lock_mode", "shared" if role == "rwlock_read_lock" else "exclusive")
    elif role == "lock_acquire":
        symbol = effect.get("symbol")
        if isinstance(symbol, Mapping):
            signature = str(symbol.get("signature") or signature)
        if (effect.get("resource_family") == "mutex" or
                ("pthread_mutex_t" in signature and "pthread_rwlock_t" not in signature)):
            protocol.setdefault("lock_mode", "exclusive")
    elif role == "pure_log":
        protocol["pure_diagnostic"] = True
    return PROJECT_EFFECT_ALIASES.get(role, role), protocol


@dataclass(frozen=True)
class ApiContract:
    symbol: SymbolIdentity
    role: str
    carrier: ObjectBinding
    conditions: Any = field(default_factory=list)
    pairs: tuple[SymbolIdentity, ...] = ()
    resource_family: str = ""
    source: str = "user"
    confidence: float = 1.0
    evidence: Any = field(default_factory=list)
    status: str = "active"
    preconditions: Any = field(default_factory=lambda: {"op": "true"})
    effect_cases: Any = field(default_factory=list)
    delegates: Any = field(default_factory=list)
    verification: Any = field(default_factory=dict)
    pair_evidence: Any = field(default_factory=list)
    resource_domain: ObjectBinding | None = None
    protocol: Any = field(default_factory=dict)

    @property
    def lock_mode(self) -> str:
        mode = self.protocol.get("lock_mode") if isinstance(self.protocol, Mapping) else None
        return (
            mode
            if self.role == "lock"
            and self.effects_trusted
            and isinstance(mode, str)
            and mode in {"shared", "exclusive"}
            else "unknown"
        )

    @property
    def effects_trusted(self) -> bool:
        """Whether implementation evidence or an explicit assumption supports effects.

        Confidence and schema validation cannot grant this permission. Model
        proposals remain queryable, but cannot discharge a caller obligation.
        """
        if not self.source.startswith("inferred"):
            return True
        if self.source.startswith("inferred:project_semantics:"):
            return bool(
                self.verification.get("method") == "source_composition"
                and self.verification.get("compiler_version") == CONTRACT_COMPILER_VERSION
                and self.verification.get("source_hash")
                and self.verification.get("identity_verified") is True
                and self.verification.get("authority") == "native_current"
                and self.verification.get("effect_strength") in {"may", "must_under_guard"}
            )
        return bool(
            self.verification.get("method") in {"source_composition", "source_protocol"}
            and self.verification.get("compiler_version") == CONTRACT_COMPILER_VERSION
            and self.verification.get("source_hash")
            and self.verification.get("effect_strength") == "must_under_guard"
        )

    def structural(self) -> dict[str, Any]:
        return {
            "symbol": vars(self.symbol).copy(),
            "role": self.role,
            "carrier": vars(self.carrier).copy(),
            "conditions": self.conditions,
            "pairs": sorted((vars(p).copy() for p in self.pairs), key=digest),
            "resource_family": self.resource_family,
            "status": self.status,
            "preconditions": self.preconditions,
            "effect_cases": self.effect_cases,
            "delegates": self.delegates,
            "resource_domain": vars(self.resource_domain).copy() if self.resource_domain else None,
            "protocol": self.protocol,
            "effect_authority": (
                self.verification.get("effect_strength", "must_under_guard")
                if self.effects_trusted
                else "unverified"
            ),
        }

    def to_dict(self) -> dict[str, Any]:
        # This is a JSON boundary. asdict preserves tuples, which would make
        # an otherwise JSON candidate fall back to a full evidence deepcopy.
        value = dataclass_dict(self)
        value["pairs"] = list(value["pairs"])
        return value

    @classmethod
    def from_row(cls, row: Mapping[str, Any]) -> "ApiContract | None":
        raw = row.get("contract") or {}
        if isinstance(raw, str):
            try:
                raw = json.loads(raw)
            except (ValueError, TypeError):
                return None
        if not isinstance(raw, dict):
            return None
        role = str(row.get("kind") or raw.get("role") or "")
        role, protocol = canonical_effect(role, raw)
        role = {"resource_acquire": "allocator", "resource_release": "deallocator",
                "io_read": "recv_source", "io_write": "send_sink"}.get(role, role)
        status = str(row.get("status") or raw.get("status") or "active")
        if role not in ROLES or status not in {"active", "valid", "confirmed", ""}:
            return None
        source = str(row.get("source") or raw.get("source") or "user")
        symbol_value = raw.get("symbol", {})
        row_defaults = dict(row)
        raw_verification = raw.get("verification")
        verification: Mapping[str, Any] = (
            raw_verification if isinstance(raw_verification, Mapping) else {}
        )
        exact_project_identity = bool(
            str(source).startswith("project_semantics:")
            and verification.get("identity_verified") is True
            and verification.get("authority") == "explicit_user_assumption"
        )
        if not source.startswith("inferred") and not exact_project_identity:
            # USR precision is established only by the compiler chain from
            # verified native facts.  A legacy/advisory row that spells a USR
            # cannot borrow that precision; it stays a name-level identity.
            if isinstance(symbol_value, dict):
                symbol_value = {k: v for k, v in symbol_value.items() if k != "usr"}
            row_defaults.pop("usr", None)
        symbol = SymbolIdentity.from_value(symbol_value, **row_defaults)
        if not symbol.name:
            return None
        pairs = parse_pair_targets(row.get("pair") or raw.get("pairs") or [])
        try:
            value = row.get("confidence", raw.get("confidence", 1.0))
            confidence = float(value) if value not in (None, "") else 1.0
        except (ValueError, TypeError):
            confidence = 0.0
        return cls(
            symbol,
            role,
            ObjectBinding.from_value(raw.get("carrier"), role),
            raw.get("conditions") or [],
            tuple(pairs),
            str(raw.get("resource_family") or ""),
            str(row.get("source") or raw.get("source") or "user"),
            confidence,
            raw.get("evidence") or [],
            status or "active",
            raw.get("preconditions") or {"op": "true"},
            raw.get("effect_cases") or [],
            raw.get("delegates") or [],
            verification or {},
            raw.get("pair_evidence") or [],
            (
                ObjectBinding.from_value(raw["resource_domain"])
                if raw.get("resource_domain")
                else None
            ),
            protocol,
        )

    def applicability(
        self, arguments: list[str], returned: str = "", facts: Mapping[str, Any] | None = None
    ) -> str:
        if not self.effects_trusted:
            return "unknown"
        prerequisite = evaluate(self.preconditions, arguments, returned, facts)
        if prerequisite == "does_not_apply":
            return prerequisite
        matched, possible = self._case_effects(arguments, returned, facts)
        # A matching case is not a priority rule. An overlapping contrary or
        # unresolved effect must not discharge an obligation by list order.
        if "unknown" in possible or {"applies", "no_effect"} <= possible:
            return "unknown"
        if "applies" in matched and prerequisite == "applies":
            return "unknown" if self.verification.get("effect_strength") == "may" else "applies"
        if "applies" in possible:
            return "unknown"
        return "does_not_apply"

    def _case_effects(
        self,
        arguments: list[str],
        returned: str,
        facts: Mapping[str, Any] | None,
    ) -> tuple[set[str], set[str]]:
        cases = self.effect_cases or [
            {"when": legacy_predicate(self.conditions), "effect": "applies"}
        ]
        matched: set[str] = set()
        possible: set[str] = set()
        for case in cases:
            if not isinstance(case, Mapping) or case.get("effect") not in {
                "applies",
                "no_effect",
                "unknown",
            }:
                return set(), {"unknown"}
            status = evaluate(case.get("when"), arguments, returned, facts)
            if status != "does_not_apply":
                possible.add(case["effect"])
                if status == "applies":
                    matched.add(case["effect"])
        return matched, possible


@dataclass(frozen=True)
class CallSemanticMatch:
    role: str
    object: str
    applicability: str
    symbol: SymbolIdentity
    contract_version: str
    conditions: Any = field(default_factory=list)
    source: str = ""
    verification: Any = field(default_factory=dict)
    resource_domain: str = ""
    resource_family: str = ""
    effects_trusted: bool = False
    unknown_reason: str = ""
    callsite_facts: Any = field(default_factory=dict)
    transitions: Any = field(default_factory=list)
    lock_mode: str = "unknown"

    def to_dict(self) -> dict[str, Any]:
        return dataclass_dict(self)


def parse_pair_targets(value: Any) -> list[SymbolIdentity]:
    if isinstance(value, tuple):
        value = list(value)
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            value = [item.strip() for item in value.split(",") if item.strip()]
    if not isinstance(value, list):
        return []
    return list(
        dict.fromkeys(
            SymbolIdentity.from_value(item) for item in value if isinstance(item, (str, dict))
        )
    )


def _snapshot_owner_usr(snapshot: Mapping[str, Any]) -> str:
    """Owner-receipt USR of the snapshot's own symbol, from its native facts."""

    from .build_scope import context_symbol_usr

    return context_symbol_usr(snapshot)


def contract_rows(snapshots: Iterable[Mapping[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    rows: dict[str, list[dict[str, Any]]] = {"resource": [], "lock": []}
    for snapshot in snapshots:
        for raw in snapshot.get("interface_contracts", []) or []:
            if not isinstance(raw, dict):
                continue
            declared = SymbolIdentity.from_value(raw.get("symbol", {}))
            if declared.name and declared.name != snapshot.get("func_name"):
                continue
            symbol = SymbolIdentity.from_value(
                {},
                name=snapshot.get("func_name"),
                file_path=snapshot.get("file_path", ""),
                signature=snapshot.get("signature", ""),
                symbol_type="macro" if snapshot.get("is_macro") else "function",
                build_context_id=snapshot.get("build_context_id", declared.build_context_id),
                # The owner receipt is the only authority for the USR: the
                # explicit snapshot receipt first, then the receipt derived
                # from the snapshot's own program facts.  A declared symbol
                # USR cannot override or spoof either (it is honoured only
                # when no receipt exists).
                usr=(
                    str(snapshot.get("usr") or "") or _snapshot_owner_usr(snapshot) or declared.usr
                ),
            )
            raw = dict(raw, symbol=asdict(symbol))
            row = {
                "symbol_name": symbol.name,
                "file_path": symbol.file_path,
                "signature": symbol.signature,
                "symbol_type": symbol.symbol_type,
                "build_context_id": symbol.build_context_id,
                "kind": raw.get("role", ""),
                "contract": raw,
                "pair": [asdict(p) for p in parse_pair_targets(raw.get("pairs") or [])],
                "source": "inferred:semantic_modeling",
                "confidence": raw.get("confidence", 0.0),
                "status": "active",
                "description": "",
                "notes": "",
            }
            if ApiContract.from_row(row) is not None:
                rows[
                    (
                        "lock"
                        if row["kind"]
                        in {
                            "lock",
                            "unlock",
                            "lock_init",
                            "lock_destroy",
                            "lock_state",
                            "lock_wait",
                            "condition_init",
                            "condition_destroy",
                            "condition_signal",
                        }
                        else "resource"
                    )
                ].append(row)
    return rows


@dataclass
class ContractRegistry:
    contracts: list[ApiContract] = field(default_factory=list)
    pairs: list[ApiPair] = field(default_factory=list)
    shadowed_symbols: set[str] = field(default_factory=set)
    build_context_id: str = ""

    def __post_init__(self) -> None:
        self._version_cache: tuple[str, str] | None = None

    def for_context(self, context: Mapping[str, Any]) -> "ContractRegistry":
        from .build_scope import context_build_id

        return ContractRegistry(
            list(self.contracts),
            list(self.pairs),
            set(self.shadowed_symbols),
            context_build_id(context),
        )

    def _in_scope(self, symbol: SymbolIdentity, build_context_id: str | None = None) -> bool:
        from .build_scope import current_build_id

        scope = (
            (self.build_context_id or current_build_id())
            if build_context_id is None
            else build_context_id
        )
        return not symbol.build_context_id or symbol.build_context_id == scope

    @property
    def version(self) -> str:
        values = [{**c.structural(), "origin": _origin(c.source)} for c in self.contracts]
        edges = [{**p.structural(), "origin": _origin(p.source)} for p in self.pairs]
        shadows = sorted(self.shadowed_symbols)
        # Containers and nested JSON are public and can change outside add().
        # Compare their current semantic contents before reusing a digest.
        material = json.dumps([values, edges, shadows], separators=(",", ":"), default=str)
        cached = self._version_cache
        if cached is not None and cached[0] == material:
            return cached[1]
        version = digest(
            {
                "schema": CONTRACT_SCHEMA_VERSION,
                "compiler": CONTRACT_COMPILER_VERSION,
                "pair_resolution": "matched-release-variant.v1",
                "shadowed_symbols": shadows,
                "contracts": sorted({digest(row) for row in values}),
                "pairs": sorted({digest(row) for row in edges}),
            }
        )
        self._version_cache = material, version
        return version

    def add(self, contract: ApiContract, *, replace_slot: bool = False) -> None:
        """Publish a guarded variant, or explicitly refresh the whole effect slot."""
        kept = []
        removed_edges: list[ApiPair] = []
        for previous in self.contracts:
            same_slot = (
                previous.symbol == contract.symbol
                and previous.role == contract.role
                and previous.carrier == contract.carrier
                and previous.conditions == contract.conditions
            )
            if same_slot and (
                replace_slot
                or (
                    previous.preconditions == contract.preconditions
                    and previous.effect_cases == contract.effect_cases
                    and previous.resource_domain == contract.resource_domain
                    and previous.resource_family == contract.resource_family
                )
            ):
                removed_edges.extend(self._edges(previous))
            else:
                kept.append(previous)
        self.contracts = kept
        if removed_edges:
            supported = [edge for c in kept for edge in self._edges(c)]
            self.pairs = [p for p in self.pairs if p not in removed_edges or p in supported]
        self.contracts.append(contract)
        for pair in self._edges(contract):
            if pair not in self.pairs:
                self.pairs.append(pair)

    def replace_slots(self, contracts: Iterable[ApiContract]) -> None:
        """Refresh each incoming slot once, retaining all variants in this publication."""
        replaced = set()
        for contract in contracts:
            slot = (contract.symbol, contract.role, contract.carrier, digest(contract.conditions))
            self.add(contract, replace_slot=slot not in replaced)
            replaced.add(slot)

    @staticmethod
    def _edges(contract: ApiContract) -> Iterable[ApiPair]:
        for other in contract.pairs:
            # V2 edges express protocol compatibility. Each endpoint's effect
            # predicate is evaluated at the actual call, in its own namespace.
            conditions = [] if contract.effect_cases else contract.conditions
            if contract.role in ACQUIRE_ROLES:
                yield ApiPair(
                    contract.symbol,
                    other,
                    conditions,
                    contract.source,
                    contract.pair_evidence or contract.evidence,
                )
            elif contract.role in RELEASE_ROLES:
                yield ApiPair(
                    other,
                    contract.symbol,
                    conditions,
                    contract.source,
                    contract.pair_evidence or contract.evidence,
                )

    def _named_contracts(self, name: str) -> Iterable[ApiContract]:
        return (c for c in self.contracts if c.symbol.name == name)

    def find(
        self,
        name: str,
        role: str = "",
        file_path: str = "",
        signature: str = "",
        *,
        build_context_id: str | None = None,
        usr: str | None = None,
    ) -> list[ApiContract]:
        from .build_scope import current_build_id

        scope = (
            (self.build_context_id or current_build_id())
            if build_context_id is None
            else build_context_id
        )
        named = list(self._named_contracts(name))
        candidates = [
            c for c in named if not c.symbol.build_context_id or c.symbol.build_context_id == scope
        ]
        # Without a build receipt, a known project homonym still blocks the builtin.
        shadowed = name in self.shadowed_symbols or any(
            c.source != "builtin_defaults" for c in (candidates if scope else named)
        )
        return [
            c
            for c in candidates
            if not (shadowed and c.source == "builtin_defaults")
            and (not role or c.role == role)
            and (
                not file_path
                or not c.symbol.file_path
                or c.symbol.file_path == file_path.replace("\\", "/")
            )
            and (not signature or not c.symbol.signature or c.symbol.signature == signature)
            # Discovery-level USR narrowing only: an exact-USR query drops
            # records pinned to a different native symbol; an omitted usr
            # (None) states no USR knowledge and narrows nothing.
            and (usr is None or not usr or not c.symbol.usr or c.symbol.usr == usr)
        ]

    def find_for_call(
        self,
        name: str,
        role: str = "",
        file_path: str = "",
        signature: str = "",
        *,
        usr: str | None = None,
        build_context_id: str | None = None,
    ) -> list[ApiContract]:
        """Resolve the symbol before filtering its effects by role.

        A unique release contract among two overloads does not establish that
        the call selects the releasing overload.  Raw ``find`` stays available
        for discovery; effect consumers require an unambiguous identity.  An
        exact native ``usr`` removes the false ambiguity between same-name
        overloads whose identities the compiler pinned to their USRs.

        ``usr`` omitted resolves the current native identity (the bound
        call context's callee map, then the analysis context's own entry
        symbol).  A failed resolution is an unknown identity and rejects
        pinned records exactly like an explicit empty ``usr`` — omission is
        never a wildcard that borrows a published record, and the number of
        published records never proves which symbol this call selects.  Raw
        :meth:`find` stays the discovery-level API.
        """
        if usr is None:
            from .call_context import current_callee_usr

            usr = current_callee_usr(self, name)
        contracts = self.find(
            name,
            file_path=file_path,
            signature=signature,
            usr=usr,
            build_context_id=build_context_id,
        )
        contracts = [c for c in contracts if self._usr_authorized(c, usr)]
        if len({contract.symbol for contract in contracts}) > 1:
            return []
        return [contract for contract in contracts if not role or contract.role == role]

    @staticmethod
    def _usr_authorized(contract: ApiContract, usr: str) -> bool:
        """Symmetric USR authorization for granting effects.

        A query without a USR cannot authorize a contract pinned to an exact
        native symbol, and a USR-less record cannot answer an exact-USR
        query.  The builtin standard roots keep their name-level verification
        semantics under a USR query.
        """

        if usr:
            return contract.symbol.usr == usr or (
                not contract.symbol.usr and contract.source == "builtin_defaults"
            )
        return not contract.symbol.usr

    def releases(self, acquire: str) -> set[str]:
        return {
            p.release.name
            for p in self.pairs
            if p.acquire.name == acquire and self._in_scope(p.acquire) and self._in_scope(p.release)
        }

    def acquires(self, release: str) -> set[str]:
        return {
            p.acquire.name
            for p in self.pairs
            if p.release.name == release and self._in_scope(p.acquire) and self._in_scope(p.release)
        }

    def allows(self, acquire: str, release: str) -> bool:
        """Name-level compatibility query for inventory and protocol discovery."""
        return self._allows_pair(acquire, release, None)

    def allows_call(
        self,
        acquire: str,
        release: str,
        *,
        acquire_usr: str | None = None,
        release_usr: str | None = None,
    ) -> bool:
        """Authorize each endpoint using the identities observed for this call pair."""
        from .call_context import current_callee_usr

        usrs = (
            current_callee_usr(self, acquire) if acquire_usr is None else acquire_usr,
            current_callee_usr(self, release) if release_usr is None else release_usr,
        )
        return self._allows_pair(acquire, release, usrs)

    def _pairs_for(self, acquire: str, release: str) -> Iterable[ApiPair]:
        return (
            pair
            for pair in self.pairs
            if pair.acquire.name == acquire and pair.release.name == release
        )

    def _allows_pair(
        self,
        acquire: str,
        release: str,
        usrs: tuple[str, str] | None,
        *,
        release_variant: ApiContract | None = None,
    ) -> bool:
        endpoints = []
        pairs = list(self._pairs_for(acquire, release))
        builtin_shadowed = bool({acquire, release} & self.shadowed_symbols)
        for index, name in enumerate((acquire, release)):
            rows = self.find(name)
            usr = usrs[index] if usrs is not None else ""
            if any(c.source != "builtin_defaults" for c in rows):
                builtin_shadowed = True
            selected = [c for c in rows if usrs is None or self._usr_authorized(c, usr)]
            if rows and not selected:
                return False
            if len({c.symbol for c in selected}) > 1:
                return False
            declared = [c for c in selected if c.role in ACQUIRE_ROLES | RELEASE_ROLES]
            if usrs is not None and rows:
                roles = ACQUIRE_ROLES if index == 0 else RELEASE_ROLES
                active = [c for c in selected if c.role in roles and c.effects_trusted]
                if not active:
                    return False
                if index == 1 and release_variant is not None and any(c.pairs for c in active):
                    # A release that declares its peers must supply its own registered
                    # edge, including both endpoints, the conditions and the source.
                    own_edges = {
                        (edge.acquire, edge.release, _origin(edge.source))
                        for edge in self._edges(release_variant)
                        if not edge.conditions
                    }
                    pairs = [
                        pair
                        for pair in pairs
                        if (pair.acquire, pair.release, _origin(pair.source)) in own_edges
                    ]
                elif len({frozenset(c.pairs) for c in active}) > 1:
                    # Without arguments, only edges shared by all possible variants count.
                    common = set.intersection(*(set(c.pairs) for c in active))
                    pairs = [p for p in pairs if (p.release if index == 0 else p.acquire) in common]
            if declared and not any(c.effects_trusted for c in declared):
                return False
            endpoints.append((usr, selected, len({c.symbol for c in rows}) > 1))
        for pair in pairs:
            if not self._in_scope(pair.acquire) or not self._in_scope(pair.release):
                continue
            if pair.source == "builtin_defaults" and builtin_shadowed:
                continue
            if pair.acquire.name != acquire or pair.release.name != release or pair.conditions:
                continue
            if usrs is not None and not all(
                self._pair_endpoint_matches(symbol, *endpoint, pair.source)
                for symbol, endpoint in zip((pair.acquire, pair.release), endpoints)
            ):
                continue
            if not pair.source.startswith("inferred"):
                return True
            # Model-proposed edges remain visible for investigation, but only
            # implementation-supported contracts can authorize their use.
            if any(
                contract.effects_trusted
                and any(
                    edge.acquire == pair.acquire
                    and edge.release == pair.release
                    and edge.conditions == pair.conditions
                    for edge in self._edges(contract)
                )
                for contract in self.contracts
                if contract.symbol in {pair.acquire, pair.release}
            ):
                return True
        return False

    @staticmethod
    def _pair_endpoint_matches(
        endpoint: SymbolIdentity, usr: str, rows: list[ApiContract], ambiguous: bool, source: str
    ) -> bool:
        if endpoint.usr:
            return endpoint.usr == usr
        if not rows:
            return not usr or source == "builtin_defaults"
        symbol = rows[0].symbol
        if endpoint.signature and endpoint.signature != symbol.signature:
            return False
        if endpoint.file_path and endpoint.file_path != symbol.file_path:
            return False
        # A bare edge cannot choose one of multiple native overloads.
        return not ambiguous

    @staticmethod
    def _call_statuses(
        contracts: list[ApiContract],
        arguments: list[str],
        returned: str,
        facts: Mapping[str, Any],
    ) -> dict[int, str]:
        statuses = {id(c): c.applicability(arguments, returned, facts) for c in contracts}
        if len(contracts) < 2:
            return statuses
        # A contrary branch in a sibling variant has the same meaning as a
        # contrary branch in one contract. Scope it to the actual object/pool.
        blocked = set()
        for c in contracts:
            if statuses[id(c)] == "applies" or not c.effects_trusted:
                continue
            if evaluate(c.preconditions, arguments, returned, facts) == "does_not_apply":
                continue
            _, possible = c._case_effects(arguments, returned, facts)
            if {"unknown", "no_effect"} & possible:
                blocked.add(
                    (
                        c.role,
                        c.carrier.resolve(arguments, returned),
                        c.resource_family,
                        c.resource_domain.resolve(arguments) if c.resource_domain else "",
                    )
                )
        if blocked:
            for c in contracts:
                target = (
                    c.role,
                    c.carrier.resolve(arguments, returned),
                    c.resource_family,
                    c.resource_domain.resolve(arguments) if c.resource_domain else "",
                )
                if target in blocked and statuses[id(c)] == "applies":
                    statuses[id(c)] = "unknown"
        return statuses

    def match_call(
        self,
        name: str,
        role: str,
        arguments: list[str],
        returned: str = "",
        *,
        file_path: str = "",
        signature: str = "",
        facts: Mapping[str, Any] | None = None,
        usr: str | None = None,
        normal_path: bool = False,
    ) -> list[CallSemanticMatch]:
        from .call_context import unknown_reason, current_call_values, current_callee_usr

        facts = {**current_call_values(self, name, arguments, returned), **dict(facts or {})}
        if usr is None:
            # Resolve the callee's native USR from the bound call context (the
            # per-body call map, then the analysis context's own entry symbol).
            # A failed resolution is an unknown identity and rejects pinned
            # records exactly like an explicit empty usr; the number of
            # published records never proves which symbol this call selects.
            usr = current_callee_usr(self, name)
        contracts = self.find_for_call(name, file_path=file_path, signature=signature, usr=usr)
        matches = [c for c in contracts if not role or c.role == role]
        if not matches:
            return []
        version = self.version
        if (
            normal_path
            and len(matches) == 1
            and matches[0].source == "builtin_defaults"
            and "normal_path_return" in matches[0].verification
        ):
            facts.setdefault(returned, matches[0].verification["normal_path_return"])
        statuses = self._call_statuses(contracts, arguments, returned, facts)
        transitions = self._transitions(contracts, arguments, returned, facts, statuses, version)
        results: list[CallSemanticMatch] = []
        for c in matches:
            status = statuses[id(c)]
            results.append(
                CallSemanticMatch(
                    c.role,
                    c.carrier.resolve(arguments, returned),
                    status,
                    c.symbol,
                    version,
                    c.effect_cases or c.conditions,
                    c.source,
                    c.verification,
                    c.resource_domain.resolve(arguments) if c.resource_domain else "",
                    c.resource_family,
                    c.effects_trusted,
                    unknown_reason(c) if status == "unknown" else "",
                    dict(facts),
                    deepcopy(transitions) if results else transitions,
                    c.lock_mode,
                )
            )
        return results

    def resolved_transitions(
        self,
        name: str,
        arguments: list[str],
        returned: str = "",
        *,
        facts: Mapping[str, Any] | None = None,
        file_path: str = "",
        signature: str = "",
        usr: str | None = None,
    ) -> list[dict[str, Any]]:
        from .call_context import current_call_values, current_callee_usr

        known = {**current_call_values(self, name, arguments, returned), **dict(facts or {})}
        if usr is None:
            usr = current_callee_usr(self, name)
        contracts = self.find_for_call(name, file_path=file_path, signature=signature, usr=usr)
        statuses = self._call_statuses(contracts, arguments, returned, known)
        return self._transitions(contracts, arguments, returned, known, statuses)

    def _transitions(
        self,
        contracts: list[ApiContract],
        arguments: list[str],
        returned: str,
        known: Mapping[str, Any],
        statuses: dict[int, str],
        version: str | None = None,
    ) -> list[dict[str, Any]]:
        result = []
        for contract in contracts:
            if contract.protocol.get("kind") != "standard_api_effects":
                continue
            for transition in contract.protocol.get("transitions", []):
                status = evaluate(transition["when"], arguments, returned, known)
                if (
                    not contract.effects_trusted
                    or contract.verification.get("effect_strength") == "may"
                ) and status != "does_not_apply":
                    status = "unknown"
                async_effect = any(
                    a.get("kind")
                    in {
                        "start_callback",
                        "wait_callback_completion",
                        "release_join_handle",
                        "request_cancellation",
                    }
                    for a in transition.get("actions", [])
                )
                if (
                    contract.role in {"lock", "unlock"}
                    or async_effect
                    or sum(
                        c.role == contract.role and c.carrier == contract.carrier for c in contracts
                    )
                    > 1
                ) and status != "does_not_apply":
                    # A partially verified recovery branch cannot regain
                    # authority through an inherited standard transition.
                    effect = statuses[id(contract)]
                    if effect != "applies":
                        status = effect
                actions = []
                for action in transition.get("actions", []):
                    resolved = {"kind": action["kind"]}
                    if "lock_mode" in action:
                        mode = action["lock_mode"]
                        resolved["lock_mode"] = (
                            mode
                            if contract.effects_trusted
                            and isinstance(mode, str)
                            and mode in {"shared", "exclusive"}
                            else "unknown"
                        )
                    for key in ("object", "old", "new", "callback", "context"):
                        if key in action:
                            binding = ObjectBinding.from_value(action[key])
                            resolved[key] = binding.resolve(arguments, returned)
                    actions.append(resolved)
                if version is None:
                    version = self.version
                result.append(
                    {
                        "when": transition["when"],
                        "applicability": status,
                        "actions": actions,
                        "source": contract.source,
                        "verification": contract.verification,
                        "contract_version": version,
                    }
                )
        return result

    def allocation_extent(self, name: str, arguments: list[str]) -> str:
        from .call_context import current_callee_usr

        expressions = set()
        # Effect-granting summary: resolve the current native callee identity
        # exactly like match_call (call map, then the entry symbol); with no
        # identity knowledge anywhere the lookup stays name-level under the
        # registry's ambiguity rules.
        for contract in self.find_for_call(name, usr=current_callee_usr(self, name)):
            if (
                not contract.effects_trusted
                or contract.verification.get("effect_strength") == "may"
            ):
                continue
            parts: list[str] = []
            for ref in contract.protocol.get("allocation_extent", []):
                if ref.get("kind") == "literal":
                    value = str(ref["value"])
                else:
                    value = ObjectBinding.from_value(ref).resolve(arguments)
                if not value:
                    parts = []
                    break
                parts.append(value)
            if parts:
                expressions.add(" * ".join(parts))
        return next(iter(expressions)) if len(expressions) == 1 else ""

    def reallocation_input(self, name: str, arguments: list[str]) -> str:
        objects = {
            action.get("object") or action.get("old")
            for transition in self.resolved_transitions(name, arguments)
            for action in transition["actions"]
            if action["kind"] in {"preserve", "replace"}
        }
        objects.discard("")
        return str(next(iter(objects))) if len(objects) == 1 else ""

    def reallocation_failure_preservation(self, name: str, arguments: list[str]) -> str:
        old = self.reallocation_input(name, arguments)
        transitions = self.resolved_transitions(
            name, arguments, "$failed", facts={"$failed": None, old: {"non_null_identity": old}}
        )
        statuses = [
            t["applicability"]
            for t in transitions
            if any(a["kind"] == "preserve" for a in t["actions"])
        ]
        if "applies" in statuses:
            return "applies"
        return "does_not_apply" if statuses and set(statuses) == {"does_not_apply"} else "unknown"

    def resolve_object(self, name: str, role: str, arguments: list[str], returned: str = "") -> str:
        objects = {
            c.object
            for c in self.match_call(name, role, arguments, returned)
            if c.applicability != "does_not_apply" and c.object
        }
        return next(iter(objects)) if len(objects) == 1 else ""

    def release_status(
        self,
        acquire: str,
        release: str,
        arguments: list[str],
        *,
        acquired_object: str,
        facts: Mapping[str, Any] | None = None,
        acquired_domain: str = "",
        acquired_family: str = "",
        object_resolver: Any = None,
        acquire_usr: str | None = None,
        release_usr: str | None = None,
    ) -> str:
        return self._release_effect(
            acquire,
            release,
            arguments,
            acquired_object,
            facts,
            acquired_domain,
            acquired_family,
            object_resolver,
            possible=False,
            acquire_usr=acquire_usr,
            release_usr=release_usr,
        )

    def _release_effect(
        self,
        acquire: str,
        release: str,
        arguments: list[str],
        acquired_object: str,
        facts: Mapping[str, Any] | None,
        acquired_domain: str,
        acquired_family: str,
        object_resolver: Any,
        *,
        possible: bool,
        normal_path: bool = False,
        acquire_usr: str | None = None,
        release_usr: str | None = None,
    ) -> str:
        from .call_context import current_call_values, current_callee_usr

        usrs = (
            current_callee_usr(self, acquire) if acquire_usr is None else acquire_usr,
            current_callee_usr(self, release) if release_usr is None else release_usr,
        )
        contracts = self.find_for_call(release, usr=usrs[1])
        known = dict(facts or {})
        # This query is made for an acquired object, so a null-tolerant release
        # can be evaluated without guessing the value of unrelated arguments.
        clean_acquired = re.sub(r"\s+", "", acquired_object)
        nonnegative_handle = (
            bool(clean_acquired)
            and not re.fullmatch(r"[-+]?\d+", clean_acquired)
            and any(
                c.role == "io_release"
                and isinstance(c.protocol, Mapping)
                and isinstance(c.protocol.get("handle_validity"), Mapping)
                and c.protocol["handle_validity"].get("kind") == "nonnegative"
                for c in contracts
            )
        )
        symbolic_acquired: Any = 0 if nonnegative_handle else object()
        known.setdefault(clean_acquired, symbolic_acquired)
        resolve = object_resolver or (lambda value: value)
        for argument in arguments:
            if resolve(argument) == acquired_object:
                known.setdefault(re.sub(r"\s+", "", argument), symbolic_acquired)
        known = {**current_call_values(self, release, arguments, ""), **known}
        if (
            normal_path
            and len(contracts) == 1
            and contracts[0].source == "builtin_defaults"
            and "normal_path_return" in contracts[0].verification
        ):
            known.setdefault("", contracts[0].verification["normal_path_return"])
        statuses = self._call_statuses(contracts, arguments, "", known)
        matches = []
        domain_mismatches = set()
        for contract in contracts:
            if (
                contract.role not in RELEASE_ROLES
                or resolve(contract.carrier.resolve(arguments, "")) != acquired_object
            ):
                continue
            if (
                contract.resource_family
                and acquired_family
                and contract.resource_family != acquired_family
            ):
                continue
            domain = contract.resource_domain.resolve(arguments) if contract.resource_domain else ""
            actual_domain = resolve(domain) if domain else ""
            if (contract.resource_domain and not domain) or actual_domain != acquired_domain:
                if self._allows_pair(acquire, release, usrs, release_variant=contract):
                    domain_mismatches.add(
                        "does_not_apply" if acquired_domain and domain else "unknown"
                    )
                continue
            status = statuses[id(contract)]
            if self._allows_pair(acquire, release, usrs, release_variant=contract):
                matches.append((status, contract.effects_trusted))
            elif contract.effects_trusted and status != "does_not_apply":
                # The actual arguments also fit a variant that does not authorize this pair.
                return "unknown"
            else:
                matches.append(("unknown", False))
        if not matches and domain_mismatches == {"does_not_apply"}:
            return "does_not_apply"
        return self._effect_result(matches, possible=possible)

    @staticmethod
    def _effect_result(matches: list[tuple[str, bool]], *, possible: bool) -> str:
        if any(status == "applies" for status, _ in matches):
            return "applies"
        if possible and ("unknown", True) in matches:
            return "possible"
        if matches and all(status == "does_not_apply" for status, _ in matches):
            return "does_not_apply"
        return "unknown"

    @staticmethod
    def calls_in_text(names: set[str], text: str) -> list[tuple[str, list[str]]]:
        """Read one call in context, or a straight sequence of complete call statements."""
        from .contract_compiler import closing, split_tokens

        tokens = code_tokens(text)
        spans = []
        for i in range(len(tokens) - 1):
            if tokens[i] in names and tokens[i + 1] == "(":
                end = closing(tokens, i + 1)
                if tokens[end] != ")":
                    return []
                spans.append((i, end))
        if len(spans) > 1:
            # A text fragment cannot establish that both sides of a branch,
            # nested expression, or short circuit will execute.
            cursor = 0
            for start, end in spans:
                if start != cursor:
                    return []
                cursor = end + 1
                if tokens[cursor : cursor + 1] == [";"]:
                    cursor += 1
                elif cursor != len(tokens):
                    return []
            if cursor != len(tokens):
                return []
        return [
            (tokens[start], ["".join(part) for part in split_tokens(tokens[start + 2 : end])])
            for start, end in spans
        ]

    @classmethod
    def call_arguments(cls, name: str, text: str) -> list[str] | None:
        calls = cls.calls_in_text({name}, text)
        return calls[0][1] if len(calls) == 1 else None

    def _text_effect(
        self, name: str, role: str, text: str, object_name: str, acquired: bool, *, possible: bool
    ) -> str:
        facts: dict[str, Any] = {}
        if acquired and object_name:
            clean_obj = re.sub(r"\s+", "", object_name)
            nonnegative_handle = (
                role == "io_release"
                and bool(clean_obj)
                and not re.fullmatch(r"[-+]?\d+", clean_obj)
                and any(
                    c.role == "io_release"
                    and isinstance(c.protocol, Mapping)
                    and isinstance(c.protocol.get("handle_validity"), Mapping)
                    and c.protocol["handle_validity"].get("kind") == "nonnegative"
                    for c in self.find(name, role)
                )
            )
            facts[clean_obj] = 0 if nonnegative_handle else object()
        matches = [
            (m.applicability, m.effects_trusted)
            for _, args in self.calls_in_text({name}, text)
            for m in self.match_call(name, role, args, facts=facts, normal_path=True)
            if not object_name or m.object == object_name
        ]
        return self._effect_result(matches, possible=possible)

    def effect_status(
        self, name: str, role: str, text: str, *, object_name: str = "", acquired: bool = False
    ) -> str:
        return self._text_effect(name, role, text, object_name, acquired, possible=False)

    def effect_possibility(
        self, name: str, role: str, text: str, *, object_name: str = "", acquired: bool = False
    ) -> str:
        return self._text_effect(name, role, text, object_name, acquired, possible=True)

    def _text_release(
        self,
        acquire: str,
        release: str,
        text: str,
        object_name: str,
        acquired_domain: str,
        acquired_family: str,
        object_resolver: Any,
        *,
        possible: bool,
    ) -> str:
        statuses = {
            self._release_effect(
                acquire,
                release,
                args,
                object_name,
                {},
                acquired_domain,
                acquired_family,
                object_resolver,
                possible=possible,
                normal_path=True,
            )
            for _, args in self.calls_in_text({release}, text)
        }
        for status in ("applies", "possible", "unknown", "does_not_apply"):
            if status in statuses:
                return status
        return "unknown"

    def release_possibility_in_text(
        self,
        acquire: str,
        release: str,
        text: str,
        object_name: str,
        *,
        acquired_domain: str = "",
        acquired_family: str = "",
        object_resolver: Any = None,
    ) -> str:
        return self._text_release(
            acquire,
            release,
            text,
            object_name,
            acquired_domain,
            acquired_family,
            object_resolver,
            possible=True,
        )

    def release_in_text(
        self,
        acquire: str,
        release: str,
        text: str,
        object_name: str,
        *,
        acquired_domain: str = "",
        acquired_family: str = "",
        object_resolver: Any = None,
    ) -> str:
        return self._text_release(
            acquire,
            release,
            text,
            object_name,
            acquired_domain,
            acquired_family,
            object_resolver,
            possible=False,
        )

    def acquisition_domain(self, name: str, text: str) -> tuple[str, str]:
        from .call_context import current_callee_usr

        arguments = self.call_arguments(name, text)
        if arguments is None:
            return "", ""
        values = {
            (c.resource_domain.resolve(arguments) if c.resource_domain else "", c.resource_family)
            for c in self.find_for_call(name, usr=current_callee_usr(self, name))
            if c.role in ACQUIRE_ROLES
        }
        return next(iter(values)) if len(values) == 1 else ("", "")

    def trace_calls(
        self, context: Mapping[str, Any], *, source_facts: Any = None
    ) -> list[dict[str, Any]]:
        """Auditable call-site resolutions against this frozen publication.

        The whole trace runs inside the caller's bound call context so each
        resolution carries the native callee USR of its own body; callers do
        not have to wrap this call themselves.
        """
        from .contract_compiler import read_source_facts

        from .build_scope import context_build_id, context_symbol_usr

        registry = _TraceRegistry(
            list(self.contracts),
            list(self.pairs),
            set(self.shadowed_symbols),
            context_build_id(context),
        )
        if source_facts is None:
            source_facts = read_source_facts(context, registry)
        events = []
        from .call_context import bind_call_context, call_values

        caller_usr = context_symbol_usr(context)
        source_hash = digest(code_tokens(str(context.get("code") or "")))
        with bind_call_context(context, registry, source_facts=source_facts):
            for ordinal, call in enumerate(source_facts.calls):
                known = call_values(source_facts, call)
                for role in sorted({c.role for c in registry.find(call.name)}):
                    for match in registry.match_call(
                        call.name, role, call.arguments, call.result, facts=known
                    ):
                        events.append(
                            {
                                **match.to_dict(),
                                "call_ordinal": ordinal,
                                "caller_usr": caller_usr,
                                "caller": context.get("index_name") or context.get("func_name"),
                                "file_path": context.get("file_path"),
                                "build_context_id": registry.build_context_id,
                                "arguments": call.arguments,
                                "returned": call.result,
                                "source_hash": source_hash,
                                "guard": call.guard,
                                "source_facts_complete": source_facts.complete,
                            }
                        )
        return events


class _TraceRegistry(ContractRegistry):
    """A private read view for one synchronous trace over a published registry."""

    @cached_property
    def version(self) -> str:
        return super().version

    @cached_property
    def by_name(self) -> dict[str, list[ApiContract]]:
        index: dict[str, list[ApiContract]] = {}
        for contract in self.contracts:
            index.setdefault(contract.symbol.name, []).append(contract)
        return index

    @cached_property
    def pairs_by_names(self) -> dict[tuple[str, str], list[ApiPair]]:
        index: dict[tuple[str, str], list[ApiPair]] = {}
        for pair in self.pairs:
            index.setdefault((pair.acquire.name, pair.release.name), []).append(pair)
        return index

    def _pairs_for(self, acquire: str, release: str) -> Iterable[ApiPair]:
        return self.pairs_by_names.get((acquire, release), ())

    def _named_contracts(self, name: str) -> Iterable[ApiContract]:
        return self.by_name.get(name, ())

    def for_context(self, context: Mapping[str, Any]) -> ContractRegistry:
        from .build_scope import context_build_id

        if self.build_context_id == context_build_id(context):
            return self
        return super().for_context(context)


def outward_contract(snapshot: Mapping[str, Any]) -> dict[str, Any]:
    """Only structured caller-visible behavior drives propagation, never prose."""
    contracts = []
    for raw in snapshot.get("interface_contracts", []) or []:
        if isinstance(raw, dict):
            contract = ApiContract.from_row(
                {
                    "contract": raw,
                    "kind": raw.get("role"),
                    "symbol_name": snapshot.get("func_name", ""),
                    "file_path": snapshot.get("file_path", ""),
                    "signature": snapshot.get("signature", ""),
                    "symbol_type": "macro" if snapshot.get("is_macro") else "function",
                }
            )
            if contract:
                contracts.append(contract.structural())

    def structure(value: Any) -> Any:
        if isinstance(value, dict):
            return {
                k: structure(v)
                for k, v in value.items()
                if k
                not in {
                    "description",
                    "summary",
                    "meaning",
                    "caller_obligations",
                    "constraints",
                    "condition",
                    "guard",
                    "notes",
                    "evidence",
                    "line",
                    "lines",
                    "start_line",
                    "end_line",
                }
            }
        if isinstance(value, list):
            return [structure(v) for v in value]
        return value

    return {
        "interface_contracts": sorted(contracts, key=digest),
        "parameters": structure(snapshot.get("parameters", [])),
        "return_values": structure(snapshot.get("return_values", [])),
        "effects": structure(
            [
                effect
                for effect in snapshot.get("effects", [])
                if isinstance(effect, dict) and effect.get("caller_visible") is True
            ]
        ),
    }
