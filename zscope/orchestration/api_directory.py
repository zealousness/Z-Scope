"""Assemble a non-executable C/C++ reference directory, separate from pair contracts."""

from __future__ import annotations

from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Iterable, Mapping

from ..config.api_directory import CATEGORIES, category_of, kinds_of
from .api_inventory import collect, digest
from .api_vocabulary import COOPERATIONS, RELATIONS, VOCABULARY

Row = dict[str, Any]


def _identity(api: Row) -> str:
    # A companion can supply evidence for the role of an otherwise identical
    # pure macro in just one build. Don't merge two different interpretations.
    if api.get("macro_form") == "pure" and api.get("heading"):
        role = api["heading"][:2]
    else:
        role = ()
    return digest(
        api["usr"],
        api["file"],
        api["line"],
        api["definition"],
        api["signature"],
        api.get("nested", []),
        api.get("calls", []),
        api.get("build_conditions", []),
        sorted(_identity(x) for x in api.get("aliases", [])),
        *role,
    )


def _public(api: Row) -> Row:
    copy = {
        k: api[k]
        for k in (
            "name",
            "usr",
            "file",
            "line",
            "column",
            "signature",
            "canonical_signature",
            "return_kind",
            "domain_index",
            "domain_name",
            "member_receiver",
            "returns",
            "entry_kind",
            "cpp_operation",
            "public",
            "parameters",
            "macro_form",
            "fixed_arguments",
            "added_arguments",
            "nested",
            "macro_names",
            "calls",
            "samples",
            "declaration_only",
            "missing_evidence",
            "object_names",
            "build_conditions",
            "local_only",
        )
        if k in api
    }
    definition = api["definition"]
    if api["entry_kind"] == "macro":
        copy["definition"] = definition
    else:
        copy["definition"] = definition[:1600]
        copy["excerpt"] = len(definition) > 1600
    copy.update(
        samples=list(api["samples"]),
        definition_id=_identity(api),
        caller_count=len(api["callers"]),
        build_context_id=api["build_context_id"],
        builds=[api["build_context_id"]],
    )
    return copy


def _merge(row: Row, api: Row) -> None:
    build = api["build_context_id"]
    if build not in row["builds"]:
        row["builds"].append(build)
    row["_callers"].update(api["callers"])
    row.setdefault("_generated", set()).update(api.get("generated_callers", {}))
    if api.get("caller_identity"):
        row.setdefault("_own", set()).add(api["caller_identity"])
    for sample in api["samples"]:
        if sample not in row["samples"] and len(row["samples"]) < 3:
            row["samples"].append(sample)
    row["missing_evidence"] = sorted(set(row["missing_evidence"]) & set(api["missing_evidence"]))


def _finish_member(api: Row) -> None:
    sources = [api, *api["aliases"]]
    own = {u for a in sources for u in a.pop("_own", set())}
    for s in sources:
        s["generated_caller_count"] = len(s.pop("_generated", set()))
        for own_id in own:
            s["_callers"].pop(own_id, None)
    alias_callers = {key for alias in api["aliases"] for key in alias["_callers"]}
    preferred = min(
        sources,
        key=lambda a: (
            -len(set(a["_callers"]) - alias_callers if a is api else a["_callers"]),
            "__" in a["name"],
            not a["public"],
            a["entry_kind"] != "macro",
            len(a["name"]),
            a["name"],
        ),
    )
    api["display_name"] = preferred["name"]
    api["entry_kinds"] = sorted({a["entry_kind"] for a in sources})
    api["caller_count"] = len({caller for a in sources for caller in a["_callers"]})
    for alias in api["aliases"]:
        alias["caller_count"] = len(alias["_callers"])
        api["_callers"].update(alias.pop("_callers"))


def _attach_public_entry(entries: Row, api: Row) -> None:
    """Join public spellings on a legacy resource card without repeating a
    header just because another TU also includes a private wrapper for it."""
    category, role, _ = api["heading"]
    implementation = {**api, "aliases": []}
    identity = _identity(implementation)
    if identity not in entries:
        entries[identity] = {
            **_public(implementation),
            "category": category,
            "role": role,
            "role_label": VOCABULARY[category][role][0],
            "_callers": {},
            "_by_alias": {},
        }
    target = entries[identity]
    _merge(target, api)
    aliases = target["_by_alias"]
    for alias in api["aliases"]:
        key = _identity(alias)
        if key not in aliases:
            aliases[key] = {**_public(alias), "_callers": {}}
        _merge(aliases[key], alias)


def _relation(kind: str, members: list[Row], category: str, stem: str) -> Row:
    ids = [m["definition_id"] for m in members]
    builds = sorted(set.intersection(*(set(m["builds"]) for m in members)))
    roles = [m["role"] for m in members]
    users = set.union(*(set(m["_callers"]) for m in members))
    shared = set.intersection(*(set(m["_callers"]) for m in members)) if len(ids) > 1 else set()
    key = digest("directory.relation.v1", category, stem, ids, roles, builds)
    basis = [f"{m['name']}（{m['role_label']}）" for m in members]
    if kind == "pair":
        objects = set.intersection(*(set(m.get("object_names", [])) for m in members))
        if objects:
            basis.append("共同引用 " + "、".join(sorted(objects)))
        elif any(m["declaration_only"] for m in members):
            basis.append("部分或全部接口仅见声明，配对按同组职责推断")
        elif not shared:
            basis.append("同组操作互补，未见共同调用者")
        else:
            basis.append("在同一函数中出现，尚未核实逐项对应")
    return {
        "id": key,
        "member_ids": ids,
        "roles": roles,
        "kind": kind,
        "builds": builds,
        "title": (" · " if kind == "cooperation" else " → " if "reset" in roles else " ↔ ").join(
            m["display_name"] for m in members
        ),
        "caller_count": len(users),
        "common_callers": len(shared),
        "scope": "catalog_only",
        "basis": " · ".join(basis),
    }


def _relations(category: str, name: str, members: list[Row]) -> list[Row]:
    roles: dict[str, list[Row]] = defaultdict(list)
    for member in members:
        roles[member["role"]].append(member)
    linked: set[str] = set()
    relations: list[Row] = []
    for pattern in RELATIONS[category].split():
        left, right = pattern.split(":")
        # Multiple possible partners without shared usage are listed separately.
        for a in roles[left]:
            viable = []
            for b in roles[right]:
                if not set(a["builds"]).intersection(b["builds"]):
                    continue
                if (
                    right == "unlock"
                    and left in {"read_lock", "write_lock"}
                    and any(
                        set(a["builds"]).intersection(s["builds"])
                        for s in roles[left.replace("_lock", "_unlock")]
                    )
                ):
                    continue
                if (
                    a.get("object_names")
                    and b.get("object_names")
                    and set(a["object_names"]).isdisjoint(b["object_names"])
                ):
                    gap = f"{a['name']} 与 {b['name']} 引用的固定对象不同，分开列出"
                    for m in (a, b):
                        if gap not in m["missing_evidence"]:
                            m["missing_evidence"].append(gap)
                    continue
                viable.append(b)
            # Overloads of one C++ class share a destructor. Keep a per-overload
            # definition and skip deleted or declaration-only constructors.
            if category == "cpp" and (a["declaration_only"] or "= delete" in a["definition"]):
                continue
            if len(viable) > 1 or (len(roles[left]) > 1 and category != "cpp"):
                siblings = [b for b in viable if ("__" in a["name"]) == ("__" in b["name"])]
                if len(siblings) == 1 and len(viable) > 1:
                    viable = siblings
                else:
                    viable = [b for b in viable if set(a["_callers"]).intersection(b["_callers"])]
            if len(viable) != 1:
                continue
            b = viable[0]
            if a.get("ambiguous") or b.get("ambiguous"):
                continue
            relations.append(_relation("pair", [a, b], category, name))
            linked.update((a["definition_id"], b["definition_id"]))
    for a in members:
        if a["definition_id"] not in linked:
            kind = "compound" if a.get("macro_form") == "compound" else "single"
            relations.append(_relation(kind, [a], category, name))
    relations.sort(
        key=lambda r: (
            -r["caller_count"],
            -r["common_callers"],
            "guard" not in r["roles"],
            r["kind"] == "single",
            r["roles"][0] in {"init", "try"},
            r["title"],
        )
    )
    for pattern in COOPERATIONS[category]:
        headings = pattern.split()
        if not all(len(roles[role]) == 1 for role in headings):
            continue
        family = [roles[role][0] for role in headings]
        objects = [set(m["object_names"]) for m in family if m.get("object_names")]
        if any(m.get("ambiguous") for m in family) or (objects and not set.intersection(*objects)):
            continue
        relation = _relation("cooperation", family, category, name)
        if relation["builds"]:
            relations.append(relation)
    return relations


def _group(category: str, name: str, members: list[Row]) -> Row:
    members.sort(key=lambda m: (-m["caller_count"], not m["public"], m["name"], m["definition_id"]))
    relations = _relations(category, name, members)
    callers: dict[str, str] = {}
    for member in members:
        callers.update(member.pop("_callers"))
    files = sorted(set(callers.values()))
    incomplete = all(
        api.get("ambiguous")
        or api.get("local_only")
        or (api["declaration_only"] and not api["caller_count"])
        for api in members
    )
    optional = incomplete or category == "custom"
    # Common string/copy shims belong in the browsable index. They never get a
    # dedicated model request solely on account of their name or popularity.
    specific = {
        api["definition_id"]
        for api in members
        if not api["declaration_only"]
        and len(api["definition"].strip().split(";")) >= 3
        and api["caller_count"] >= 2
        and "__" not in api["name"]
        and (
            "->" in api["definition"]
            or any(n in api["name"] for n in ("_alloc", "_file_", "_mem_", "serialize"))
        )
    }
    if category == "data":
        relations.sort(key=lambda r: not bool(specific.intersection(r["member_ids"])))
    featured = not optional and (
        bool(specific)
        if category == "data"
        else (
            any(r["kind"] != "single" for r in relations)
            or any(m["caller_count"] >= 2 and m["public"] for m in members)
        )
    )
    return {
        "scope": "catalog_only",
        "category": category,
        "name": name,
        "id": "api-" + digest([r["id"] for r in sorted(relations, key=lambda t: t["id"])]),
        "status": "suggestion" if optional else "directory",
        "featured": featured,
        "category_label": CATEGORIES[category],
        "entry_kinds": sorted({k for m in members for k in m["entry_kinds"]}),
        "interfaces": members,
        "relations": relations,
        "caller_count": len(callers),
        "common_callers": max(r["common_callers"] for r in relations),
        "file_count": len(files),
        "module_count": len({str(Path(f).parent) for f in files}),
        "missing_evidence": sorted({v for m in members for v in m["missing_evidence"]}),
    }


def assemble(
    builds: Iterable[tuple[str, list[Row]]], previous: list[Row]
) -> tuple[list[Row], dict[str, Row], Row]:
    existing: dict[tuple[str, str], str] = {}
    for card in previous:
        for api in card.get("interfaces", []):
            for variant in api.get("variants") or [api]:
                if "build_context_id" in variant and "usr" in variant:
                    existing[variant["build_context_id"], variant["usr"]] = card["id"]
    unified: dict[str, Row] = {}
    attached: dict[str, Row] = {}
    folded: set[str] = set()
    forms: dict[str, str] = {}
    independent: set[str] = set()
    aliases: set[str] = set()
    per_build: dict[tuple[str, str, tuple[str, ...]], set[str]] = defaultdict(set)
    definitions: dict[tuple[str, str], set[str]] = defaultdict(set)
    for build, apis in builds:
        local: dict[tuple[str, str], list[str]] = defaultdict(list)
        for api in apis:
            if api.get("folded") or not api.get("heading"):
                continue
            category, role, stem = api["heading"]
            old_id = existing.get((build, api["usr"]))
            identity = _identity(api)
            if identity not in unified:
                copy = _public(api)
                copy.update(
                    category=category,
                    role=role,
                    role_label=VOCABULARY[category][role][0],
                    _callers={},
                )
                copy["aliases"] = [
                    {**_public(a), "_callers": {}} for a in sorted(api["aliases"], key=_identity)
                ]
                unified[identity] = copy
                folded.update(a["definition_id"] for a in copy["aliases"])
                for source in (copy, *copy["aliases"]):
                    if source["entry_kind"] == "macro":
                        forms[source["definition_id"]] = source["macro_form"]
                        (independent if source is copy else aliases).add(source["definition_id"])
            current = unified[identity]
            _merge(current, api)
            for alias, original in zip(current["aliases"], sorted(api["aliases"], key=_identity)):
                _merge(alias, original)
            if old_id:
                if "macro_form" in api or api["aliases"]:
                    _attach_public_entry(attached.setdefault(old_id, {}), api)
                continue
            if api["entry_kind"] == "macro" and any(
                "重定义" in gap for gap in api["missing_evidence"]
            ):
                current["ambiguous"] = True
            local[category, stem].append(identity)
            if not api["declaration_only"]:
                definitions[category, api["usr"]].add(identity)
        for (category, stem), ids in local.items():
            per_build[category, stem, tuple(sorted(set(ids)))].add(build)

    # A call in a client TU usually only sees the header. Attribute that use to
    # a unique implementation of the same Clang symbol, never to a homonym or
    # to every build variant. A declaration is not an implementation build.
    for entry in unified.values():
        if not entry["declaration_only"]:
            continue
        candidates = definitions[entry["category"], entry["usr"]]
        if len(candidates) != 1:
            continue
        impl = unified[next(iter(candidates))]
        by_id = {alias["definition_id"]: alias for alias in impl["aliases"]}
        if any(alias["definition_id"] not in by_id for alias in entry["aliases"]):
            # A client-only macro must remain visible even when its callee is
            # implemented in another TU without the public wrapper.
            continue
        entry["_resolved"] = True
        for alias in entry["aliases"]:
            target = by_id[alias["definition_id"]]
            target["_callers"].update(alias["_callers"])
            target["_generated"].update(alias["_generated"])
            target["builds"] = sorted(set(target["builds"] + alias["builds"]))
        impl["_callers"].update(entry["_callers"])
        impl["_generated"].update(entry["_generated"])
        impl.setdefault("declaration_builds", []).extend(entry["builds"])
        for sample in entry["samples"]:
            if sample not in impl["samples"] and len(impl["samples"]) < 3:
                impl["samples"].append(sample)
    for entry in unified.values():
        _finish_member(entry)

    # Only collapse equivalent variants. Header-only declarations in other TUs
    # must never manufacture a separate pair when the implementation is present.
    result = []
    seen: dict[tuple[str, str], list[set[str]]] = defaultdict(list)
    projected = []
    for category, name, build_ids in per_build:
        chosen = tuple(i for i in build_ids if not unified[i].get("_resolved"))
        projected.append((category, name, chosen))
    for category, name, chosen in sorted(projected, key=lambda x: (-len(x[2]), x)):
        if not chosen:
            continue
        candidate = set(chosen)
        for other in seen[category, name]:
            if not (candidate & other):
                continue
            # Two translation units can each implement a different member of
            # the same public header. Conflicting definitions stay separate.
            if {unified[i]["name"] for i in candidate - other} & {
                unified[i]["name"] for i in other - candidate
            }:
                continue
            other.update(candidate)
            break
        else:
            seen[category, name].append(candidate)
    for (category, name), sets in seen.items():
        for ids_in_group in sets:
            members = [dict(unified[i]) for i in sorted(ids_in_group)]
            if category == "custom" and len({m["name"] for m in members}) < 2:
                continue
            result.append(_group(category, name, members))
    # The same template definition may also be emitted for each instantiation.
    # Keep the concrete signatures searchable without repeating the public API.
    templates = {
        (g["category"], g["name"]): {(m["file"], m["line"]) for m in g["interfaces"]}
        for g in result
        if "::" in g["name"] and "<" not in g["name"]
    }
    for group in result:
        if "::" in group["name"] and "<" in group["name"]:
            generic = group["name"].partition("<")[0]
            base = templates.get((group["category"], generic), set())
            if all((m["file"], m["line"]) in base for m in group["interfaces"]):
                group["featured"] = False
                group["instantiation_of"] = generic
    result.sort(
        key=lambda g: (
            -g["caller_count"],
            -g["common_callers"],
            -g["file_count"],
            -g["module_count"],
            g["name"],
            g["id"],
        )
    )
    aux: dict[str, Row] = {}
    for key, entries in attached.items():
        for row in entries.values():
            row["aliases"] = list(row.pop("_by_alias").values())
            row["macro_names"] = sorted(
                {a["name"] for a in row["aliases"] if a["entry_kind"] == "macro"}
            )
            _finish_member(row)
        aux[key] = {
            "public_entries": [
                {k: v for k, v in row.items() if not k.startswith("_")} for row in entries.values()
            ]
        }
    stats = {
        "category_counts": dict(Counter(category_of(g) for g in [*previous, *result])),
        "groups": len(result),
        "relations": sum(len(g["relations"]) for g in result),
        "featured": sum(g["featured"] for g in result),
        "folded": len(folded),
        "independent_macros": len(independent),
        "macro_aliases": len(aliases),
        "compound_macros": sum(form == "compound" for form in forms.values()),
        "macro_forms": dict(Counter(forms.values())),
        "entry_counts": dict(
            Counter(
                k
                for g in [*previous, *result]
                for k in kinds_of(g, aux.get(g["id"], {}).get("public_entries"))
            )
        ),
    }
    return result, aux, stats


def build_directory(
    root: Path,
    index: Any,
    builds: Iterable[str],
    summaries: Mapping[tuple[str, str], Row],
    resources: Row,
    *,
    client: Any = None,
    progress: Any = None,
) -> Row:
    from .api_explanations import explain

    gaps: list[str] = []
    previous = [*resources.get("resource_groups", []), *resources.get("recommended_groups", [])]
    cards, auxiliary, stats = assemble(collect(root, index, builds, summaries, gaps), previous)
    stats["coverage_gaps"] = gaps
    stats["model"] = explain(cards, client, root, progress)
    return {
        "schema": "zscope.api-directory.v1",
        "scope": "catalog_only",
        "groups": cards,
        "details": auxiliary,
        "summary": stats,
    }
