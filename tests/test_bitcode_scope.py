import shutil
import subprocess
from pathlib import Path

import pytest

from zscope.config.function_entry import FunctionEntry
from zscope.retrieval.bitcode_scope import (
    BitcodeScopeConfig,
    BitcodeSymbols,
    EntryBitcodeSelector,
    LlvmNmSymbolReader,
)
from zscope.retrieval.knowledge_db import KnowledgeDB


def test_llvm_nm_batch_preserves_legacy_symbol_sets(tmp_path: Path) -> None:
    llvm_as, llvm_nm = shutil.which("llvm-as"), shutil.which("llvm-nm")
    if not llvm_as or not llvm_nm:
        pytest.skip("requires LLVM tools")
    path = tmp_path / "symbols.bc"
    subprocess.run(
        [llvm_as, "-o", str(path), "-"],
        text=True,
        input=(
            "@weak_global = extern_weak global i32\n"
            "@weak_ref = global ptr @weak_global\n"
            "@weak_data = weak global i32 7\n"
            "@common_data = common global i32 0\n"
            "@local_data = internal global i32 3\n"
            "declare extern_weak i32 @weak_func()\n"
            "declare i32 @undefined_func()\n"
            "define weak i32 @weak_def() {\n"
            "  %local = load i32, ptr @local_data\n"
            "  %weak = call i32 @weak_func()\n"
            "  %regular = call i32 @undefined_func()\n"
            "  ret i32 %regular\n"
            "}\n"
            "define i32 @strong_func() { ret i32 0 }\n"
        ),
        check=True,
    )
    symbols = LlvmNmSymbolReader(llvm_nm).read_symbols_batch([path])[path]
    for actual, flags, external in (
        (symbols.defined, ["--defined-only"], False),
        (symbols.undefined, ["--undefined-only"], False),
        (symbols.external_defined, ["--defined-only", "--extern-only"], True),
    ):
        output = subprocess.check_output([llvm_nm, *flags, str(path)], text=True)
        expected = {
            fields[-1] for line in output.splitlines() if (fields := line.split())
            if not external or fields[-2] in {"T", "D", "B", "R", "S", "G"}
        }
        assert actual == expected
    assert symbols.undefined == {"weak_global", "weak_func", "undefined_func"}
    typed = LlvmNmSymbolReader._parse_symbols(" v weak_object\n-------- V weak_definition\n-------- u unique\n")
    assert typed.undefined == {"weak_object"}
    assert typed.defined == {"weak_definition", "unique"}


def _touch(path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("int x;\n", encoding="utf-8")
    return path


def test_entry_scope_selects_reachable_translation_units(tmp_path: Path) -> None:
    project = tmp_path / "project"
    source_root = project
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    db.insert_function("entry", "src/entry.c", 1, 5)
    db.insert_function("helper", "src/helper.c", 1, 5)
    db.insert_function("unused", "src/unused.c", 1, 5)
    db.insert_call_edge("entry", "src/entry.c", "helper", "src/helper.c", 3)

    entry_bc = _touch(tmp_path / "bc" / "entry.bc")
    helper_bc = _touch(tmp_path / "bc" / "helper.bc")
    unused_bc = _touch(tmp_path / "bc" / "unused.bc")
    bc_to_src = {
        entry_bc: source_root / "src" / "entry.c",
        helper_bc: source_root / "src" / "helper.c",
        unused_bc: source_root / "src" / "unused.c",
    }

    selector = EntryBitcodeSelector(
        db=db,
        source_root=source_root,
        project_root=project,
        config=BitcodeScopeConfig(mode="entry", entry_depth=2, symbol_closure=False),
    )

    selected, plan = selector.select(
        group_name="default",
        candidate_bcs=[entry_bc, helper_bc, unused_bc],
        bc_to_src=bc_to_src,
        entries=["entry"],
    )

    assert selected == [entry_bc.resolve(), helper_bc.resolve()]
    assert "entry" in plan.reachable_functions
    assert "helper" in plan.reachable_functions
    assert all("unused" not in path for path in plan.selected_bcs)
    db.close()


def test_symbol_closure_adds_provider_bitcode(tmp_path: Path) -> None:
    project = tmp_path / "project"
    source_root = project
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    db.insert_function("entry", "src/entry.c", 1, 5)

    entry_bc = _touch(tmp_path / "bc" / "entry.bc")
    provider_bc = _touch(tmp_path / "bc" / "provider.bc")
    bc_to_src = {
        entry_bc: source_root / "src" / "entry.c",
        provider_bc: source_root / "src" / "provider.c",
    }

    class FakeSymbolReader:
        def read_symbols(self, bc_path: Path) -> BitcodeSymbols:
            if bc_path.name == "entry.bc":
                return BitcodeSymbols(defined={"entry"}, undefined={"helper_global"})
            if bc_path.name == "provider.bc":
                return BitcodeSymbols(defined={"helper_global"}, undefined=set())
            return BitcodeSymbols()

    selector = EntryBitcodeSelector(
        db=db,
        source_root=source_root,
        project_root=project,
        config=BitcodeScopeConfig(mode="entry", entry_depth=1, symbol_closure=True),
        symbol_reader=FakeSymbolReader(),
    )

    selected, plan = selector.select(
        group_name="default",
        candidate_bcs=[entry_bc, provider_bc],
        bc_to_src=bc_to_src,
        entries=["entry"],
    )

    assert selected == [entry_bc.resolve(), provider_bc.resolve()]
    assert len(plan.symbol_closure_added) == 1
    assert plan.symbol_closure_added[0].endswith("/provider.bc")
    db.close()


def test_symbol_closure_reuses_selector_symbol_cache(tmp_path: Path) -> None:
    project = tmp_path / "project"
    source_root = project
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    db.insert_function("entry", "src/entry.c", 1, 5)

    entry_bc = _touch(tmp_path / "bc" / "entry.bc")
    provider_bc = _touch(tmp_path / "bc" / "provider.bc")
    bc_to_src = {
        entry_bc: source_root / "src" / "entry.c",
        provider_bc: source_root / "src" / "provider.c",
    }
    read_counts = {"entry.bc": 0, "provider.bc": 0}

    class FakeSymbolReader:
        def read_symbols(self, bc_path: Path) -> BitcodeSymbols:
            read_counts[bc_path.name] += 1
            if bc_path.name == "entry.bc":
                return BitcodeSymbols(defined={"entry"}, undefined={"helper_global"})
            if bc_path.name == "provider.bc":
                return BitcodeSymbols(defined={"helper_global"}, undefined=set())
            return BitcodeSymbols()

    selector = EntryBitcodeSelector(
        db=db,
        source_root=source_root,
        project_root=project,
        config=BitcodeScopeConfig(mode="entry", entry_depth=1, symbol_closure=True),
        symbol_reader=FakeSymbolReader(),
    )

    for _ in range(2):
        selected, _plan = selector.select(
            group_name="default",
            candidate_bcs=[entry_bc, provider_bc],
            bc_to_src=bc_to_src,
            entries=["entry"],
        )
        assert selected == [entry_bc.resolve(), provider_bc.resolve()]

    assert read_counts == {"entry.bc": 1, "provider.bc": 1}
    db.close()


def test_entry_file_path_hint_selects_matching_bitcode(tmp_path: Path) -> None:
    project = tmp_path / "project"
    source_root = project
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    hinted_bc = _touch(tmp_path / "bc" / "hinted.bc")
    other_bc = _touch(tmp_path / "bc" / "other.bc")
    bc_to_src = {
        hinted_bc: source_root / "src" / "hinted.c",
        other_bc: source_root / "src" / "other.c",
    }

    selector = EntryBitcodeSelector(
        db=db,
        source_root=source_root,
        project_root=project,
        config=BitcodeScopeConfig(mode="entry", entry_depth=1, symbol_closure=False),
    )

    selected, plan = selector.select(
        group_name="default",
        candidate_bcs=[hinted_bc, other_bc],
        bc_to_src=bc_to_src,
        entries=[FunctionEntry("entry", file_path="src/hinted.c")],
    )

    assert selected == [hinted_bc.resolve()]
    assert plan.unresolved_entries == ["entry"]
    db.close()


def test_entry_file_path_hint_disambiguates_duplicate_function_names(tmp_path: Path) -> None:
    project = tmp_path / "project"
    source_root = project
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    db.insert_function("A", "src/pool/normal/A.c", 1, 5)
    db.insert_function("A", "src/pool/compat/A.c", 1, 5)

    normal_bc = _touch(tmp_path / "bc" / "normal_A.bc")
    compat_bc = _touch(tmp_path / "bc" / "compat_A.bc")
    bc_to_src = {
        normal_bc: source_root / "src" / "pool" / "normal" / "A.c",
        compat_bc: source_root / "src" / "pool" / "compat" / "A.c",
    }

    selector = EntryBitcodeSelector(
        db=db,
        source_root=source_root,
        project_root=project,
        config=BitcodeScopeConfig(mode="entry", entry_depth=1, symbol_closure=False),
    )

    selected, plan = selector.select(
        group_name="default",
        candidate_bcs=[normal_bc, compat_bc],
        bc_to_src=bc_to_src,
        entries=[FunctionEntry("A", file_path="src/pool/compat/A.c")],
    )

    assert selected == [compat_bc.resolve()]
    selected_sources = [path.replace("\\", "/") for path in plan.selected_sources]
    assert any(path.endswith("src/pool/compat/A.c") for path in selected_sources)
    assert not any(path.endswith("src/pool/normal/A.c") for path in selected_sources)
    db.close()


def test_entry_clustering_merges_overlapping_entry_scopes(tmp_path: Path) -> None:
    project = tmp_path / "project"
    source_root = project
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    db.insert_function("api_a", "src/api.c", 1, 10)
    db.insert_function("api_b", "src/api.c", 12, 20)
    db.insert_function("helper", "src/helper.c", 1, 5)
    db.insert_function("api_c", "src/other.c", 1, 10)
    db.insert_call_edge("api_a", "src/api.c", "helper", "src/helper.c", 3)
    db.insert_call_edge("api_b", "src/api.c", "helper", "src/helper.c", 14)

    api_bc = _touch(tmp_path / "bc" / "api.bc")
    helper_bc = _touch(tmp_path / "bc" / "helper.bc")
    other_bc = _touch(tmp_path / "bc" / "other.bc")
    bc_to_src = {
        api_bc: source_root / "src" / "api.c",
        helper_bc: source_root / "src" / "helper.c",
        other_bc: source_root / "src" / "other.c",
    }

    selector = EntryBitcodeSelector(
        db=db,
        source_root=source_root,
        project_root=project,
        config=BitcodeScopeConfig(mode="entry", entry_depth=1, symbol_closure=False),
    )

    clusters = selector.cluster_entries(
        group_prefix="entry_cluster",
        candidate_bcs=[api_bc, helper_bc, other_bc],
        bc_to_src=bc_to_src,
        entries=["api_a", "api_b", "api_c"],
    )

    assert len(clusters) == 2
    by_entries = {tuple(cluster.plan.entries): cluster for cluster in clusters}
    assert ("api_a", "api_b") in by_entries
    assert ("api_c",) in by_entries
    assert {path.name for path in by_entries[("api_a", "api_b")].selected_bcs} == {
        "api.bc",
        "helper.bc",
    }
    db.close()


def test_entry_clustering_cost_merge_revisits_ordered_singletons(tmp_path: Path) -> None:
    project = tmp_path / "project"
    source_root = project
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    db.insert_function("api_a", "src/a.c", 1, 10)
    db.insert_function("api_b", "src/b.c", 1, 10)
    db.insert_function("api_c", "src/common.c", 1, 10)
    db.insert_function("common_func", "src/common.c", 20, 30)
    db.insert_call_edge("api_a", "src/a.c", "common_func", "src/common.c", 3)
    db.insert_call_edge("api_b", "src/b.c", "common_func", "src/common.c", 3)
    db.insert_call_edge("api_c", "src/common.c", "api_a", "src/a.c", 3)
    db.insert_call_edge("api_c", "src/common.c", "api_b", "src/b.c", 4)

    a_bc = _touch(tmp_path / "bc" / "a.bc")
    b_bc = _touch(tmp_path / "bc" / "b.bc")
    common_bc = _touch(tmp_path / "bc" / "common.bc")
    bc_to_src = {
        a_bc: source_root / "src" / "a.c",
        b_bc: source_root / "src" / "b.c",
        common_bc: source_root / "src" / "common.c",
    }

    selector = EntryBitcodeSelector(
        db=db,
        source_root=source_root,
        project_root=project,
        config=BitcodeScopeConfig(mode="entry", entry_depth=1, symbol_closure=False),
    )

    clusters = selector.cluster_entries(
        group_prefix="entry_cluster",
        candidate_bcs=[a_bc, b_bc, common_bc],
        bc_to_src=bc_to_src,
        entries=["api_a", "api_b", "api_c"],
    )

    legacy_scopes = [
        {"a.bc", "common.bc"},
        {"b.bc", "common.bc"},
        {"a.bc", "b.bc", "common.bc"},
    ]
    legacy_clusters = []
    for scope in legacy_scopes:
        best_idx = -1
        best_overlap = 0.0
        for idx, cluster in enumerate(legacy_clusters):
            overlap = len(cluster & scope) / len(cluster | scope)
            if overlap >= 0.6 and overlap > best_overlap:
                best_idx = idx
                best_overlap = overlap
        if best_idx >= 0:
            legacy_clusters[best_idx].update(scope)
        else:
            legacy_clusters.append(set(scope))

    assert len(legacy_clusters) == 2
    assert len(clusters) == 1
    assert clusters[0].plan.entries == ["api_a", "api_b", "api_c"]
    assert {path.name for path in clusters[0].selected_bcs} == {"a.bc", "b.bc", "common.bc"}
    assert set(clusters[0].plan.reachable_functions) >= {"api_a", "api_b", "api_c"}
    assert clusters[0].plan.unresolved_entries == []
    cost_bias = 2
    legacy_cost = sum(cost_bias + len(cluster) ** 2 for cluster in legacy_clusters)
    new_cost = cost_bias + len(clusters[0].selected_bcs) ** 2
    assert new_cost < legacy_cost
    db.close()


def test_entry_clustering_merges_contained_scope_below_jaccard_threshold(tmp_path: Path) -> None:
    project = tmp_path / "project"
    source_root = project
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    db.insert_function("small_entry", "src/common.c", 1, 10)
    db.insert_function("large_entry", "src/large.c", 1, 10)
    db.insert_call_edge("large_entry", "src/large.c", "small_entry", "src/common.c", 3)
    for idx in range(8):
        name = f"helper_{idx}"
        db.insert_function(name, f"src/helper_{idx}.c", 1, 10)
        db.insert_call_edge("large_entry", "src/large.c", name, f"src/helper_{idx}.c", idx + 4)

    candidate_bcs = []
    bc_to_src = {}
    common_bc = _touch(tmp_path / "bc" / "common.bc")
    large_bc = _touch(tmp_path / "bc" / "large.bc")
    candidate_bcs.extend([common_bc, large_bc])
    bc_to_src[common_bc] = source_root / "src" / "common.c"
    bc_to_src[large_bc] = source_root / "src" / "large.c"
    for idx in range(8):
        bc = _touch(tmp_path / "bc" / f"helper_{idx}.bc")
        candidate_bcs.append(bc)
        bc_to_src[bc] = source_root / "src" / f"helper_{idx}.c"

    selector = EntryBitcodeSelector(
        db=db,
        source_root=source_root,
        project_root=project,
        config=BitcodeScopeConfig(mode="entry", entry_depth=1, symbol_closure=False),
    )

    clusters = selector.cluster_entries(
        group_prefix="entry_cluster",
        candidate_bcs=candidate_bcs,
        bc_to_src=bc_to_src,
        entries=["small_entry", "large_entry"],
    )

    assert len(clusters) == 1
    assert clusters[0].plan.entries == ["small_entry", "large_entry"]
    assert {path.name for path in clusters[0].selected_bcs} == {
        "common.bc",
        "large.bc",
        *(f"helper_{idx}.bc" for idx in range(8)),
    }
    db.close()


def test_entry_clustering_seed_selection_skips_symbol_closure(tmp_path: Path) -> None:
    project = tmp_path / "project"
    source_root = project
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    db.insert_function("api_a", "src/api.c", 1, 10)
    db.insert_function("api_b", "src/api.c", 12, 20)
    db.insert_function("helper", "src/helper.c", 1, 5)
    db.insert_call_edge("api_a", "src/api.c", "helper", "src/helper.c", 3)
    db.insert_call_edge("api_b", "src/api.c", "helper", "src/helper.c", 14)

    api_bc = _touch(tmp_path / "bc" / "api.bc")
    helper_bc = _touch(tmp_path / "bc" / "helper.bc")
    provider_bc = _touch(tmp_path / "bc" / "provider.bc")
    bc_to_src = {
        api_bc: source_root / "src" / "api.c",
        helper_bc: source_root / "src" / "helper.c",
        provider_bc: source_root / "src" / "provider.c",
    }

    selector = EntryBitcodeSelector(
        db=db,
        source_root=source_root,
        project_root=project,
        config=BitcodeScopeConfig(mode="entry", entry_depth=1, symbol_closure=True),
    )
    closure_calls = []

    def record_symbol_closure(selected_bcs, all_bcs, bc_to_src):
        closure_calls.append({path.name for path in selected_bcs})
        return set()

    selector._expand_symbol_closure = record_symbol_closure

    clusters = selector.cluster_entries(
        group_prefix="entry_cluster",
        candidate_bcs=[api_bc, helper_bc, provider_bc],
        bc_to_src=bc_to_src,
        entries=["api_a", "api_b"],
    )

    assert len(clusters) == 1
    assert closure_calls == [{"api.bc", "helper.bc"}]
    db.close()


def test_entry_seed_dependency_cache_reuses_bc_dependency_result(tmp_path: Path) -> None:
    project = tmp_path / "project"
    source_root = project
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    db.insert_function("entry", "src/entry.c", 1, 5)
    db.insert_function("helper", "src/helper.c", 1, 5)
    db.insert_call_edge("entry", "src/entry.c", "helper", "src/helper.c", 3)

    entry_bc = _touch(tmp_path / "bc" / "entry.bc")
    helper_bc = _touch(tmp_path / "bc" / "helper.bc")
    bc_to_src = {
        entry_bc: source_root / "src" / "entry.c",
        helper_bc: source_root / "src" / "helper.c",
    }
    original_get_callees = db.get_callees
    call_count = {"entry": 0}

    def counting_get_callees(func_name, *args, **kwargs):
        if func_name == "entry":
            call_count["entry"] += 1
        return original_get_callees(func_name, *args, **kwargs)

    db.get_callees = counting_get_callees

    selector = EntryBitcodeSelector(
        db=db,
        source_root=source_root,
        project_root=project,
        config=BitcodeScopeConfig(mode="entry", entry_depth=1, symbol_closure=False),
    )

    for _ in range(2):
        clusters = selector.cluster_entries(
            group_prefix="entry_cluster",
            candidate_bcs=[entry_bc, helper_bc],
            bc_to_src=bc_to_src,
            entries=["entry"],
        )
        assert len(clusters) == 1
        assert {path.name for path in clusters[0].selected_bcs} == {"entry.bc", "helper.bc"}

    assert call_count["entry"] == 1
    db.close()


def test_entry_clustering_precomputes_pool_maps_once_per_candidate(tmp_path: Path) -> None:
    project = tmp_path / "project"
    source_root = project
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    entries = []
    candidate_bcs = []
    bc_to_src = {}

    for idx in range(12):
        name = f"entry_{idx}"
        rel_path = f"src/pool/normal/{name}.c"
        db.insert_function(name, rel_path, 1, 5)
        bc = _touch(tmp_path / "bc" / f"{name}.bc")
        candidate_bcs.append(bc)
        bc_to_src[bc] = source_root / rel_path
        entries.append(name)

    for idx in range(20):
        pool = "compat" if idx % 2 else "normal"
        bc = _touch(tmp_path / "bc" / f"decoy_{idx}.bc")
        candidate_bcs.append(bc)
        bc_to_src[bc] = source_root / "src" / "pool" / pool / f"decoy_{idx}.c"

    selector = EntryBitcodeSelector(
        db=db,
        source_root=source_root,
        project_root=project,
        config=BitcodeScopeConfig(mode="entry", entry_depth=0, symbol_closure=False),
    )
    counts = {"pool": 0, "conflicts": 0}

    class CountingClassifier:
        def pool_for_source(self, source_path):
            counts["pool"] += 1
            text = source_path.as_posix() if source_path else ""
            if "/normal/" in text:
                return "normal"
            if "/compat/" in text:
                return "compat"
            return ""

        def shared_conflicts_for_source(self, source_path):
            counts["conflicts"] += 1
            return set()

    selector.pool_classifier = CountingClassifier()

    clusters = selector.cluster_entries(
        group_prefix="entry_cluster",
        candidate_bcs=candidate_bcs,
        bc_to_src=bc_to_src,
        entries=entries,
    )

    assert len(clusters) == len(entries)
    assert counts == {"pool": len(candidate_bcs), "conflicts": len(candidate_bcs)}
    db.close()


def test_entry_clustering_applies_the_byte_limit_to_merges_and_full_fallback(tmp_path: Path) -> None:
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    for name in ("a", "b", "common"):
        db.insert_function(name, f"{name}.c", 1, 2)
    for name in ("a", "b"):
        db.insert_call_edge(name, f"{name}.c", "common", "common.c", 1)
    compiled = {}
    for name in ("a", "b", "common"):
        bc = tmp_path / f"{name}.bc"
        bc.write_bytes(b"x" * 100)
        compiled[bc] = tmp_path / f"{name}.c"
    selector = EntryBitcodeSelector(
        db=db, source_root=tmp_path, project_root=tmp_path,
        config=BitcodeScopeConfig(
            entry_depth=1, fallback="full", symbol_closure=False, max_cluster_bc_bytes=200,
        ),
    )
    clusters = selector.cluster_entries(
        group_prefix="entry", candidate_bcs=list(compiled), bc_to_src=compiled,
        entries=["a", "b"], min_overlap=0.3,
    )
    assert len(clusters) == 2
    assert all(sum(path.stat().st_size for path in c.selected_bcs) == 200 for c in clusters)
    fallback = selector.cluster_entries(
        group_prefix="entry", candidate_bcs=list(compiled), bc_to_src=compiled,
        entries=["missing"],
    )
    assert len(fallback) == 1 and not fallback[0].selected_bcs
    assert fallback[0].plan.skipped_variants[0]["reason"] == "skipped_memory_budget"
    assert fallback[0].plan.skipped_variants[0]["input_bc_bytes"] == 300


def test_entry_clustering_cost_merge_respects_exclusive_pool_boundaries(tmp_path: Path) -> None:
    project = tmp_path / "project"
    source_root = project
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    db.insert_function("normal_entry", "src/pool/normal/entry.c", 1, 5)
    db.insert_function("compat_entry", "src/pool/compat/entry.c", 1, 5)
    db.insert_function("common_helper", "src/common/helper.c", 1, 5)
    db.insert_call_edge("normal_entry", "src/pool/normal/entry.c", "common_helper", "src/common/helper.c", 3)
    db.insert_call_edge("compat_entry", "src/pool/compat/entry.c", "common_helper", "src/common/helper.c", 3)

    normal_bc = _touch(tmp_path / "bc" / "normal.bc")
    compat_bc = _touch(tmp_path / "bc" / "compat.bc")
    common_bc = _touch(tmp_path / "bc" / "common.bc")
    bc_to_src = {
        normal_bc: source_root / "src" / "pool" / "normal" / "entry.c",
        compat_bc: source_root / "src" / "pool" / "compat" / "entry.c",
        common_bc: source_root / "src" / "common" / "helper.c",
    }

    selector = EntryBitcodeSelector(
        db=db,
        source_root=source_root,
        project_root=project,
        config=BitcodeScopeConfig(
            mode="entry",
            entry_depth=1,
            symbol_closure=False,
            exclusive_pools=[
                {"name": "normal", "paths": ["src/pool/normal/**"]},
                {"name": "compat", "paths": ["src/pool/compat/**"]},
            ],
        ),
    )

    clusters = selector.cluster_entries(
        group_prefix="entry_cluster",
        candidate_bcs=[normal_bc, compat_bc, common_bc],
        bc_to_src=bc_to_src,
        entries=["normal_entry", "compat_entry"],
    )

    assert len(clusters) == 2
    assert sorted(cluster.plan.exclusive_pool for cluster in clusters) == ["compat", "normal"]
    assert all("common.bc" in {path.name for path in cluster.selected_bcs} for cluster in clusters)
    db.close()


def test_entry_clustering_cost_merge_respects_max_selected_tus(tmp_path: Path) -> None:
    project = tmp_path / "project"
    source_root = project
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    db.insert_function("api_a", "src/a.c", 1, 5)
    db.insert_function("api_b", "src/b.c", 1, 5)
    for name in ("shared_1", "shared_2"):
        db.insert_function(name, f"src/{name}.c", 1, 5)
        db.insert_call_edge("api_a", "src/a.c", name, f"src/{name}.c", 3)
        db.insert_call_edge("api_b", "src/b.c", name, f"src/{name}.c", 3)

    a_bc = _touch(tmp_path / "bc" / "a.bc")
    b_bc = _touch(tmp_path / "bc" / "b.bc")
    shared_1_bc = _touch(tmp_path / "bc" / "shared_1.bc")
    shared_2_bc = _touch(tmp_path / "bc" / "shared_2.bc")
    bc_to_src = {
        a_bc: source_root / "src" / "a.c",
        b_bc: source_root / "src" / "b.c",
        shared_1_bc: source_root / "src" / "shared_1.c",
        shared_2_bc: source_root / "src" / "shared_2.c",
    }

    selector = EntryBitcodeSelector(
        db=db,
        source_root=source_root,
        project_root=project,
        config=BitcodeScopeConfig(
            mode="entry",
            entry_depth=1,
            max_selected_tus=3,
            symbol_closure=False,
        ),
    )

    clusters = selector.cluster_entries(
        group_prefix="entry_cluster",
        candidate_bcs=[a_bc, b_bc, shared_1_bc, shared_2_bc],
        bc_to_src=bc_to_src,
        entries=["api_a", "api_b"],
        min_overlap=0.5,
    )

    assert len(clusters) == 2
    assert sorted(len(cluster.selected_bcs) for cluster in clusters) == [3, 3]
    assert all(len(cluster.selected_bcs) <= 3 for cluster in clusters)
    db.close()


def test_entry_seed_dependency_respects_exclusive_pool(tmp_path: Path) -> None:
    project = tmp_path / "project"
    source_root = project
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    db.insert_function("entry", "src/pool/normal/entry.c", 1, 5)
    db.insert_function("normal_helper", "src/pool/normal/helper.c", 1, 5)
    db.insert_function("compat_helper", "src/pool/compat/helper.c", 1, 5)
    db.insert_call_edge("entry", "src/pool/normal/entry.c", "normal_helper", "src/pool/normal/helper.c", 3)
    db.insert_call_edge("entry", "src/pool/normal/entry.c", "compat_helper", "src/pool/compat/helper.c", 4)

    entry_bc = _touch(tmp_path / "bc" / "entry.bc")
    normal_bc = _touch(tmp_path / "bc" / "normal_helper.bc")
    compat_bc = _touch(tmp_path / "bc" / "compat_helper.bc")
    bc_to_src = {
        entry_bc: source_root / "src" / "pool" / "normal" / "entry.c",
        normal_bc: source_root / "src" / "pool" / "normal" / "helper.c",
        compat_bc: source_root / "src" / "pool" / "compat" / "helper.c",
    }

    selector = EntryBitcodeSelector(
        db=db,
        source_root=source_root,
        project_root=project,
        config=BitcodeScopeConfig(
            mode="entry",
            entry_depth=1,
            symbol_closure=False,
            exclusive_pools=[
                {"name": "normal", "paths": ["src/pool/normal/**"]},
                {"name": "compat", "paths": ["src/pool/compat/**"]},
            ],
        ),
    )

    clusters = selector.cluster_entries(
        group_prefix="entry_cluster",
        candidate_bcs=[entry_bc, normal_bc, compat_bc],
        bc_to_src=bc_to_src,
        entries=["entry"],
    )

    assert len(clusters) == 1
    assert {path.name for path in clusters[0].selected_bcs} == {"entry.bc", "normal_helper.bc"}
    assert clusters[0].plan.exclusive_pool == "normal"
    db.close()


def test_entry_seed_dependency_respects_shared_pool_conflicts(tmp_path: Path) -> None:
    project = tmp_path / "project"
    source_root = project
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    db.insert_function("entry", "src/pool/normal/entry.c", 1, 5)
    db.insert_function("normal_helper", "src/pool/normal/helper.c", 1, 5)
    db.insert_function("shared_helper", "src/shared/helper.c", 1, 5)
    db.insert_call_edge("entry", "src/pool/normal/entry.c", "normal_helper", "src/pool/normal/helper.c", 3)
    db.insert_call_edge("entry", "src/pool/normal/entry.c", "shared_helper", "src/shared/helper.c", 4)

    entry_bc = _touch(tmp_path / "bc" / "entry.bc")
    normal_bc = _touch(tmp_path / "bc" / "normal_helper.bc")
    shared_bc = _touch(tmp_path / "bc" / "shared_helper.bc")
    bc_to_src = {
        entry_bc: source_root / "src" / "pool" / "normal" / "entry.c",
        normal_bc: source_root / "src" / "pool" / "normal" / "helper.c",
        shared_bc: source_root / "src" / "shared" / "helper.c",
    }

    selector = EntryBitcodeSelector(
        db=db,
        source_root=source_root,
        project_root=project,
        config=BitcodeScopeConfig(
            mode="entry",
            entry_depth=1,
            symbol_closure=False,
            exclusive_pools=[
                {"name": "normal", "paths": ["src/pool/normal/**"]},
            ],
            shared_pools=[
                {
                    "name": "shared_runtime",
                    "paths": ["src/shared/**"],
                    "conflicts_with": ["normal"],
                },
            ],
        ),
    )

    clusters = selector.cluster_entries(
        group_prefix="entry_cluster",
        candidate_bcs=[entry_bc, normal_bc, shared_bc],
        bc_to_src=bc_to_src,
        entries=["entry"],
    )

    assert len(clusters) == 1
    assert {path.name for path in clusters[0].selected_bcs} == {"entry.bc", "normal_helper.bc"}
    assert all("shared_helper" not in path for path in clusters[0].plan.selected_bcs)
    db.close()


def test_symbol_closure_does_not_cross_exclusive_pool(tmp_path: Path) -> None:
    project = tmp_path / "project"
    source_root = project
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    db.insert_function("entry", "src/pool/normal/entry.c", 1, 5)

    entry_bc = _touch(tmp_path / "bc" / "entry.bc")
    compat_bc = _touch(tmp_path / "bc" / "compat_provider.bc")
    bc_to_src = {
        entry_bc: source_root / "src" / "pool" / "normal" / "entry.c",
        compat_bc: source_root / "src" / "pool" / "compat" / "provider.c",
    }

    class FakeSymbolReader:
        def read_symbols(self, bc_path: Path) -> BitcodeSymbols:
            if bc_path.name == "entry.bc":
                return BitcodeSymbols(defined={"entry"}, undefined={"shared_symbol"})
            if bc_path.name == "compat_provider.bc":
                return BitcodeSymbols(defined={"shared_symbol"}, undefined=set())
            return BitcodeSymbols()

    selector = EntryBitcodeSelector(
        db=db,
        source_root=source_root,
        project_root=project,
        config=BitcodeScopeConfig(
            mode="entry",
            entry_depth=1,
            symbol_closure=True,
            exclusive_pools=[
                {"name": "normal", "paths": ["src/pool/normal/**"]},
                {"name": "compat", "paths": ["src/pool/compat/**"]},
            ],
        ),
        symbol_reader=FakeSymbolReader(),
    )

    clusters = selector.cluster_entries(
        group_prefix="entry_cluster",
        candidate_bcs=[entry_bc, compat_bc],
        bc_to_src=bc_to_src,
        entries=["entry"],
    )

    assert len(clusters) == 1
    assert clusters[0].selected_bcs == [entry_bc.resolve()]
    assert clusters[0].plan.symbol_closure_added == []
    db.close()


def test_unresolved_external_callee_does_not_expand_scope(tmp_path: Path) -> None:
    project = tmp_path / "project"
    source_root = project
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    db.insert_function("entry", "src/entry.c", 1, 5)
    db.insert_call_edge("entry", "src/entry.c", "external_api", "", 3)

    entry_bc = _touch(tmp_path / "bc" / "entry.bc")
    decoy_bc = _touch(tmp_path / "bc" / "decoy.bc")
    bc_to_src = {
        entry_bc: source_root / "src" / "entry.c",
        decoy_bc: source_root / "src" / "decoy.c",
    }

    selector = EntryBitcodeSelector(
        db=db,
        source_root=source_root,
        project_root=project,
        config=BitcodeScopeConfig(mode="entry", entry_depth=2, symbol_closure=False),
    )

    selected, plan = selector.select(
        group_name="default",
        candidate_bcs=[entry_bc, decoy_bc],
        bc_to_src=bc_to_src,
        entries=["entry"],
    )

    assert selected == [entry_bc.resolve()]
    assert plan.reachable_functions == ["entry"]
    db.close()


def test_ambiguous_callee_without_file_hint_prefers_nearby_implementation(tmp_path: Path) -> None:
    project = tmp_path / "project"
    source_root = project
    db = KnowledgeDB(str(tmp_path / "knowledge.db"))
    db.insert_function("entry", "src/feature/entry.c", 1, 5)
    db.insert_function("helper", "src/feature/helper.c", 1, 5)
    db.insert_function("helper", "src/other/helper.c", 1, 5)
    db.insert_call_edge("entry", "src/feature/entry.c", "helper", "", 3)

    entry_bc = _touch(tmp_path / "bc" / "entry.bc")
    feature_helper_bc = _touch(tmp_path / "bc" / "feature_helper.bc")
    other_helper_bc = _touch(tmp_path / "bc" / "other_helper.bc")
    bc_to_src = {
        entry_bc: source_root / "src" / "feature" / "entry.c",
        feature_helper_bc: source_root / "src" / "feature" / "helper.c",
        other_helper_bc: source_root / "src" / "other" / "helper.c",
    }

    selector = EntryBitcodeSelector(
        db=db,
        source_root=source_root,
        project_root=project,
        config=BitcodeScopeConfig(mode="entry", entry_depth=1, symbol_closure=False),
    )

    selected, _plan = selector.select(
        group_name="default",
        candidate_bcs=[entry_bc, feature_helper_bc, other_helper_bc],
        bc_to_src=bc_to_src,
        entries=["entry"],
    )

    assert selected == [entry_bc.resolve(), feature_helper_bc.resolve()]
    db.close()
