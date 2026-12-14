"""SVF wpa memory-budget pre-check tests (P0-M2)."""

from __future__ import annotations

import json
from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def deterministic_memory_budget(monkeypatch):
    monkeypatch.setattr(
        "zscope.retrieval.indexing_runtime.resource_limits",
        lambda: {"cpu_count": 16, "task_memory_budget_bytes": 128 * 1024**3},
    )


from zscope.retrieval.knowledge_db import KnowledgeDB
from zscope.retrieval.svf_analyzer import SvfAnalyzer
from zscope.retrieval.svf_runner import SvfResult


class FakeWpaRunner:
    """Records wpa invocations without running a subprocess."""

    def __init__(self, succeed: bool = True):
        self.succeed = succeed
        self.calls: list[str] = []

    def run_ander(self, bc_path: Path, output_dir: Path) -> SvfResult:
        self.calls.append(str(bc_path))
        output_dir.mkdir(parents=True, exist_ok=True)
        dot = output_dir / "callgraph_final.dot"
        dot.write_text("digraph { }\n", encoding="utf-8")
        return SvfResult(
            tool="wpa-ander",
            success=self.succeed,
            output_file=dot,
        )


def make_analyzer(tmp_path: Path, *, heap_limit_mb: int) -> SvfAnalyzer:
    db = KnowledgeDB(str(tmp_path / "code_knowledge.db"))
    analyzer = SvfAnalyzer(db=db, heap_limit_mb=heap_limit_mb, parallel_workers=1)
    analyzer._project_root = tmp_path
    return analyzer


def make_bc(tmp_path: Path, *, size_mb: float) -> Path:
    bc = tmp_path / "merged_default.bc"
    bc.write_bytes(b"0" * int(size_mb * 1024 * 1024))
    return bc


def test_budget_not_exceeded_for_small_bc(tmp_path: Path) -> None:
    analyzer = make_analyzer(tmp_path, heap_limit_mb=8192)
    bc = make_bc(tmp_path, size_mb=1)
    assert analyzer._wpa_memory_budget_exceeded(bc) is False


def test_budget_exceeded_for_small_heap(tmp_path: Path) -> None:
    analyzer = make_analyzer(tmp_path, heap_limit_mb=8)
    bc = make_bc(tmp_path, size_mb=1)
    # The default WPA estimate for 1 MiB of bitcode exceeds an 8 MiB heap.
    assert analyzer._wpa_memory_budget_exceeded(bc) is True


def test_env_factor_overrides_default(tmp_path: Path, monkeypatch) -> None:
    analyzer = make_analyzer(tmp_path, heap_limit_mb=8)
    bc = make_bc(tmp_path, size_mb=1)

    monkeypatch.setenv("Z_SCOPE_SVF_BC_MEMORY_FACTOR", "0")
    assert analyzer._wpa_memory_budget_exceeded(bc) is False

    monkeypatch.setenv("Z_SCOPE_SVF_BC_MEMORY_FACTOR", "not-a-number")
    assert analyzer._wpa_memory_budget_exceeded(bc) is True


def test_wpa_group_skipped_when_over_budget(tmp_path: Path) -> None:
    analyzer = make_analyzer(tmp_path, heap_limit_mb=8)
    bc = make_bc(tmp_path, size_mb=1)
    runner = FakeWpaRunner()

    had_timeout = analyzer._run_wpa_groups(runner, {"default": bc}, tmp_path)

    assert had_timeout is True
    assert runner.calls == []
    status = analyzer._load_tool_status("ander", "default")
    assert status.get("status") == "skipped_memory_budget"
    assert status.get("timed_out") is False


def test_wpa_group_runs_when_within_budget(tmp_path: Path) -> None:
    analyzer = make_analyzer(tmp_path, heap_limit_mb=32768)
    bc = make_bc(tmp_path, size_mb=1)
    runner = FakeWpaRunner()

    had_timeout = analyzer._run_wpa_groups(runner, {"default": bc}, tmp_path)

    assert had_timeout is False
    assert len(runner.calls) == 1
    status = analyzer._load_tool_status("ander", "default")
    assert status.get("status") == "success"


def test_missing_bc_file_is_not_budget_blocked(tmp_path: Path) -> None:
    analyzer = make_analyzer(tmp_path, heap_limit_mb=8)
    bc = tmp_path / "missing.bc"
    assert analyzer._wpa_memory_budget_exceeded(bc) is False


def test_saber_budget_uses_its_own_factor_before_launch(tmp_path: Path, monkeypatch) -> None:
    analyzer = make_analyzer(tmp_path, heap_limit_mb=500)
    bc = make_bc(tmp_path, size_mb=1)
    assert not analyzer._wpa_memory_budget_exceeded(bc)

    class Runner:
        def run_saber(self, *args):
            pytest.fail("Saber ran above the memory budget")

    assert analyzer._run_saber_groups(Runner(), {"saber:default": bc}, tmp_path)
    status = analyzer._load_tool_status("saber", "saber:default")
    assert status["status"] == "skipped_memory_budget"
    assert status["timed_out"] is False
    monkeypatch.setenv("Z_SCOPE_SVF_SABER_MEMORY_FACTOR", "400")
    assert not analyzer._memory_budget_exceeded("saber", bc)


def test_partial_prelink_memory_budget_skips_succeed_when_in_budget_groups_complete(
    tmp_path: Path, monkeypatch
) -> None:
    """When in-budget SVF groups succeed, prelink skips of oversized clusters yield partial coverage, not fatal failure."""
    from zscope.retrieval import svf_analyzer as svf_mod

    analyzer = make_analyzer(tmp_path, heap_limit_mb=8192)
    bc = make_bc(tmp_path, size_mb=1)
    cc = tmp_path / "compile_commands.json"
    cc.write_text("[]", encoding="utf-8")
    budget_skips = [{
        "group_name": "saber:saber_cluster_big",
        "entries": ["big_entry"],
        "input_bc_bytes": 40 * 1024 * 1024,
        "max_cluster_bc_bytes": 11 * 1024 * 1024,
        "reason": "skipped_memory_budget",
    }]

    class FakeBuilder:
        def __init__(self, *args, **kwargs):
            self.output_dir = tmp_path / ".zscope_bc"
            self.output_dir.mkdir(exist_ok=True)
            self.failed_tus = []
            self.failed_links = []
            self._compile_preparation = None
            self.max_compile_workers = 1
            self._manifest = {"memory_budget_skips": list(budget_skips)}

        def build(self, **kwargs):
            return {"default": bc}

    class FakeRunner:
        def __init__(self, *args, **kwargs):
            pass

        def run_ander(self, bc_path: Path, output_dir: Path) -> SvfResult:
            output_dir.mkdir(parents=True, exist_ok=True)
            dot = output_dir / "callgraph_final.dot"
            dot.write_text("digraph { }\n", encoding="utf-8")
            return SvfResult(tool="wpa-ander", success=True, output_file=dot)

    monkeypatch.setattr(svf_mod, "BitcodeBuilder", FakeBuilder)
    monkeypatch.setattr(svf_mod, "SvfRunner", FakeRunner)
    analyzer._compile_preparation = type("Prep", (), {"validate": lambda self: None})()

    ok = analyzer.run(tmp_path, tmp_path, cc)
    assert ok is True
    assert analyzer._partial_memory_budget is True
    assert analyzer._materialization_current(tmp_path) is True
    skipped_status = analyzer._load_tool_status("saber", "saber:saber_cluster_big")
    assert skipped_status["status"] == "skipped_memory_budget"

    from types import SimpleNamespace

    from zscope.retrieval.code_index import CodeIndex

    backend = SimpleNamespace(_svf=analyzer, _svf_available=True, run_svf=lambda **_: True)
    index = CodeIndex(
        tmp_path, indexing_config=SimpleNamespace(backend="unified"),
        wait_for_cpg=False, backend=backend, defer_svf=True,
    )
    assert index.run_svf()
    svf = index.capability_status()["svf"]
    assert svf["active"] and svf["status"] == "degraded"
    assert svf["reason"] == "svf_partial_memory_budget"

    budget_skips.clear()
    assert analyzer.run(tmp_path, tmp_path, cc)
    assert json.loads(analyzer._db.get_metadata("svf_run_stats:ander"))["cache_reused"] == 1
    svf = index.capability_status()["svf"]
    assert svf["status"] == "complete" and not svf["reason"]


def test_small_bc_admits_worker_even_when_available_budget_is_below_heap_ceiling(
    tmp_path: Path, monkeypatch
) -> None:
    """A 100 KiB linked bitcode cluster must not fail with insufficient_memory just
    because host free RAM is below the 8 GiB heap_limit ceiling."""
    monkeypatch.setattr(
        "zscope.retrieval.indexing_runtime.resource_limits",
        lambda: {"cpu_count": 16, "task_memory_budget_bytes": 5 * 1024**3},
    )
    analyzer = make_analyzer(tmp_path, heap_limit_mb=8192)
    bc = make_bc(tmp_path, size_mb=0.1)
    runner = FakeWpaRunner()

    had_timeout = analyzer._run_wpa_groups(runner, {"small_cluster": bc}, tmp_path)

    assert had_timeout is False
    assert len(runner.calls) == 1
    status = analyzer._load_tool_status("ander", "small_cluster")
    assert status.get("status") == "success"
