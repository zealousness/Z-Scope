"""The CLI and Web entry point for native inventory and primitive discovery."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from ..config.project_semantics import canonical_digest
from ..config.semantics_workflow import project_activity, discovery_snapshot


class PreparationCancelled(Exception):
    pass

class _PreparationProgressHook:
    """Forwards backend indexing phases/progress into primitive preparation telemetry."""

    def __init__(self, emit: Any) -> None:
        import threading

        self._emit = emit
        self._report_lock = threading.Lock()
        self._last_reported_phase: str | None = None
        self._last_progress_at: float = 0.0
        self._phase: str = ""
        self._message: str = ""

    def note_phase(self, phase: str) -> None:
        self._phase = str(phase or "").strip()
        if self._phase:
            self._emit("preparing_index", phase=self._phase)

    def note_event(self, kind: str, message: str, data: dict[str, Any] | None = None) -> None:
        if kind == "phase_changed":
            self._message = str(message or "").strip()
            details: dict[str, Any] = {"phase": self._phase or str((data or {}).get("phase") or "")}
            if self._message:
                details["message"] = self._message
            if data and data.get("total") is not None:
                details["total"] = data["total"]
            if data and data.get("unit") is not None:
                details["unit"] = data["unit"]
            self._emit("preparing_index", **details)

    def note_progress(
        self,
        *,
        completed: int | None = None,
        total: int | None = None,
        active: int | None = None,
        deferred: int | None = None,
        unit: str | None = None,
    ) -> None:
        if completed is None and total is None:
            return
        details: dict[str, Any] = {}
        if self._phase:
            details["phase"] = self._phase
        if self._message:
            details["message"] = self._message
        if completed is not None:
            details["completed"] = completed
        if total is not None:
            details["total"] = total
        if active is not None:
            details["active"] = active
        if unit is not None:
            details["unit"] = unit
        self._emit("preparing_index", **details)


def _stream_symbol_inventory(
    code_index: Any,
    project_root: Path,
    *,
    target_id: str,
    progress: Any = None,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Collect lightweight symbol metadata one BuildContext at a time.

    Inventory only populates the searchable symbol catalog for primitive
    declaration; it does not need ``program_access`` rows, function source
    fragments, or full ``FunctionFactSummary`` copies in memory.
    """
    from collections import defaultdict
    from .primitive_discovery import (
        _inside,
        _program_function_gap,
        _program_function_identity,
        format_build_context_gap,
    )

    root = project_root.resolve()
    contexts = list(code_index.get_build_contexts() or [])
    get_facts = getattr(code_index, "get_compilation_facts", None)
    if not callable(get_facts):
        return [], ["function_inventory_unavailable:native_fact_provider_missing"]
    rows: list[dict[str, Any]] = []
    gaps: list[str] = []
    skipped_functions = 0
    total = len(contexts)
    for idx, context in enumerate(contexts, start=1):
        if not isinstance(context, dict):
            try:
                context = dict(context)
            except (TypeError, ValueError):
                continue
        build = str(context.get("build_context_id") or "")
        if not build:
            gaps.append("build_context_identity_missing")
            continue
        if str(context.get("status") or "") != "indexed" or not context.get(
            "dependencies_complete"
        ):
            gaps.append(format_build_context_gap(context, build))
            continue
        try:
            facts_rows = list(get_facts(build, kinds=("program_function",)) or [])
        except Exception as exc:
            gaps.append(f"function_inventory_unavailable:{build}:{type(exc).__name__}")
            continue
        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for row in facts_rows:
            if not isinstance(row, dict) and not hasattr(row, "get"):
                continue
            if row.get("kind") != "program_function":
                continue
            owner = row.get("owner")
            owner = owner if isinstance(owner, dict) else {}
            usr, name = _program_function_identity(row)
            source = str(owner.get("file") or context.get("source") or "")
            if not usr or not name or not source or not _inside(root, source):
                continue
            grouped[usr].append(row)
        build_rows: list[dict[str, Any]] = []
        for usr, bodies in grouped.items():
            body_gap = _program_function_gap(f"{build}:{usr}", bodies)
            if body_gap is not None:
                gaps.append(body_gap)
                skipped_functions += 1
                continue
            body = bodies[0]
            owner = body.get("owner")
            owner = owner if isinstance(owner, dict) else {}
            callable_row = body.get("callable")
            callable_row = callable_row if isinstance(callable_row, dict) else {}
            _, resolved_name = _program_function_identity(body)
            source_raw = str(owner.get("file") or context.get("source") or "")
            source_path = Path(source_raw)
            if not source_path.is_absolute():
                source_path = root / source_path
            try:
                rel_file = source_path.resolve().relative_to(root).as_posix()
            except (OSError, ValueError):
                continue
            begin = body.get("definition_start")
            begin = begin if isinstance(begin, dict) else {}
            line = int(begin.get("line") or owner.get("line") or 1)
            build_rows.append(
                {
                    "id": canonical_digest([build, usr]),
                    "name": resolved_name or usr,
                    "signature": str(
                        callable_row.get("canonical_signature")
                        or callable_row.get("signature")
                        or ""
                    ),
                    "usr": usr,
                    "file": rel_file,
                    "build_context_id": build,
                    "target_id": target_id,
                    "line": line,
                    "parameter_count": len(body.get("parameters") or []),
                }
            )
        build_rows.sort(key=lambda item: (item["file"], item["usr"]))
        rows.extend(build_rows)
        if progress and (idx == total or idx % 50 == 0):
            progress(
                "native_inventory",
                processed=idx,
                total=total,
                symbols=len(rows),
                skipped=skipped_functions,
            )
    if not rows and not gaps:
        raise ValueError("primitive discovery found no exact project function instances")
    return rows, gaps


def run_preparation(
    config: Any, *, mode: str = "discovery", progress: Any = None
) -> dict[str, Any]:
    from ..retrieval.code_index import CodeIndex
    from ..config.project_semantics import ProjectSemanticsStore
    from .primitive_discovery import discover_project_primitives

    if config.project.language != "c_cpp" or mode not in {"inventory", "discovery"}:
        raise ValueError("项目原语仅适用于 C/C++；任务类型必须为 inventory 或 discovery。")

    def emit(stage: str, **details: Any) -> None:
        if progress:
            progress(stage, details)

    root = Path(config.project.project_root)
    with project_activity(root):
        emit("preparing_index")
        from .jobs.scheduler_hook import bind_active_job_hook

        index_hook: Any = _PreparationProgressHook(emit) if progress else None
        with bind_active_job_hook(index_hook):
            index = CodeIndex(
                root,
                config.project.compile_commands_path,
                source_root=root,
                indexing_config=config.indexing,
                include_paths=config.project.include_paths,
                exclude_paths=config.project.exclude_paths,
                wait_for_cpg=True,
                defer_svf=True,
                svf_parallel_workers=config.concurrency.svf_workers or config.concurrency.index_workers,
            )
        client = None
        try:
            if mode == "inventory":
                from .primitive_discovery import _BLOCKING_NATIVE_INVENTORY_PREFIXES

                emit("native_inventory")
                rows, gaps = _stream_symbol_inventory(
                    index,
                    root,
                    target_id=config.project.target_id,
                    progress=emit,
                )
                blocking_gaps = sorted(
                    {
                        gap
                        for gap in gaps
                        if gap.startswith(_BLOCKING_NATIVE_INVENTORY_PREFIXES)
                    }
                )
                if blocking_gaps:
                    suffix = (
                        f"（共 {len(blocking_gaps)} 条，仅展示前 24 条）"
                        if len(blocking_gaps) > 24
                        else f"（共 {len(blocking_gaps)} 条）"
                    )
                    raise ValueError(
                        f"native 接口目录不完整{suffix}：" + "; ".join(blocking_gaps[:24])
                    )
                skipped_gaps = sorted(
                    {
                        gap
                        for gap in gaps
                        if not gap.startswith(_BLOCKING_NATIVE_INVENTORY_PREFIXES)
                    }
                )
                if not rows:
                    detail = "; ".join(skipped_gaps[:24])
                    raise ValueError(
                        "native 接口目录未找到任何完整函数实例"
                        + (f"：{detail}" if detail else "。")
                    )
                document = ProjectSemanticsStore(config.project.semantics_file).read(
                    allow_unbound_primitive_proposals=True
                )
                snapshot = discovery_snapshot(config, index, document)
                emit("merging", processed=len(rows), skipped=len(skipped_gaps))
                return {
                    "mode": mode,
                    "snapshot": snapshot,
                    "symbols": rows,
                    "coverage_gaps": skipped_gaps,
                    "skipped_symbol_count": len(skipped_gaps),
                }
            from ..framework.llm_client import LLMClient
            from ..framework.llm_usage import ensure_scan_token_usage_ledger

            ref = config.scan.llm_profiles.modeling
            profile = config.llms[ref]
            # A broken model connection must not discard deterministic native
            # candidates. The core records client_unavailable and keeps pending.
            try:
                client = LLMClient(
                    endpoint_slots=profile.endpoint_slots,
                    models=profile.models,
                    timeout=profile.timeout,
                    max_retries=profile.max_retries,
                    retry_until_available=False,
                    max_tokens=profile.max_tokens,
                    context_window=profile.context_window,
                    model_context_windows=profile.model_context_windows,
                    base_url_rate_limit_per_minute=profile.base_url_rate_limit_per_minute,
                    base_url_max_concurrent_requests=profile.base_url_max_concurrent_requests,
                    global_max_concurrent_requests=config.concurrency.llm_max_inflight,
                    supports_structured_output=profile.supports_structured_output,
                    token_usage_ledger=ensure_scan_token_usage_ledger(config),
                    llm_ref=ref,
                )
            except (ValueError, OSError) as exc:
                emit("model_unavailable", error=str(exc))
            return discover_project_primitives(config, index, llm_client=client, progress=progress)
        finally:
            if client is not None:
                client.close()
            index.close()
