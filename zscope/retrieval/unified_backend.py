"""Unified backend: Clang extraction plus optional SVF enrichment."""

from __future__ import annotations

from ..common.scan_profile import timed
import logging
import shutil
from pathlib import Path
from typing import Any, Dict, List, Optional, cast

from .backend_base import CodeBackend
from .clang_backend import ClangBackend
from .knowledge_db import KnowledgeDB
from .svf_analyzer import SvfAnalyzer

logger = logging.getLogger(__name__)


class UnifiedBackend(CodeBackend):
    """Facade that shares one KnowledgeDB between Clang and SVF."""

    def __init__(
        self,
        clangd_path: str = "clangd",
        db_path: str = ".zscope_knowledge/code_knowledge.db",
        batch_size: int = 50,
        max_threads: int = 4,
        svf_bin_dir: str = "",
        gclang_path: str = "gclang",
        get_bc_path: str = "get-bc",
        llvm_link_path: str = "llvm-link",
        svf_heap_limit_mb: int = 32768,
        svf_timeout: Optional[float] = 1800.0,
        svf_groups_config: str = "",
        svf_scope: str = "auto",
        svf_entry_depth: int = 4,
        svf_max_selected_tus: int = 200,
        svf_fallback: str = "full",
        svf_always_include: Optional[List[str]] = None,
        svf_symbol_closure: bool = True,
        svf_exclusive_pools: Optional[List[Dict[str, Any]]] = None,
        svf_shared_pools: Optional[List[Dict[str, Any]]] = None,
        svf_parallel_workers: int = 1,
        clang_frontend: str = "auto",
        clang_indexer_path: str = "zscope-clang-indexer",
        lazy_bitcode: bool = False,
    ):
        self._clang = ClangBackend(
            clangd_path=clangd_path,
            db_path=db_path,
            batch_size=batch_size,
            max_threads=max_threads,
            frontend=clang_frontend,
            clang_indexer_path=clang_indexer_path,
        )
        self._svf_cfg: Dict[str, Any] = dict(
            svf_bin_dir=svf_bin_dir,
            gclang_path=gclang_path,
            get_bc_path=get_bc_path,
            llvm_link_path=llvm_link_path,
            heap_limit_mb=svf_heap_limit_mb,
            timeout=svf_timeout,
            scope=svf_scope,
            lazy_bitcode=lazy_bitcode,
            compile_workers=max_threads,
            entry_depth=svf_entry_depth,
            max_selected_tus=svf_max_selected_tus,
            fallback=svf_fallback,
            always_include=list(svf_always_include or []),
            symbol_closure=svf_symbol_closure,
            exclusive_pools=list(svf_exclusive_pools or []),
            shared_pools=list(svf_shared_pools or []),
            parallel_workers=max(1, int(svf_parallel_workers or 1)),
        )
        self._svf_groups_config = svf_groups_config
        self._svf: Optional[SvfAnalyzer] = None
        self._svf_available = False
        self._svf_ran = False
        self._source_path: Optional[Path] = None
        self._project_root: Optional[Path] = None
        self._compile_commands_path: Optional[str] = None
        self._status = "idle"

    @property
    def db(self) -> Optional[KnowledgeDB]:
        return self._clang._db

    @classmethod
    def attach_readonly(
        cls, db: KnowledgeDB, *, source_root: Path, project_root: Path, svf_available: bool
    ) -> "UnifiedBackend":
        """Attach published native facts and check SVF receipts without starting indexing."""
        backend = cls(max_threads=1)
        backend._clang = ClangBackend.attach_readonly(db, source_path=source_root)
        backend._source_path = source_root
        backend._project_root = project_root
        backend._svf_available = svf_available
        backend._svf_ran = svf_available
        if svf_available:
            backend._svf = SvfAnalyzer(db)
        backend._status = "ready"
        return backend

    def initialize(self, source_path: str, **kwargs) -> bool:
        self._status = "building"
        self._svf_available = False
        self._svf_ran = False
        wait = kwargs.get("wait", True)
        self._source_path = Path(source_path)
        self._project_root = Path(kwargs.get("project_root", source_path))
        self._compile_commands_path = kwargs.get("compile_commands_path")

        self._svf_cfg["compile_flags"] = kwargs.get("compile_flags", {})
        kwargs["compile_preparation_tools"] = dict(
            llvm_link=self._svf_cfg["llvm_link_path"], gclang=self._svf_cfg["gclang_path"]
        )
        ok = self._clang.initialize(source_path, **kwargs)
        if not ok:
            self._status = "error"
            return False

        if not wait:
            self._status = "ready"
            return True

        if kwargs.get("defer_svf", False):
            logger.info("SVF analysis deferred until entry functions are available")
            self._status = "ready"
            return True

        if not self.run_svf(entry_functions=kwargs.get("svf_entry_functions")):
            self._status = "error"
            return False
        self._status = "ready"
        return True

    @timed("svf_total_s")
    def run_svf(self, entry_functions: Optional[List[Any]] = None) -> bool:
        with self._clang.pause_type_references():
            return self._run_svf_exclusive(entry_functions)

    def _run_svf_exclusive(self, entry_functions: Optional[List[Any]] = None) -> bool:
        if self._svf_ran:
            return self._svf_available
        if not self._clang._db:
            self._svf_ran = True
            self._svf_available = False
            return False

        missing = self._check_svf_tools()
        if missing:
            logger.warning("SVF tools unavailable; missing: %s", ", ".join(missing))
            self._svf_ran = True
            self._svf_available = False
            return False

        self._svf = SvfAnalyzer(db=self._clang._db, **self._svf_cfg)
        cc = Path(self._compile_commands_path) if self._compile_commands_path else None
        source_path = self._source_path or Path(".")
        project_root = self._project_root or source_path
        self._svf._compile_preparation = getattr(self._clang, "_compile_preparation", None)
        svf_ok = self._svf.run(
            Path(source_path),
            Path(project_root),
            cc,
            svf_groups_config=self._svf_groups_config,
            entry_functions=entry_functions,
        )
        self._svf_ran = True
        self._svf_available = bool(svf_ok)
        if svf_ok:
            logger.info("SVF analysis completed and wrote results to KnowledgeDB")
        else:
            logger.warning("SVF analysis failed; indirect-call and Saber data are unavailable")
        return self._svf_available

    def _check_svf_tools(self) -> List[str]:
        missing: List[str] = []
        gclang = str(self._svf_cfg.get("gclang_path", "gclang"))
        llvm_link = str(self._svf_cfg.get("llvm_link_path", "llvm-link"))
        if not shutil.which(gclang):
            from .llvm_toolchain import matching_clang

            if not matching_clang(llvm_link):
                missing.append(f"matching Clang or gclang ({gclang})")
        if not shutil.which(llvm_link):
            missing.append(f"llvm-link ({llvm_link})")

        svf_bin = str(self._svf_cfg.get("svf_bin_dir", ""))
        if svf_bin:
            wpa = Path(svf_bin) / "wpa"
            saber = Path(svf_bin) / "saber"
            if not wpa.exists():
                missing.append(f"wpa ({wpa})")
            if not saber.exists():
                missing.append(f"saber ({saber})")
        else:
            if not shutil.which("wpa"):
                missing.append("wpa")
            if not shutil.which("saber"):
                missing.append("saber")
        return missing

    def svf_signals_current(self) -> bool:
        """Stored rows alone cannot authorize signals after a failed refresh."""
        if not self._svf_ran or not self._svf_available or self._svf is None:
            return False
        project_root = self._project_root or self._source_path or Path(".")
        return self._svf._materialization_current(project_root)

    def close(self) -> None:
        self._clang.close()
        self._svf = None
        self._status = "idle"

    def status(self) -> str:
        return self._status

    def build_function_index(self) -> Dict[str, Dict[str, Any]]:
        return self._clang.build_function_index()

    def get_method(self, name: str) -> Optional[Dict[str, Any]]:
        return self._clang.get_method(name)

    def get_macro_definitions(self, name: str, limit: int = 20) -> List[Dict[str, Any]]:
        return self._clang.get_macro_definitions(name, limit=limit)

    def get_macro_definitions_batch(self, names: List[str]) -> List[Dict[str, Any]]:
        return self._clang.get_macro_definitions_batch(names)

    def get_global_definitions_batch(self, names: List[str]) -> List[Dict[str, Any]]:
        return self._clang.get_global_definitions_batch(names)

    def get_function_symbol_context(
        self,
        func_name: str,
        file_path: str = "",
    ) -> Dict[str, List[Dict[str, Any]]]:
        return self._clang.get_function_symbol_context(func_name, file_path)

    def get_function_type_context(
        self,
        func_name: str,
        file_path: str = "",
        start_line: int = 0,
    ) -> Dict[str, Any]:
        return self._clang.get_function_type_context(func_name, file_path, start_line)

    def get_method_callees(self, name: str, limit: int = 30) -> List[Dict[str, Any]]:
        return self._clang.get_method_callees(name, limit)

    def get_type_info(self, type_name: str) -> Optional[Dict[str, Any]]:
        return self._clang.get_type_info(type_name)

    def find_type_infos(
        self,
        type_name: str,
        file_path: str = "",
    ) -> List[Dict[str, Any]]:
        return self._clang.find_type_infos(type_name, file_path=file_path)

    def get_header_declared_functions(self, header_files=None) -> List[Dict[str, Any]]:
        return self._clang.get_header_declared_functions(header_files)

    def find_function_pointers(self, func_name: str) -> List[Dict[str, Any]]:
        return self._clang.find_function_pointers(func_name)

    def get_callers(
        self,
        func_name: str,
        limit: int = 20,
        callee_file: str = "",
    ) -> List[Dict[str, Any]]:
        db = self.db
        if not db:
            return []
        direct = cast(
            List[Dict[str, Any]],
            db.get_callers(func_name, limit=limit, callee_file=callee_file),
        )
        indirect = (
            []
            if callee_file
            else cast(List[Dict[str, Any]], db.get_indirect_callers(func_name, limit=limit))
        )
        seen = {d["name"] for d in direct}
        for ic in indirect:
            if ic["name"] not in seen:
                direct.append(
                    {"name": ic["name"], "filename": ic.get("call_file", ""), "lineNumber": 0}
                )
        return cast(List[Dict[str, Any]], direct[:limit])

    def get_function_info_callers(
        self,
        func_name: str,
        file_path: str = "",
    ) -> List[Dict[str, Any]]:
        db = self.db
        if not db:
            return []
        direct = cast(
            List[Dict[str, Any]],
            db.get_all_callers(
                func_name,
                callee_file=file_path,
            ),
        )
        indirect = cast(
            List[Dict[str, Any]],
            db.get_indirect_callers(func_name, limit=2_147_483_647),
        )
        for row in indirect:
            direct.append(
                {
                    "name": row["name"],
                    "filename": row.get("call_file", ""),
                    "call_line": row.get("call_line", 0),
                    "source": row.get("source", "svf"),
                    "confidence": row.get("confidence"),
                    "svf_groups": row.get("svf_groups", []),
                    "call_type": "indirect",
                }
            )
        return direct

    def get_callees(self, func_name: str, limit: int = 30) -> List[Dict[str, Any]]:
        db = self.db
        if not db:
            return []
        direct = cast(List[Dict[str, Any]], db.get_callees(func_name, limit=limit))
        indirect = cast(List[Dict[str, Any]], db.get_indirect_callees(func_name, limit=limit))
        seen = {d["name"] for d in direct}
        for ic in indirect:
            if ic["name"] not in seen:
                direct.append(
                    {
                        "name": ic["name"],
                        "source": ic.get("source", "svf"),
                        "confidence": ic.get("confidence"),
                        "call_file": ic.get("call_file", ""),
                        "call_line": ic.get("call_line", 0),
                        "svf_group": ic.get("svf_group", ""),
                    }
                )
        return cast(List[Dict[str, Any]], direct[:limit])

    def get_function_info_callees(
        self,
        func_name: str,
        file_path: str = "",
    ) -> List[Dict[str, Any]]:
        db = self.db
        if not db:
            return []
        direct = cast(
            List[Dict[str, Any]],
            db.get_all_callees(func_name, caller_file=file_path),
        )
        raw_indirect = getattr(db, "get_indirect_call_records", None)
        if callable(raw_indirect):
            indirect = cast(
                List[Dict[str, Any]],
                raw_indirect(
                    func_name,
                    caller_file=file_path,
                    limit=2_147_483_647,
                ),
            )
        else:
            indirect = cast(
                List[Dict[str, Any]],
                db.get_indirect_callees(func_name, limit=2_147_483_647),
            )
            if file_path:
                indirect = [
                    row
                    for row in indirect
                    if db._paths_match_hint(str(row.get("call_file") or ""), file_path)
                ]
        for row in indirect:
            direct.append(
                {
                    "name": row["name"],
                    "source": row.get("source", "svf"),
                    "confidence": row.get("confidence"),
                    "call_file": row.get("call_file", ""),
                    "call_line": row.get("call_line", 0),
                    "svf_group": row.get("svf_group", ""),
                    "callsite_id": row.get("callsite_id", ""),
                    "pointer_symbol": row.get("pointer_symbol", ""),
                    "pointer_kind": row.get("pointer_kind", "unknown"),
                    "pointer_type": row.get("pointer_type", ""),
                    "pointer_signature": row.get("pointer_signature", ""),
                    "callsite_expression": row.get("callsite_expression", ""),
                    "guard": row.get("guard", ""),
                    "call_type": "indirect",
                }
            )
        return direct

    def get_data_flow(
        self,
        source_func: str,
        source_param: str,
        sink_pattern: str,
    ) -> List[Dict[str, Any]]:
        raise NotImplementedError(
            "UnifiedBackend does not expose persisted taint findings as source-to-sink "
            "paths; use FlowQueryService for program-events v5 evidence and "
            "query_static_findings for backend signals."
        )

    def get_indirect_callees(self, func_name: str, limit: int = 30) -> List[Dict[str, Any]]:
        db = self.db
        if not db:
            return []
        return cast(List[Dict[str, Any]], db.get_indirect_callees(func_name, limit=limit))

    def get_taint_bugs(self, bug_type: str = "", limit: int = 50) -> List[Dict[str, Any]]:
        if not self.svf_signals_current():
            raise RuntimeError("SVF signals are unavailable or their materialization is stale")
        db = self.db
        if not db:
            return []
        return cast(
            List[Dict[str, Any]], db.get_enriched_taint_bugs(bug_type=bug_type, limit=limit)
        )
