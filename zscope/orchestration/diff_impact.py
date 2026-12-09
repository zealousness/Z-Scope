"""Diff-seeded entry planning for incremental impact scans."""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Iterable, List, Optional, Sequence, Tuple, cast

from ..common.utils import matches_interface_path, normalize_path
from ..config.function_entry import FunctionEntry, entry_root_context
from ..retrieval.code_index import CodeIndex
from .entry_discovery import API_PROMPT, COMM_PROMPT, INPUT_PROMPT, THREAD_PROMPT, EntryDiscovery

logger = logging.getLogger(__name__)


def _strip_change_comment(match: re.Match[str]) -> str:
    return " " if match[0].startswith("/") else match[0]


SOURCE_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".ph", ".inc", ".inl"}
HEADER_EXTENSIONS = {".h", ".hpp", ".ph", ".inc", ".inl"}
WORKTREE_DIFF_HEAD = "WORKTREE"
_UNTRACKED_MAX_BYTES = 2 * 1024 * 1024
_UNTRACKED_HUNK_PREVIEW_LINES = 200
HUNK_RE = re.compile(
    r"^@@\s+-(?P<old_start>\d+)(?:,(?P<old_count>\d+))?"
    r"\s+\+(?P<start>\d+)(?:,(?P<count>\d+))?\s+@@"
)
CALL_RE = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
INPUT_RE = re.compile(
    r"\b(?:recv|recvfrom|recvmsg|read|readv|fread|fgets|getline|getenv|"
    r"secure_getenv|scanf|fscanf|sscanf|ioctl|argv|stdin|SSL_read|BIO_read)\b",
    re.IGNORECASE,
)
THREAD_RE = re.compile(
    r"\b(?:pthread_create|CreateThread|_beginthread|thrd_create|callback|register_callback|workqueue|worker)\b",
    re.IGNORECASE,
)
DISPATCH_RE = re.compile(
    r"\b(?:dispatch|dispatcher|handler|opcode|message|msg|cmd|command|event|switch|case)\b",
    re.IGNORECASE,
)
ACQUIRE_RE = re.compile(
    r"\b(?:malloc|calloc|realloc|alloc|create|new|init|open|acquire|ref|register|insert|attach|publish)\b",
    re.IGNORECASE,
)
RELEASE_RE = re.compile(
    r"\b(?:free|dealloc|release|destroy|close|fclose|unregister|remove|delete|cleanup|put|unref|detach|drop)\b",
    re.IGNORECASE,
)
LOCK_RE = re.compile(r"\b(?:lock|(?:pthread_)?mutex_lock|spin_lock|rwlock)\b", re.IGNORECASE)
UNLOCK_RE = re.compile(
    r"\b(?:unlock|(?:pthread_)?mutex_unlock|spin_unlock|rwlock_unlock)\b", re.IGNORECASE
)
SINK_RE = re.compile(
    r"\b(?:memcpy|memmove|strcpy|strncpy|snprintf|sprintf|copy|parse|decode|index|offset|length|size)\b",
    re.IGNORECASE,
)
TRANSFER_RE = re.compile(
    r"\b(?:ownership|transfer|handoff|register|insert|attach|publish)\b",
    re.IGNORECASE,
)

FORWARD_INTENTS = {
    "new_external_api",
    "resource_acquire_change",
    "input_boundary_change",
    "dispatcher_route_change",
    "thread_or_callback_entry_change",
}
BACKWARD_INTENTS = {
    "resource_release_change",
    "sink_or_check_change",
    "lock_release_change",
    "destroy_or_unregister_change",
}
BIDIRECTIONAL_INTENTS = {
    "ownership_transfer_change",
    "container_registration_change",
    "lifecycle_contract_change",
}


@dataclass(frozen=True)
class ChangedLineRange:
    """Current lines, a deletion boundary, or an explicitly removed/renamed file."""

    file_path: str
    start_line: int
    end_line: int
    change_kind: str = "implementation"

    diff_hunks: Tuple[str, ...] = ()

    def overlaps(self, start_line: int, end_line: int) -> bool:
        if self.change_kind == "deleted_file":
            return False
        if self.change_kind == "rename":
            return True
        return self.start_line <= end_line and self.end_line >= start_line


@dataclass
class ChangedFunction:
    """Function whose current implementation overlaps the new-version diff."""

    function_name: str
    file_path: str
    start_line: int
    end_line: int
    changed_lines: List[int] = field(default_factory=list)
    change_kind: str = "implementation"

    diff_hunks: List[str] = field(default_factory=list)
    hunks_truncated: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "function_name": self.function_name,
            "file_path": self.file_path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "changed_lines": list(self.changed_lines),
            "diff_hunks": list(self.diff_hunks),
            "hunks_truncated": self.hunks_truncated,
            "change_kind": self.change_kind,
        }


@dataclass(frozen=True)
class FunctionRef:
    """Precise function identity used while traversing diff impact paths."""

    function_name: str
    file_path: str = ""
    start_line: int = 0
    end_line: int = 0
    index_name: str = ""

    @property
    def key(self) -> Tuple[str, str, int, str]:
        return (
            self.function_name,
            self.file_path,
            self.start_line,
            self.index_name,
        )

    def to_dict(self) -> Dict[str, Any]:
        return {
            "function_name": self.function_name,
            "file_path": self.file_path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "index_name": self.index_name,
        }


ExternalPath = Tuple[Dict[str, Any], List[str], List[Dict[str, Any]]]


@dataclass
class DiffImpactPlan:
    """Batch-entry payload generated from a diff."""

    component: str
    repo_root: str
    git_root: str
    source_root: str
    project_root: str
    requested_repo_root: str
    base_ref: str
    head_ref: str
    entries: List[FunctionEntry]
    changed_functions: List[ChangedFunction]
    changed_files: List[str]
    changed_headers: List[str]
    analysis_obligations: List[Dict[str, Any]] = field(default_factory=list)
    function_coverage: List[Dict[str, Any]] = field(default_factory=list)
    coverage_summary: Dict[str, Any] = field(default_factory=dict)
    path_filters: Dict[str, Any] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)

    def to_entry_functions_payload(self) -> Dict[str, Any]:
        return {
            "description": "Auto-generated by Z-SCOPE diff impact planning.",
            "mode": "diff_impact",
            "diff_impact": {
                "mode": "diff_impact",
                "component": self.component,
                "repo_root": self.repo_root,
                "git_root": self.git_root,
                "source_root": self.source_root,
                "project_root": self.project_root,
                "requested_repo_root": self.requested_repo_root,
                "base_ref": self.base_ref,
                "head_ref": self.head_ref,
                "changed_files": self.changed_files,
                "changed_headers": self.changed_headers,
                "path_filters": self.path_filters,
                "changed_functions": [func.to_dict() for func in self.changed_functions],
                "analysis_obligations": self.analysis_obligations,
                "coverage_summary": self.coverage_summary,
                "function_coverage": self.function_coverage,
                "entry_count": len(self.entries),
                "notes": self.notes,
            },
            "functions": [
                {
                    "function_name": entry.function_name,
                    "file_path": entry.file_path,
                    "custom_prompt": entry.custom_prompt,
                    "diff_focus": entry.diff_focus or {},
                }
                for entry in self.entries
            ],
        }


class DiffImpactPlanner:
    """Plan batch scan entries from git diff seeds and reverse call graph impact."""

    def __init__(
        self,
        code_index: CodeIndex,
        *,
        repo_root: Path,
        base_ref: str,
        head_ref: str = "HEAD",
        component: str = "default",
        interface_files: Optional[Sequence[str]] = None,
        strategy: str = "semantic_obligation",
        llm_triage: str = "on_demand",
        llm_triage_selector: Optional[Callable[[Dict[str, Any]], Optional[Dict[str, Any]]]] = None,
        caller_search_depth_by_intent: Optional[Dict[str, int]] = None,
        diff_paths: Optional[Sequence[str]] = None,
        max_call_depth: int = 12,
        caller_limit: int = 200,
        synthetic_depth_threshold: int = 3,
    ) -> None:
        self.code_index = code_index
        self.requested_repo_root = Path(repo_root).resolve()
        self.source_root = Path(
            getattr(code_index, "source_root", None) or self.requested_repo_root
        ).resolve()
        self.project_root = Path(
            getattr(code_index, "project_root", None) or self.source_root
        ).resolve()
        self.git_root = (
            self._detect_git_root(self.requested_repo_root)
            or self._detect_git_root(self.source_root)
            or self.requested_repo_root
        )
        self.repo_root = self.git_root
        self.base_ref = base_ref
        self.head_ref = head_ref or "HEAD"
        self.component = component or "default"
        self.interface_files = list(interface_files or [])
        self.strategy = strategy or "semantic_obligation"
        self.llm_triage = llm_triage or "on_demand"
        self.llm_triage_selector = llm_triage_selector
        self.caller_search_depth_by_intent = dict(caller_search_depth_by_intent or {})
        self.diff_paths = self._clean_diff_paths(diff_paths or [])
        self.diff_pathspecs = self._resolve_diff_pathspecs(self.diff_paths)
        self.max_call_depth = max_call_depth
        self.caller_limit = caller_limit
        self.synthetic_depth_threshold = synthetic_depth_threshold
        self._caller_cache: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        self._entry_discovery = EntryDiscovery(
            code_index,
            interface_files=self.interface_files or None,
            project_root=self.project_root,
            source_root=self.source_root,
        )
        self._header_declarations: Optional[Dict[str, List[Dict[str, Any]]]] = None

    def plan(self) -> DiffImpactPlan:
        changed_ranges = self._collect_changed_line_ranges()
        changed_files = sorted({item.file_path for item in changed_ranges})
        changed_headers = sorted(
            file_path for file_path in changed_files if Path(file_path).suffix in HEADER_EXTENSIONS
        )
        mapped_ranges: set[ChangedLineRange] = set()
        changed_functions = self._map_changed_functions(changed_ranges, mapped_ranges=mapped_ranges)
        selection = self._build_semantic_selection(changed_functions)
        unmapped_ranges = [
            item
            for item in changed_ranges
            if Path(item.file_path).suffix in SOURCE_EXTENSIONS and item not in mapped_ranges
        ]
        selection["coverage_summary"]["unmapped_change_count"] = len(unmapped_ranges)
        for item in unmapped_ranges:
            selection["analysis_obligations"].append(
                {
                    "id": f"DIFF_OBLIGATION_{len(selection['analysis_obligations']) + 1}",
                    "direction": "local",
                    "intent": "unmapped_source_change",
                    "changed_functions": [],
                    "changed_range": {
                        "file_path": item.file_path,
                        "start_line": item.start_line,
                        "end_line": item.end_line,
                        "change_kind": item.change_kind,
                    },
                    "root_function": "",
                    "root_kind": "",
                    "context_functions": [],
                    "covered_paths": [],
                    "covered_path_refs": [],
                    "coverage_status": "unresolved",
                    "stop_reason": "no_current_function_mapping",
                    "selection_reason": "Source change cannot be attributed to a current indexed function.",
                    "llm_triage": {"mode": self.llm_triage, "status": "not_invoked"},
                }
            )
        entries = selection["entries"]
        notes: List[str] = []
        if not changed_ranges:
            notes.append("No source changes were found in the requested diff.")
        if unmapped_ranges:
            notes.append(
                f"{len(unmapped_ranges)} source change(s) remain unmapped; see analysis_obligations."
            )
        if changed_ranges and not changed_functions:
            notes.append("Diff contained source changes, but no changed functions were mapped.")
            notes.extend(self._changed_function_mapping_diagnostics(changed_files))
        if not entries and changed_functions:
            notes.append("Changed functions were found, but no scan entries could be generated.")
        return DiffImpactPlan(
            component=self.component,
            repo_root=str(self.repo_root),
            git_root=str(self.git_root),
            source_root=str(self.source_root),
            project_root=str(self.project_root),
            requested_repo_root=str(self.requested_repo_root),
            base_ref=self.base_ref,
            head_ref=self.head_ref,
            entries=entries,
            changed_functions=changed_functions,
            changed_files=changed_files,
            changed_headers=changed_headers,
            analysis_obligations=selection["analysis_obligations"],
            function_coverage=selection["function_coverage"],
            coverage_summary=selection["coverage_summary"],
            path_filters={
                "raw_paths": list(self.diff_paths),
                "git_pathspecs": list(self.diff_pathspecs),
            },
            notes=notes,
        )

    def write_entry_functions_file(self, path: Path, plan: DiffImpactPlan) -> Path:
        path = Path(path)
        path.write_text(
            json.dumps(plan.to_entry_functions_payload(), ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8",
        )
        return path

    @staticmethod
    def _detect_git_root(path: Path) -> Optional[Path]:
        try:
            proc = subprocess.run(
                ["git", "-C", str(path), "rev-parse", "--show-toplevel"],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
        except OSError:
            return None
        if proc.returncode != 0:
            return None
        stdout = proc.stdout.strip()
        return Path(stdout).resolve() if stdout else None

    def _collect_changed_line_ranges(self) -> List[ChangedLineRange]:
        worktree_mode = self.head_ref == WORKTREE_DIFF_HEAD
        cmd = [
            "git",
            "-C",
            str(self.git_root),
            "diff",
            "--unified=0",
            "--find-renames",
            "--no-ext-diff",
            self.base_ref,
        ]
        if not worktree_mode:
            cmd.append(self.head_ref)
        cmd.append("--")
        cmd.extend(self.diff_pathspecs)
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                check=False,
            )
        except OSError as exc:
            raise RuntimeError(f"Failed to run git diff in {self.git_root}: {exc}") from exc
        if proc.returncode != 0:
            stderr = proc.stderr.strip() or proc.stdout.strip()
            raise RuntimeError(f"git diff failed in {self.git_root}: {stderr}")
        ranges = self._parse_git_diff(proc.stdout)
        if worktree_mode:
            seen_files = {item.file_path for item in ranges}
            ranges.extend(self._collect_untracked_line_ranges(seen_files))
        return ranges

    def _collect_untracked_line_ranges(self, seen_files: set[str]) -> List[ChangedLineRange]:
        cmd = [
            "git",
            "-C",
            str(self.git_root),
            "ls-files",
            "--others",
            "--exclude-standard",
            "-z",
            "--",
        ]
        cmd.extend(self.diff_pathspecs)
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                check=False,
            )
        except OSError as exc:
            raise RuntimeError(f"Failed to list untracked files in {self.git_root}: {exc}") from exc
        if proc.returncode != 0:
            stderr = (proc.stderr or proc.stdout).decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"git ls-files failed in {self.git_root}: {stderr}")
        ranges: List[ChangedLineRange] = []
        for raw_entry in proc.stdout.split(b"\0"):
            if not raw_entry:
                continue
            rel = raw_entry.decode("utf-8", errors="replace").replace("\\", "/")
            if rel in seen_files:
                continue
            rel_path = Path(rel)
            if rel_path.suffix.lower() not in SOURCE_EXTENSIONS:
                continue
            if any(
                part == ".git" or part.startswith((".zscope_", ".zscope-"))
                for part in rel_path.parts
            ):
                continue
            full_path = self.git_root / rel_path
            try:
                stat_result = full_path.stat()
                if not full_path.is_file() or stat_result.st_size > _UNTRACKED_MAX_BYTES:
                    continue
                file_lines = full_path.read_text(encoding="utf-8", errors="replace").splitlines()
            except OSError:
                continue
            line_count = len(file_lines)
            if line_count == 0:
                continue
            preview = file_lines[:_UNTRACKED_HUNK_PREVIEW_LINES]
            hunk = "\n".join(
                [f"@@ -0,0 +1,{line_count} @@", *(f"+{row}" for row in preview)]
            )
            ranges.append(
                ChangedLineRange(
                    file_path=rel,
                    start_line=1,
                    end_line=line_count,
                    change_kind="implementation",
                    diff_hunks=(hunk,),
                )
            )
            seen_files.add(rel)
        return ranges

    @staticmethod
    def _clean_diff_paths(paths: Sequence[str]) -> List[str]:
        clean_paths: List[str] = []
        seen: set[str] = set()
        for item in paths:
            clean = str(item or "").strip().replace("\\", "/")
            clean = re.sub(r"/+", "/", clean)
            if clean.startswith("./"):
                clean = clean[2:]
            clean = clean.rstrip("/") if len(clean) > 1 else clean
            if not clean or clean in seen:
                continue
            seen.add(clean)
            clean_paths.append(clean)
        return clean_paths

    def _resolve_diff_pathspecs(self, paths: Sequence[str]) -> List[str]:
        pathspecs: List[str] = []
        seen: set[str] = set()
        git_root = self.git_root.resolve()
        source_root = self.source_root.resolve()
        for raw in paths:
            path = Path(raw)
            if path.is_absolute():
                abs_path = path.resolve()
            else:
                abs_path = (source_root / path).resolve()
            try:
                rel_path = abs_path.relative_to(git_root)
            except ValueError as exc:
                raise ValueError(
                    f"Diff path '{raw}' resolves to '{abs_path}', which is outside git root '{git_root}'."
                ) from exc
            pathspec = rel_path.as_posix() or "."
            if pathspec in seen:
                continue
            seen.add(pathspec)
            pathspecs.append(pathspec)
        return pathspecs

    @staticmethod
    def _parse_git_diff(diff_text: str) -> List[ChangedLineRange]:
        ranges: List[ChangedLineRange] = []
        current_file = ""
        old_file = ""
        deleted = False
        lines = iter(diff_text.strip("\n").splitlines())
        line = next(lines, "")
        while line:
            match = HUNK_RE.match(line)
            if match and current_file:
                header = line
                body: List[str] = []
                line = next(lines, "")
                while line and line[0] in "+- \\\\":
                    body.append(line)
                    line = next(lines, "")
                start = int(match["start"])
                count = int(match["count"] or 1)
                if deleted:
                    old_start = int(match["old_start"])
                    ranges.append(
                        ChangedLineRange(
                            current_file,
                            old_start,
                            old_start + int(match["old_count"] or 1) - 1,
                            "deleted_file",
                        )
                    )
                else:
                    # Each run of +/- lines has its own precise head coordinates.
                    # With -U0 git's header also covers incomplete legacy payloads.
                    cursor = start
                    has_context = any(row.startswith(" ") for row in body)
                    block: List[str] = []
                    for row in [*body, " "]:
                        if row.startswith(("+", "-")):
                            block.append(row)
                            continue
                        if row.startswith("\\"):
                            continue
                        if block:
                            added = sum(r.startswith("+") for r in block)
                            if not has_context:
                                added = count
                            lo = cursor if added or count == 0 else cursor - 1
                            hi = lo + (added - 1 if added else 1)
                            ranges.append(
                                ChangedLineRange(
                                    current_file,
                                    max(1, lo),
                                    max(1, hi),
                                    "implementation" if added else "deletion",
                                    ("\n".join([header, *block]),),
                                )
                            )
                            cursor += added
                            block = []
                        cursor += 1
                    if not body and count:
                        ranges.append(ChangedLineRange(current_file, start, start + count - 1))
                continue
            if line.startswith("diff --git "):
                current_file = old_file = ""
                deleted = False
            elif line.startswith("rename to "):
                current_file = line[len("rename to ") :]
                ranges.append(ChangedLineRange(current_file, 1, 1, "rename"))
            elif line.startswith("--- "):
                old_file = line[4:].strip().removeprefix("a/")
            elif line.startswith("+++ "):
                marker = line[4:].strip()
                deleted = marker == "/dev/null"
                current_file = old_file if deleted else marker.removeprefix("b/")
            line = next(lines, "")
        return ranges

    def _map_changed_functions(
        self,
        changed_ranges: Sequence[ChangedLineRange],
        *,
        mapped_ranges: Optional[set[ChangedLineRange]] = None,
    ) -> List[ChangedFunction]:
        ranges_by_file: Dict[str, List[ChangedLineRange]] = {}
        for item in changed_ranges:
            if Path(item.file_path).suffix not in SOURCE_EXTENSIONS:
                continue
            for key in self._diff_file_abs_keys(item.file_path):
                ranges_by_file.setdefault(key, []).append(item)

        by_key: Dict[Tuple[str, str], ChangedFunction] = {}
        for name, info in self._iter_indexed_functions():
            display_name = str(info.get("name") or name)
            indexed_file = str(info.get("file") or "")
            start_line = int(info.get("start_line") or 0)
            end_line = int(info.get("end_line") or 0)
            if not indexed_file or start_line <= 0 or end_line <= 0:
                continue
            resolved_file = self._resolve_indexed_file(indexed_file)
            file_ranges = ranges_by_file.get(self._abs_key(resolved_file))
            if not file_ranges:
                continue
            changed_lines: List[int] = []
            hunks: List[str] = []
            for item in file_ranges:
                if item.overlaps(start_line, end_line):
                    if mapped_ranges is not None:
                        mapped_ranges.add(item)
                    hunks.extend(item.diff_hunks)
                    changed_lines.extend(
                        range(start_line, end_line + 1)
                        if item.change_kind == "rename"
                        else range(
                            max(start_line, item.start_line), min(end_line, item.end_line) + 1
                        )
                    )
            if not changed_lines:
                continue
            rel_file = self._normalize_file(resolved_file)
            bounded_hunks, truncated = self._bounded_hunks(hunks)
            by_key[(display_name, rel_file)] = ChangedFunction(
                function_name=display_name,
                file_path=rel_file,
                start_line=start_line,
                end_line=end_line,
                changed_lines=sorted(set(changed_lines)),
                diff_hunks=bounded_hunks,
                hunks_truncated=truncated,
            )

        for header_change in self._map_changed_header_declarations(
            changed_ranges, mapped_ranges=mapped_ranges
        ):
            header_key = (header_change.function_name, header_change.file_path)
            by_key.setdefault(header_key, header_change)

        return sorted(
            by_key.values(), key=lambda item: (item.file_path, item.start_line, item.function_name)
        )

    def _map_changed_header_declarations(
        self,
        changed_ranges: Sequence[ChangedLineRange],
        *,
        mapped_ranges: Optional[set[ChangedLineRange]] = None,
    ) -> Iterable[ChangedFunction]:
        ranges_by_file: Dict[str, List[ChangedLineRange]] = {}
        for item in changed_ranges:
            if Path(item.file_path).suffix in HEADER_EXTENSIONS:
                for key in self._diff_file_abs_keys(item.file_path):
                    ranges_by_file.setdefault(key, []).append(item)

        if not ranges_by_file:
            return []

        changed: List[ChangedFunction] = []
        for name, declarations in self._header_declaration_map().items():
            for decl in declarations:
                decl_file = str(decl.get("filename") or "")
                decl_line = int(decl.get("lineNumber") or 0)
                if not decl_file or decl_line <= 0:
                    continue
                resolved = self._resolve_candidate_file(decl_file)
                file_ranges = ranges_by_file.get(self._abs_key(resolved))
                if not file_ranges or not any(
                    item.overlaps(decl_line, decl_line) for item in file_ranges
                ):
                    continue
                impl = self._get_impl(name)
                if not impl:
                    continue
                if mapped_ranges is not None:
                    mapped_ranges.update(
                        item for item in file_ranges if item.overlaps(decl_line, decl_line)
                    )
                changed.append(
                    ChangedFunction(
                        function_name=name,
                        file_path=str(impl.get("file") or self._normalize_file(resolved)),
                        start_line=int(impl.get("start_line") or decl_line),
                        end_line=int(impl.get("end_line") or decl_line),
                        changed_lines=[decl_line],
                        change_kind="header_declaration",
                        diff_hunks=self._bounded_hunks(
                            h
                            for r in file_ranges
                            if r.overlaps(decl_line, decl_line)
                            for h in r.diff_hunks
                        )[0],
                    )
                )
        return changed

    def _build_semantic_selection(
        self, changed_functions: Sequence[ChangedFunction]
    ) -> Dict[str, Any]:
        entries_by_key: Dict[Tuple[str, str, str], Dict[str, Any]] = {}
        obligations: List[Dict[str, Any]] = []
        coverage: List[Dict[str, Any]] = []

        for changed in changed_functions:
            intent = self._classify_change_intent(changed)
            started_at = time.monotonic()
            selection = self._select_semantic_root(changed, intent)
            logger.debug(
                "Diff impact selected root for %s (%s): root=%s status=%s stop=%s elapsed=%.3fs",
                changed.function_name,
                intent,
                selection.get("root_function", ""),
                selection.get("coverage_status", "unresolved"),
                selection.get("stop_reason", ""),
                time.monotonic() - started_at,
            )
            obligation_id = f"DIFF_OBLIGATION_{len(obligations) + 1}"
            obligation = {
                "id": obligation_id,
                "direction": self._intent_direction(intent),
                "intent": intent,
                "changed_functions": [changed.to_dict()],
                "root_function": selection.get("root_function", ""),
                "root_kind": selection.get("root_kind", ""),
                "context_functions": selection.get("context_functions", []),
                "covered_paths": selection.get("paths", []),
                "covered_path_refs": selection.get("path_refs", []),
                "stop_reason": selection.get("stop_reason", ""),
                "selection_reason": selection.get("selection_reason", ""),
                "llm_triage": selection.get(
                    "llm_triage",
                    {
                        "mode": self.llm_triage,
                        "status": "not_invoked",
                    },
                ),
            }
            obligations.append(obligation)

            if selection.get("candidate"):
                self._merge_entry(
                    entries_by_key,
                    selection["candidate"],
                    changed,
                    selection.get("primary_path") or [selection["candidate"]["function_name"]],
                    path_refs=selection.get("primary_path_refs") or [],
                    fallback_reason=str(selection.get("fallback_reason") or ""),
                    intent=intent,
                    obligation_id=obligation_id,
                    context_callers=selection.get("context_callers") or [],
                    selection_reason=str(selection.get("selection_reason") or ""),
                    root_kind=str(selection.get("root_kind") or ""),
                )

            coverage.append(
                self._coverage_record(
                    changed,
                    intent,
                    selection,
                )
            )

        entries: List[FunctionEntry] = []
        for item in sorted(entries_by_key.values(), key=lambda value: value["sort_key"]):
            focus = item["focus"]
            focus["changed_functions"] = sorted(
                focus["changed_functions"],
                key=lambda value: (value.get("file_path", ""), value.get("function_name", "")),
            )
            focus["affected_paths"] = sorted(
                focus["affected_paths"],
                key=lambda value: (
                    value.get("changed_function", ""),
                    len(value.get("path") or []),
                    "/".join(value.get("path") or []),
                ),
            )
            focus["context_callers"] = sorted(
                focus.get("context_callers") or [],
                key=lambda value: (
                    value.get("function_name", ""),
                    "/".join(value.get("path") or []),
                ),
            )
            entries.append(
                FunctionEntry(
                    function_name=item["function_name"],
                    file_path=item["file_path"],
                    custom_prompt=self._custom_prompt(item["base_prompt"], focus),
                    diff_focus=focus,
                    exposure=str(focus.get("entry_exposure") or ""),
                    reasons=list(focus.get("entry_reasons") or []),
                )
            )
        return {
            "entries": entries,
            "analysis_obligations": obligations,
            "function_coverage": coverage,
            "coverage_summary": self._coverage_summary(coverage, len(entries)),
        }

    def _build_entries(self, changed_functions: Sequence[ChangedFunction]) -> List[FunctionEntry]:
        """Compatibility wrapper for tests and callers that only need entries."""
        entries = self._build_semantic_selection(changed_functions)["entries"]
        return cast(List[FunctionEntry], entries)

    @staticmethod
    def _bounded_hunks(hunks: Iterable[str]) -> Tuple[List[str], bool]:
        result: List[str] = []
        budget = 1600
        for hunk in dict.fromkeys(hunks):
            if len(result) >= 6 or not budget:
                return result, True
            result.append(hunk[:budget])
            budget -= len(result[-1])
            if len(result[-1]) < len(hunk):
                return result, True
        return result, False

    def _changed_semantic_snippet(self, changed: ChangedFunction) -> str:
        if changed.diff_hunks:
            # Strip comments independently on each side. A changed return, guard,
            # assertion or a log with effectful arguments remains a real edit.
            sides = []
            for hunk in changed.diff_hunks:
                pair = []
                for sign in "-+":
                    lines = [row[1:] for row in hunk.splitlines() if row.startswith(sign)]
                    code = "\n".join(lines)
                    code = re.sub(
                        r'("(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|//[^\n]*|/\*[\s\S]*?\*/)',
                        _strip_change_comment,
                        code,
                    )
                    code = re.sub(
                        r'^\s*(?:puts|printf|LOG_(?:DEBUG|INFO|TRACE))\s*\(\s*"(?:\\.|[^"\\])*"\s*\)\s*;\s*$',
                        "",
                        code,
                        flags=re.M,
                    )
                    pair.append(code.strip())
                if not any("#" in side or "\\" in side for side in pair):
                    tokens = r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|\w+|<<=|>>=|\+\+|--|->|&&|\|\||<<|>>|[+\-*/%&|^!=<>]=|[^\s]'
                    if re.findall(tokens, pair[0]) == re.findall(tokens, pair[1]):
                        continue
                if pair[0] != pair[1]:
                    sides.extend(pair)
            return "\n".join(sides).strip()
        impl = self._get_impl(changed.function_name, changed.file_path) or {}
        code = EntryDiscovery._strip_code_for_call_search(str(impl.get("code") or ""))
        lines = code.splitlines()
        # Some index providers return compact single-line definitions.
        if len(lines) == 1:
            return lines[0]
        selected = {
            i
            for n in changed.changed_lines
            for i in range(n - changed.start_line - 1, n - changed.start_line + 2)
            if 0 <= i < len(lines)
        }
        return "\n".join(lines[i] for i in sorted(selected))

    def _classify_change_intent(self, changed: ChangedFunction) -> str:
        if changed.change_kind == "header_declaration":
            declaration = self._first_header_declaration(changed.function_name)
            if declaration:
                return "new_external_api"
            return "declaration_or_contract_change"

        semantic_text = self._changed_semantic_snippet(changed)
        if not semantic_text.strip() and changed.diff_hunks and not changed.hunks_truncated:
            return "comment_or_trivial_change"
        if INPUT_RE.search(semantic_text):
            return "input_boundary_change"
        if THREAD_RE.search(semantic_text):
            return "thread_or_callback_entry_change"
        if DISPATCH_RE.search(semantic_text):
            return "dispatcher_route_change"
        if UNLOCK_RE.search(semantic_text):
            return "lock_release_change"
        if RELEASE_RE.search(semantic_text):
            return (
                "destroy_or_unregister_change"
                if re.search(r"destroy|unregister|remove|delete|cleanup", semantic_text, re.I)
                else "resource_release_change"
            )
        if LOCK_RE.search(semantic_text):
            return "lifecycle_contract_change"
        if ACQUIRE_RE.search(semantic_text):
            if TRANSFER_RE.search(semantic_text):
                return "ownership_transfer_change"
            return "resource_acquire_change"
        if TRANSFER_RE.search(semantic_text):
            return "container_registration_change"
        if SINK_RE.search(semantic_text):
            return "sink_or_check_change"
        return "local_logic_change"

    def _select_semantic_root(self, changed: ChangedFunction, intent: str) -> Dict[str, Any]:
        if intent == "comment_or_trivial_change":
            changed_ref = self._changed_ref(changed).to_dict()
            return {
                "coverage_status": "triage_only",
                "reason": "local_logic_low_risk",
                "selection_reason": "Trivial or comment-only looking change recorded for coverage without a scan root.",
                "stop_reason": "trivial_change",
                "paths": [[changed.function_name]],
                "path_refs": [[changed_ref]],
            }

        external_paths = self._find_external_entry_paths(changed)
        preferred = self._preferred_external_root(changed, intent, external_paths)
        if not preferred and (intent in FORWARD_INTENTS or intent in BIDIRECTIONAL_INTENTS):
            candidate = self._external_or_synthetic_candidate(changed, intent)
            primary_path, primary_path_refs = self._candidate_changed_path(candidate, changed)
            context_callers = self._context_callers_for_candidate(
                candidate["function_name"],
                external_paths,
                str(candidate.get("file_path") or ""),
            )
            return {
                "candidate": candidate,
                "root_function": candidate["function_name"],
                "root_kind": self._root_kind_for_intent(intent, candidate),
                "coverage_status": (
                    "scanned_as_root"
                    if candidate["function_name"] == changed.function_name
                    else "covered_by_entry"
                ),
                "reason": (
                    "scanned_as_semantic_root"
                    if candidate["function_name"] == changed.function_name
                    else "covered_by_semantic_root"
                ),
                "selection_reason": self._selection_reason_for_intent(intent),
                "stop_reason": "forward_semantic_root",
                "primary_path": primary_path,
                "primary_path_refs": primary_path_refs,
                "paths": self._paths_or_default(external_paths, changed.function_name),
                "path_refs": self._path_refs_or_default(external_paths, changed),
                "context_callers": context_callers,
                "context_functions": self._context_function_names(context_callers),
            }

        root = preferred or self._find_best_upstream_root(changed, intent)
        triage_meta = (
            {}
            if preferred
            else self._run_llm_triage_if_needed(changed, intent, external_paths, root)
        )
        triage_selection = self._selection_from_llm_triage(
            changed,
            intent,
            external_paths,
            triage_meta,
        )
        if triage_selection:
            return triage_selection
        if root:
            candidate = root["candidate"]
            context_callers = self._context_callers_for_candidate(
                candidate["function_name"],
                external_paths,
                str(candidate.get("file_path") or ""),
            )
            if root.get("path"):
                context_callers.extend(
                    self._context_callers_above_root(
                        root["path"],
                        candidate["function_name"],
                        root.get("path_refs") or [],
                    )
                )
            return {
                "candidate": candidate,
                "root_function": candidate["function_name"],
                "root_kind": root.get("root_kind", "semantic_root"),
                "coverage_status": (
                    "scanned_as_root"
                    if candidate["function_name"] == changed.function_name
                    else "covered_by_entry"
                ),
                "reason": root.get("reason", "covered_by_semantic_root"),
                "selection_reason": root.get(
                    "selection_reason", "Selected nearest semantic root for changed sink."
                ),
                "stop_reason": root.get("stop_reason", "upstream_semantic_root"),
                "primary_path": root.get("path")
                or [candidate["function_name"], changed.function_name],
                "primary_path_refs": root.get("path_refs") or [],
                "paths": [root.get("path") or [candidate["function_name"], changed.function_name]],
                "path_refs": [root.get("path_refs") or []],
                "context_callers": self._dedupe_context_callers(context_callers),
                "context_functions": self._context_function_names(context_callers),
                "llm_triage": triage_meta
                or {
                    "mode": self.llm_triage,
                    "status": "not_invoked",
                },
            }

        candidate = self._synthetic_candidate(changed)
        changed_ref = self._changed_ref(changed).to_dict()
        return {
            "candidate": candidate,
            "root_function": candidate["function_name"],
            "root_kind": "synthetic_internal_diff_entry",
            "coverage_status": "scanned_as_root",
            "reason": "semantic_root_unresolved",
            "selection_reason": "No owner/source root was proven; scanning the changed function directly.",
            "stop_reason": "no_semantic_root_found",
            "fallback_reason": "no_semantic_root_found",
            "primary_path": [changed.function_name],
            "primary_path_refs": [changed_ref],
            "paths": [[changed.function_name]],
            "path_refs": [[changed_ref]],
            "context_callers": self._context_callers_for_candidate(
                changed.function_name,
                external_paths,
                changed.file_path,
            ),
            "context_functions": [],
            "llm_triage": triage_meta
            or {
                "mode": self.llm_triage,
                "status": "not_invoked",
            },
        }

    def _preferred_external_root(
        self, changed: ChangedFunction, intent: str, paths: Sequence[ExternalPath]
    ) -> Optional[Dict[str, Any]]:
        if len(paths) > 3 or self._classify_external_entry(
            changed.function_name, changed.file_path
        ):
            return None
        for candidate, path, refs in sorted(paths, key=lambda row: (len(row[1]), row[1])):
            name = candidate["function_name"]
            impl = self._get_impl(name, candidate.get("file_path", "")) or {}
            code = str(impl.get("code") or "")
            if len(path) > 4 or not (
                candidate["exposure"] == "thread"
                or re.search(r"\b(?:if|assert)\s*\(", code)
                or LOCK_RE.search(code)
                or INPUT_RE.search(code)
            ):
                continue
            return {
                "candidate": candidate,
                "path": path,
                "path_refs": refs,
                "root_kind": candidate["exposure"],
                "reason": self._coverage_reason_for_root(candidate, intent),
                "selection_reason": "Nearby external entry supplies caller context.",
                "stop_reason": "external_caller_context",
            }
        return None

    def _find_best_upstream_root(
        self, changed: ChangedFunction, intent: str
    ) -> Optional[Dict[str, Any]]:
        max_depth = self._max_depth_for_intent(intent)
        changed_ref = self._changed_ref(changed)
        queue: Deque[Tuple[FunctionRef, List[FunctionRef], int]] = deque(
            [(changed_ref, [changed_ref], 0)]
        )
        visited = {changed_ref.key}
        candidates: List[Dict[str, Any]] = []
        started_at = time.monotonic()

        while queue:
            current, changed_to_current_path, depth = queue.popleft()
            root_score = self._semantic_root_score(
                current.function_name,
                intent,
                current.file_path,
            )
            if root_score > 0:
                path_refs = list(reversed(changed_to_current_path))
                path = [ref.function_name for ref in path_refs]
                candidate = self._candidate_for_root(
                    current.function_name,
                    intent,
                    current.file_path,
                )
                candidates.append(
                    {
                        "candidate": candidate,
                        "path": path,
                        "path_refs": self._path_ref_dicts(path_refs),
                        "score": root_score,
                        "depth": depth,
                        "root_kind": candidate.get("exposure") or "semantic_root",
                        "reason": self._coverage_reason_for_root(candidate, intent),
                        "selection_reason": self._selection_reason_for_root(candidate, intent),
                        "stop_reason": "nearest_semantic_root",
                    }
                )
            if depth >= max_depth:
                continue
            for caller in self._get_callers(current.function_name, current.file_path):
                caller_ref = self._caller_ref(caller)
                if not caller_ref or caller_ref.key in visited:
                    continue
                visited.add(caller_ref.key)
                queue.append((caller_ref, changed_to_current_path + [caller_ref], depth + 1))

        logger.debug(
            "Diff impact upstream root search for %s (%s): visited=%d candidates=%d elapsed=%.3fs",
            changed.function_name,
            intent,
            len(visited),
            len(candidates),
            time.monotonic() - started_at,
        )
        if not candidates:
            return None
        candidates.sort(
            key=lambda item: (
                -int(item["score"]),
                int(item["depth"]),
                item["candidate"]["function_name"],
            )
        )
        return candidates[0]

    def _run_llm_triage_if_needed(
        self,
        changed: ChangedFunction,
        intent: str,
        external_paths: Sequence[ExternalPath],
        current_root: Optional[Dict[str, Any]],
    ) -> Dict[str, Any]:
        if not self._needs_llm_triage(intent, external_paths, current_root):
            return {}
        trigger = self._llm_triage_trigger(intent, external_paths, current_root)
        base_meta = {
            "mode": self.llm_triage,
            "status": "skipped_no_selector",
            "trigger": trigger,
            "expected_schema": [
                "intent",
                "direction",
                "recommended_root",
                "context_functions",
                "confidence",
                "stop_reason",
            ],
        }
        if not callable(self.llm_triage_selector):
            return base_meta

        request = {
            "changed_function": changed.to_dict(),
            "intent": intent,
            "direction": self._intent_direction(intent),
            "trigger": trigger,
            "current_root": self._triage_root_summary(current_root),
            "external_paths": [
                {
                    "candidate": {
                        "function_name": candidate.get("function_name", ""),
                        "file_path": candidate.get("file_path", ""),
                        "exposure": candidate.get("exposure", ""),
                        "reasons": candidate.get("reasons", []),
                    },
                    "path": list(path),
                    "path_refs": list(path_refs),
                }
                for candidate, path, path_refs in external_paths[:50]
            ],
        }
        try:
            result = self.llm_triage_selector(request) or {}
        except Exception as exc:
            logger.debug(
                "Diff impact LLM triage selector failed for %s: %s", changed.function_name, exc
            )
            failed = dict(base_meta)
            failed.update({"status": "failed", "error": str(exc)})
            return failed
        if not isinstance(result, dict):
            invalid = dict(base_meta)
            invalid.update({"status": "invalid_result"})
            return invalid
        return {
            "mode": self.llm_triage,
            "status": "invoked",
            "trigger": trigger,
            "intent": str(result.get("intent") or intent),
            "direction": str(result.get("direction") or self._intent_direction(intent)),
            "recommended_root": str(result.get("recommended_root") or ""),
            "context_functions": [
                str(item) for item in (result.get("context_functions") or []) if str(item).strip()
            ],
            "confidence": float(result.get("confidence") or 0.0),
            "stop_reason": str(result.get("stop_reason") or "llm_triage"),
        }

    def _selection_from_llm_triage(
        self,
        changed: ChangedFunction,
        intent: str,
        external_paths: Sequence[ExternalPath],
        triage_meta: Dict[str, Any],
    ) -> Optional[Dict[str, Any]]:
        if not triage_meta or triage_meta.get("status") != "invoked":
            return None
        confidence = float(triage_meta.get("confidence") or 0.0)
        root_name = str(triage_meta.get("recommended_root") or "")
        if not root_name or confidence < 0.5:
            return None
        if not self._get_impl(root_name):
            return None
        triage_intent = str(triage_meta.get("intent") or intent)
        candidate = self._candidate_for_root(root_name, triage_intent)
        path, path_refs = self._path_from_root_to_changed(root_name, changed, external_paths)
        context_callers = self._context_callers_for_candidate(
            root_name,
            external_paths,
            str(candidate.get("file_path") or ""),
        )
        context_callers.extend(
            self._context_callers_from_triage(
                triage_meta.get("context_functions") or [],
                root_name,
                path,
            )
        )
        context_callers = self._dedupe_context_callers(context_callers)
        return {
            "candidate": candidate,
            "root_function": candidate["function_name"],
            "root_kind": candidate.get("exposure") or "llm_triage_root",
            "coverage_status": (
                "scanned_as_root"
                if candidate["function_name"] == changed.function_name
                else "covered_by_entry"
            ),
            "reason": (
                "llm_triage_recommended_root"
                if candidate["function_name"] != changed.function_name
                else "scanned_as_semantic_root"
            ),
            "selection_reason": (
                "LLM triage selected this root for high fan-out or ambiguous static evidence; "
                "the triage result only guides scan-root selection."
            ),
            "stop_reason": str(triage_meta.get("stop_reason") or "llm_triage"),
            "primary_path": path,
            "primary_path_refs": path_refs,
            "paths": [path],
            "path_refs": [path_refs],
            "context_callers": context_callers,
            "context_functions": self._context_function_names(context_callers),
            "llm_triage": triage_meta,
        }

    def _needs_llm_triage(
        self,
        intent: str,
        external_paths: Sequence[ExternalPath],
        current_root: Optional[Dict[str, Any]],
    ) -> bool:
        mode = str(self.llm_triage or "").strip().lower()
        if mode in {"", "off", "false", "disabled", "none", "no", "0"}:
            return False
        unique_external_roots = {
            str(candidate.get("function_name") or "")
            for candidate, _path, _path_refs in external_paths
            if str(candidate.get("function_name") or "")
        }
        root_score = int((current_root or {}).get("score") or 0)
        high_fanout = len(unique_external_roots) >= 25
        static_evidence_weak = current_root is None or root_score < 80
        return high_fanout and static_evidence_weak and intent not in FORWARD_INTENTS

    @staticmethod
    def _llm_triage_trigger(
        intent: str,
        external_paths: Sequence[ExternalPath],
        current_root: Optional[Dict[str, Any]],
    ) -> str:
        root_score = int((current_root or {}).get("score") or 0)
        external_count = len(
            {
                str(candidate.get("function_name") or "")
                for candidate, _path, _path_refs in external_paths
                if str(candidate.get("function_name") or "")
            }
        )
        if current_root is None:
            return f"high_fanout_no_static_root:{intent}:{external_count}"
        return f"high_fanout_weak_static_root:{intent}:{external_count}:score_{root_score}"

    @staticmethod
    def _triage_root_summary(root: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        if not root:
            return {}
        candidate = root.get("candidate") or {}
        return {
            "function_name": candidate.get("function_name", ""),
            "file_path": candidate.get("file_path", ""),
            "root_kind": root.get("root_kind", ""),
            "score": root.get("score", 0),
            "path": root.get("path", []),
            "path_refs": root.get("path_refs", []),
            "reason": root.get("reason", ""),
        }

    def _path_from_root_to_changed(
        self,
        root_name: str,
        changed: ChangedFunction,
        external_paths: Sequence[ExternalPath],
    ) -> Tuple[List[str], List[Dict[str, Any]]]:
        changed_ref = self._changed_ref(changed)
        if root_name == changed.function_name:
            return [changed.function_name], [changed_ref.to_dict()]
        for _candidate, path, path_refs in external_paths:
            if root_name in path:
                idx = path.index(root_name)
                return list(path[idx:]), list(path_refs[idx:])

        queue: Deque[Tuple[FunctionRef, List[FunctionRef], int]] = deque(
            [(changed_ref, [changed_ref], 0)]
        )
        visited = {changed_ref.key}
        while queue:
            current, changed_to_current_path, depth = queue.popleft()
            if depth >= self.max_call_depth:
                continue
            for caller in self._get_callers(current.function_name, current.file_path):
                caller_ref = self._caller_ref(caller)
                if not caller_ref or caller_ref.key in visited:
                    continue
                traversal_refs = changed_to_current_path + [caller_ref]
                if caller_ref.function_name == root_name:
                    ordered_refs = list(reversed(traversal_refs))
                    return (
                        [ref.function_name for ref in ordered_refs],
                        self._path_ref_dicts(ordered_refs),
                    )
                visited.add(caller_ref.key)
                queue.append((caller_ref, traversal_refs, depth + 1))
        fallback_path, fallback_refs = self._candidate_changed_path(
            {"function_name": root_name},
            changed,
        )
        return fallback_path, fallback_refs

    @staticmethod
    def _context_callers_from_triage(
        context_functions: Sequence[str],
        root_name: str,
        path: Sequence[str],
    ) -> List[Dict[str, Any]]:
        context: List[Dict[str, Any]] = []
        for name in context_functions:
            clean_name = str(name).strip()
            if not clean_name or clean_name == root_name:
                continue
            context.append(
                {
                    "function_name": clean_name,
                    "path": list(path),
                    "exposure": "llm_triage_context",
                    "reason": "llm_triage_context_function",
                }
            )
        return context

    def _semantic_root_score(self, func_name: str, intent: str, file_path: str = "") -> int:
        impl = self._get_impl(func_name, file_path) or {}
        code = str(impl.get("code") or "")
        text = f"{func_name}\n{EntryDiscovery._strip_code_for_call_search(code)}"
        external = self._classify_external_entry(func_name, file_path)
        score = 0

        if ACQUIRE_RE.search(text):
            score = max(
                score,
                (
                    100
                    if intent
                    in {
                        "resource_release_change",
                        "destroy_or_unregister_change",
                        "ownership_transfer_change",
                    }
                    else 70
                ),
            )
        if TRANSFER_RE.search(text):
            score = max(
                score,
                (
                    92
                    if intent
                    in {
                        "resource_release_change",
                        "ownership_transfer_change",
                        "container_registration_change",
                    }
                    else 70
                ),
            )
        if INPUT_RE.search(text):
            score = max(score, 95 if intent == "sink_or_check_change" else 72)
        if THREAD_RE.search(text):
            score = max(
                score,
                88 if intent in {"lock_release_change", "destroy_or_unregister_change"} else 70,
            )
        if DISPATCH_RE.search(text):
            score = max(score, 82 if intent == "dispatcher_route_change" else 42)
        if LOCK_RE.search(text):
            score = max(score, 78 if intent == "lock_release_change" else 60)

        if external:
            exposure = str(external.get("exposure") or "")
            if "communication" in exposure or "other_user_input" in exposure:
                score = max(
                    score, 90 if intent in {"sink_or_check_change", "input_boundary_change"} else 68
                )
            elif "thread" in exposure:
                score = max(score, 84)
            elif "api" in exposure:
                score = max(score, 55)

        if self._looks_like_thin_facade(func_name, impl) and score < 90:
            score = min(score, 20)
        return score

    def _candidate_for_root(
        self,
        func_name: str,
        intent: str,
        file_path: str = "",
    ) -> Dict[str, Any]:
        external = self._classify_external_entry(func_name, file_path)
        if external:
            return external
        impl = self._get_impl(func_name, file_path) or {}
        semantic_kind = self._semantic_kind_for_function(func_name, impl)
        return {
            "function_name": func_name,
            "file_path": str(impl.get("file") or ""),
            "exposure": semantic_kind or self._root_kind_for_intent(intent, {}),
            "reasons": [f"semantic_root:{intent}"] + ([semantic_kind] if semantic_kind else []),
            "base_prompt": self._semantic_root_prompt(intent),
            "confidence": 0.76,
        }

    def _external_or_synthetic_candidate(
        self, changed: ChangedFunction, intent: str
    ) -> Dict[str, Any]:
        external = self._classify_external_entry(changed.function_name, changed.file_path)
        if external:
            return external
        impl = self._get_impl(changed.function_name, changed.file_path) or {}
        return {
            "function_name": changed.function_name,
            "file_path": str(impl.get("file") or changed.file_path),
            "exposure": self._root_kind_for_intent(intent, {}),
            "reasons": [f"semantic_root:{intent}"],
            "base_prompt": self._semantic_root_prompt(intent),
            "confidence": 0.72,
        }

    def _root_kind_for_intent(self, intent: str, candidate: Dict[str, Any]) -> str:
        exposure = str(candidate.get("exposure") or "")
        if exposure:
            return exposure
        if intent in {
            "resource_acquire_change",
            "resource_release_change",
            "destroy_or_unregister_change",
        }:
            return "resource_owner"
        if intent in {"ownership_transfer_change", "container_registration_change"}:
            return "ownership_transfer"
        if intent == "input_boundary_change" or intent == "sink_or_check_change":
            return "input_or_sink_root"
        if intent == "lock_release_change" or intent == "lifecycle_contract_change":
            return "concurrency_root"
        if intent == "dispatcher_route_change":
            return "dispatcher"
        return "synthetic_internal_diff_entry"

    def _semantic_kind_for_function(
        self, func_name: str, impl: Optional[Dict[str, Any]] = None
    ) -> str:
        impl = impl if impl is not None else (self._get_impl(func_name) or {})
        text = f"{func_name}\n{EntryDiscovery._strip_code_for_call_search(str(impl.get('code') or ''))}"
        if INPUT_RE.search(text):
            return "input_or_sink_root"
        if THREAD_RE.search(text):
            return "concurrency_root"
        if DISPATCH_RE.search(text):
            return "dispatcher"
        if ACQUIRE_RE.search(text):
            return "resource_owner"
        if LOCK_RE.search(text) or UNLOCK_RE.search(text):
            return "concurrency_root"
        return ""

    def _semantic_root_prompt(self, intent: str) -> str:
        if intent in {
            "resource_acquire_change",
            "resource_release_change",
            "destroy_or_unregister_change",
        }:
            return (
                "Diff semantic root for resource lifecycle. Audit ownership creation, transfer, "
                "failure paths, and paired release/destroy behavior around the changed function."
            )
        if intent in {"input_boundary_change", "sink_or_check_change"}:
            return "Diff semantic root for input/data-flow impact. Audit source validation, size checks, parsing, and sink reachability."
        if intent in {
            "lock_release_change",
            "lifecycle_contract_change",
            "thread_or_callback_entry_change",
        }:
            return "Diff semantic root for concurrency/lifecycle impact. Audit lock pairing, callback/thread reachability, and shared-state ownership."
        if intent == "dispatcher_route_change":
            return "Diff semantic root for dispatcher/routing impact. Audit branch selection, handler resource contracts, and state transitions."
        return "Diff semantic root. Audit the changed behavior and its nearest relevant callers/callees."

    def _selection_reason_for_intent(self, intent: str) -> str:
        if intent == "new_external_api":
            return (
                "Changed declaration is externally visible; scan the API itself as a forward root."
            )
        if intent == "resource_acquire_change":
            return "Changed function appears to acquire or create a resource; scan it as the ownership root."
        if intent == "input_boundary_change":
            return "Changed function appears to receive untrusted input; scan it as the input boundary."
        if intent == "dispatcher_route_change":
            return (
                "Changed function appears to route handlers or state; scan it as a dispatcher root."
            )
        if intent == "thread_or_callback_entry_change":
            return "Changed function appears to create thread/callback execution; scan it as a concurrency root."
        if intent in BIDIRECTIONAL_INTENTS:
            return "Changed function appears to transfer ownership or register state; scan the transfer root with lifecycle context."
        return "Changed function is the nearest semantic root for this obligation."

    def _selection_reason_for_root(self, candidate: Dict[str, Any], intent: str) -> str:
        root = str(candidate.get("function_name") or "")
        if intent in {"resource_release_change", "destroy_or_unregister_change"}:
            return f"Selected `{root}` as the nearest resource owner/acquire root for a changed release/destroy path."
        if intent == "sink_or_check_change":
            return (
                f"Selected `{root}` as the nearest input/source root for a changed sink/check path."
            )
        if intent == "lock_release_change":
            return f"Selected `{root}` as the nearest concurrency root for a changed unlock/release path."
        return f"Selected `{root}` as the nearest semantic root."

    def _coverage_reason_for_root(self, candidate: Dict[str, Any], intent: str) -> str:
        exposure = str(candidate.get("exposure") or "")
        if "communication" in exposure or "other_user_input" in exposure:
            return "covered_by_input_boundary"
        if "thread" in exposure:
            return "covered_by_concurrency_root"
        if "api" in exposure and intent not in {"new_external_api", "sink_or_check_change"}:
            return "covered_by_public_api_context"
        if intent in {"resource_release_change", "destroy_or_unregister_change"}:
            return "merged_into_owner_root"
        if intent == "sink_or_check_change":
            return "covered_by_input_boundary"
        if intent == "lock_release_change":
            return "covered_by_concurrency_root"
        return "covered_by_semantic_root"

    def _coverage_record(
        self,
        changed: ChangedFunction,
        intent: str,
        selection: Dict[str, Any],
    ) -> Dict[str, Any]:
        return {
            "function_name": changed.function_name,
            "file_path": changed.file_path,
            "change_kind": changed.change_kind,
            "intent": intent,
            "coverage_status": selection.get("coverage_status", "unresolved"),
            "scan_entry": selection.get("root_function", ""),
            "reason": selection.get("reason", "semantic_root_unresolved"),
            "paths": selection.get("paths") or [[changed.function_name]],
            "path_refs": selection.get("path_refs") or [[self._changed_ref(changed).to_dict()]],
        }

    @staticmethod
    def _coverage_summary(coverage: Sequence[Dict[str, Any]], entry_count: int) -> Dict[str, Any]:
        statuses = {
            "scanned_as_root": 0,
            "covered_by_entry": 0,
            "context_only": 0,
            "triage_only": 0,
            "unresolved": 0,
        }
        for item in coverage:
            status = str(item.get("coverage_status") or "unresolved")
            if status not in statuses:
                status = "unresolved"
            statuses[status] += 1
        return {
            "changed_total": len(coverage),
            "scan_entry_count": entry_count,
            "covered_by_scan": statuses["scanned_as_root"] + statuses["covered_by_entry"],
            "context_only": statuses["context_only"],
            "triage_only": statuses["triage_only"],
            "unresolved": statuses["unresolved"],
            "by_status": statuses,
        }

    def _max_depth_for_intent(self, intent: str) -> int:
        raw = self.caller_search_depth_by_intent.get(intent, self.max_call_depth)
        try:
            return max(0, int(raw))
        except (TypeError, ValueError):
            return self.max_call_depth

    @staticmethod
    def _intent_direction(intent: str) -> str:
        if intent in FORWARD_INTENTS:
            return "forward"
        if intent in BACKWARD_INTENTS:
            return "backward"
        if intent in BIDIRECTIONAL_INTENTS:
            return "bidirectional"
        return "local"

    @staticmethod
    def _paths_or_default(
        external_paths: Sequence[ExternalPath],
        changed_name: str,
    ) -> List[List[str]]:
        paths = [list(path) for _candidate, path, _path_refs in external_paths if path]
        return paths or [[changed_name]]

    def _path_refs_or_default(
        self,
        external_paths: Sequence[ExternalPath],
        changed: ChangedFunction,
    ) -> List[List[Dict[str, Any]]]:
        paths = [list(path_refs) for _candidate, _path, path_refs in external_paths if path_refs]
        return paths or [[self._changed_ref(changed).to_dict()]]

    def _candidate_changed_path(
        self,
        candidate: Dict[str, Any],
        changed: ChangedFunction,
    ) -> Tuple[List[str], List[Dict[str, Any]]]:
        candidate_name = str(candidate.get("function_name") or changed.function_name)
        candidate_file = str(candidate.get("file_path") or "")
        changed_ref = self._changed_ref(changed)
        if candidate_name == changed.function_name and (
            not candidate_file or self._same_report_path(candidate_file, changed.file_path)
        ):
            return [changed.function_name], [changed_ref.to_dict()]
        candidate_ref = self._function_ref(candidate_name, candidate_file)
        return (
            [candidate_name, changed.function_name],
            [candidate_ref.to_dict(), changed_ref.to_dict()],
        )

    @staticmethod
    def _same_report_path(left: str, right: str) -> bool:
        left_norm = str(left or "").replace("\\", "/").lstrip("./")
        right_norm = str(right or "").replace("\\", "/").lstrip("./")
        return bool(
            left_norm
            and right_norm
            and (
                left_norm == right_norm
                or left_norm.endswith("/" + right_norm)
                or right_norm.endswith("/" + left_norm)
            )
        )

    @staticmethod
    def _context_function_names(context_callers: Sequence[Dict[str, Any]]) -> List[str]:
        names: List[str] = []
        for item in context_callers:
            name = str(item.get("function_name") or "")
            if name and name not in names:
                names.append(name)
        return names

    def _context_callers_for_candidate(
        self,
        root_name: str,
        external_paths: Sequence[ExternalPath],
        root_file: str = "",
    ) -> List[Dict[str, Any]]:
        context: List[Dict[str, Any]] = []
        for candidate, path, path_refs in external_paths:
            if not path:
                continue
            entry = str(candidate.get("function_name") or "")
            entry_file = str(candidate.get("file_path") or "")
            same_root = entry == root_name and (
                not root_file or not entry_file or self._same_report_path(entry_file, root_file)
            )
            if not entry or same_root:
                continue
            reason = "external_reachability_context"
            if root_name in path:
                idx = path.index(root_name)
                if idx > 0:
                    reason = "caller_above_selected_root"
            context.append(
                {
                    "function_name": entry,
                    "file_path": entry_file,
                    "path": list(path),
                    "path_refs": list(path_refs),
                    "exposure": candidate.get("exposure", ""),
                    "reason": reason,
                }
            )
        return self._dedupe_context_callers(context)

    @staticmethod
    def _context_callers_above_root(
        path: Sequence[str],
        root_name: str,
        path_refs: Sequence[Dict[str, Any]] = (),
    ) -> List[Dict[str, Any]]:
        if root_name not in path:
            return []
        idx = list(path).index(root_name)
        refs = [dict(item) for item in path_refs if isinstance(item, dict)]
        context: List[Dict[str, Any]] = []
        for pos, name in enumerate(path[:idx]):
            if not name or name == root_name:
                continue
            ref = refs[pos] if pos < len(refs) else {}
            context.append(
                {
                    "function_name": name,
                    "file_path": str(ref.get("file_path") or ""),
                    "path": list(path),
                    "path_refs": refs,
                    "exposure": "caller_context",
                    "reason": "caller_above_selected_root",
                }
            )
        return context

    @staticmethod
    def _dedupe_context_callers(context_callers: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
        result: List[Dict[str, Any]] = []
        seen: set[Tuple[str, str, Tuple[str, ...], Tuple[Tuple[str, str, str], ...]]] = set()
        for item in context_callers:
            name = str(item.get("function_name") or "")
            file_path = str(item.get("file_path") or "")
            path = tuple(str(node) for node in (item.get("path") or []) if str(node))
            path_refs = tuple(
                (
                    str(ref.get("function_name") or ""),
                    str(ref.get("file_path") or ""),
                    str(ref.get("start_line") or ""),
                )
                for ref in (item.get("path_refs") or [])
                if isinstance(ref, dict)
            )
            key = (name, file_path, path, path_refs)
            if not name or key in seen:
                continue
            seen.add(key)
            result.append(dict(item))
        return result

    def _looks_like_thin_facade(self, func_name: str, impl: Dict[str, Any]) -> bool:
        code = EntryDiscovery._strip_code_for_call_search(str(impl.get("code") or ""))
        call_names = [
            name
            for name in CALL_RE.findall(code)
            if name not in {"if", "for", "while", "switch", "return", "sizeof"}
        ]
        if len(set(call_names)) <= 1 and re.search(r"\breturn\s+[A-Za-z_]\w+\s*\(", code):
            return True
        nonempty = [
            line.strip()
            for line in code.splitlines()
            if line.strip() and not line.strip().startswith(("/*", "*", "//"))
        ]
        return (
            len(nonempty) <= 4
            and len(set(call_names)) <= 1
            and not any(
                pattern.search(code)
                for pattern in (
                    INPUT_RE,
                    THREAD_RE,
                    DISPATCH_RE,
                    ACQUIRE_RE,
                    RELEASE_RE,
                    LOCK_RE,
                    UNLOCK_RE,
                )
            )
        )

    def _find_external_entry_paths(
        self,
        changed: ChangedFunction,
    ) -> List[ExternalPath]:
        results: List[ExternalPath] = []
        changed_ref = self._changed_ref(changed)
        queue: Deque[Tuple[FunctionRef, List[FunctionRef], int]] = deque(
            [(changed_ref, [changed_ref], 0)]
        )
        visited = {changed_ref.key}
        started_at = time.monotonic()
        while queue:
            current, changed_to_current_path, depth = queue.popleft()
            candidate = self._classify_external_entry(current.function_name, current.file_path)
            if candidate:
                path_refs = list(reversed(changed_to_current_path))
                results.append(
                    (
                        candidate,
                        [ref.function_name for ref in path_refs],
                        self._path_ref_dicts(path_refs),
                    )
                )
            if depth >= self.max_call_depth:
                continue
            for caller in self._get_callers(current.function_name, current.file_path):
                caller_ref = self._caller_ref(caller)
                if not caller_ref or caller_ref.key in visited:
                    continue
                thread_candidate = self._thread_entry_candidate(current, caller_ref)
                if thread_candidate:
                    path_refs = list(reversed(changed_to_current_path))
                    results.append(
                        (
                            thread_candidate,
                            [ref.function_name for ref in path_refs],
                            self._path_ref_dicts(path_refs),
                        )
                    )
                visited.add(caller_ref.key)
                queue.append((caller_ref, changed_to_current_path + [caller_ref], depth + 1))
        logger.debug(
            "Diff impact external entry search for %s: visited=%d external_paths=%d elapsed=%.3fs",
            changed.function_name,
            len(visited),
            len(results),
            time.monotonic() - started_at,
        )
        return results

    def _thread_entry_candidate(
        self,
        target_ref: FunctionRef,
        creator_ref: FunctionRef,
    ) -> Optional[Dict[str, Any]]:
        creator_impl = self._get_impl(creator_ref.function_name, creator_ref.file_path)
        if not creator_impl:
            return None
        code = str(creator_impl.get("code") or "")
        stripped = EntryDiscovery._strip_code_for_call_search(code)
        thread_hits = EntryDiscovery._find_calls(
            stripped,
            self._entry_discovery.thread_calls,
            code_is_stripped=True,
        )
        if not thread_hits:
            return None
        for target, call in EntryDiscovery._find_thread_entry_targets(
            stripped,
            thread_hits,
            code_is_stripped=True,
        ):
            if target != target_ref.function_name:
                continue
            target_impl = self._get_impl(target_ref.function_name, target_ref.file_path)
            if not target_impl:
                return None
            return {
                "function_name": target_ref.function_name,
                "file_path": str(target_impl.get("file") or ""),
                "exposure": "thread",
                "reasons": [f"thread_entry:{call}", f"thread_creator:{creator_ref.function_name}"],
                "base_prompt": THREAD_PROMPT,
                "confidence": 0.88,
            }
        return None

    def _classify_external_entry(
        self,
        func_name: str,
        file_path: str = "",
    ) -> Optional[Dict[str, Any]]:
        impl = self._get_impl(func_name, file_path)
        if not impl:
            return None
        code = str(impl.get("code") or "")
        stripped = EntryDiscovery._strip_code_for_call_search(code)
        stripped = re.sub(
            r'//[^\n]*|/\*[\s\S]*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', " ", stripped
        )
        exposure_parts: List[str] = []
        reasons: List[str] = []
        prompts: List[str] = []
        confidence = 0.5
        declaration = self._first_header_declaration(func_name)
        if declaration:
            exposure_parts.append("api")
            reasons.append("declared_in_header")
            prompts.append(API_PROMPT)
            confidence = max(confidence, 0.9)

        comm_hits = EntryDiscovery._find_calls(
            stripped,
            self._entry_discovery.communication_calls,
            code_is_stripped=True,
        )
        shm_hits = EntryDiscovery._find_calls(
            stripped,
            self._entry_discovery.shared_memory_calls,
            code_is_stripped=True,
        )
        if comm_hits or shm_hits:
            exposure_parts.append("communication")
            reasons.extend([f"calls:{hit}" for hit in comm_hits])
            reasons.extend([f"shared_memory:{hit}" for hit in shm_hits])
            prompts.append(COMM_PROMPT)
            confidence = max(confidence, 0.85)

        input_hits = EntryDiscovery._find_calls(
            stripped,
            self._entry_discovery.input_calls,
            code_is_stripped=True,
        )
        if input_hits and not exposure_parts:
            exposure_parts.append("other_user_input")
            reasons.extend([f"input:{hit}" for hit in input_hits])
            prompts.append(INPUT_PROMPT)
            confidence = max(confidence, 0.7)

        if not exposure_parts:
            return None
        impl_file = str(impl.get("file") or "")
        return {
            "function_name": func_name,
            "file_path": impl_file,
            "exposure": "+".join(dict.fromkeys(exposure_parts)),
            "reasons": sorted(set(reasons)),
            "base_prompt": " ".join(prompts),
            "confidence": confidence,
        }

    def _synthetic_candidate(self, changed: ChangedFunction) -> Dict[str, Any]:
        return {
            "function_name": changed.function_name,
            "file_path": changed.file_path,
            "exposure": "synthetic_internal_diff_entry",
            "reasons": ["diff_changed_function"],
            "base_prompt": (
                "Synthetic internal diff entry. This function was changed by the requested diff, "
                "but no external entry was proven within the configured caller search budget. "
                "Analyze the changed behavior and explicitly verify whether an external caller, "
                "callback, dispatcher, or exported API can reach it before treating a finding as exploitable."
            ),
            "confidence": 0.5,
        }

    def _merge_entry(
        self,
        entries_by_key: Dict[Tuple[str, str, str], Dict[str, Any]],
        candidate: Dict[str, Any],
        changed: ChangedFunction,
        path: List[str],
        path_refs: Optional[Sequence[Dict[str, Any]]] = None,
        *,
        fallback_reason: str,
        intent: str = "",
        obligation_id: str = "",
        context_callers: Optional[Sequence[Dict[str, Any]]] = None,
        selection_reason: str = "",
        root_kind: str = "",
    ) -> None:
        function_name = str(candidate.get("function_name") or changed.function_name)
        file_path = str(candidate.get("file_path") or changed.file_path)
        key = (self.component, function_name, file_path)
        item = entries_by_key.get(key)
        if item is None:
            focus = {
                "mode": "diff_impact",
                "component": self.component,
                "repo_root": str(self.repo_root),
                "git_root": str(self.git_root),
                "source_root": str(self.source_root),
                "project_root": str(self.project_root),
                "requested_repo_root": str(self.requested_repo_root),
                "base_ref": self.base_ref,
                "head_ref": self.head_ref,
                "entry_function": function_name,
                "entry_file_path": file_path,
                **entry_root_context(str(candidate.get("exposure") or ""), {"mode": "diff_impact"}),
                "entry_reasons": list(candidate.get("reasons") or []),
                "fallback_reasons": [],
                "analysis_obligation_ids": [],
                "intents": [],
                "context_callers": [],
                "selection_reasons": [],
                "root_kind": root_kind or candidate.get("exposure", ""),
                "changed_functions": [],
                "affected_paths": [],
            }
            item = {
                "function_name": function_name,
                "file_path": file_path,
                "base_prompt": str(candidate.get("base_prompt") or ""),
                "focus": focus,
                "changed_keys": set(),
                "path_keys": set(),
                "sort_key": (0 if not fallback_reason else 1, function_name, file_path),
            }
            entries_by_key[key] = item

        focus = item["focus"]
        changed_key = (changed.function_name, changed.file_path)
        if changed_key not in item["changed_keys"]:
            focus["changed_functions"].append(changed.to_dict())
            item["changed_keys"].add(changed_key)
        path_ref_list = [dict(item) for item in (path_refs or []) if isinstance(item, dict)]
        path_ref_key = tuple(
            (
                str(item.get("function_name") or ""),
                str(item.get("file_path") or ""),
                str(item.get("start_line") or ""),
                str(item.get("index_name") or ""),
            )
            for item in path_ref_list
        )
        path_key = (changed.function_name, tuple(path), path_ref_key)
        if path_key not in item["path_keys"]:
            focus["affected_paths"].append(
                {
                    "entry_function": function_name,
                    "changed_function": changed.function_name,
                    "path": path,
                    "path_refs": path_ref_list,
                    "depth": max(0, len(path) - 1),
                }
            )
            item["path_keys"].add(path_key)
        if fallback_reason and fallback_reason not in focus["fallback_reasons"]:
            focus["fallback_reasons"].append(fallback_reason)
        if intent and intent not in focus["intents"]:
            focus["intents"].append(intent)
        if obligation_id and obligation_id not in focus["analysis_obligation_ids"]:
            focus["analysis_obligation_ids"].append(obligation_id)
        if selection_reason and selection_reason not in focus["selection_reasons"]:
            focus["selection_reasons"].append(selection_reason)
        existing_context_keys = {
            (
                str(item.get("function_name") or ""),
                str(item.get("file_path") or ""),
                tuple(str(node) for node in (item.get("path") or [])),
                tuple(
                    (
                        str(ref.get("function_name") or ""),
                        str(ref.get("file_path") or ""),
                        str(ref.get("start_line") or ""),
                    )
                    for ref in (item.get("path_refs") or [])
                    if isinstance(ref, dict)
                ),
            )
            for item in focus.get("context_callers") or []
            if isinstance(item, dict)
        }
        for item in context_callers or []:
            if not isinstance(item, dict):
                continue
            context_key = (
                str(item.get("function_name") or ""),
                str(item.get("file_path") or ""),
                tuple(str(node) for node in (item.get("path") or [])),
                tuple(
                    (
                        str(ref.get("function_name") or ""),
                        str(ref.get("file_path") or ""),
                        str(ref.get("start_line") or ""),
                    )
                    for ref in (item.get("path_refs") or [])
                    if isinstance(ref, dict)
                ),
            )
            if not context_key[0] or context_key in existing_context_keys:
                continue
            focus["context_callers"].append(dict(item))
            existing_context_keys.add(context_key)

    def _custom_prompt(self, base_prompt: str, focus: Dict[str, Any]) -> str:
        changed_names = ", ".join(
            item.get("function_name", "") for item in focus.get("changed_functions", [])[:12]
        )
        path_count = len(focus.get("affected_paths") or [])
        fallback = ", ".join(focus.get("fallback_reasons") or [])
        diff_prompt = (
            "Diff impact scan. The entry was selected from git diff impact analysis, not full-project "
            "entry discovery. You must inspect the supplied diff_focus changed_functions and "
            "entry-to-change affected_paths. Compare before and after code and distinguish changes "
            "introduced or exposed here from pre-existing behavior. For internal roots verify upstream "
            "contracts and external reachability before confirming a defect. "
            f"Changed functions: {changed_names or 'none'}. Affected path count: {path_count}."
        )
        if fallback:
            diff_prompt += f" Fallback reason: {fallback}."
        return " ".join(part for part in [base_prompt, diff_prompt] if part)

    def _iter_indexed_functions(self) -> Iterable[Tuple[str, Dict[str, Any]]]:
        if hasattr(self.code_index, "ensure_index_ready"):
            self.code_index.ensure_index_ready()
        index = getattr(self.code_index, "_function_index", None)
        if isinstance(index, dict):
            for name, info in index.items():
                if isinstance(info, dict):
                    yield str(name), dict(info)
            return
        for name in self.code_index.list_functions(limit=100000):
            impl = self._get_impl(name)
            if impl:
                yield name, {
                    "file": impl.get("file"),
                    "start_line": impl.get("start_line"),
                    "end_line": impl.get("end_line"),
                }

    def _get_impl(self, func_name: str, file_path: str = "") -> Optional[Dict[str, Any]]:
        try:
            if file_path:
                return self.code_index.get_function_impl(
                    func_name,
                    file_path=file_path,
                    include_context=False,
                    warn_missing=False,
                )
            return self.code_index.get_function_impl(
                func_name,
                include_context=False,
                warn_missing=False,
            )
        except TypeError:
            try:
                return self.code_index.get_function_impl(func_name, warn_missing=False)
            except TypeError:
                return self.code_index.get_function_impl(func_name)

    def _get_callers(self, func_name: str, file_path: str = "") -> List[Dict[str, Any]]:
        cache_key = (str(func_name or ""), str(file_path or ""))
        if cache_key in self._caller_cache:
            return [dict(caller) for caller in self._caller_cache[cache_key]]
        try:
            callers = self.code_index.get_callers(
                func_name,
                limit=self.caller_limit,
                callee_file=file_path,
            )
        except TypeError:
            try:
                callers = self.code_index.get_callers(func_name, limit=self.caller_limit)
            except Exception as exc:
                logger.debug("Failed to get callers for %s: %s", func_name, exc)
                callers = []
        except Exception as exc:
            logger.debug("Failed to get callers for %s: %s", func_name, exc)
            callers = []
        result = [dict(caller) for caller in callers if isinstance(caller, dict)]
        self._caller_cache[cache_key] = [dict(caller) for caller in result]
        return result

    def _changed_ref(self, changed: ChangedFunction) -> FunctionRef:
        return self._function_ref(
            changed.function_name,
            changed.file_path,
            start_line=changed.start_line,
            end_line=changed.end_line,
        )

    def _caller_ref(self, caller: Dict[str, Any]) -> Optional[FunctionRef]:
        name = str(caller.get("name") or caller.get("function_name") or "")
        if not name:
            return None
        file_path = str(
            caller.get("filename") or caller.get("file_path") or caller.get("caller_file") or ""
        )
        return self._function_ref(name, file_path)

    def _function_ref(
        self,
        func_name: str,
        file_path: str = "",
        *,
        start_line: int = 0,
        end_line: int = 0,
    ) -> FunctionRef:
        impl = self._get_impl(func_name, file_path=file_path) if func_name else None
        impl_file = str((impl or {}).get("file") or file_path or "")
        impl_start = int((impl or {}).get("start_line") or start_line or 0)
        impl_end = int((impl or {}).get("end_line") or end_line or 0)
        index_name = str((impl or {}).get("index_name") or (impl or {}).get("func_name") or "")
        return FunctionRef(
            function_name=func_name,
            file_path=impl_file,
            start_line=impl_start,
            end_line=impl_end,
            index_name=index_name,
        )

    @staticmethod
    def _path_ref_dicts(path_refs: Sequence[FunctionRef]) -> List[Dict[str, Any]]:
        return [ref.to_dict() for ref in path_refs]

    def _header_declaration_map(self) -> Dict[str, List[Dict[str, Any]]]:
        if self._header_declarations is not None:
            return self._header_declarations
        declarations: Dict[str, List[Dict[str, Any]]] = {}
        try:
            raw_decls = self.code_index.get_header_declared_functions(None)
        except Exception:
            raw_decls = []
        for item in raw_decls:
            if not isinstance(item, dict):
                continue
            name = str(item.get("name") or "")
            filename = str(item.get("filename") or "")
            if not name or (
                self.interface_files
                and not matches_interface_path(filename, self.interface_files, self.repo_root)
            ):
                continue
            declarations.setdefault(name, []).append(dict(item))
        self._header_declarations = declarations
        return declarations

    def _first_header_declaration(self, func_name: str) -> Optional[Dict[str, Any]]:
        declarations = self._header_declaration_map().get(func_name) or []
        return declarations[0] if declarations else None

    def _resolve_indexed_file(self, file_path: str) -> Path:
        resolved = self._resolve_existing_candidate_file(file_path)
        if resolved:
            return resolved
        resolver = getattr(self.code_index, "_resolve_file_path", None)
        if callable(resolver):
            resolved = Path(resolver(file_path)).resolve()
            if resolved.exists():
                return resolved
        return self._resolve_candidate_file(file_path)

    def _resolve_candidate_file(self, file_path: str) -> Path:
        resolved = self._resolve_existing_candidate_file(file_path)
        if resolved:
            return resolved
        candidates = self._candidate_files(file_path)
        if candidates:
            return candidates[0]
        return (self.repo_root / file_path).resolve()

    def _resolve_existing_candidate_file(self, file_path: str) -> Optional[Path]:
        for candidate in self._candidate_files(file_path):
            if candidate.exists():
                return candidate
        return None

    def _candidate_files(self, file_path: str) -> List[Path]:
        path = Path(file_path)
        if path.is_absolute():
            return [path.resolve()]

        candidates: List[Path] = []
        seen: set[str] = set()
        for base in self._path_roots():
            candidate = (base / path).resolve()
            key = self._abs_key(candidate)
            if key in seen:
                continue
            candidates.append(candidate)
            seen.add(key)
        return candidates

    def _diff_file_abs_keys(self, file_path: str) -> List[str]:
        keys: List[str] = []
        seen: set[str] = set()
        for candidate in self._candidate_files(file_path):
            if not candidate.exists():
                continue
            key = self._abs_key(candidate)
            if key in seen:
                continue
            keys.append(key)
            seen.add(key)
        return keys

    def _path_roots(self) -> List[Path]:
        roots: List[Path] = []
        seen: set[str] = set()
        source_parent = self.source_root.parent if self.source_root else None
        for base in (
            self.git_root,
            self.source_root,
            self.project_root,
            source_parent,
            self.requested_repo_root,
        ):
            if base is None:
                continue
            root = Path(base).resolve()
            key = self._abs_key(root)
            if key in seen:
                continue
            roots.append(root)
            seen.add(key)
        return roots

    def _changed_function_mapping_diagnostics(self, changed_files: Sequence[str]) -> List[str]:
        notes = [
            "Diff path diagnostics: "
            f"git_root={self.git_root}, "
            f"source_root={self.source_root}, "
            f"project_root={self.project_root}, "
            f"requested_repo_root={self.requested_repo_root}."
        ]

        path_notes: List[str] = []
        for file_path in list(changed_files)[:5]:
            candidates = [
                f"{candidate} exists={str(candidate.exists()).lower()}"
                for candidate in self._candidate_files(file_path)[:5]
            ]
            path_notes.append(f"{file_path} -> [{'; '.join(candidates) or 'no candidates'}]")
        if path_notes:
            notes.append("Changed file candidate paths: " + " | ".join(path_notes))

        samples = self._indexed_function_file_samples(limit=8)
        if samples:
            notes.append("Indexed function file samples: " + ", ".join(samples))
        else:
            notes.append("Indexed function file samples: none.")
        return notes

    def _indexed_function_file_samples(self, limit: int = 8) -> List[str]:
        samples: List[str] = []
        seen: set[str] = set()
        for _name, info in self._iter_indexed_functions():
            file_path = str(info.get("file") or "")
            if not file_path or file_path in seen:
                continue
            samples.append(file_path)
            seen.add(file_path)
            if len(samples) >= limit:
                break
        return samples

    def _normalize_file(self, file_path: Path) -> str:
        try:
            return normalize_path(file_path, self.source_root).replace("\\", "/")
        except Exception:
            pass
        try:
            return normalize_path(file_path, self.project_root).replace("\\", "/")
        except Exception:
            pass
        return normalize_path(file_path, self.repo_root).replace("\\", "/")

    @staticmethod
    def _abs_key(path: Path) -> str:
        resolved = Path(path).resolve()
        value = str(resolved)
        return value.lower() if os.name == "nt" else value
