"""Entry-point discovery and exposure classification for C projects."""

from __future__ import annotations

import json
import logging
import re
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

from ..config.function_entry import FunctionEntry
from ..common.utils import matches_interface_path
from ..retrieval.code_index import CodeIndex
from ..retrieval.indexing_runtime import heartbeat

logger = logging.getLogger(__name__)


API_PROMPT = (
    "Public API declared in a header file. Audit caller-controlled arguments and API contract misuse. "
    "This header API is an external scan root: zero repository callers, absence from main, or absence "
    "of a separate worker/start wrapper is expected and must not be treated as dead code by itself. "
    "Treat this as an externally reachable facade: follow its callees and callback/worker paths to the "
    "actual internal source/sink operations, and report the concrete vulnerable callee location rather "
    "than stopping at the wrapper call site."
)
COMM_PROMPT = (
    "Communication or IPC entry. Treat bytes read from peers/shared channels as untrusted. "
    "Audit framing, length checks, return-value handling, and trust boundaries before parsing, "
    "dispatch, copies, indexing, or deserialization. If the received data or derived length is "
    "returned, written through an out-parameter, stored in shared/session state, or otherwise "
    "consumed by callers, use get_callers to inspect caller-side parsing and validation instead "
    "of stopping at the low-level read wrapper."
)
THREAD_PROMPT = "Thread entry or thread creator. Audit stack lifetime, shared state, lock ordering, and handoff ownership."
CALLBACK_PROMPT = (
    "Registered callback entry. Registration makes this function a possible external execution root; "
    "absence of direct callers does not imply dead code. Audit callback lifetime and shared state. "
    "Registration is a reachability hint, not proof that registration succeeds or the callback runs."
)
SIGNAL_CALLBACK_PROMPT = (
    "This callback is registered as an asynchronous signal handler. Preserve signal context when "
    "following callees; audit async-signal safety, reentrancy, interrupted lock ownership, and shared state."
)
INPUT_PROMPT = (
    "User-controlled input entry. Treat file, environment, CLI, device, and stdin data as untrusted. "
    "Audit parsing, size conversion, range checks, termination, and resource cleanup before the data "
    "feeds copies, indexing, allocation sizes, dispatch, paths, or commands. If the input buffer, "
    "string, parsed value, or derived length is returned, written through an out-parameter, stored "
    "globally, or consumed by callers, use get_callers to inspect caller-side validation and sinks."
)


@dataclass
class EntryCandidate:
    function_name: str
    exposure: str
    reasons: List[str] = field(default_factory=list)
    file_path: str = ""
    signature: str = ""
    line: int = 0
    custom_prompt: str = ""
    confidence: float = 0.5
    selection_status: str = "selected"
    deferred_reason: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "function_name": self.function_name,
            "exposure": self.exposure,
            "reasons": self.reasons,
            "file_path": self.file_path,
            "signature": self.signature,
            "line": self.line,
            "custom_prompt": self.custom_prompt,
            "confidence": self.confidence,
            "selection_status": self.selection_status,
            "candidate_disposition": (
                "deferred_budget" if self.selection_status == "deferred_budget" else "selected"
            ),
            "deferred_reason": self.deferred_reason,
        }

    def to_function_entry(self) -> FunctionEntry:
        return FunctionEntry(
            function_name=self.function_name,
            custom_prompt=self.custom_prompt,
            file_path=self.file_path or None,
            signature=self.signature or None,
            exposure=self.exposure,
            reasons=list(self.reasons),
        )


@dataclass
class EntryDiscoveryResult:
    exposure_kind: str
    candidates: List[EntryCandidate]
    summary: Dict[str, int]
    notes: List[str] = field(default_factory=list)
    deferred_candidates: List[EntryCandidate] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "exposure_kind": self.exposure_kind,
            "summary": self.summary,
            "notes": self.notes,
            "candidates": [c.to_dict() for c in self.candidates],
            "deferred_candidates": [candidate.to_dict() for candidate in self.deferred_candidates],
        }

    def to_function_entries(self) -> List[FunctionEntry]:
        return [candidate.to_function_entry() for candidate in self.candidates]

    def to_entry_functions_payload(self) -> Dict[str, Any]:
        return {
            "description": "Auto-generated by Z-SCOPE entry discovery.",
            "discovery": {
                "exposure_kind": self.exposure_kind,
                "summary": self.summary,
                "notes": self.notes,
                "deferred_budget_count": len(self.deferred_candidates),
                "deferred_candidates": [
                    candidate.to_dict() for candidate in self.deferred_candidates
                ],
            },
            "functions": [
                {
                    "function_name": candidate.function_name,
                    "file_path": candidate.file_path,
                    "signature": candidate.signature,
                    "custom_prompt": candidate.custom_prompt,
                    "exposure": candidate.exposure,
                    "reasons": candidate.reasons,
                    "line": candidate.line,
                    "confidence": candidate.confidence,
                }
                for candidate in self.candidates
            ],
        }


class EntryDiscovery:
    """Classifies project exposure and selects likely scan entry functions."""

    DEFAULT_COMMUNICATION_CALLS = (
        "recv",
        "recvfrom",
        "recvmsg",
        "send",
        "sendto",
        "sendmsg",
        "read",
        "readv",
        "write",
        "writev",
        "socket",
        "accept",
        "accept4",
        "connect",
        "bind",
        "listen",
        "select",
        "poll",
        "epoll_wait",
        "kevent",
        "mq_receive",
        "mq_send",
        "msgrcv",
        "msgsnd",
        "SSL_read",
        "SSL_read_ex",
        "BIO_read",
        "gnutls_record_recv",
        "mbedtls_ssl_read",
        "wolfSSL_read",
        "WSARecv",
        "WSARecvFrom",
        "bufferevent_read",
        "evbuffer_remove",
    )
    DEFAULT_SHARED_MEMORY_CALLS = (
        "shm_open",
        "shmat",
        "shmget",
        "mmap",
        "munmap",
        "MapViewOfFile",
        "CreateFileMapping",
    )
    DEFAULT_THREAD_CALLS = (
        "pthread_create",
        "thrd_create",
        "CreateThread",
        "_beginthread",
        "_beginthreadex",
        "clone",
    )
    THREAD_ENTRY_ARG_INDEXES = {
        "pthread_create": 2,
    }
    DEFAULT_INPUT_CALLS = (
        "scanf",
        "fscanf",
        "sscanf",
        "scanf_s",
        "fscanf_s",
        "sscanf_s",
        "gets",
        "gets_s",
        "fgets",
        "fgets_unlocked",
        "getline",
        "getdelim",
        "getchar",
        "getc",
        "getc_unlocked",
        "fgetc",
        "fgetc_unlocked",
        "getenv",
        "secure_getenv",
        "getopt",
        "getopt_long",
        "getopt_long_only",
        "ioctl",
        "fread",
        "fread_unlocked",
        "pread",
        "preadv",
        "readlink",
        "readlinkat",
        "readdir",
        "ReadFile",
        "ReadFileEx",
        "InternetReadFile",
        "WinHttpReadData",
        "fopen",
        "open",
        "argv",
        "stdin",
        "environ",
        "optarg",
    )

    def __init__(
        self,
        code_index: CodeIndex,
        max_functions: int = 10000,
        interface_files: Optional[List[str]] = None,
        project_root: Optional[Path] = None,
        source_root: Optional[Path] = None,
        search_root: Optional[Path] = None,
        communication_calls: Optional[Sequence[str]] = None,
        shared_memory_calls: Optional[Sequence[str]] = None,
        thread_calls: Optional[Sequence[str]] = None,
        input_calls: Optional[Sequence[str]] = None,
        *,
        publish_callbacks: bool = True,
    ):
        self.code_index = code_index
        self._publish_callbacks = publish_callbacks
        self.max_functions = max_functions
        self.interface_files = interface_files
        self.project_root = Path(project_root).resolve() if project_root else None
        self.source_root = Path(source_root).resolve() if source_root else self.project_root
        self.search_root = Path(search_root).resolve() if search_root else None
        self.communication_calls = tuple(communication_calls or self.DEFAULT_COMMUNICATION_CALLS)
        self.shared_memory_calls = tuple(shared_memory_calls or self.DEFAULT_SHARED_MEMORY_CALLS)
        self.thread_calls = tuple(thread_calls or self.DEFAULT_THREAD_CALLS)
        self.input_calls = tuple(input_calls or self.DEFAULT_INPUT_CALLS)
        self._function_impl_cache: Dict[Tuple[str, str], Optional[Dict[str, Any]]] = {}
        self._inactive_implementation_identities: set[Tuple[str, str]] = set()
        self._active_translation_units = self._load_active_translation_units()
        self._discovery_progress: Dict[str, Any] = {}

    def discover(self, max_candidates: int = 2000) -> EntryDiscoveryResult:
        started = time.monotonic()
        logger.info("[entry-discovery] phase=headers started")
        header_candidates = self._discover_header_api()
        logger.info(
            "[entry-discovery] phase=headers completed candidates=%d elapsed=%.3fs",
            len(header_candidates),
            time.monotonic() - started,
        )
        self._discovery_progress = {"functions": 0, "function": "", "stage": "bodies"}
        with heartbeat("entry-bodies", self._discovery_progress):
            body_candidates = self._discover_body_entries()
        logger.info(
            "[entry-discovery] phase=bodies completed functions=%d candidates=%d elapsed=%.3fs",
            self._discovery_progress["functions"],
            len(body_candidates),
            time.monotonic() - started,
        )

        merged = self._merge_candidates(header_candidates + body_candidates)
        merged = self._retain_uncovered_creators(merged)
        merged.sort(
            key=lambda c: (
                -c.confidence,
                c.function_name,
                c.file_path,
                c.signature,
            )
        )
        selected = self._select_stratified(merged, max_candidates)
        selected_ids = {id(candidate) for candidate in selected}
        deferred = [candidate for candidate in merged if id(candidate) not in selected_ids]
        logger.info(
            "[entry-discovery] completed candidates=%d selected=%d deferred=%d elapsed=%.3fs",
            len(merged),
            len(selected),
            len(deferred),
            time.monotonic() - started,
        )
        for candidate in selected:
            candidate.selection_status = "selected"
            candidate.deferred_reason = ""
        for candidate in deferred:
            candidate.selection_status = "deferred_budget"
            candidate.deferred_reason = "entry_discovery_budget"

        summary: Dict[str, int] = {}
        for candidate in selected:
            summary[candidate.exposure] = summary.get(candidate.exposure, 0) + 1

        has_api = any("api" in c.exposure for c in selected)
        has_comm = any("communication" in c.exposure or "thread" in c.exposure for c in selected)
        has_other = any(c.exposure == "other_user_input" for c in selected)
        has_callback = any("callback" in c.exposure.split("+") for c in selected)
        if has_callback:
            exposure_kind = "mixed_with_callbacks" if has_api or has_comm or has_other else "callback_only"
        elif has_api and has_comm:
            exposure_kind = "mixed_api_and_communication"
        elif has_api:
            exposure_kind = "api_only"
        elif has_comm:
            exposure_kind = "communication_or_thread_only"
        elif has_other:
            exposure_kind = "other_user_input"
        else:
            exposure_kind = "configured_or_internal_only"

        notes = []
        if not selected:
            notes.append(
                "No header API, communication, thread, callback, or other user-input entry candidates were found."
            )
        if self._inactive_implementation_identities:
            notes.append(
                "Excluded "
                f"{len(self._inactive_implementation_identities)} implementation(s) "
                "outside the active compile_commands translation-unit set."
            )
        if len(merged) > len(selected):
            notes.append(
                f"Deferred {len(deferred)} of {len(merged)} entry candidates by "
                "stratified entry budget."
            )

        return EntryDiscoveryResult(
            exposure_kind=exposure_kind,
            candidates=selected,
            summary=summary,
            notes=notes,
            deferred_candidates=deferred,
        )

    def _retain_uncovered_creators(self, candidates: List[EntryCandidate]) -> List[EntryCandidate]:
        creators = [c for c in candidates if c.exposure == "thread" and
                    any(r.startswith("thread_creator:") for r in c.reasons) and
                    not any(r.startswith("thread_entry:") for r in c.reasons)]
        others = [c for c in candidates if c not in creators]
        reachable: set[tuple[str, str]] = set()
        pending = [(c.function_name, c.file_path) for c in others]
        getter = getattr(self.code_index, "get_callees", None)
        while pending and callable(getter):
            name, file = pending.pop()
            if (name, file) in reachable:
                continue
            reachable.add((name, file))
            try:
                for row in getter(name, limit=1_000_000) or []:
                    target = str(row.get("name") or row.get("callee_name") or "")
                    target_file = self._normalize_entry_path(str(row.get("callee_file") or row.get("filename") or row.get("file_path") or ""))
                    if target and (target, target_file) not in reachable:
                        pending.append((target, target_file))
            except (RuntimeError, TypeError, ValueError, AttributeError):
                # Missing reachability cannot justify removing an entry.
                continue
        return others + [c for c in creators if (c.function_name, c.file_path) not in reachable]

    @classmethod
    def _select_stratified(
        cls,
        candidates: List[EntryCandidate],
        max_candidates: int,
    ) -> List[EntryCandidate]:
        if max_candidates <= 0:
            return []
        if len(candidates) <= max_candidates:
            return list(candidates)

        bucket_order = ("input", "thread", "lifecycle_resource", "api", "other")
        buckets: Dict[str, List[EntryCandidate]] = {name: [] for name in bucket_order}
        for candidate in candidates:
            buckets[cls._entry_budget_layer(candidate)].append(candidate)

        selected: List[EntryCandidate] = []
        # Weighted round-robin protects minority roots while giving input
        # boundaries and asynchronous roots additional capacity.
        rounds = ("input", "thread", "lifecycle_resource", "api", "input", "other")
        while len(selected) < max_candidates and any(buckets.values()):
            made_progress = False
            for name in rounds:
                if len(selected) >= max_candidates:
                    break
                if buckets[name]:
                    selected.append(buckets[name].pop(0))
                    made_progress = True
            if not made_progress:
                break
        return selected

    @staticmethod
    def _entry_budget_layer(candidate: EntryCandidate) -> str:
        exposure = str(candidate.exposure or "").lower()
        if "communication" in exposure or "other_user_input" in exposure:
            return "input"
        if "thread" in exposure or "callback" in exposure:
            return "thread"
        text = " ".join(
            [
                candidate.function_name,
                candidate.signature,
                *candidate.reasons,
            ]
        ).lower()
        if re.search(
            r"(?:^|_)(?:init|fini|start|stop|open|close|create|destroy|alloc|free|"
            r"register|unregister|acquire|release)(?:_|$)",
            text,
        ):
            return "lifecycle_resource"
        if "api" in exposure:
            return "api"
        return "other"

    def _discover_header_api(self) -> List[EntryCandidate]:
        candidates: List[EntryCandidate] = []
        for item in self.code_index.get_header_declared_functions():
            name = item.get("name")
            if not name:
                continue
            decl_file = item.get("filename") or ""
            if self.interface_files and not matches_interface_path(
                decl_file, self.interface_files, self.search_root
            ):
                continue
            if decl_file and not self._is_in_search_root(decl_file):
                continue
            for impl in self._get_function_impls(name):
                if not impl or bool(impl.get("is_static")):
                    continue
                impl_file = str(impl.get("file") or "")
                if not self._is_in_search_root(impl_file):
                    continue
                candidates.append(
                    EntryCandidate(
                        function_name=self._implementation_function_name(name, impl),
                        exposure="api",
                        reasons=["declared_in_header"],
                        file_path=self._normalize_entry_path(impl_file),
                        signature=str(impl.get("signature") or ""),
                        line=int(impl.get("start_line") or item.get("lineNumber") or 0),
                        custom_prompt=API_PROMPT,
                        confidence=0.9,
                    )
                )
        return candidates

    def _discover_body_entries(self) -> List[EntryCandidate]:
        from .callback_discovery import registered_callback_targets

        candidates: List[EntryCandidate] = []
        implementations = list(self._body_function_implementations())
        callback_maps = self._thread_callback_maps(implementations)
        registration_edges: List[Dict[str, Any]] = []
        published_edges: List[Dict[str, Any]] = []
        registrations = registered_callback_targets([
            (self._implementation_function_name(name, impl), impl) for name, impl in implementations
        ], edges=registration_edges)
        for ordinal, (name, impl) in enumerate(implementations):
            self._discovery_progress["functions"] = self._discovery_progress.get("functions", 0) + 1
            self._discovery_progress["function"] = name
            if not impl:
                continue
            file_path = str(impl.get("file") or "")
            if not self._is_in_search_root(file_path):
                continue
            function_name = self._implementation_function_name(name, impl)
            code = impl.get("code") or ""
            call_search_code = self._strip_code_for_call_search(code)
            reasons: List[str] = []
            exposure_parts: List[str] = []

            comm_hits = self._find_calls(
                call_search_code, self.communication_calls, code_is_stripped=True
            )
            shm_hits = self._find_calls(
                call_search_code, self.shared_memory_calls, code_is_stripped=True
            )
            thread_indexes = callback_maps[ordinal]
            thread_hits = self._find_calls(
                call_search_code, tuple(thread_indexes), code_is_stripped=True
            )
            input_hits = self._find_calls(call_search_code, self.input_calls, code_is_stripped=True)

            for target, registrar, context in registrations[ordinal]:
                target_impl = self._get_function_impl(target, file_path=file_path)
                if not target_impl or not self._is_active_implementation(target_impl):
                    continue
                target_file = str(target_impl.get("file") or "")
                if not self._is_in_search_root(target_file):
                    continue
                published_edges.extend({**edge, "callee_file": target_file,
                    "callee_signature": str(target_impl.get("signature") or "")}
                    for edge in registration_edges
                    if edge["caller_file"] == file_path and edge["callee_name"] == target
                    and edge["registrar"] == registrar)
                candidates.append(EntryCandidate(
                    function_name=self._implementation_function_name(target, target_impl),
                    exposure="callback",
                    reasons=[f"callback_entry:{registrar}", f"callback_context:{context}"],
                    file_path=self._normalize_entry_path(target_file),
                    signature=str(target_impl.get("signature") or ""),
                    line=int(target_impl.get("start_line") or 0),
                    custom_prompt=CALLBACK_PROMPT + (
                        " " + SIGNAL_CALLBACK_PROMPT if context == "signal" else
                        " This callback runs during process termination; audit cleanup ordering."
                    ),
                    confidence=0.88,
                ))

            if comm_hits or shm_hits:
                exposure_parts.append("communication")
                reasons.extend([f"calls:{hit}" for hit in comm_hits])
                reasons.extend([f"shared_memory:{hit}" for hit in shm_hits])
            if thread_hits:
                exposure_parts.append("thread")
                reasons.extend([f"thread_creator:{hit}" for hit in thread_hits])
                reasons.extend([f"thread:{hit}" for hit in thread_hits])
                for target, call in self._find_thread_entry_targets(
                    call_search_code,
                    thread_hits,
                    code_is_stripped=True,
                    arg_indexes=thread_indexes,
                ):
                    target_impl = self._get_function_impl(target, file_path=file_path)
                    if not target_impl:
                        continue
                    target_file = str(target_impl.get("file") or "")
                    if not self._is_in_search_root(target_file):
                        continue
                    if not self._is_active_implementation(target_impl):
                        continue
                    candidates.append(
                        EntryCandidate(
                            function_name=self._implementation_function_name(target, target_impl),
                            exposure="thread",
                            reasons=[f"thread_entry:{call}"],
                            file_path=self._normalize_entry_path(target_file),
                            signature=str(target_impl.get("signature") or ""),
                            line=int(target_impl.get("start_line") or 0),
                            custom_prompt=THREAD_PROMPT,
                            confidence=0.88,
                        )
                    )
            if input_hits and not exposure_parts:
                exposure_parts.append("other_user_input")
                reasons.extend([f"input:{hit}" for hit in input_hits])

            if not exposure_parts:
                continue

            exposure = "+".join(dict.fromkeys(exposure_parts))
            prompt_parts = []
            if "communication" in exposure:
                prompt_parts.append(COMM_PROMPT)
            if "thread" in exposure:
                prompt_parts.append(THREAD_PROMPT)
            if exposure == "other_user_input":
                prompt_parts.append(INPUT_PROMPT)

            candidates.append(
                EntryCandidate(
                    function_name=function_name,
                    exposure=exposure,
                    reasons=sorted(set(reasons)),
                    file_path=self._normalize_entry_path(file_path),
                    signature=str(impl.get("signature") or ""),
                    line=int(impl.get("start_line") or 0),
                    custom_prompt=" ".join(prompt_parts),
                    confidence=0.85 if exposure != "other_user_input" else 0.7,
                )
            )
        publish = getattr(self.code_index, "publish_callback_registrations", None)
        if self._publish_callbacks and callable(publish):
            publish(published_edges, [str(impl.get("file") or "") for _, impl in implementations])
        return candidates

    def _thread_callback_maps(
        self, implementations: List[Tuple[str, Dict[str, Any]]]
    ) -> List[Dict[str, Tuple[int, ...]]]:
        """Find possible thread callbacks by forwarding actual source parameters.

        These are entry-discovery facts, never proof that a call succeeds or
        transfers ownership. Ambiguous project definitions shadow builtin names.
        """
        from ..semantics.contract_compiler import read_source_facts, reference
        from ..semantics.contracts import code_tokens
        from ..semantics.defaults import default_local_pattern_semantics

        registry = default_local_pattern_semantics().contracts
        records = []
        by_name: Dict[str, List[int]] = {}
        for ordinal, (query, impl) in enumerate(implementations):
            name = self._implementation_function_name(query, impl)
            context = {**impl, "func_name": name, "file_path": impl.get("file", "")}
            facts = read_source_facts(context, registry)
            records.append((name, str(impl.get("file") or ""), facts))
            by_name.setdefault(name, []).append(ordinal)
        derived: List[set[int]] = [set() for _ in records]
        builtins: Dict[str, Tuple[int, ...]] = {
            name: ((self.THREAD_ENTRY_ARG_INDEXES[name],)
                   if name in self.THREAD_ENTRY_ARG_INDEXES else ())
            for name in self.thread_calls if name not in by_name
        }

        def targets(caller: int, project_names: Iterable[str]) -> Dict[str, Tuple[int, ...]]:
            _, file_path, facts = records[caller]
            result = {name: indices for name, indices in builtins.items()
                      if name not in facts.parameters and name not in facts.local_variables}
            for name in project_names:
                choices = by_name[name]
                local = [i for i in choices if records[i][1] == file_path]
                visible = local or choices
                if len(visible) == 1 and derived[visible[0]]:
                    result[name] = tuple(sorted(derived[visible[0]]))
            return result

        changed = True
        while changed:
            changed = False
            for ordinal, (_, _, facts) in enumerate(records):
                calls = [*facts.calls, *facts.opaque_calls]
                known = targets(ordinal, dict.fromkeys(call.name for call in calls if call.name in by_name))
                for call in calls:
                    for index in known.get(call.name, ()):
                        if index >= len(call.arguments):
                            continue
                        ref = reference(code_tokens(call.arguments[index]), facts.parameters,
                                        call.aliases_at_call)
                        if not ref or ref.get("kind") != "argument" or ref.get("member_path"):
                            continue
                        parameter = ref.get("index")
                        if isinstance(parameter, int) and parameter not in derived[ordinal]:
                            derived[ordinal].add(parameter)
                            changed = True
        derived_names = [
            name for name, choices in by_name.items() if any(derived[index] for index in choices)
        ]
        return [targets(ordinal, derived_names) for ordinal in range(len(records))]

    def _list_functions_for_discovery(self) -> List[str]:
        if self.search_root:
            try:
                return self.code_index.list_functions(
                    limit=None,
                    file_root=self.search_root,
                )
            except (TypeError, ValueError):
                pass
        try:
            return self.code_index.list_functions(limit=None)
        except (TypeError, ValueError):
            # One-release compatibility for custom indexes that still require
            # an integer.  The large fallback is a fact-collection safety
            # bound, not an entry-analysis budget.
            return self.code_index.list_functions(limit=1_000_000)

    def _body_function_implementations(
        self,
    ) -> Iterable[Tuple[str, Dict[str, Any]]]:
        """Enumerate every file+signature implementation for body discovery."""

        for name in self._list_functions_for_discovery():
            implementations = self._get_function_impls(name)
            for impl in implementations:
                if isinstance(impl, dict):
                    yield name, impl

    def _get_function_impl(
        self,
        name: str,
        *,
        file_path: str = "",
    ) -> Optional[Dict[str, Any]]:
        cache_key = (
            str(name or "").strip(),
            self._normalize_entry_path(file_path),
        )
        if cache_key in self._function_impl_cache:
            return self._function_impl_cache[cache_key]
        if file_path:
            generic_key = (str(name or "").strip(), "")
            generic = self._function_impl_cache.get(generic_key)
            if isinstance(generic, dict) and self._normalize_entry_path(
                generic.get("file") or ""
            ) == self._normalize_entry_path(file_path):
                self._function_impl_cache[cache_key] = generic
                return generic
        try:
            impl = self.code_index.get_function_impl(
                name,
                include_context=False,
                file_path=file_path,
            )
        except TypeError:
            impl = self.code_index.get_function_impl(name)
        self._function_impl_cache[cache_key] = impl
        return impl

    def _get_function_impls(self, name: str) -> List[Dict[str, Any]]:
        """Resolve every implementation represented by a header declaration."""
        finder = getattr(self.code_index, "find_function_identities", None)
        if not callable(finder):
            impl = self._get_function_impl(name)
            return [impl] if impl and self._is_active_implementation(impl) else []
        try:
            infos = finder(name)
        except (TypeError, AttributeError):
            infos = []
        if not isinstance(infos, list) or not infos:
            impl = self._get_function_impl(name)
            return [impl] if impl and self._is_active_implementation(impl) else []

        implementations: List[Dict[str, Any]] = []
        seen: set[Tuple[str, str]] = set()
        for info in infos:
            if not isinstance(info, dict):
                continue
            index_name = str(info.get("index_name") or info.get("function_name") or name)
            file_path = str(info.get("file_path") or info.get("file") or "")
            # Source implementations excluded from the active compile database
            # must be rejected before requesting their body.  Requesting first
            # can start clangd extraction for tests or another platform and
            # contaminate an otherwise strict batch run.  Header definitions
            # remain eligible because their owning TU is established later by
            # the exact native instance planner.
            if (
                Path(file_path).suffix.lower() in {".c", ".cc", ".cpp", ".cxx"}
                and not self._is_active_file_path(file_path)
            ):
                self._inactive_implementation_identities.add(
                    (
                        self._normalize_entry_path(file_path),
                        FunctionEntry.normalize_signature(info.get("signature") or ""),
                    )
                )
                continue
            impl = self._get_function_impl(index_name, file_path=file_path)
            if not impl:
                continue
            if not self._is_active_implementation(impl):
                continue
            key = (
                self._normalize_entry_path(impl.get("file") or file_path),
                FunctionEntry.normalize_signature(impl.get("signature") or ""),
            )
            if key in seen:
                continue
            seen.add(key)
            implementations.append(impl)
        return implementations

    def _load_active_translation_units(self) -> set[str]:
        """Return source identities selected by the active compilation database.

        The source index may intentionally contain implementations for several
        platforms.  Entry discovery must only schedule implementations that are
        part of the current build when a usable compilation database exists.
        """

        configured = getattr(self.code_index, "compile_commands_path", None)
        if not configured:
            return set()
        compile_commands = Path(configured)
        if not compile_commands.is_absolute() and self.project_root is not None:
            compile_commands = self.project_root / compile_commands
        try:
            payload = json.loads(compile_commands.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return set()
        if not isinstance(payload, list):
            return set()

        active: set[str] = set()
        for row in payload:
            if not isinstance(row, dict):
                continue
            raw_file = str(row.get("file") or "").strip()
            if not raw_file:
                continue
            source = Path(raw_file)
            if not source.is_absolute():
                directory = Path(str(row.get("directory") or compile_commands.parent))
                if not directory.is_absolute() and self.project_root is not None:
                    directory = self.project_root / directory
                source = directory / source
            try:
                resolved = source.resolve()
            except OSError:
                resolved = source
            active.add(FunctionEntry._portable_path_text(resolved).casefold())
            active.add(self._normalize_entry_path(resolved).casefold())
        return {item for item in active if item}

    def _is_active_file_path(self, raw_file: str) -> bool:
        if not self._active_translation_units:
            return True
        normalized = self._normalize_entry_path(raw_file).casefold()
        candidates = {normalized}
        if raw_file:
            source = Path(FunctionEntry._portable_path_text(raw_file))
            if not source.is_absolute() and self.project_root is not None:
                source = self.project_root / source
            try:
                source = source.resolve()
            except OSError:
                pass
            candidates.add(FunctionEntry._portable_path_text(source).casefold())
        return any(candidate in self._active_translation_units for candidate in candidates)

    def _is_active_implementation(self, impl: Dict[str, Any]) -> bool:
        raw_file = str(impl.get("file") or "")
        if self._is_active_file_path(raw_file):
            return True
        identity = (
            self._normalize_entry_path(raw_file).casefold(),
            FunctionEntry.normalize_signature(impl.get("signature") or ""),
        )
        self._inactive_implementation_identities.add(identity)
        return False

    def _merge_candidates(self, candidates: Iterable[EntryCandidate]) -> List[EntryCandidate]:
        by_identity: Dict[Tuple[str, str], EntryCandidate] = {}
        for candidate in candidates:
            candidate.file_path = self._normalize_entry_path(candidate.file_path)
            candidate.signature = FunctionEntry.normalize_signature(candidate.signature)
            identity = (
                candidate.file_path,
                candidate.signature or candidate.function_name,
            )
            existing = by_identity.get(identity)
            if not existing:
                by_identity[identity] = candidate
                continue
            exposures = list(
                dict.fromkeys(existing.exposure.split("+") + candidate.exposure.split("+"))
            )
            reasons = sorted(set(existing.reasons + candidate.reasons))
            prompts = [existing.custom_prompt, candidate.custom_prompt]
            existing.exposure = "+".join(exposures)
            existing.reasons = reasons
            existing.custom_prompt = " ".join(p for p in prompts if p)
            existing.confidence = max(existing.confidence, candidate.confidence)
        return list(by_identity.values())

    @staticmethod
    def _implementation_function_name(query: str, impl: Dict[str, Any]) -> str:
        name = str(impl.get("func_name") or "").strip()
        if name:
            return name
        raw = str(query or "").strip()
        location_match = re.match(r"^(.*?)@.+:\d+(?:-\d+)?$", raw)
        return location_match.group(1) if location_match else raw

    def _normalize_entry_path(self, file_path: Any) -> str:
        text = FunctionEntry._portable_path_text(file_path)
        if not text:
            return ""
        return FunctionEntry(
            function_name="__path__",
            file_path=text,
        ).normalized_file_path(self.project_root)

    def _is_in_search_root(self, file_path: str) -> bool:
        if not self.search_root:
            return True
        if not file_path:
            return False
        resolved = self._resolve_candidate_path(file_path)
        try:
            resolved.relative_to(self.search_root)
            return True
        except ValueError:
            return False

    def _resolve_candidate_path(self, file_path: str) -> Path:
        path = Path(file_path)
        if path.is_absolute():
            return path.resolve()

        bases = [base for base in (self.source_root, self.project_root) if base is not None]
        candidates = [(base / path).resolve() for base in bases]
        for candidate in candidates:
            if candidate.exists():
                return candidate
        if candidates:
            return candidates[0]
        return path.resolve()

    @staticmethod
    def _strip_code_for_call_search(code: str) -> str:
        return re.sub(r"^\s*\d+\s*\|\s*", "", code, flags=re.MULTILINE)

    @staticmethod
    def _find_calls(
        code: str, names: Sequence[str], *, code_is_stripped: bool = False
    ) -> List[str]:
        stripped = code if code_is_stripped else EntryDiscovery._strip_code_for_call_search(code)
        hits = []
        symbol_names = {"argv", "stdin", "environ", "optarg"}
        for name in names:
            if name in symbol_names:
                pattern = rf"\b{re.escape(name)}\b"
            else:
                pattern = rf"\b{re.escape(name)}\s*\("
            if re.search(pattern, stripped):
                hits.append(name)
        return hits

    @staticmethod
    def _find_thread_entry_targets(
        code: str,
        thread_calls: Sequence[str],
        *,
        code_is_stripped: bool = False,
        arg_indexes: Optional[Dict[str, Tuple[int, ...]]] = None,
    ) -> List[Tuple[str, str]]:
        stripped = code if code_is_stripped else EntryDiscovery._strip_code_for_call_search(code)
        targets: List[Tuple[str, str]] = []
        seen = set()
        for call in thread_calls:
            indices = (arg_indexes or {}).get(call)
            if indices is None:
                index = EntryDiscovery.THREAD_ENTRY_ARG_INDEXES.get(call)
                indices = (index,) if index is not None else ()
            for args in EntryDiscovery._iter_call_args(stripped, call):
                split_args = EntryDiscovery._split_c_arguments(args)
                for arg_index in indices:
                    if len(split_args) <= arg_index:
                        continue
                    target = EntryDiscovery._extract_function_reference(split_args[arg_index])
                    if not target:
                        continue
                    key = (target, call)
                    if key not in seen:
                        targets.append(key)
                        seen.add(key)
        return targets

    @staticmethod
    def _iter_call_args(code: str, call: str) -> Iterable[str]:
        pattern = re.compile(rf"\b{re.escape(call)}\s*\(")
        for match in pattern.finditer(code):
            args = EntryDiscovery._extract_call_args(code, match.end() - 1)
            if args is not None:
                yield args

    @staticmethod
    def _extract_call_args(text: str, open_paren_index: int) -> Optional[str]:
        depth = 0
        start = open_paren_index + 1
        for idx in range(open_paren_index, len(text)):
            char = text[idx]
            if char == "(":
                depth += 1
            elif char == ")":
                depth -= 1
                if depth == 0:
                    return text[start:idx]
        return None

    @staticmethod
    def _split_c_arguments(args: str) -> List[str]:
        result: List[str] = []
        current: List[str] = []
        depth = 0
        for char in str(args or ""):
            if char in "([{":
                depth += 1
            elif char in ")]}" and depth:
                depth -= 1
            if char == "," and depth == 0:
                item = "".join(current).strip()
                if item:
                    result.append(item)
                current = []
                continue
            current.append(char)
        item = "".join(current).strip()
        if item:
            result.append(item)
        return result

    @staticmethod
    def _extract_function_reference(expr: str) -> str:
        cleaned = re.sub(r"/\*.*?\*/", " ", str(expr or ""), flags=re.DOTALL).strip()
        while True:
            cleaned = cleaned.lstrip("&").strip()
            without_cast = re.sub(r"^\(\s*[^()]+\s*\)\s*", "", cleaned).strip()
            if without_cast == cleaned:
                break
            cleaned = without_cast
        cleaned = cleaned.lstrip("&").strip()
        match = re.fullmatch(r"[A-Za-z_]\w*", cleaned)
        if not match or cleaned in {"NULL", "nullptr"}:
            return ""
        return cleaned
