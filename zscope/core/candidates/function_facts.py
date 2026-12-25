"""Immutable per-instance facts shared by the C/C++ fast analyzers."""

from __future__ import annotations

import hashlib
import json
import re
from copy import deepcopy
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import AbstractSet, Any, Dict, Iterable, Iterator, Literal, Mapping, Sequence

FUNCTION_FACT_SUMMARY_VERSION = "zscope.function-fact-summary.v1"
_COMPILED_CODE_TOKEN_PATTERN: re.Pattern[str] | None = None


def _macro_invocation_fragment(
    encoded: bytes, offset: int, start_line: int
) -> tuple[str, int]:
    """Return only the macro invocation at ``offset`` without stealing a following function."""
    line_start = encoded.rfind(b"\n", 0, offset) + 1
    line_end = encoded.find(b"\n", offset)
    if line_end < 0:
        line_end = len(encoded)
    # Look for a function-like macro argument list `(` on the invocation line
    # before any statement terminator, brace, or comment.
    open_paren = -1
    idx = offset
    while idx < line_end:
        ch = encoded[idx : idx + 1]
        nxt = encoded[idx + 1 : idx + 2]
        if ch == b"/" and nxt in {b"/", b"*"}:
            break
        if ch in {b"{", b"}", b";"}:
            break
        if ch == b"(":
            open_paren = idx
            break
        idx += 1
    if open_paren < 0:
        return encoded[line_start:line_end].decode("utf-8", errors="replace"), start_line

    # Scan balanced parentheses across a bounded window for multi-line macro calls.
    limit = min(len(encoded), open_paren + 4096)
    depth = 0
    state = "code"
    escaped = False
    pos = open_paren
    close_pos = -1
    newlines = 0
    while pos < limit and newlines <= 24:
        ch = encoded[pos : pos + 1]
        nxt = encoded[pos + 1 : pos + 2]
        if ch == b"\n":
            newlines += 1
        if state in {"string", "char"}:
            if escaped:
                escaped = False
            elif ch == b"\\":
                escaped = True
            elif (state == "string" and ch == b'"') or (state == "char" and ch == b"'"):
                state = "code"
        elif state == "line_comment":
            if ch == b"\n":
                state = "code"
        elif state == "block_comment":
            if ch == b"*" and nxt == b"/":
                state = "code"
                pos += 1
        elif ch == b"/" and nxt == b"/":
            state = "line_comment"
            pos += 1
        elif ch == b"/" and nxt == b"*":
            state = "block_comment"
            pos += 1
        elif ch == b'"':
            state = "string"
        elif ch == b"'":
            state = "char"
        elif ch == b"(":
            depth += 1
        elif ch == b")":
            depth -= 1
            if depth == 0:
                close_pos = pos
                break
        pos += 1
    if close_pos < 0:
        return encoded[line_start:line_end].decode("utf-8", errors="replace"), start_line
    closing_line_end = encoded.find(b"\n", close_pos)
    if closing_line_end < 0:
        closing_line_end = len(encoded)
    snippet_bytes = encoded[line_start:closing_line_end]
    end_line = start_line + snippet_bytes.count(b"\n")
    return snippet_bytes.decode("utf-8", errors="replace"), end_line


def function_source_fragment(
    body: Mapping[str, Any],
    *,
    source_cache: dict[Path, str],
    bytes_cache: dict[Path, bytes] | None = None,
    fragment_cache: dict[tuple[Any, ...], tuple[str, int, int]] | None = None,
) -> tuple[str, int, int]:
    """Read one exact function body from its native definition location.

    Native program facts establish the function identity and CFG.  This
    bounded parser supplies only the readable source used by deterministic
    rules and evidence rendering; it never authorizes semantic identity.
    """

    owner = body.get("owner")
    owner = owner if isinstance(owner, Mapping) else {}
    raw_file = str(owner.get("file") or "")
    start_line = int(owner.get("line") or 0)
    if not raw_file or start_line <= 0:
        return "", start_line, start_line
    begin = body.get("definition_start") or {}
    end_location = body.get("definition_end") or {}
    begin_file = begin.get("file")
    end_file = end_location.get("file")
    first, last = begin.get("offset"), end_location.get("offset")
    callable_row = body.get("callable")
    callable_row = callable_row if isinstance(callable_row, Mapping) else {}
    location = callable_row.get("location")
    location = location if isinstance(location, Mapping) else {}
    try:
        name_offset = int(location.get("offset") or 0)
    except (TypeError, ValueError):
        name_offset = 0
    cache_key: tuple[Any, ...] | None = None
    if fragment_cache is not None:
        cache_key = (
            raw_file,
            start_line,
            begin_file,
            end_file,
            first if isinstance(first, int) else None,
            last if isinstance(last, int) else None,
            begin.get("line"),
            end_location.get("line"),
            name_offset,
        )
        cached = fragment_cache.get(cache_key)
        if cached is not None:
            return cached

    def _finish(result: tuple[str, int, int]) -> tuple[str, int, int]:
        if fragment_cache is not None and cache_key is not None:
            fragment_cache[cache_key] = result
        return result

    path = Path(raw_file)
    if begin_file == end_file == raw_file:
        if isinstance(first, int) and isinstance(last, int) and 0 <= first <= last:
            try:
                if bytes_cache is not None:
                    encoded = bytes_cache.get(path)
                    if encoded is None:
                        encoded = path.read_bytes()
                        bytes_cache[path] = encoded
                else:
                    if path not in source_cache:
                        source_cache[path] = path.read_bytes().decode("utf-8", errors="replace")
                    encoded = source_cache[path].encode("utf-8")
            except OSError:
                return _finish(("", start_line, start_line))
            if encoded[last : last + 1] == b"}":
                return _finish(
                    (
                        encoded[first : last + 1].decode("utf-8", errors="replace"),
                        begin["line"],
                        end_location["line"],
                    )
                )
            if first == last and begin.get("line") == end_location.get("line"):
                snippet, macro_end_line = _macro_invocation_fragment(
                    encoded, first, int(begin["line"])
                )
                return _finish((snippet, int(begin["line"]), macro_end_line))
    try:
        raw_bytes = bytes_cache.get(path) if bytes_cache is not None else None
        if path not in source_cache:
            if raw_bytes is None:
                raw_bytes = path.read_bytes()
                if bytes_cache is not None:
                    bytes_cache[path] = raw_bytes
            source_cache[path] = raw_bytes.decode("utf-8", errors="replace")
        text = source_cache[path]
    except OSError:
        return _finish(("", start_line, start_line))
    line_offset = 0
    if start_line > 1:
        cursor = 0
        for _ in range(start_line - 1):
            cursor = text.find("\n", cursor) + 1
            if cursor <= 0:
                break
        line_offset = max(0, cursor)
    if raw_bytes is not None and name_offset >= 0 and raw_bytes.isascii():
        name_char_offset = min(name_offset, len(raw_bytes))
    else:
        encoded_text = text.encode("utf-8")
        name_char_offset = len(encoded_text[:name_offset].decode("utf-8", errors="ignore"))
    search_from = max(line_offset, name_char_offset)
    # Older indexes have only the declaration location. Skip signature
    # parentheses (including default arguments) and braced member initializers.
    global _COMPILED_CODE_TOKEN_PATTERN
    if _COMPILED_CODE_TOKEN_PATTERN is None:
        from zscope.semantics.contracts import _CODE_TOKEN_PATTERN

        _COMPILED_CODE_TOKEN_PATTERN = re.compile(_CODE_TOKEN_PATTERN)

    parens = braces = 0
    initializer = False
    previous = ""
    opening = -1
    for token_match in _COMPILED_CODE_TOKEN_PATTERN.finditer(text, search_from):
        token = token_match.group()
        if token.isspace() or token.startswith(("//", "/*")):
            continue
        if token == "(":
            parens += 1
        elif token == ")":
            parens -= 1
        elif not parens:
            if token == ":" and not braces:
                initializer = True
            elif token == "{":
                if not braces and not (
                    initializer and (previous.isidentifier() or previous == ">")
                ):
                    opening = token_match.start()
                    break
                braces += 1
            elif token == "}":
                braces -= 1
            elif token == ";" and not braces:
                break
        previous = token
    if opening < 0:
        end = text.find("\n", search_from)
        end = len(text) if end < 0 else end
        return _finish((text[line_offset:end], start_line, start_line))

    depth = 0
    index = opening
    state = "code"
    escaped = False
    while index < len(text):
        char = text[index]
        next_char = text[index + 1] if index + 1 < len(text) else ""
        if state in {"string", "char"}:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif (state == "string" and char == '"') or (state == "char" and char == "'"):
                state = "code"
        elif state == "line_comment":
            if char == "\n":
                state = "code"
        elif state == "block_comment":
            if char == "*" and next_char == "/":
                state = "code"
                index += 1
        elif char == "/" and next_char == "/":
            state = "line_comment"
            index += 1
        elif char == "/" and next_char == "*":
            state = "block_comment"
            index += 1
        elif char == '"':
            state = "string"
        elif char == "'":
            state = "char"
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                end = index + 1
                return _finish(
                    (
                        text[line_offset:end],
                        start_line,
                        start_line + text.count("\n", line_offset, end),
                    )
                )
        index += 1
    return _finish((text[line_offset : min(len(text), opening + 6000)], start_line, start_line))


def numbered_source_fragment(source: str, *, start_line: int) -> str:
    """Render an exact native source fragment with absolute source lines.

    The C/C++ local rule engines consume the same ``line | source`` contract
    as ``CodeIndex.get_function_impl``. Native program facts expose a raw
    source fragment, so passing that fragment through unchanged silently
    reset every candidate and CFG event to line one. Keep the raw bytes for
    the immutable fact digest and use this projection only at rule/Validator
    boundaries.
    """

    text = str(source or "")
    if not text:
        return ""
    first = max(1, int(start_line or 1))
    return "\n".join(
        f"{line_number} | {line}" for line_number, line in enumerate(text.splitlines(), start=first)
    )


@dataclass(frozen=True)
class FunctionFactSummary:
    """One native/local fact snapshot for an exact BuildContext + USR.

    Consumers receive copies of ``program_facts`` so rule engines cannot
    mutate the shared snapshot.  The digest is also the cache dependency used
    by fast function and link-group units.
    """

    analysis_unit_id: str
    build_context_id: str
    usr: str
    function: str
    file_path: str
    source_digest: str
    fact_digest: str
    program_facts: Mapping[str, Any]
    schema_version: str = FUNCTION_FACT_SUMMARY_VERSION

    @classmethod
    def create(
        cls,
        *,
        analysis_unit_id: str,
        build_context_id: str,
        usr: str,
        function: str,
        file_path: str,
        source: str,
        program_facts: Mapping[str, Any] | None,
        copy_facts: bool = True,
    ) -> "FunctionFactSummary":
        facts = deepcopy(dict(program_facts or {})) if copy_facts else dict(program_facts or {})
        stable = json.dumps(facts, ensure_ascii=False, sort_keys=True, default=str)
        return cls(
            analysis_unit_id=analysis_unit_id,
            build_context_id=build_context_id,
            usr=usr,
            function=function,
            file_path=file_path,
            source_digest=hashlib.sha256(source.encode("utf-8")).hexdigest(),
            fact_digest=hashlib.sha256(stable.encode("utf-8")).hexdigest(),
            program_facts=MappingProxyType(facts),
        )

    def facts_copy(self) -> Dict[str, Any]:
        return deepcopy(dict(self.program_facts))

    def facts_view(self) -> Dict[str, Any]:
        """Shallow top-level copy of immutable program facts for read-only analysis."""
        return dict(self.program_facts)

    def manifest(self) -> Dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "analysis_unit_id": self.analysis_unit_id,
            "build_context_id": self.build_context_id,
            "usr": self.usr,
            "function": self.function,
            "file": self.file_path,
            "source_digest": self.source_digest,
            "fact_digest": self.fact_digest,
        }


class LinkedAccessScopes:
    """Positive access leads for a C data symbol shared by observed link members."""

    def __init__(self, summaries: Iterable[FunctionFactSummary], targets: Iterable[Mapping[str, Any]],
                 healthy_builds: set[str]):
        self.targets: dict[str, list[Mapping[str, Any]]] = {}
        self.sites: dict[tuple[str, str], dict[str, list[dict]]] = {}
        for target in targets:
            for build in target["members"]:
                self.targets.setdefault(build, []).append(target)
        self.healthy = healthy_builds
        for summary in summaries:
            if summary.build_context_id not in self.targets:
                continue
            own_accesses = {
                ((a.get("target") or {}).get("usr"), (a.get("receiver") or {}).get("usr") or "",
                 a["location"]["offset"])
                for a in summary.program_facts.get("accesses", ())
                if not a.get("atomic") and not a.get("const") and a.get("storage_class") != "thread_local"
            }
            for scope in summary.program_facts.get("object_scopes", ()):
                key = (scope["object_usr"], scope.get("receiver_usr") or "")
                if not re.fullmatch(r"c:@\w+", key[1] or key[0]):
                    continue
                members = self.sites.setdefault(key, {})
                for site in scope["sites"]:
                    if site["owner"]["usr"] == summary.usr and site["access"] in {"read", "write"}:
                        can_anchor = (*key, site["location"]["offset"]) in own_accesses
                        members.setdefault(summary.build_context_id, []).append(dict(site, can_anchor=can_anchor))

    def _shared_members(self, build: str, symbol: str) -> tuple[set[str], set[str]]:
        choices = self.targets.get(build, [])
        if not choices or any(not set(t["members"]).issubset(self.healthy) for t in choices):
            return set(), set()
        # Every observed executable must bind the same strong data definition.
        definitions = set()
        for target in choices:
            defining = [m for m, record in target["members"].items()
                        if record.get("symbols", {}).get(symbol) in {"B", "D"}]
            ambiguous = any(r.get("symbols", {}).get(symbol) in {"C", "W", "V", "u", "i", "I"}
                            for r in target["members"].values())
            if (ambiguous or len(defining) != 1
                    or target["receipt"].get("symbols", {}).get(symbol) not in {"B", "D"}):
                return set(), set()
            definitions.add(defining[0])
        if len(definitions) != 1:
            return set(), set()
        return (set.intersection(*(set(t["members"]) for t in choices)) - {build},
                {t["receipt"]["target_id"] for t in choices})

    def for_function(self, caller: FunctionFactSummary) -> tuple[list[dict], set[str]]:
        build = caller.build_context_id
        rows: list[dict] = []
        used_targets: set[str] = set()
        for scope in caller.program_facts.get("object_scopes", ()):
            key = (scope["object_usr"], scope.get("receiver_usr") or "")
            members = self.sites.get(key, {})
            if not members:
                continue
            symbol = (key[1] or key[0])[3:]
            shared, ids = self._shared_members(build, symbol)
            sites: list[dict] = []
            for member in sorted(shared.intersection(members)):
                reverse, reverse_ids = self._shared_members(member, symbol)
                sites.extend(dict(site, peer_build_context_id=member, can_anchor=site["can_anchor"] and build in reverse)
                             for site in members[member])
                used_targets.update(reverse_ids)
            if sites:
                rows.append({"object_usr": key[0], "receiver_usr": scope.get("receiver_usr"),
                             "sites": sites, "link_target_ids": sorted(ids)})
                used_targets.update(ids)
        return rows, used_targets


@dataclass(frozen=True)
class ResolvedStatusCallee:
    summary: FunctionFactSummary
    scope: Literal["same_tu", "observed_link_group"]
    caller_build_context_id: str
    callee_build_context_id: str
    target_ids: tuple[str, ...] = ()
    symbol: str = ""


class StatusCalleeFacts:
    """Exact function snapshots used to decide whether a discarded status can fail."""

    def __init__(
        self,
        summaries: Iterable[FunctionFactSummary],
        *,
        link_targets: Sequence[Mapping[str, Any]] = (),
        link_diagnostics: Sequence[Mapping[str, Any]] = (),
        healthy_builds: Iterable[str] | None = None,
        gap_usrs_by_build: Mapping[str, AbstractSet[str]] | None = None,
    ) -> None:
        self._unique: dict[tuple[str, str], FunctionFactSummary | None] = {}
        for summary in summaries:
            key = (summary.build_context_id, summary.usr)
            self._unique[key] = None if key in self._unique else summary
        self._gaps = {build: frozenset(usrs) for build, usrs in (gap_usrs_by_build or {}).items()}
        self._healthy = set(healthy_builds) if healthy_builds is not None else None
        self._choices: dict[str, list[Mapping[str, Any]]] = {}
        if all(d.get("status") == "current" for d in link_diagnostics):
            for target in link_targets:
                members = target.get("members")
                if not isinstance(members, Mapping) or not members:
                    self._choices.clear()
                    break
                for member in members:
                    self._choices.setdefault(member, []).append(target)
        self._resolved: dict[tuple[str, str], ResolvedStatusCallee | None] = {}

    def resolve(self, build: str, usr: str) -> ResolvedStatusCallee | None:
        key = (build, usr)
        if key not in self._resolved:
            if key in self._unique:
                summary = self._unique[key]
                self._resolved[key] = (
                    ResolvedStatusCallee(summary, "same_tu", build, build) if summary else None
                )
            else:
                self._resolved[key] = self._linked_definition(build, usr)
        return self._resolved[key]

    def _linked_definition(self, build: str, usr: str) -> ResolvedStatusCallee | None:
        match = re.fullmatch(r"c:@F@(\w+)", usr)
        choices = self._choices.get(build)
        if not match or not choices:
            return None
        members = {member for target in choices for member in target["members"]}
        if self._healthy is not None and not members.issubset(self._healthy):
            return None
        owners = [
            m for m in members if (m, usr) in self._unique or usr in self._gaps.get(m, ())
        ]
        if len(owners) != 1:
            return None
        callee = owners[0]
        summary = self._unique.get((callee, usr))
        if not summary or callee == build or usr in self._gaps.get(callee, ()):
            return None
        symbol = match[1]
        target_ids = set()
        for target in choices:
            receipt = target.get("receipt")
            if not isinstance(receipt, Mapping) or callee not in target["members"]:
                return None
            target_id = receipt.get("target_id")
            arguments = receipt.get("arguments")
            symbols = receipt.get("symbols")
            if (
                not isinstance(target_id, str)
                or not target_id
                or not isinstance(arguments, (list, tuple))
                or "-shared" in arguments
                or not isinstance(symbols, Mapping)
                or symbols.get(symbol) != "T"
            ):
                return None
            for member, obj in target["members"].items():
                table = obj.get("symbols") if isinstance(obj, Mapping) else None
                if not isinstance(table, Mapping) or table.get(symbol) != (
                    "T" if member == callee else None
                ):
                    return None
            target_ids.add(target_id)
        return ResolvedStatusCallee(
            summary, "observed_link_group", build, callee, tuple(sorted(target_ids)), symbol
        )

    def __call__(self, build: str, usr: str) -> Mapping[str, Any]:
        resolved = self.resolve(build, usr)
        if resolved is None:
            return {}
        facts = resolved.summary.program_facts
        if resolved.scope == "same_tu":
            return facts
        return {
            **facts,
            "status_callee_link": {
                "kind": resolved.scope,
                "caller_build_context_id": build,
                "callee_build_context_id": resolved.callee_build_context_id,
                "target_ids": list(resolved.target_ids),
                "symbol": resolved.symbol,
            },
        }

    def _status_callees(self, caller: FunctionFactSummary) -> Iterator[ResolvedStatusCallee]:
        # Compute the dependency envelope before looking up a disk cache entry.
        # A currently unresolvable call becomes a new key when a definition appears.
        usrs = set()
        for body in caller.program_facts.get("functions", ()):
            memory = body.get("memory_bounds") or {}
            starts: dict[int, int] = {}
            assigned = {a["value"].get("offset") for a in memory.get("assignments", ())
                        if (a.get("value") or {}).get("kind") == "CallExpr"}
            calls = memory.get("calls", ())
            for call in calls:
                offset = (call.get("location") or {}).get("offset", -1)
                if call.get("discarded_statement") or offset in assigned:
                    block = call.get("block", -1)
                    starts[block] = min(offset, starts.get(block, offset))
                    usrs.add(call.get("callee_usr"))
            for call in calls:
                block = call.get("block", -1)
                if block >= 0 and block in starts and call["location"]["offset"] > starts[block]:
                    usrs.add(call.get("callee_usr"))
        for usr in sorted(filter(None, usrs)):
            target = self.resolve(caller.build_context_id, usr)
            if target:
                yield target

    def dependencies(self, caller: FunctionFactSummary) -> dict[str, Any]:
        deps = {}
        for target in self._status_callees(caller):
            row: dict[str, Any] = {
                "scope": target.scope,
                "build_context_id": target.callee_build_context_id,
                "fact_digest": target.summary.fact_digest,
            }
            if target.target_ids:
                row.update(target_ids=list(target.target_ids), symbol=target.symbol)
            deps[target.summary.usr] = row
        return deps

    def used_target_ids(self, caller: FunctionFactSummary) -> set[str]:
        return {tid for target in self._status_callees(caller) for tid in target.target_ids}
