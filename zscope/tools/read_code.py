"""Exact source retrieval by symbol ID or explicit line range."""

from __future__ import annotations

from collections import OrderedDict
from contextlib import contextmanager
from contextvars import ContextVar
from threading import Lock
import secrets
import hashlib
import os
import re
from typing import Any, Dict, Iterator, Optional, Tuple

from .contracts import (
    ContractTool,
    ToolContract,
    invalid_request,
    object_schema,
    output_schema,
    tool_result,
)
from .symbols import (
    MACRO_SCHEMA,
    SYMBOL_SCHEMA,
    SymbolCatalog,
    project_relative_path_error,
    public_symbol,
    valid_symbol_id,
)
from .source_access import ProjectSourceAccess, SourceAccessError, source_lines

# Opaque read receipts never authorize opening paths supplied by a verdict.
# Forgotten or previous-process receipts can be refreshed with another read.
_RECEIPTS: OrderedDict[str, tuple] = OrderedDict()
_RECEIPT_LOCK = Lock()


def current_read_line(
    token: str, build: str, revision: str, line_hash: str, quote: str = ""
) -> bool:
    from ..retrieval.build_context import context_input_status

    with _RECEIPT_LOCK:
        receipt = _RECEIPTS.get(token)
    if receipt is None:
        return False
    context, digest, code, originating_build = receipt
    if build not in (originating_build, context["build_context_id"]) or revision != digest:
        return False
    if context_input_status(context) != "current":
        return False
    if not line_hash:
        return True
    if quote:
        normalized = " ".join(quote.split())
        return bool(
            normalized
            and normalized in " ".join(code.split())
            and hashlib.sha256(quote.strip().encode()).hexdigest() == line_hash
        )
    return any(
        hashlib.sha256(line.strip().encode()).hexdigest() == line_hash for line in code.splitlines()
    )


def current_tool_build(record: dict, build: str) -> bool:
    contexts = record.get("build_context_ids") or []
    if all(context == build for context in contexts):
        return True
    return bool(
        len(contexts) == 1
        and record.get("tool_name") == "read_code"
        and current_read_line(
            record.get("read_receipt") or "", build, record.get("source_revision") or "", ""
        )
    )


DESCRIPTION = """Read numbered source by search_code symbol_id (preferred) or project-relative lines.
Reports truncation and continuation, not calls or flow."""


READ_CONTRACT = ToolContract(
    name="read_code",
    description=DESCRIPTION,
    input_schema=object_schema(
        {
            "symbol_id": {
                "type": ["string", "null"],
                "maxLength": 128,
            },
            "file_path": {"type": ["string", "null"], "maxLength": 1024},
            "build_context_id": {"type": ["string", "null"], "minLength": 1},
            "start_line": {"type": ["integer", "null"], "minimum": 1},
            "end_line": {"type": ["integer", "null"], "minimum": 1},
            "max_lines": {"type": "integer", "minimum": 1, "maximum": 500},
        }
    ),
    output_schema=output_schema(
        object_schema(
            {
                "symbol": {"anyOf": [SYMBOL_SCHEMA, {"type": "null"}]},
                "source": {
                    "anyOf": [
                        object_schema(
                            {
                                "file": {"type": "string"},
                                "start_line": {"type": "integer", "minimum": 1},
                                "end_line": {"type": "integer", "minimum": 1},
                                "code": {"type": "string"},
                                "revision": {"type": "string"},
                                "build_context_id": {"type": "string"},
                                "read_receipt": {"type": "string"},
                                "same_tu_dependency": {"type": "boolean"},
                                "absolute_path_hash": {"type": "string"},
                                "definition_end_line": {
                                    "type": ["integer", "null"],
                                    "minimum": 1,
                                },
                                "total_file_lines": {
                                    "type": ["integer", "null"],
                                    "minimum": 0,
                                },
                                "truncated": {"type": "boolean"},
                                "next_start_line": {
                                    "type": ["integer", "null"],
                                    "minimum": 1,
                                },
                            },
                            required=[
                                "file",
                                "start_line",
                                "end_line",
                                "code",
                                "definition_end_line",
                                "total_file_lines",
                                "truncated",
                                "next_start_line",
                            ],
                        ),
                        {"type": "null"},
                    ]
                },
                "definition": object_schema(
                    {
                        "complete": {"type": "boolean"},
                        "origin": {"type": "string"},
                        "contract": {"type": "object"},
                    },
                    required=["complete", "origin"],
                ),
                "macro": MACRO_SCHEMA,
                "members": {"type": "array", "items": {"type": "object"}},
            },
            required=["symbol", "source", "definition"],
        )
    ),
    annotations={
        "readOnlyHint": True,
        "idempotentHint": True,
        "destructiveHint": False,
        "openWorldHint": False,
    },
)


class ReadCodeTool(ContractTool):
    def __init__(
        self,
        code_index: Any,
        catalog: SymbolCatalog,
        source_access: ProjectSourceAccess | None = None,
    ) -> None:
        super().__init__(READ_CONTRACT)
        self.code_index = code_index
        self.catalog = catalog
        self.source_access = source_access or ProjectSourceAccess.for_index(code_index)
        self._linked_prefetch: ContextVar[tuple[tuple[str, str, int, int], str] | None] = ContextVar(
            "linked_prefetch", default=None
        )

    @contextmanager
    def linked_prefetch_range(
        self, origin: str, definition: str, file: str, start: int, end: int
    ) -> Iterator[None]:
        """Bind this one internal range read to the build selected by native link resolution."""
        token = self._linked_prefetch.set(((origin, file, start, end), definition))
        try:
            yield
        finally:
            self._linked_prefetch.reset(token)

    def cache_identity(self, arguments: Dict[str, Any]) -> Any:
        if arguments.get("build_context_id"):
            # A changed compilation command can invalidate the binding even for identical bytes.
            return object()
        if self.source_access is None:
            return None
        path = arguments.get("file_path")
        if not path:
            record = self.catalog.resolve(str(arguments.get("symbol_id") or ""))
            path = record.get("file") if record else None
        try:
            _, digest, identity = self.source_access.read(str(path or ""))
            return (path, digest, identity, self.catalog.epoch)
        except SourceAccessError:
            return object()  # Never reuse a read after a failed permission/version check.

    def validate_cross_fields(self, arguments: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        symbol_id = arguments.get("symbol_id")
        file_path = arguments.get("file_path")
        if symbol_id and not valid_symbol_id(symbol_id):
            return invalid_request(
                code="invalid_symbol_id",
                path="symbol_id",
                message="symbol_id must be passed unchanged from search_code",
            )
        if bool(symbol_id) == bool(file_path):
            return invalid_request(
                code="exclusive_source_required",
                path="symbol_id",
                message="exactly one of symbol_id or file_path is required",
            )
        if file_path and arguments.get("start_line") is None:
            return invalid_request(
                code="missing_file_range",
                path="start_line",
                message="start_line is required when file_path is provided",
            )
        if file_path:
            path_error = project_relative_path_error(file_path)
            if path_error:
                return invalid_request(
                    code="invalid_project_path",
                    path="file_path",
                    message=path_error,
                )
        start = arguments.get("start_line")
        end = arguments.get("end_line")
        if start is not None and end is not None and end < start:
            return invalid_request(
                code="invalid_line_range",
                path="end_line",
                message="end_line must be greater than or equal to start_line",
            )
        return None

    def execute(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        result = self._read(arguments)
        source = (result.get("data") or {}).get("source")
        if not source or not source.get("revision") or self.source_access is None:
            return result
        absolute = str(self.source_access.root / source["file"])
        source["absolute_path_hash"] = hashlib.sha256(
            os.fsencode(os.path.normpath(absolute))
        ).hexdigest()
        requested = arguments.get("build_context_id")
        getter = getattr(self.code_index, "get_build_context", None)
        if requested and callable(getter):
            from ..retrieval.build_context import context_input_status, input_validation_pass

            with input_validation_pass():
                orig_context = getter(requested)
                context = orig_context
                in_same_tu = bool(
                    orig_context
                    and orig_context.get("build_context_id") == requested
                    and absolute in orig_context.get("dependencies", {})
                    and context_input_status(orig_context) == "current"
                )
                linked = self._linked_prefetch.get()
                locator = (
                    requested,
                    source["file"],
                    arguments.get("start_line"),
                    arguments.get("end_line"),
                )
                if linked and locator == linked[0]:
                    context = (
                        self.code_index.coverage_index().get_build_context(linked[1])
                        if context and context_input_status(context) == "current"
                        else None
                    )
                elif (
                    context
                    and context.get("build_context_id") == requested
                    and not in_same_tu
                    and context_input_status(context) == "current"
                ):
                    base = getattr(self.code_index, "coverage_index", lambda: self.code_index)()
                    enumerate_contexts = getattr(base, "get_build_contexts", None)
                    all_rows = (
                        list(enumerate_contexts(absolute)) if callable(enumerate_contexts) else []
                    )
                    alternatives = [
                        row
                        for row in all_rows
                        if (row.get("command") or {}).get("source", row.get("source")) == absolute
                        and row.get("dependencies", {}).get(absolute) == source["revision"]
                        and context_input_status(row) == "current"
                    ]
                    if not alternatives and callable(enumerate_contexts):
                        # Cross-TU headers (.h/.inc) never equal command.source; scan all
                        # current build contexts whose dependency map contains this file.
                        all_contexts = list(enumerate_contexts(""))
                        alternatives = [
                            row
                            for row in all_contexts
                            if row.get("dependencies", {}).get(absolute) == source["revision"]
                            and context_input_status(row) == "current"
                        ]
                    if len(alternatives) > 1:
                        # Narrow multi-variant builds to those linked into the same target
                        # as the candidate build context when link receipts are available.
                        base_root = getattr(self.code_index, "base_index", lambda: base)()
                        links_factory = getattr(base_root, "linked_targets", None)
                        links = links_factory() if callable(links_factory) else None
                        if links is not None and getattr(links, "targets", None):
                            linked_members = {
                                member_build
                                for target in links.targets
                                if requested in (target.get("members") or {})
                                for member_build in (target.get("members") or {})
                            }
                            if linked_members:
                                narrowed = [
                                    row
                                    for row in alternatives
                                    if row.get("build_context_id") in linked_members
                                ]
                                if narrowed:
                                    alternatives = narrowed
                    context = alternatives[0] if len(alternatives) == 1 else None
                if (
                    context
                    and context.get("dependencies", {}).get(absolute) == source["revision"]
                    and context_input_status(context) == "current"
                ):
                    source["build_context_id"] = context["build_context_id"]
                    if in_same_tu:
                        source["same_tu_dependency"] = True
                    token = secrets.token_hex(24)
                    code = re.sub(r"(?m)^[ \t]*\d+[ \t]*\| ?", "", source["code"])
                    with _RECEIPT_LOCK:
                        _RECEIPTS[token] = (context, source["revision"], code, requested)
                        if len(_RECEIPTS) > 4096:
                            _RECEIPTS.popitem(last=False)
                    source["read_receipt"] = token
        return result

    def _read(self, arguments: Dict[str, Any]) -> Dict[str, Any]:
        max_lines = int(arguments.get("max_lines", 200))
        if arguments.get("file_path"):
            return self._read_file(
                str(arguments["file_path"]),
                int(arguments["start_line"]),
                arguments.get("end_line"),
                max_lines,
                symbol=None,
                definition_end=None,
                origin="source",
            )

        identifier = str(arguments.get("symbol_id") or "")
        record = self.catalog.resolve(identifier)
        if record is None:
            return tool_result(
                status="not_found",
                data=None,
                providers=list(self.catalog.snapshot().providers),
                next_actions=["Run search_code again and pass the returned symbol_id unchanged."],
                warnings=["The symbol ID may belong to an older index revision."],
            )
        if record["kind"] == "external":
            return tool_result(
                data={
                    "symbol": public_symbol(record),
                    "source": None,
                    "definition": {
                        "complete": False,
                        "origin": "user_config",
                        "contract": dict(record.get("raw") or {}),
                    },
                },
                providers=["user_config"],
                coverage_level="partial",
                missing=["source"],
            )

        definition_start = int(record.get("start_line") or 1)
        definition_end = int(record.get("end_line") or definition_start)
        if record["kind"] == "global" and definition_end <= definition_start:
            definition_end, complete = self._scan_global_end(
                str(record.get("file") or ""), definition_start
            )
        else:
            complete = definition_end >= definition_start
        start = int(arguments.get("start_line") or definition_start)
        if start < definition_start or start > definition_end:
            return invalid_request(
                code="line_outside_symbol",
                path="start_line",
                message=(
                    f"start_line must be within the symbol definition "
                    f"({definition_start}-{definition_end})"
                ),
            )
        requested_end = arguments.get("end_line")
        if requested_end is None:
            requested_end = definition_end
        elif int(requested_end) < start:
            return invalid_request(
                code="invalid_line_range",
                path="end_line",
                message=f"end_line must be at least the resolved start line {start}",
            )
        elif int(requested_end) > definition_end:
            return invalid_request(
                code="line_outside_symbol",
                path="end_line",
                message=f"end_line must not exceed definition end line {definition_end}",
            )
        result = self._read_file(
            str(record.get("file") or ""),
            start,
            int(requested_end),
            max_lines,
            symbol=public_symbol(record),
            definition_end=definition_end,
            origin=str(record.get("origin") or "unknown"),
            definition_complete=complete,
        )
        if (
            result.get("success")
            and record["kind"] == "macro"
            and isinstance(result.get("data"), dict)
        ):
            result["data"]["macro"] = record.get("macro")
        if (
            result.get("success")
            and record["kind"] == "type"
            and isinstance(result.get("data"), dict)
        ):
            details = None
            finder = getattr(self.code_index, "find_type_infos", None)
            if callable(finder):
                type_name = str(record.get("qualified_name") or record["name"])
                matches = list(finder(type_name, file_path=str(record.get("file") or "")) or [])
                if not matches and type_name != record["name"]:
                    matches = list(
                        finder(record["name"], file_path=str(record.get("file") or "")) or []
                    )
                exact = [
                    item
                    for item in matches
                    if int(item.get("start_line") or item.get("lineNumber") or 0)
                    == int(record.get("start_line") or 0)
                ]
                if len(exact) == 1:
                    details = exact[0]
            else:
                details = self.code_index.get_type_info(
                    str(record.get("qualified_name") or record["name"])
                )
                if details is None and record.get("qualified_name") != record["name"]:
                    details = self.code_index.get_type_info(record["name"])
            if isinstance(details, dict):
                result["data"]["members"] = details.get("members") or []
        return result

    def _read_file(
        self,
        file_path: str,
        start_line: int,
        end_line: Optional[int],
        max_lines: int,
        *,
        symbol: Optional[Dict[str, Any]],
        definition_end: Optional[int],
        origin: str,
        definition_complete: bool = True,
    ) -> Dict[str, Any]:
        requested_end = end_line
        if requested_end is None and definition_end is None:
            # File-range mode without an explicit end means "read forward".
            # Ask CodeIndex for the real EOF target so its max_lines bound can
            # report an honest continuation rather than a seemingly complete
            # fixed-size window.
            requested_end = 2_147_483_647
        try:
            snippet = (
                self.source_access.snippet(
                    file_path, start_line, int(requested_end or start_line), max_lines
                )
                if self.source_access is not None
                else self.code_index.get_file_snippet(
                    file_path,
                    start_line,
                    requested_end,
                    max_lines=max_lines,
                    default_max_lines=max_lines,
                )
            )
        except SourceAccessError as exc:
            denied = exc.reason in {"corpus_denied", "sensitive_content", "conclusion_artifact"}
            return tool_result(
                status="forbidden" if denied else "unavailable",
                data=None,
                missing=[exc.reason],
                error=(
                    {
                        "code": "source_denied",
                        "path": "file_path",
                        "message": "The requested source is outside the permitted corpus.",
                        "retryable": False,
                    }
                    if denied
                    else None
                ),
            )
        if not snippet:
            return tool_result(
                status="not_found",
                data=None,
                providers=[origin],
                next_actions=["Verify the project-relative path or run search_code again."],
            )
        truncated = bool(snippet.get("truncated")) or (
            definition_end is not None and int(snippet.get("end_line") or 0) < definition_end
        )
        source = {
            "file": snippet.get("file"),
            "start_line": snippet.get("start_line"),
            "end_line": snippet.get("end_line"),
            "code": snippet.get("code") or "",
            "definition_end_line": definition_end,
            "total_file_lines": snippet.get("total_lines"),
            "truncated": truncated,
            "next_start_line": int(snippet.get("end_line") or 0) + 1 if truncated else None,
        }
        if "revision" in snippet:
            source["revision"] = snippet["revision"]
        data: Dict[str, Any] = {
            "symbol": symbol,
            "source": source,
            "definition": {
                "complete": bool(
                    definition_complete
                    and not truncated
                    and (symbol is None or start_line == symbol["location"]["start_line"])
                ),
                "origin": origin,
            },
        }
        return tool_result(
            status="partial" if truncated or not definition_complete else "ok",
            data=data,
            providers=[origin],
            missing=["definition_end"] if not definition_complete else [],
            next_actions=(
                [
                    f"Continue with start_line={source['next_start_line']} and the same symbol_id or file_path."
                ]
                if truncated
                else []
            ),
        )

    def _scan_global_end(self, file_path: str, start_line: int) -> Tuple[int, bool]:
        if self.source_access is not None:
            try:
                lines = source_lines(self.source_access.read(file_path)[0])
            except SourceAccessError:
                return start_line, False
        else:
            resolved = self.code_index.resolve_existing_file(file_path)
            if resolved is None:
                return start_line, False
            lines = self.code_index._read_file_lines(resolved)
        quote = ""
        escaped = False
        block_comment = False
        raw_end = ""
        depth = 0
        for line_number in range(start_line, min(len(lines), start_line + 499) + 1):
            line = lines[line_number - 1]
            index = 0
            while index < len(line):
                char = line[index]
                nxt = line[index + 1] if index + 1 < len(line) else ""
                if raw_end:
                    end = line.find(raw_end, index)
                    if end < 0:
                        break
                    index = end + len(raw_end)
                    raw_end = ""
                    continue
                if block_comment:
                    if char == "*" and nxt == "/":
                        block_comment = False
                        index += 2
                        continue
                elif quote:
                    if escaped:
                        escaped = False
                    elif char == "\\":
                        escaped = True
                    elif char == quote:
                        quote = ""
                elif char == "/" and nxt == "*":
                    block_comment = True
                    index += 2
                    continue
                elif char == "/" and nxt == "/":
                    break
                elif char == "R" and nxt == '"':
                    raw_start = re.match(r'R"([^ ()\\\t\v\f\r\n]{0,16})\(', line[index:])
                    if raw_start:
                        raw_end = ")" + raw_start.group(1) + '"'
                        index += raw_start.end()
                        continue
                elif char in {"'", '"'}:
                    quote = char
                elif char in "({[":
                    depth += 1
                elif char in ")}]":
                    depth -= 1
                elif char == ";" and depth == 0:
                    return line_number, True
                index += 1
        return min(len(lines), start_line + 499), False
