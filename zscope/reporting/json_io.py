"""Stream report JSON without materializing a second report-sized string."""

from __future__ import annotations

import hashlib
import json
import importlib
import os
import sys
from collections import OrderedDict
from contextlib import nullcontext
from decimal import Decimal
from pathlib import Path
import tempfile
import time
from typing import TYPE_CHECKING, Any, BinaryIO

if TYPE_CHECKING:
    from .indexed_report import IndexProgress, SharedWriteMeta

LARGE_REPORT_BYTES = 16 * 1024 * 1024
INDEXED_REPORT_BYTES = 512 * 1024


def require_findings_report(value: Any) -> dict[str, Any]:
    """Distinguish recognized empty reports from incomplete or unrelated JSON."""
    if not isinstance(value, dict):
        raise ValueError("Expected a report object")
    views = value.get("report_views")
    if (
        isinstance(value.get("issues"), list)
        or isinstance(value.get("findings"), list)
        or isinstance(value.get("results"), dict)
        or isinstance(value.get("function_results"), list)
        or isinstance(views, dict)
        and any(
            isinstance(item, dict) and isinstance(item.get("issues"), list)
            for item in views.values()
        )
    ):
        return value
    raise ValueError("Unrecognized report format")


def require_streaming_json() -> Any:
    """Benchmark reports can exceed RAM when decoded through read_text/json.loads."""
    try:
        return importlib.import_module("ijson")
    except ImportError as exc:
        raise RuntimeError(
            "Large benchmark reports require: pip install 'zscope[benchmark]'"
        ) from exc


def read_json_streaming(path: Path | str | BinaryIO) -> Any:
    """Decode one complete JSON value without a report-sized text/bytes buffer.

    Retain the complete object (no projection or evidence pruning). Decimal events
    become floats to preserve stdlib json number types; arbitrary integers stay ints.
    Exhausting the parser also rejects truncation and trailing JSON values.
    """
    parser = require_streaming_json()
    builder = importlib.import_module("ijson.common").ObjectBuilder()
    keys: dict[str, str] = {}
    strings: OrderedDict[str, str] = OrderedDict()
    string_bytes = 0
    with Path(path).open("rb") if isinstance(path, (str, Path)) else nullcontext(path) as stream:
        for event, value in parser.basic_parse(stream):
            # Evidence repeats source text and paths across entries. Sharing only
            # immutable strings is lossless; containers remain independently mutable.
            if event == "map_key" and len(keys) < 4096:
                value = keys.setdefault(value, value)
            elif event == "string" and len(value) >= 32:
                previous = strings.get(value)
                if previous is not None:
                    value = previous
                    strings.move_to_end(value)
                else:
                    size = sys.getsizeof(value)
                    if size <= 1024 * 1024:
                        strings[value] = value
                        string_bytes += size
                        while string_bytes > 32 * 1024 * 1024 or len(strings) > 16384:
                            _, removed = strings.popitem(last=False)
                            string_bytes -= sys.getsizeof(removed)
            builder.event(event, float(value) if isinstance(value, Decimal) else value)
    from .shared_objects import decode_storage

    return decode_storage(builder.value)


def read_report(
    path: Path,
    *,
    strict: bool = False,
    immutable: bool = False,
    indexed: bool = False,
    validate_nodes: bool = False,
    progress: IndexProgress | None = None,
) -> Any:
    """Read complete legacy/shared data; optionally share immutable containers."""
    if (
        indexed
        and not strict
        and not immutable
        and Path(path).stat().st_size >= min(LARGE_REPORT_BYTES, INDEXED_REPORT_BYTES)
    ):
        from .indexed_report import open_indexed_report

        report = open_indexed_report(Path(path), progress=progress, validate_nodes=validate_nodes)
        if report is not None:
            return report
    value = _read_report(path, strict=strict)
    if immutable:
        from .frozen_objects import frozen_view

        return frozen_view(value)
    return value


def _read_report(path: Path, *, strict: bool = False) -> Any:
    """Read legacy or shared storage without altering the logical report.

    Replay artifacts require strict duplicate-key and finite-number validation.
    Their historical strict reader is retained before shared graph decoding.
    """
    from .shared_objects import decode_storage

    path = Path(path)
    if strict:
        def unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            result: dict[str, Any] = {}
            for key, item in pairs:
                if key in result:
                    raise ValueError(f"duplicate JSON key: {key}")
                result[key] = item
            return result

        def finite_constant(value: str) -> None:
            raise ValueError(f"non-finite JSON value: {value}")

        payload = json.loads(path.read_text(encoding="utf-8"),
                             object_pairs_hook=unique_pairs, parse_constant=finite_constant)
        return decode_storage(payload)
    if path.stat().st_size >= LARGE_REPORT_BYTES:
        parser = require_streaming_json()
        try:
            return read_json_streaming(path)
        except parser.JSONError as exc:
            # Report callers handle malformed JSON uniformly, regardless of file size.
            raise ValueError("Invalid streaming report JSON") from exc
    return decode_storage(json.loads(path.read_text(encoding="utf-8")))


def write_report_atomic(path: Path, payload: Any, *, shared: bool = True) -> dict[str, float]:
    timings, _ = _write_report_atomic(path, payload, shared=shared, return_indexed=False)
    return timings


def write_report_atomic_indexed(
    path: Path, payload: Any, *, shared: bool = True
) -> tuple[dict[str, float], tuple[Any, os.stat_result] | None]:
    return _write_report_atomic(path, payload, shared=shared, return_indexed=shared)


def _write_report_atomic(
    path: Path, payload: Any, *, shared: bool = True, return_indexed: bool = False
) -> tuple[dict[str, float], tuple[Any, os.stat_result] | None]:
    from ..common.scan_profile import current_profile, measure

    started = time.monotonic()
    with measure("report_dedup_and_persist_s"):
        timings, meta, written_stat = _write_json_atomic_with_meta(
            path, payload, shared=shared, record_meta=return_indexed
        )
    timings.setdefault("object_table_seconds", 0.0)
    timings["total_seconds"] = time.monotonic() - started
    # Timing is recorded after fsync without rewriting the report.
    sidecar: dict[str, Any] = dict(timings)
    profile = current_profile()
    metadata = payload.get("metadata", {}) if isinstance(payload, dict) else {}
    if profile and "phase_timings_seconds" in metadata:
        sidecar.update(profile.snapshot({"total_duration_ms": metadata.get("llm_duration_ms", 0)}))
    write_json_atomic(Path(path).with_suffix(".timings.json"), sidecar)

    indexed_handle: tuple[Any, os.stat_result] | None = None
    if return_indexed and meta is not None and written_stat is not None:
        from .indexed_report import open_indexed_from_meta

        stream = Path(path).open("rb")
        transferred = False
        try:
            current_stat = os.fstat(stream.fileno())
            if (
                current_stat.st_dev == written_stat.st_dev
                and current_stat.st_ino == written_stat.st_ino
                and current_stat.st_size == written_stat.st_size
            ):
                digest = meta.digest or hashlib.file_digest(stream, "sha256").hexdigest()
                indexed_handle = (open_indexed_from_meta(stream, meta, digest), current_stat)
                transferred = True
        except OSError:
            indexed_handle = None
        finally:
            if not transferred:
                stream.close()
    return timings, indexed_handle


def _write_shared(
    stream: BinaryIO, payload: Any, *, record_meta: bool = False
) -> tuple[dict[str, float], SharedWriteMeta | None]:
    from .indexed_report import SharedWriteMeta, write_patched_shared
    from .shared_objects import StreamingObjectEncoder

    patched = write_patched_shared(stream, payload)
    if patched is not None:
        return patched
    started = time.monotonic()
    encoder = StreamingObjectEncoder(stream, record_offsets=record_meta)
    encoder.write(payload)
    timings = {
        "serialization_seconds": encoder.serialization_seconds,
        "write_seconds": encoder.write_seconds,
        "object_table_seconds": (
            time.monotonic() - started - encoder.serialization_seconds - encoder.write_seconds
        ),
    }
    meta: SharedWriteMeta | None = None
    if record_meta and encoder.offsets and encoder.root_ref:
        meta = SharedWriteMeta(
            offsets=encoder.offsets,
            digest="",
            root_ref=encoder.root_ref,
            table_start=encoder.table_start,
            table_end=encoder.table_end,
        )
    return timings, meta


def _write_plain(stream: BinaryIO, payload: Any, compact: bool) -> dict[str, float]:
    from .json_stream import iter_json

    encoder = json.JSONEncoder(
        ensure_ascii=False,
        indent=None if compact else 2,
        separators=(",", ":") if compact else None,
        allow_nan=False,
    )
    chunks = []
    buffered_chars = 0
    writing = 0.0
    started = time.monotonic()
    for chunk in iter_json(encoder, payload):
        chunks.append(chunk)
        buffered_chars += len(chunk)
        if len(chunks) < 1024 and buffered_chars < 64 * 1024:
            continue
        data = "".join(chunks).encode()
        before_write = time.monotonic()
        stream.write(data)
        writing += time.monotonic() - before_write
        chunks.clear()
        buffered_chars = 0
    tail = "".join(chunks).encode() + b"\n"
    before_write = time.monotonic()
    stream.write(tail)
    writing += time.monotonic() - before_write
    return {"serialization_seconds": time.monotonic() - started - writing, "write_seconds": writing}


def write_json_atomic(
    path: Path, payload: Any, *, shared: bool = False, compact: bool = False
) -> dict[str, float]:
    timings, _, _ = _write_json_atomic_with_meta(
        path, payload, shared=shared, compact=compact, record_meta=False
    )
    return timings


def _write_json_atomic_with_meta(
    path: Path,
    payload: Any,
    *,
    shared: bool = False,
    compact: bool = False,
    record_meta: bool = False,
) -> tuple[dict[str, float], SharedWriteMeta | None, os.stat_result | None]:
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix=".report-", suffix=".tmp", dir=path.parent)
    temporary = Path(name)
    meta: SharedWriteMeta | None = None
    written_stat: os.stat_result | None = None
    try:
        with os.fdopen(fd, "wb") as stream:
            if shared:
                timings, meta = _write_shared(stream, payload, record_meta=record_meta)
            else:
                timings = _write_plain(stream, payload, compact)
            started = time.monotonic()
            stream.flush()
            os.fsync(stream.fileno())
            if record_meta:
                written_stat = os.fstat(stream.fileno())
        temporary.replace(path)
        if os.name == "posix":
            directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
            try:
                os.fsync(directory_fd)
            finally:
                os.close(directory_fd)
        timings["write_seconds"] += time.monotonic() - started
        return timings, meta, written_stat
    finally:
        temporary.unlink(missing_ok=True)
