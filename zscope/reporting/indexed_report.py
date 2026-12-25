"""Random access to the compact shared JSON written by write_report_atomic.

Keep offsets into one open file, so an atomic replacement cannot mix two
generations of evidence. Legacy and pretty-printed envelopes use json_io's
ordinary reader. The index is process-local and never writes to the project.
"""

from __future__ import annotations

from binascii import unhexlify
from collections import OrderedDict
from copy import deepcopy
from dataclasses import dataclass
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import threading
import time
from typing import Any, BinaryIO, Callable, Iterable, cast
import weakref

from .shared_objects import (
    _COMPACT,
    ObjectDecoder,
    ObjectEncoder,
    SharedDict,
    SharedList,
    STORAGE_SCHEMA,
    StreamingObjectEncoder,
    node_digest,
)

_HEADER = re.compile(
    rb'{"storage_schema":"'
    + re.escape(STORAGE_SCHEMA.encode())
    + rb'","root":\["ref","([0-9a-f]{64})"\],"objects":{'
)
_BLOCK = 4 * 1024 * 1024
# Only the outer table has JSON object keys. Inside a node (arrays and
# scalars), any apparent key terminator in text has an escaped first quote.
_MARKER = b'":["'
_KEY_SIZE = 66  # quoted SHA-256 hex digest
_NODE_PREFIXES = (b'["map",[', b'["list",[', b'["value",', b'["ref","')


def _decode_object(raw: bytes | bytearray, key: str) -> Any:
    node = json.loads(raw.decode())
    # External writers can escape non-ASCII strings in an otherwise compact
    # table. Their addresses still refer to the canonical UTF-8 representation.
    if hashlib.sha256(raw).hexdigest() != key and node_digest(node) != key:
        raise ValueError("shared JSON integrity failure")
    return node


class IndexProgress:
    """Publish counters without taking the report lock held by the reader."""

    def __init__(self) -> None:
        self.current: dict[str, int] | None = None

    def build(
        self,
        stream: BinaryIO,
        *,
        validate_nodes: bool = False,
        hasher: Any = None,
        bounds: list[int] | None = None,
    ) -> dict[bytes, int]:
        try:
            if bounds is None:
                return _index(stream, validate_nodes=validate_nodes, progress=self, hasher=hasher)
            return _index(
                stream,
                validate_nodes=validate_nodes,
                progress=self,
                hasher=hasher,
                bounds=bounds,
            )
        finally:
            self.current = None


def _index(
    stream: BinaryIO,
    *,
    validate_nodes: bool = False,
    progress: IndexProgress | None = None,
    hasher: Any = None,
    bounds: list[int] | None = None,
) -> dict[bytes, int]:
    """Check the content addresses, including orphans and forward references."""
    offsets: dict[bytes, int] = {}
    validator = _NodeValidator() if validate_nodes else None
    base = stream.tell()
    table_start = base
    block = bytearray()
    total = os.fstat(stream.fileno()).st_size if progress else 0
    while True:
        if progress is not None:
            progress.current = {"processed": base, "total": total}
        # Keep the last incomplete node. Even if it spans many blocks, only
        # rescan bytes where the delimiter may straddle the previous boundary.
        search = max(0, len(block) - len(_MARKER) + 1)
        chunk = stream.read(_BLOCK)
        if hasher is not None:
            hasher.update(chunk)
        block.extend(chunk)
        pos = 0
        while True:
            start = pos + _KEY_SIZE + 1
            marker = block.find(_MARKER, search if search > start else start)
            while marker >= 0 and block[marker - 1] == ord("\\"):
                marker = block.find(_MARKER, marker + 1)
            if marker < 0:
                if chunk:
                    break
                block = block.rstrip()
                if not block.endswith(b"]}}"):
                    raise ValueError("incomplete shared JSON report")
                end = len(block) - 2
            else:
                end = marker - _KEY_SIZE
            if (
                not block.startswith(b'"', pos)
                or not block.startswith(b'":', start - 2)
                or (marker >= 0 and not block.startswith(b',"', end))
            ):
                raise ValueError("invalid shared JSON object table")
            node = block[start:end]
            if not node.startswith(_NODE_PREFIXES) or not node.endswith(b"]"):
                raise ValueError("invalid shared JSON node")
            key = unhexlify(block[pos + 1 : start - 2])
            if validator is not None:
                validator._validate(_decode_object(node, key.hex()))
            elif hashlib.sha256(node).digest() != key:
                _decode_object(node, key.hex())
            if offsets.get(key):
                raise ValueError("duplicate shared JSON object")
            # Imported objects may precede their children. Reserve a zero slot
            # until each target is found, rather than keeping a second key set.
            for ref in node.split(b'["ref","')[1:]:
                if not ref.startswith(b'"]', 64):
                    raise ValueError("invalid shared JSON reference")
                offsets.setdefault(unhexlify(ref[:64]), 0)
            # One integer per entry avoids a tuple and two integer allocations.
            if len(node) >= 1 << 32:
                raise ValueError("shared JSON object exceeds 4 GiB")
            offsets[key] = ((base + start) << 32) | len(node)
            if marker < 0:
                if 0 in offsets.values():
                    raise ValueError("missing shared JSON reference")
                if bounds is not None:
                    bounds[:] = [table_start, base + end]
                return offsets
            pos = end + 1
        del block[:pos]
        base += pos


class _Nodes:

    def __init__(
        self,
        stream: BinaryIO,
        offsets: dict[bytes, int],
        digest: str = "",
        *,
        table_start: int = 0,
        table_end: int = 0,
        patch_appends: int = 0,
        patch_bytes: int = 0,
    ) -> None:
        self.stream = stream
        self.offsets = offsets
        self.digest = digest
        self.table_start = table_start
        self.table_end = table_end
        self.patch_appends = patch_appends
        self.patch_bytes = patch_bytes
        weakref.finalize(self, stream.close)

    def _location(self, key: str) -> tuple[int, int]:
        location = self.offsets.get(unhexlify(key))
        if location is None:
            raise ValueError("missing shared JSON reference")
        return location >> 32, location & 0xFFFFFFFF

    def __getitem__(self, key: str) -> Any:
        offset, size = self._location(key)
        return _decode_object(os.pread(self.stream.fileno(), size, offset), key)

    def bulk_bytes(self) -> Callable[[str], bytes]:
        """Coalesce nearby evidence reads on high-latency filesystems for one export."""
        page_size = 256 * 1024
        fd = self.stream.fileno()

        @lru_cache(maxsize=16)
        def page(offset: int) -> bytes:
            return os.pread(fd, page_size, offset)

        def read(key: str) -> bytes:
            offset, size = self._location(key)
            start = offset % page_size
            if start + size > page_size:
                raw = os.pread(fd, size, offset)
            else:
                raw = page(offset - start)[start : start + size]
            return raw

        return read

    def bulk_reader(self) -> Callable[[str], Any]:
        read = self.bulk_bytes()
        return lambda key: _decode_object(read(key), key)


class _Body(list):
    """Allow weak reuse of encoded bodies across independent logical occurrences."""


def iter_report_rows(rows: list[Any]) -> Iterable[Any]:
    """Yield transient rows for read-only reductions without pinning the entire list."""
    if isinstance(rows, SharedList) and rows._cache is None:
        if isinstance(rows, _IndexedList) and rows._loaded:
            return (
                rows._loaded[i] if i in rows._loaded else rows._decoder.decode(row)
                for i, row in enumerate(rows._body)
            )
        return (rows._decoder.decode(row) for row in rows._body)
    return rows


def same_report_content(left: Any, right: Any) -> bool:
    """Compare verified trees without expanding evidence shared by both reports.

    An equal encoded child has the same scalar or a checked content address.
    Different addresses can still be logically equal, e.g. reordered fields.
    Dirty wrappers must compare their current contents, not the original graph.
    """
    if isinstance(left, _IndexedDict) and isinstance(right, _IndexedDict):
        if left._dirty or right._dirty:
            return bool(left == right)
        if left._fields.keys() != right._fields.keys():
            return False
        return all(
            child == right._fields[key] or same_report_content(left[key], right[key])
            for key, child in left._fields.items()
        )
    if isinstance(left, SharedList) and isinstance(right, SharedList):
        if left._dirty or right._dirty:
            return bool(left == right)
        return len(left) == len(right) and all(
            a == b or same_report_content(left._decoder.decode(a), right._decoder.decode(b))
            for a, b in zip(left._body, right._body)
        )
    return bool(left == right)


class _IndexedDict(SharedDict):
    """A single .get() must not expand every sibling, e.g. the analysis trace."""

    def __init__(
        self, decoder: ObjectDecoder, body: list[Any], *, ref_key: str | None = None
    ) -> None:
        super().__init__(decoder, body, ref_key=ref_key)
        self._fields = dict(body)
        self._loaded: dict[str, Any] = {}

    def __getitem__(self, key: str) -> Any:
        if self._cache is not None:
            return self._cache[key]
        loaded = self._loaded
        if key not in loaded:
            loaded[key] = self._decoded_child(self._fields[key])
        return loaded[key]

    def __setitem__(self, key: str, value: Any) -> None:
        if self._cache is None:
            self._mark_changed()
            self._loaded[key] = value
            dict.__setitem__(self, key, None)
            return
        super().__setitem__(key, value)

    def get(self, key: str, default: Any = None) -> Any:
        return self[key] if key in self else default

    def _data(self) -> dict[str, Any]:
        if self._cache is None:
            self._cache = {key: self[key] for key in dict.keys(self)}
            self._loaded = self._cache
        return self._cache

    def __deepcopy__(self, memo):
        # A nested edit can mark us dirty before all siblings have been read.
        if self._dirty:
            data = self._data()
            result = _IndexedDict(self._decoder, [])
            memo[id(self)] = result
            result._dirty = True
            result._cache = deepcopy(data, memo)
            result._loaded = result._cache
            dict.update(result, ((k, None) for k in result._cache))
            return result
        result = _IndexedDict(self._decoder, self._body, ref_key=self._ref_key)
        memo[id(self)] = result
        return result


class _IndexedList(SharedList):
    """A single [index] access must not decode every sibling row."""

    def __init__(
        self, decoder: ObjectDecoder, body: list[Any], *, ref_key: str | None = None
    ) -> None:
        super().__init__(decoder, body, ref_key=ref_key)
        self._loaded: dict[int, Any] = {}

    def __getitem__(self, key):
        if self._cache is not None or not isinstance(key, int):
            return super().__getitem__(key)
        length = len(self._body)
        idx = key + length if key < 0 else key
        if not 0 <= idx < length:
            raise IndexError("list index out of range")
        loaded = self._loaded
        if idx not in loaded:
            loaded[idx] = self._decoded_child(self._body[idx])
        return loaded[idx]

    def __setitem__(self, key, value):
        if self._cache is None and isinstance(key, int):
            length = len(self._body)
            idx = key + length if key < 0 else key
            if not 0 <= idx < length:
                raise IndexError("list assignment index out of range")
            self._mark_changed()
            self._loaded[idx] = value
            return
        super().__setitem__(key, value)

    def _data(self) -> list[Any]:
        if self._cache is None:
            loaded = self._loaded
            self._cache = [
                loaded[i] if i in loaded else self._decoded_child(v)
                for i, v in enumerate(self._body)
            ]
            self._loaded.clear()
        return self._cache

    def __deepcopy__(self, memo):
        if self._dirty:
            data = self._data()
            result = _IndexedList(self._decoder, [])
            memo[id(self)] = result
            result._dirty = True
            result._cache = deepcopy(data, memo)
            list.__setitem__(result, slice(None), [None] * len(result._cache))
            return result
        result = _IndexedList(self._decoder, self._body, ref_key=self._ref_key)
        memo[id(self)] = result
        return result


class _RowDecoder(ObjectDecoder):
    """Resolve selected fields to plain JSON without warming the dashboard's row caches."""

    def __init__(self, source: ObjectDecoder, read_ahead: bool) -> None:
        self.source = source
        objects = source.objects
        self.fetch = (
            objects.bulk_reader()
            if read_ahead and isinstance(objects, _Nodes)
            else objects.__getitem__
        )
        self.resolved: dict[str, Any] = {}
        self.previous: dict[str, Any] = {}

    def row(self, body: list[Any]) -> _IndexedDict:
        self.previous, self.resolved = self.resolved, {}
        return _IndexedDict(self, body)

    def decode(self, encoded: list[Any]) -> Any:
        kind, body = encoded
        if kind == "ref":
            if body not in self.resolved:
                if body in self.previous:
                    self.resolved[body] = self.previous[body]
                else:
                    node = self.fetch(body)
                    # Indexed readers check node shapes at the point of access.
                    self.source._validate(node)
                    self.resolved[body] = self.decode(node)
            return self.resolved[body]
        if kind == "map":
            return {key: self.decode(child) for key, child in body}
        if kind == "list":
            return [self.decode(child) for child in body]
        return body


class ReportRowReader:
    """Read one row at a time without pinning expanded data on the source.

    Only for read-only consumers. Adjacent rows may reuse child containers.
    """

    def __init__(self, *, read_ahead: bool = False) -> None:
        self._decoder: _RowDecoder | None = None
        self._read_ahead = read_ahead

    def read(self, row: dict[str, Any]) -> dict[str, Any]:
        if isinstance(row, SharedDict) and not row._dirty:
            if self._decoder is None or self._decoder.source is not row._decoder:
                self._decoder = _RowDecoder(row._decoder, self._read_ahead)
            return self._decoder.row(row._body)
        self._decoder = None
        return row


class _NodeValidator(ObjectDecoder):
    def __init__(self) -> None:
        # The offset table checks references independently of node order.
        pass

    def _validate(self, value: Any) -> None:
        # The sequential pass checked references. Validate the shape of each
        # fetched node using the same rules as the normal decoder.
        if isinstance(value, list) and len(value) == 2 and value[0] == "ref":
            if not isinstance(value[1], str):
                raise ValueError("invalid shared JSON reference")
            return
        super()._validate(value)


class _IndexedDecoder(_NodeValidator):
    def __init__(self, nodes: _Nodes) -> None:
        self.objects = cast(Any, nodes)
        self._answer_free_nodes = set()
        self._maps: weakref.WeakValueDictionary[str, _Body] = weakref.WeakValueDictionary()

    def decode(self, encoded: list[Any]) -> Any:
        if encoded[0] == "ref":
            key = encoded[1]
            existing = self._maps.get(key)
            if existing is not None:
                return _IndexedDict(self, existing, ref_key=key)
            encoded = self.objects[key]
            self._validate(encoded)
            if encoded[0] == "map":
                body = self._maps.setdefault(key, _Body(encoded[1]))
                return _IndexedDict(self, body, ref_key=key)
            if encoded[0] == "list":
                return _IndexedList(self, encoded[1], ref_key=key)
            return super().decode(encoded)
        if encoded[0] == "map":
            return _IndexedDict(self, encoded[1])
        if encoded[0] == "list":
            return _IndexedList(self, encoded[1])
        return super().decode(encoded)


def open_indexed_report(
    path: Path, *, progress: IndexProgress | None = None, validate_nodes: bool = False
) -> Any:
    stream = path.open("rb")
    try:
        match = _HEADER.match(stream.read(256))
        if match is None:
            stream.close()
            return None
        stream.seek(match.end())
        hasher = hashlib.sha256(match[0])
        bounds: list[int] = []
        offsets = (progress or IndexProgress()).build(
            stream, validate_nodes=validate_nodes, hasher=hasher, bounds=bounds
        )
        table_start, table_end = bounds if len(bounds) == 2 else (0, 0)
        decoder = _IndexedDecoder(
            _Nodes(
                stream,
                offsets,
                hasher.hexdigest(),
                table_start=table_start,
                table_end=table_end,
            )
        )
        return decoder.decode(["ref", match[1].decode()])
    except BaseException:
        stream.close()
        raise


def verified_edit_copy(path: Path, report: Any) -> dict[str, Any] | None:
    """Reuse an existing offset table only after verifying the on-disk bytes.

    The editor starts from the encoded root. It shares no mutable row caches
    with readers and cannot expose uncommitted feedback on a failed save.
    """
    if not isinstance(report, _IndexedDict) or report._dirty:
        return None
    nodes = report._decoder.objects
    if not isinstance(nodes, _Nodes) or not nodes.digest:
        return None
    with path.open("rb") as stream:
        if hashlib.file_digest(stream, "sha256").hexdigest() != nodes.digest:
            return None
    return _IndexedDict(_IndexedDecoder(nodes), report._body, ref_key=report._ref_key)


_PATCH_HEADER_LEN = (
    len(StreamingObjectEncoder._prefix)
    + len(StreamingObjectEncoder._placeholder)
    + len(b',"objects":{')
)
_PATCH_MAX_APPENDS = 64
_PATCH_MAX_NEW_OBJECTS = 8192


@dataclass(frozen=True)
class SharedWriteMeta:
    offsets: dict[bytes, int]
    digest: str
    root_ref: str
    table_start: int
    table_end: int
    patch_appends: int = 0
    patch_bytes: int = 0


def open_indexed_from_meta(stream: BinaryIO, meta: SharedWriteMeta, digest: str) -> Any:
    """Attach an indexed view directly to a freshly written file without re-scanning it."""
    nodes = _Nodes(
        stream,
        meta.offsets,
        digest,
        table_start=meta.table_start,
        table_end=meta.table_end,
        patch_appends=meta.patch_appends,
        patch_bytes=meta.patch_bytes,
    )
    return _IndexedDecoder(nodes).decode(["ref", meta.root_ref])


class _PatchAborted(Exception):
    """Signal fallback to full StreamingObjectEncoder when an edit is too large to patch."""


class _PatchEncoder(ObjectEncoder):
    """Encode only dirty paths against a verified base object table."""

    def __init__(self, base_nodes: _Nodes, *, max_new_bytes: int) -> None:
        super().__init__()
        self._base_nodes = base_nodes
        self._base_offsets = base_nodes.offsets
        self._new_seen: set[bytes] = set()
        self.new_objects: list[tuple[bytes, str, bytes]] = []
        self.new_bytes = 0
        self._max_new_bytes = max_new_bytes
        self.serialization_seconds = 0.0

    def _has_emitted_ref(self, uid: str) -> bool:
        digest = unhexlify(uid)
        return digest in self._base_offsets or digest in self._new_seen

    def _record_new(self, digest: bytes, uid: str, data: bytes) -> None:
        if (
            len(self.new_objects) >= _PATCH_MAX_NEW_OBJECTS
            or self.new_bytes + len(data) + 68 > self._max_new_bytes
        ):
            raise _PatchAborted
        if len(data) >= (1 << 32):
            raise ValueError("shared JSON object exceeds 4 GiB")
        self._new_seen.add(digest)
        self.new_objects.append((digest, uid, data))
        self.new_bytes += len(data) + 68

    def intern(self, node: Any) -> list[Any]:
        started = time.monotonic()
        data = _COMPACT.encode(node).encode()
        self.serialization_seconds += time.monotonic() - started
        digest = hashlib.sha256(data).digest()
        uid = digest.hex()
        if digest not in self._base_offsets and digest not in self._new_seen:
            self._record_new(digest, uid, data)
        return ["ref", uid]

    def encode(self, value: Any) -> list[Any]:
        if isinstance(value, (SharedDict, SharedList)):
            same_source = getattr(value._decoder, "objects", None) is self._base_nodes
            if not value._dirty:
                if same_source:
                    if value._ref_key and unhexlify(value._ref_key) in self._base_offsets:
                        return ["ref", value._ref_key]
                    node = ["map" if isinstance(value, SharedDict) else "list", value._body]
                    return self.intern(node)
                if value._ref_key and self._has_emitted_ref(value._ref_key):
                    return ["ref", value._ref_key]
                node = ["map" if isinstance(value, SharedDict) else "list", value._body]
                self._import_refs(node, value._decoder)
                return self.intern(node)
            if same_source and value._cache is None:
                identity = id(value)
                if identity in self._active:
                    raise ValueError("cyclic JSON value")
                self._active.add(identity)
                try:
                    if isinstance(value, _IndexedDict):
                        loaded = value._loaded
                        fields = value._fields
                        node = [
                            "map",
                            [
                                [
                                    str(k),
                                    self.encode(loaded[k]) if k in loaded else fields[k],
                                ]
                                for k in dict.keys(value)
                            ],
                        ]
                        return self.intern(node)
                    if isinstance(value, _IndexedList):
                        loaded_rows = value._loaded
                        node = [
                            "list",
                            [
                                self.encode(loaded_rows[i]) if i in loaded_rows else encoded_item
                                for i, encoded_item in enumerate(value._body)
                            ],
                        ]
                        return self.intern(node)
                finally:
                    self._active.remove(identity)
        return super().encode(value)

    def _import_object(self, uid: str, decoder: Any) -> None:
        digest = unhexlify(uid)
        if digest in self._base_offsets or digest in self._new_seen:
            return
        original = decoder.objects[uid]
        validate = getattr(decoder, "_validate", None)
        if callable(validate):
            validate(original)
        started = time.monotonic()
        data = _COMPACT.encode(original).encode()
        self.serialization_seconds += time.monotonic() - started
        if hashlib.sha256(data).digest() != digest:
            raise ValueError("shared JSON integrity failure")
        self._record_new(digest, uid, data)
        self._import_refs(original, decoder)


def write_patched_shared(
    stream: BinaryIO, value: Any
) -> tuple[dict[str, float], SharedWriteMeta] | None:
    """Copy verified base objects verbatim and append only newly created nodes."""
    if not hasattr(os, "pread") or not isinstance(value, _IndexedDict):
        return None
    source_nodes = getattr(value._decoder, "objects", None)
    if (
        not isinstance(source_nodes, _Nodes)
        or source_nodes.stream.closed
        or source_nodes.table_start != _PATCH_HEADER_LEN
        or source_nodes.table_end <= source_nodes.table_start
        or not source_nodes.offsets
    ):
        return None
    base_table_bytes = source_nodes.table_end - source_nodes.table_start
    if (
        source_nodes.patch_appends >= _PATCH_MAX_APPENDS
        or source_nodes.patch_bytes * 20 >= base_table_bytes
    ):
        return None

    started = time.monotonic()
    encoder = _PatchEncoder(
        source_nodes, max_new_bytes=max(16 * 1024 * 1024, base_table_bytes // 10)
    )
    try:
        root_node = encoder.encode(value)
    except _PatchAborted:
        return None
    if (
        not isinstance(root_node, list)
        or len(root_node) != 2
        or root_node[0] != "ref"
        or not isinstance(root_node[1], str)
    ):
        return None
    root_bytes = _COMPACT.encode(root_node).encode()
    if len(root_bytes) != len(StreamingObjectEncoder._placeholder):
        return None

    header = StreamingObjectEncoder._prefix + root_bytes + b',"objects":{'
    hasher = hashlib.sha256(header)
    write_seconds = 0.0
    t_write = time.monotonic()
    stream.write(header)
    write_seconds += time.monotonic() - t_write

    src_fd = source_nodes.stream.fileno()
    pos = source_nodes.table_start
    table_end = source_nodes.table_end
    while pos < table_end:
        chunk = os.pread(src_fd, min(_BLOCK, table_end - pos), pos)
        if not chunk:
            raise ValueError("truncated source shared JSON")
        hasher.update(chunk)
        t_write = time.monotonic()
        stream.write(chunk)
        write_seconds += time.monotonic() - t_write
        pos += len(chunk)

    cursor = table_end
    added_offsets: dict[bytes, int] = {}
    tail = bytearray()
    for digest, uid, data in encoder.new_objects:
        entry_prefix = b',"' + uid.encode("ascii") + b'":'
        tail.extend(entry_prefix)
        data_offset = cursor + len(entry_prefix)
        added_offsets[digest] = (data_offset << 32) | len(data)
        tail.extend(data)
        cursor = data_offset + len(data)
        if len(tail) >= 256 * 1024:
            hasher.update(tail)
            t_write = time.monotonic()
            stream.write(tail)
            write_seconds += time.monotonic() - t_write
            tail.clear()
    new_table_end = cursor
    tail.extend(b"}}\n")
    hasher.update(tail)
    t_write = time.monotonic()
    stream.write(tail)
    write_seconds += time.monotonic() - t_write

    merged_offsets = source_nodes.offsets.copy()
    merged_offsets.update(added_offsets)
    total_elapsed = time.monotonic() - started
    timings = {
        "serialization_seconds": encoder.serialization_seconds,
        "write_seconds": write_seconds,
        "object_table_seconds": max(
            0.0, total_elapsed - encoder.serialization_seconds - write_seconds
        ),
    }
    meta = SharedWriteMeta(
        offsets=merged_offsets,
        digest=hasher.hexdigest(),
        root_ref=root_node[1],
        table_start=len(header),
        table_end=new_table_end,
        patch_appends=source_nodes.patch_appends + 1,
        patch_bytes=source_nodes.patch_bytes + (new_table_end - table_end),
    )
    return timings, meta


class SnapshotMismatch(ValueError):
    """The file no longer matches the job's bound bytes."""


class VerifiedReport(tuple[dict[str, Any], Path]):
    """Verified (report, path) pair with its actual digest, kept off the wire.

    Preserve the two-item return contract of load_bound_report. Only the
    reader that verified the artifact can supply the matching digest.
    """

    digest: str

    def __new__(cls, report: dict[str, Any], path: Path, digest: str) -> VerifiedReport:
        pair = super().__new__(cls, (report, path))
        pair.digest = digest
        return pair


class SnapshotReader:
    """Share verified offsets, never mutable issues or an open file."""

    _INDEX_CACHE_LIMIT = 8

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._indexes: OrderedDict[str, dict[bytes, int]] = OrderedDict()
        self.progress = IndexProgress()

    def read(self, path: Path, expected: str | None) -> Any:
        return self.read_with_digest(path, expected)[0]

    def read_with_digest(self, path: Path, expected: str | None = None) -> tuple[Any, str]:
        from .json_io import INDEXED_REPORT_BYTES, LARGE_REPORT_BYTES, read_json_streaming
        from .shared_objects import decode_storage

        stream = path.open("rb")
        transferred = False
        try:
            before = os.fstat(stream.fileno())
            if before.st_size < min(LARGE_REPORT_BYTES, INDEXED_REPORT_BYTES):
                raw = stream.read()
                digest = hashlib.sha256(raw).hexdigest()
                if expected and digest != expected:
                    raise SnapshotMismatch
                return decode_storage(json.loads(raw)), digest
            match = _HEADER.match(stream.read(256))
            if match is None:
                stream.seek(0)
                if before.st_size < LARGE_REPORT_BYTES:
                    raw = stream.read()
                    digest = hashlib.sha256(raw).hexdigest()
                    if expected and digest != expected:
                        raise SnapshotMismatch
                    if os.fstat(stream.fileno()).st_ctime_ns != before.st_ctime_ns:
                        raise SnapshotMismatch
                    return decode_storage(json.loads(raw)), digest
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
                if expected and digest != expected:
                    raise SnapshotMismatch
                stream.seek(0)
                from .json_io import require_streaming_json

                parser = require_streaming_json()
                try:
                    result = read_json_streaming(stream)
                except parser.JSONError as exc:
                    raise ValueError("Invalid streaming report JSON") from exc
                if os.fstat(stream.fileno()).st_ctime_ns != before.st_ctime_ns:
                    raise SnapshotMismatch
                return result, digest
            cached_offsets: dict[bytes, int] | None = None
            if expected:
                with self._lock:
                    cached_offsets = self._indexes.get(expected)
                    if cached_offsets is not None:
                        self._indexes.move_to_end(expected)
            if cached_offsets is not None:
                stream.seek(0)
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
                if digest != expected:
                    raise SnapshotMismatch
                if os.fstat(stream.fileno()).st_ctime_ns != before.st_ctime_ns:
                    raise SnapshotMismatch
                offsets = cached_offsets
            else:
                with self._lock:
                    if expected and expected in self._indexes:
                        cached_offsets = self._indexes[expected]
                        self._indexes.move_to_end(expected)
                    else:
                        stream.seek(match.end())
                        hasher = hashlib.sha256(match[0])
                        offsets = self.progress.build(
                            stream, validate_nodes=True, hasher=hasher
                        )
                        digest = hasher.hexdigest()
                        if expected and digest != expected:
                            raise SnapshotMismatch
                        if os.fstat(stream.fileno()).st_ctime_ns != before.st_ctime_ns:
                            raise SnapshotMismatch
                        self._indexes[digest] = offsets
                        self._indexes.move_to_end(digest)
                        while len(self._indexes) > self._INDEX_CACHE_LIMIT:
                            self._indexes.popitem(last=False)
                if cached_offsets is not None:
                    stream.seek(0)
                    digest = hashlib.file_digest(stream, "sha256").hexdigest()
                    if digest != expected:
                        raise SnapshotMismatch
                    if os.fstat(stream.fileno()).st_ctime_ns != before.st_ctime_ns:
                        raise SnapshotMismatch
                    offsets = cached_offsets
            nodes = _Nodes(stream, offsets, digest)
            result = _IndexedDecoder(nodes).decode(["ref", match[1].decode()])
            transferred = True  # The decoded graph owns the descriptor via _Nodes.
            return result, digest
        finally:
            if not transferred:
                stream.close()
