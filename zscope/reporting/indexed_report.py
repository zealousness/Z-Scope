"""Random access to the compact shared JSON written by write_report_atomic.

Keep offsets into one open file, so an atomic replacement cannot mix two
generations of evidence. Legacy and pretty-printed envelopes use json_io's
ordinary reader. The index is process-local and never writes to the project.
"""

from __future__ import annotations

from binascii import unhexlify
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import re
import threading
from typing import Any, BinaryIO, Callable, Iterable, cast
import weakref

from .shared_objects import ObjectDecoder, SharedDict, SharedList, STORAGE_SCHEMA, node_digest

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
        self, stream: BinaryIO, *, validate_nodes: bool = False, hasher: Any = None
    ) -> dict[bytes, int]:
        try:
            return _index(stream, validate_nodes=validate_nodes, progress=self, hasher=hasher)
        finally:
            self.current = None


def _index(
    stream: BinaryIO, *, validate_nodes: bool = False, progress: IndexProgress | None = None,
    hasher: Any = None,
) -> dict[bytes, int]:
    """Check the content addresses, including orphans and forward references."""
    offsets: dict[bytes, int] = {}
    validator = _NodeValidator() if validate_nodes else None
    base = stream.tell()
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
                return offsets
            pos = end + 1
        del block[:pos]
        base += pos


class _Nodes:

    def __init__(self, stream: BinaryIO, offsets: dict[bytes, int], digest: str = "") -> None:
        self.stream = stream
        self.offsets = offsets
        self.digest = digest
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

    def __init__(self, decoder: ObjectDecoder, body: list[Any]) -> None:
        super().__init__(decoder, body)
        self._fields = dict(body)
        self._loaded: dict[str, Any] = {}

    def __getitem__(self, key: str) -> Any:
        if self._cache is not None:
            return self._cache[key]
        loaded = self._loaded
        if key not in loaded:
            loaded[key] = self._decoded_child(self._fields[key])
        return loaded[key]

    def get(self, key: str, default: Any = None) -> Any:
        return self[key] if key in self else default

    def _data(self) -> dict[str, Any]:
        if self._cache is None:
            self._cache = {key: self[key] for key in self._fields}
            self._loaded = self._cache
        return self._cache

    def __deepcopy__(self, memo):
        # A nested edit can mark us dirty before all siblings have been read.
        if self._dirty:
            self._data()
        return super().__deepcopy__(memo)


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
                return _IndexedDict(self, existing)
            encoded = self.objects[key]
            self._validate(encoded)
            if encoded[0] == "map":
                body = self._maps.setdefault(key, _Body(encoded[1]))
                return _IndexedDict(self, body)
        if encoded[0] == "map":
            return _IndexedDict(self, encoded[1])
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
        offsets = (progress or IndexProgress()).build(
            stream, validate_nodes=validate_nodes, hasher=hasher
        )
        decoder = _IndexedDecoder(_Nodes(stream, offsets, hasher.hexdigest()))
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
    return _IndexedDict(_IndexedDecoder(nodes), report._body)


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

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._index: tuple[str, dict[bytes, int]] | None = None
        self.progress = IndexProgress()

    def read(self, path: Path, expected: str | None) -> Any:
        return self.read_with_digest(path, expected)[0]

    def read_with_digest(self, path: Path, expected: str | None = None) -> tuple[Any, str]:
        from .json_io import LARGE_REPORT_BYTES, read_json_streaming
        from .shared_objects import decode_storage

        stream = path.open("rb")
        transferred = False
        try:
            before = os.fstat(stream.fileno())
            if before.st_size < LARGE_REPORT_BYTES:
                raw = stream.read()
                digest = hashlib.sha256(raw).hexdigest()
                if expected and digest != expected:
                    raise SnapshotMismatch
                return decode_storage(json.loads(raw)), digest
            match = _HEADER.match(stream.read(256))
            if expected or match is None:
                stream.seek(0)
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
                if expected and digest != expected:
                    raise SnapshotMismatch
            if match is None:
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
            with self._lock:
                if expected and self._index is not None and self._index[0] == digest:
                    offsets = self._index[1]
                else:
                    self._index = None
                    stream.seek(match.end())
                    hasher = None if expected else hashlib.sha256(match[0])
                    offsets = self.progress.build(stream, validate_nodes=True, hasher=hasher)
                    if hasher is not None:
                        digest = hasher.hexdigest()
                if os.fstat(stream.fileno()).st_ctime_ns != before.st_ctime_ns:
                    raise SnapshotMismatch
                self._index = digest, offsets
            nodes = _Nodes(stream, offsets, digest)
            result = _IndexedDecoder(nodes).decode(["ref", match[1].decode()])
            transferred = True  # The decoded graph owns the descriptor via _Nodes.
            return result, digest
        finally:
            if not transferred:
                stream.close()
