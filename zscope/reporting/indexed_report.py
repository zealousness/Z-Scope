"""Random access to the compact shared JSON written by write_report_atomic.

Keep offsets into one open file, so an atomic replacement cannot mix two
generations of evidence. Legacy and pretty-printed envelopes use json_io's
ordinary reader. The index is process-local and never writes to the project.
"""

from __future__ import annotations

from binascii import unhexlify
import hashlib
import json
import os
from pathlib import Path
import re
from typing import Any, BinaryIO, Iterable, cast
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


def _index(stream: BinaryIO) -> dict[bytes, int]:
    """Check the content addresses, including orphans and forward references."""
    offsets: dict[bytes, int] = {}
    base = stream.tell()
    block = bytearray()
    while True:
        # Keep the last incomplete node. Even if it spans many blocks, only
        # rescan bytes where the delimiter may straddle the previous boundary.
        search = max(0, len(block) - len(_MARKER) + 1)
        chunk = stream.read(_BLOCK)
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
            if hashlib.sha256(node).digest() != key:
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
    def __init__(self, stream: BinaryIO, offsets: dict[bytes, int]) -> None:
        self.stream = stream
        self.offsets = offsets
        weakref.finalize(self, stream.close)

    def __getitem__(self, key: str) -> Any:
        location = self.offsets.get(unhexlify(key))
        if location is None:
            raise ValueError("missing shared JSON reference")
        raw = os.pread(self.stream.fileno(), location & 0xFFFFFFFF, location >> 32)
        return _decode_object(raw, key)


class _Body(list):
    """Allow weak reuse of encoded bodies across independent logical occurrences."""


def iter_report_rows(rows: list[Any]) -> Iterable[Any]:
    """Yield transient rows for read-only reductions without pinning the entire list."""
    if isinstance(rows, SharedList) and rows._cache is None:
        return (rows._decoder.decode(row) for row in rows._body)
    return rows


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


class _IndexedDecoder(ObjectDecoder):
    def __init__(self, nodes: _Nodes) -> None:
        self.objects = cast(Any, nodes)
        self._answer_free_nodes = set()
        self._maps: weakref.WeakValueDictionary[str, _Body] = weakref.WeakValueDictionary()

    def _validate(self, value: Any) -> None:
        # The sequential pass checked references. Validate the shape of each
        # fetched node using the same rules as the normal decoder.
        if isinstance(value, list) and len(value) == 2 and value[0] == "ref":
            if not isinstance(value[1], str):
                raise ValueError("invalid shared JSON reference")
            return
        super()._validate(value)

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


def open_indexed_report(path: Path) -> Any:
    stream = path.open("rb")
    try:
        match = _HEADER.match(stream.read(256))
        if match is None:
            stream.close()
            return None
        stream.seek(match.end())
        decoder = _IndexedDecoder(_Nodes(stream, _index(stream)))
        return decoder.decode(["ref", match[1].decode()])
    except BaseException:
        stream.close()
        raise
