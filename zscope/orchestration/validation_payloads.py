"""JSON storage for one validation DB. Readers and writers use the result transaction."""

from __future__ import annotations

from collections import OrderedDict
from copy import deepcopy
from dataclasses import dataclass
import hashlib
import json
import sqlite3
import sys
from typing import Any
import zlib

from ..reporting.shared_objects import ObjectDecoder, ObjectEncoder, SharedDict, SharedList

_COMPRESSED_JSON = b"ZSJ1\0"
_COMPRESS_MIN_BYTES = 4096

# ZSJ2 stores a fixed array of SHA-256 references, then a checksum and the
# ordinary JSON/ZSJ1 payload. An empty slot is 32 zero bytes. Only these paths
# are eligible. User JSON (including a string resembling a hash) is never a ref.
_SHARED_JSON = b"ZSJ2\0"
_FIELDS = (
    (None, "semantic_contracts"),
    ("evidence_pack", "semantic_contracts"),
    ("evidence_pack", "ast_cfg"),
)
_EMPTY = bytes(32)
_HEADER_SIZE = len(_SHARED_JSON) + len(_FIELDS) * len(_EMPTY)
_SHARE_MIN_BYTES = 16 * 1024
_READ_CACHE_BYTES = 32 * 1024 * 1024
_MAX_DECODED_PART = 8 * 1024 * 1024
# Building a shared object table costs more than decoding a few small groups.
_PROMOTE_AFTER = 8


def _encode(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def _compress(raw: bytes) -> bytes:
    if len(raw) >= _COMPRESS_MIN_BYTES:
        compressed = zlib.compress(raw, level=1)
        if len(compressed) + len(_COMPRESSED_JSON) < len(raw):
            return _COMPRESSED_JSON + compressed
    return raw


def pack_json(value: dict[str, Any]) -> str | bytes:
    text = _encode(value)
    if len(text) < _COMPRESS_MIN_BYTES // 4:
        return text
    raw = text.encode()
    data = _compress(raw)
    return text if data is raw else data


def _inflate(value: bytes) -> bytes:
    if not value.startswith(_COMPRESSED_JSON):
        return value
    decoder = zlib.decompressobj()
    try:
        raw = decoder.decompress(value[len(_COMPRESSED_JSON) :])
    except zlib.error as exc:
        raise ValueError("invalid compressed validation result") from exc
    if not decoder.eof or decoder.unused_data:
        raise ValueError("incomplete or trailing compressed validation data")
    return raw


def unpack_json(value: str | bytes) -> Any:
    return json.loads(_inflate(value) if isinstance(value, bytes) else value)


def _keys(header: bytes) -> list[bytes]:
    return [header[i : i + 32] for i in range(len(_SHARED_JSON), _HEADER_SIZE, 32)]


class PayloadWindow:
    """Admit only repeated values, retaining just hashes between commits.

    A repeat within this window can share the first copy too. A single older
    inline copy is left intact when the second occurrence arrives later.
    """

    def __init__(self, recent: OrderedDict[bytes, None]) -> None:
        self.recent = recent
        self.parts: dict[bytes, bytes] = {}

    def observe(self, issue: dict[str, Any]) -> list[bytes]:
        refs = [_EMPTY] * len(_FIELDS)
        for index, (parent, field) in enumerate(_FIELDS):
            source = issue.get(parent) if parent else issue
            if not isinstance(source, dict) or field not in source:
                continue
            value = source[field]
            if isinstance(value, (SharedDict, SharedList)) and not value._dirty:
                decoder = value._decoder
                if isinstance(decoder, _FieldDecoder) and value._body is decoder.root_body:
                    # A restored, unedited root can retain the exact verified SQLite
                    # bytes. Nested values and edits must get their own digest.
                    refs[index] = decoder.key
                    self.parts.setdefault(decoder.key, decoder.data)
                    continue
            raw = _encode(value).encode()
            if len(raw) < _SHARE_MIN_BYTES:
                continue
            key = hashlib.sha256(raw).digest()
            refs[index] = key
            if key in self.recent:
                self.recent.move_to_end(key)
                if key not in self.parts:
                    self.parts[key] = _compress(raw)
            else:
                self.recent[key] = None
                if len(self.recent) > 8192:
                    self.recent.popitem(last=False)
        return refs


def pack_issue(issue: dict[str, Any], keys: list[bytes], parts: dict[bytes, bytes]) -> str | bytes:
    """Deduplicate exact UTF-8 bytes before compression, without mutating the result."""
    row = issue
    refs = [_EMPTY] * len(_FIELDS)
    for index, (parent, field) in enumerate(_FIELDS):
        key = keys[index]
        if key not in parts:
            continue
        refs[index] = key
        if row is issue:
            row = dict(issue)
        if parent and row[parent] is issue[parent]:
            row[parent] = dict(issue[parent])
        target = row[parent] if parent else row
        target[field] = None  # Retain dictionary order for round trips.
    if row is issue:
        return pack_json(issue)
    header = _SHARED_JSON + b"".join(refs)
    payload = _compress(_encode(row).encode())
    checksum = hashlib.sha256(header)
    checksum.update(payload)
    return header + checksum.digest() + payload


def save_parts(connection: sqlite3.Connection, parts: dict[bytes, bytes]) -> None:
    for key, data in parts.items():
        connection.execute(
            "INSERT OR IGNORE INTO validation_payloads(digest, data) VALUES (?, ?)", (key, data)
        )
        # A new authoritative commit can also repair a damaged earlier copy.
        connection.execute(
            "UPDATE validation_payloads SET data=? WHERE digest=? AND data IS NOT ?",
            (data, key, data),
        )


def prune_parts(connection: sqlite3.Connection) -> None:
    """Only at end of run. Earlier attempts and input revisions can still be resumed."""
    stale = {row[0] for row in connection.execute("SELECT digest FROM validation_payloads")}
    if not stale:
        return
    for (header,) in connection.execute(
        "SELECT substr(resolved_issue_json,1,?) FROM validation_results "
        "WHERE typeof(resolved_issue_json)='blob' AND substr(resolved_issue_json,1,?)=?",
        (_HEADER_SIZE, len(_SHARED_JSON), _SHARED_JSON),
    ):
        stale.difference_update(_keys(header))
        if not stale:
            return
    connection.executemany(
        "DELETE FROM validation_payloads WHERE digest=?", ((key,) for key in stale)
    )


def _json_size(value: Any) -> int:
    """Charge decoded containers and their children, including keys, to the read budget."""
    total = sys.getsizeof(value)
    if isinstance(value, dict):
        for key, item in value.items():
            total += sys.getsizeof(key) + _json_size(item)
    elif isinstance(value, list):
        for item in value:
            total += _json_size(item)
    return total


@dataclass(slots=True)
class _StructuredField:
    data: bytes
    first: dict[str, Any] | list[Any] | None
    copies: int = 0

    def take(self) -> Any:
        self.copies += 1
        # Give away the first decode. Never expose its later mutations to
        # another occurrence, including a second slot in the very same row.
        if self.first is not None:
            value, self.first = self.first, None
            return value
        return unpack_json(self.data)


class _FieldDecoder(ObjectDecoder):
    """One verified field, with independent copy-on-write views for each occurrence."""

    def __init__(self, key: bytes, data: bytes, value: Any):
        self.key, self.data = key, data
        super().__init__(ObjectEncoder().envelope(value))
        self.root_body = self.root._body
        self.root = None  # Avoid retaining a reference cycle when the last view is gone.

    def size(self) -> int:
        return _json_size(self.objects) + sys.getsizeof(self._checked) + len(self.data) + 1024


class PayloadReader:
    """Transaction-local templates. Each restored result owns its mutable state."""

    def __init__(self, connection: sqlite3.Connection):
        self.connection = connection
        self._parts: OrderedDict[bytes, tuple[Any, int]] = OrderedDict()
        self._size = 0

    def _cache(self, key: bytes, value: Any, charge: int) -> Any:
        while self._parts and self._size + charge > _READ_CACHE_BYTES:
            self._size -= self._parts.popitem(last=False)[1][1]
        self._parts[key] = value, charge
        self._size += charge
        return value

    def _read(self, key: bytes) -> Any:
        cached = self._parts.get(key)
        if cached is not None:
            self._parts.move_to_end(key)
            part, charge = cached
            if not isinstance(part, _StructuredField) or part.copies < _PROMOTE_AFTER:
                return part
            # A poll of cached projections does not count as a materialization.
            del self._parts[key]
            self._size -= charge
            raw = _inflate(part.data)
            try:
                decoder = _FieldDecoder(key, part.data, json.loads(raw))
            except (ValueError, RecursionError):
                # Legacy JSON can exceed the table depth or contain non-finite numbers.
                return self._cache(key, raw, len(raw) + 512)
            cost = decoder.size()
            if cost <= _READ_CACHE_BYTES:
                return self._cache(key, decoder, cost)
            return self._cache(key, raw, len(raw) + 512)
        try:
            row = self.connection.execute(
                "SELECT data FROM validation_payloads WHERE digest=?", (key,)
            ).fetchone()
        except sqlite3.OperationalError as exc:
            if "no such table" not in str(exc):
                raise
            raise ValueError("missing validation payload table") from exc
        if row is None or not isinstance(row[0], bytes):
            raise ValueError("missing validation payload")
        raw = _inflate(row[0])
        if hashlib.sha256(raw).digest() != key:
            raise ValueError("invalid validation payload digest")
        if len(raw) > min(_READ_CACHE_BYTES, _MAX_DECODED_PART):
            return raw
        value = json.loads(raw)
        try:
            charge = _json_size(value) + 512
        except RecursionError:
            return raw
        if charge > min(_READ_CACHE_BYTES, _MAX_DECODED_PART):
            return raw
        # Plain deep copies already share strings. Only index container-heavy
        # fields, for which copying all the descendants dominates recovery.
        if (
            isinstance(value, (dict, list))
            and charge - len(raw) >= _SHARE_MIN_BYTES
            and charge + len(row[0]) <= _READ_CACHE_BYTES
        ):
            value = _StructuredField(row[0], value)
            charge += len(row[0])
        return self._cache(key, value, charge)

    def resolve(self, value: str | bytes | None) -> tuple[str | bytes | None, list[Any]]:
        # Verify the references even if a prior poll cached the projection.
        if not isinstance(value, bytes) or not value.startswith(_SHARED_JSON):
            return value, []
        header = value[:_HEADER_SIZE]
        payload = value[_HEADER_SIZE + 32 :]
        checksum = hashlib.sha256(header)
        checksum.update(payload)
        keys = _keys(header)
        if (
            not payload
            or checksum.digest() != value[_HEADER_SIZE : _HEADER_SIZE + 32]
            or all(key == _EMPTY for key in keys)
        ):
            raise ValueError("invalid validation payload header")
        return payload, [self._read(key) if key != _EMPTY else None for key in keys]

    @staticmethod
    def restore(issue: Any, parts: list[Any]) -> dict[str, Any]:
        if not isinstance(issue, dict):
            raise ValueError("invalid_validation_issue")
        for (parent, field), data in zip(_FIELDS, parts):
            if data is not None:
                target = issue.get(parent) if parent else issue
                if not isinstance(target, dict) or field not in target or target[field] is not None:
                    raise ValueError("invalid validation payload slot")
                if isinstance(data, _FieldDecoder):
                    target[field] = data.decode(data.root_node)
                elif isinstance(data, _StructuredField):
                    target[field] = data.take()
                else:
                    target[field] = json.loads(data) if isinstance(data, bytes) else deepcopy(data)
        return issue
