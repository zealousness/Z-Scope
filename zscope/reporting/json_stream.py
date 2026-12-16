"""Transient traversal for JSONEncoder.iterencode and bounded previews.

The stdlib encoder handles escaping, spacing, numbers and indentation. Its
incremental Python path only needs truthiness, dict.items() and list iteration.
These adapters are private to that path and never replace the mutable report.
"""

from __future__ import annotations

import json
from itertools import chain
from typing import Any, Callable, Iterable, Iterator

from .shared_objects import SharedDict, SharedList


class _Map(dict):
    def __init__(self, size: int, pairs: Iterable[tuple[Any, Any]]) -> None:
        self.size = size
        self.pairs = pairs

    def __len__(self) -> int:
        return self.size

    def items(self):
        return self.pairs


class _Array(list):
    def __init__(self, size: int, entries: Iterable[Any]) -> None:
        self.size = size
        self.entries = entries

    def __len__(self) -> int:
        return self.size

    def __iter__(self):
        return iter(self.entries)


def streaming_array(entries: Iterable[Any]) -> list[Any]:
    """A one-shot array for the incremental JSON writer, with exact empty handling."""
    iterator = iter(entries)
    try:
        first = next(iterator)
    except StopIteration:
        return []
    return _Array(1, chain((first,), iterator))


def streaming_object(entries: Iterable[tuple[str, Any]]) -> dict[str, Any]:
    """One-shot object for an unsorted incremental JSON writer."""
    iterator = iter(entries)
    try:
        first = next(iterator)
    except StopIteration:
        return {}
    return _Map(1, chain((first,), iterator))


class _Traversal:
    def __init__(self, limit: int | None) -> None:
        self.limit = None if limit is None else limit + 1
        self.readers: dict[Any, Callable[[str], Any]] = {}

    def encoded(self, decoder: Any, node: list[Any]) -> Any:
        kind, body = node
        if kind == "ref":
            read = self.readers.get(decoder)
            if read is None:
                objects = decoder.objects
                bulk = getattr(objects, "bulk_reader", None)
                read = bulk() if callable(bulk) else objects.__getitem__
                self.readers[decoder] = read
            node = read(body)
            decoder._validate(node)
            return self.encoded(decoder, node)
        if kind == "map":
            return _Map(len(body), ((self.wrap(k), self.encoded(decoder, v)) for k, v in body))
        if kind == "list":
            return _Array(len(body), (self.encoded(decoder, item) for item in body))
        return self.wrap(body)

    def wrap(self, value: Any) -> Any:
        if isinstance(value, (SharedDict, SharedList)) and not value._dirty:
            kind = "map" if isinstance(value, SharedDict) else "list"
            decoder = getattr(value._decoder, "source", value._decoder)
            return self.encoded(decoder, [kind, value._body])
        if isinstance(value, dict):
            return _Map(len(value), ((self.wrap(k), self.wrap(v)) for k, v in value.items()))
        if isinstance(value, (list, tuple)):
            return _Array(len(value), (self.wrap(item) for item in value))
        # Even a single JSON string can be much larger than the response budget.
        if self.limit is not None and isinstance(value, str):
            return value[: self.limit]
        return value


def iter_json(
    encoder: json.JSONEncoder, payload: Any, *, limit: int | None = None, transient: bool = False
) -> Iterator[str]:
    """Traverse shared tables without populating logical occurrence caches."""
    if transient or limit is not None or isinstance(payload, (SharedDict, SharedList)):
        payload = _Traversal(limit).wrap(payload)
    yield from encoder.iterencode(payload)


def json_prefix(value: Any, limit: int, *, indent: int | None = None) -> tuple[str, bool]:
    """Return the exact JSON prefix and whether more characters follow."""
    encoder = json.JSONEncoder(ensure_ascii=False, indent=indent)
    chunks = []
    remaining = limit
    for text in iter_json(encoder, value, limit=limit):
        if len(text) > remaining:
            chunks.append(text[:remaining])
            return "".join(chunks), True
        chunks.append(text)
        remaining -= len(text)
    return "".join(chunks), False


def bounded_json_bytes(value: Any, limit: int) -> bytes | None:
    """Encode at most one cache entry, abandoning oversized data during traversal."""
    encoder = json.JSONEncoder(ensure_ascii=False, separators=(",", ":"))
    data = bytearray()
    for text in iter_json(encoder, value, limit=limit):
        if len(text) > limit - len(data):
            return None
        chunk = text.encode()
        if len(chunk) > limit - len(data):
            return None
        data.extend(chunk)
    return bytes(data)
