"""Immutable directory rows shared by overlapping compiler search paths."""

from __future__ import annotations

import hashlib
import json
import os
from bisect import bisect_left
from collections import OrderedDict
from dataclasses import dataclass
from itertools import batched, chain
from typing import AbstractSet, Callable, Iterator

from ..common.layout import IGNORED_PROJECT_DIRS

_IGNORED = frozenset({".git", "clang_batch_cache", "__pycache__", *IGNORED_PROJECT_DIRS})
_VISIBLE: frozenset[str] = frozenset()
_Row = tuple[str, str]


@dataclass(frozen=True, slots=True)
class DirectoryRows:
    """A single scandir result. Only real directories are traversable."""

    rows: tuple[_Row, ...]
    children: tuple[str, ...]
    directory_links: tuple[_Row, ...]
    has_links: bool

    def contains(self, name: str) -> bool:
        at = bisect_left(self.rows, (name, ""))
        return at < len(self.rows) and self.rows[at][0] == name


def read_directory(path: str, include_all_names: bool) -> DirectoryRows:
    rows: list[_Row] = []
    children: list[str] = []
    links: list[_Row] = []
    has_links = False
    with os.scandir(path) as entries:
        for entry in entries:
            name = entry.name
            try:
                link = entry.is_symlink()
            except OSError:
                link = False
            has_links |= link
            try:
                directory = entry.is_dir()
            except OSError:
                directory = False
            if directory:
                if not include_all_names and (name in _IGNORED or name.startswith(".zscope")):
                    continue
                if not link:
                    children.append(name)
                elif not include_all_names:
                    links.append((name, os.path.realpath(entry.path)))
            rows.append((name, os.readlink(entry.path) if link else ""))
    rows.sort()
    children.sort()
    links.sort()
    return DirectoryRows(tuple(rows), tuple(children), tuple(links), has_links)


class DirectoryTable:
    """Pass-local search observations. Footprints use a separate unfiltered walk."""

    def __init__(self, *, limit: int | None = None) -> None:
        self._limit = limit
        self._size = 0
        self._items: OrderedDict[str, DirectoryRows] = OrderedDict()
        self._visible: dict[str, DirectoryPart] = {}
        self.before_read: Callable[[str], None] | None = None
        self.baseline: DirectoryTable | None = None

    def items(self) -> Iterator[tuple[str, DirectoryRows]]:
        return iter(self._items.items())

    def get(self, path: str) -> DirectoryRows | None:
        return self._items.get(path)

    def visible(self, path: str, prefix: str, rows: DirectoryRows) -> DirectoryPart:
        # Thousands of views may differ only in a single directory. Share the
        # unaffected slices as well as their names, at most one per directory.
        if self._limit is None:
            previous = self._visible.get(path)
            if previous is not None and previous.prefix == prefix:
                return previous
            part = DirectoryPart(prefix, rows, _VISIBLE)
            self._visible[path] = part
            return part
        return DirectoryPart(prefix, rows, _VISIBLE)

    def read(self, path: str) -> DirectoryRows:
        item = self._items.get(path)
        if item is not None:
            self._items.move_to_end(path)
            return item
        if self.before_read is not None:
            self.before_read(path)
        item = read_directory(path, False)
        if self.baseline is not None:
            # Keep at most one directory's worth of temporary rows during
            # revalidation. Only intern after an exact, fresh comparison.
            previous = self.baseline.get(path)
            if previous is not None and previous == item:
                item = previous
        if self._limit is not None:
            # Preflight only needs digests. Bound both empty directories and
            # files so a one-off walk cannot pin a project's full listing.
            self._size += 1 + len(item.rows)
            while self._size > self._limit and self._items:
                _, old = self._items.popitem(last=False)
                self._size -= 1 + len(old.rows)
            if self._size > self._limit:
                self._size = 0
                return item
        self._items[path] = item
        return item


@dataclass(frozen=True, slots=True)
class DirectoryPart:
    """One root-relative slice. Filters only store the names they hide."""

    prefix: str
    directory: DirectoryRows
    hidden: frozenset[str]

    def __iter__(self) -> Iterator[_Row]:
        if not self.prefix and not self.hidden:
            yield from self.directory.rows
            return
        for name, target in self.directory.rows:
            if name not in self.hidden:
                yield self.prefix + name, target


class DirectoryListing:
    """Depth-first root projection over shared, sorted directory rows."""

    __slots__ = ("parts", "_count")

    def __init__(self, parts: list[DirectoryPart]) -> None:
        self.parts = tuple(parts)
        self._count = sum(len(p.directory.rows) - len(p.hidden) for p in parts)

    def __iter__(self) -> Iterator[_Row]:
        for part in self.parts:
            yield from part

    def __len__(self) -> int:
        return self._count

    def __getitem__(self, index: int) -> _Row:
        if index < 0:
            index += len(self)
        if index < 0:
            raise IndexError(index)
        for part in self.parts:
            size = len(part.directory.rows) - len(part.hidden)
            if index < size:
                if not part.hidden:
                    name, link = part.directory.rows[index]
                    return part.prefix + name, link
                return next(row for i, row in enumerate(part) if i == index)
            index -= size
        raise IndexError(index)

    def __eq__(self, other: object) -> bool:
        if other is self:
            return True
        if not isinstance(other, (DirectoryListing, tuple)) or len(self) != len(other):
            return False
        if isinstance(other, DirectoryListing) and self.parts == other.parts:
            return True
        return all(left == right for left, right in zip(self, other))

    def digest(self) -> str:
        # Byte-identical to digest_json(list(self)), with bounded temporary
        # strings even when a root contains millions of entries.
        digest = hashlib.sha256(b"[")
        for i, batch in enumerate(batched(self, 4096)):
            if i:
                digest.update(b",")
            digest.update(
                json.dumps(batch, ensure_ascii=True, separators=(",", ":"))[1:-1].encode()
            )
        digest.update(b"]")
        return digest.hexdigest()

    def differences(self, newer: DirectoryListing) -> tuple[Iterator[_Row], Iterator[_Row]]:
        """Skip identical slices when looking for permitted output additions."""
        before = {part.prefix: part for part in self.parts}
        after = []
        for part in newer.parts:
            original = before.get(part.prefix)
            if original is part or (
                original is not None
                and original.directory is part.directory
                and original.hidden == part.hidden
            ):
                del before[part.prefix]
            else:
                after.append(part)
        return chain.from_iterable(before.values()), chain.from_iterable(after)


def project_directory(
    directory: DirectoryRows,
    prefix: str,
    path: str,
    excluded: AbstractSet[str],
    excluded_parents: AbstractSet[str],
    direct: AbstractSet[str],
    table: DirectoryTable | None,
) -> DirectoryPart:
    hidden = {name for name in direct if directory.contains(name)}
    if path in excluded_parents:
        for child in directory.children:
            if os.path.join(path, child) in excluded_parents:
                hidden.add(child)
    for name, resolved in directory.directory_links:
        if resolved in excluded:
            hidden.add(name)
    if not hidden and table is not None:
        return table.visible(path, prefix, directory)
    return DirectoryPart(prefix, directory, frozenset(hidden) if hidden else _VISIBLE)
