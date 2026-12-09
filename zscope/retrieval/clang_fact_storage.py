"""Wire dictionaries and self-contained blobs for native Clang facts."""

from __future__ import annotations

import gzip
import hashlib
import json
import zlib
from pathlib import Path
from typing import Any, Iterator

PROTOCOL = "zscope.clang-facts.v3"
BLOB_ENCODING = "zlib+clang-facts.v3"
_TABLES = ("files", "record_layouts", "targets")
_VALUE_ARRAYS = ("defs", "uses", "argument_objects")


def _canonical(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=True, separators=(",", ":"), sort_keys=True).encode()


class FactDictionary:
    def __init__(self) -> None:
        self.tables: dict[str, list[Any]] = {name: [] for name in _TABLES}

    def extend(self, record: dict[str, Any]) -> None:
        for name in _TABLES:
            entries = record.get(name)
            if not isinstance(entries, list):
                raise ValueError(f"malformed native fact dictionary: {name}")
            self.tables[name].extend(entries)

    def _reference(self, table: str, index: Any) -> Any:
        if type(index) is not int or not 0 <= index < len(self.tables[table]):
            raise ValueError(f"invalid native fact reference: {table}[{index!r}]")
        return self.tables[table][index]

    def route(self, row: dict[str, Any]) -> tuple[str, str, str]:
        owner = row.get("owner") or {}
        location = owner or row.get("location") or row.get("begin") or {}
        path = self._reference("files", location["f"]) if "f" in location else location.get("file")
        target = row.get("target") or {}
        if "target_ref" in target:
            target = self._reference("targets", target["target_ref"])
        symbol = owner.get("name") or row.get("name") or target.get("qualified_name") or ""
        return str(path or ""), str(symbol), str(owner.get("usr") or "")

    def pack(self, row: dict[str, Any]) -> bytes:
        local: dict[str, list[Any]] = {name: [] for name in _TABLES}
        indices: dict[str, dict[int, int]] = {name: {} for name in _TABLES}

        def index(table: str, remote: int) -> int:
            mapped = indices[table]
            if remote not in mapped:
                value = remap(self._reference(table, remote))
                mapped[remote] = len(local[table])
                local[table].append(value)
            return mapped[remote]

        def remap(value: Any) -> Any:
            if isinstance(value, list):
                return [remap(item) for item in value]
            if not isinstance(value, dict):
                return value
            result: dict[str, Any] = {}
            for key in sorted(value):
                item = value[key]
                if key == "f":
                    result[key] = index("files", item)
                elif key == "target_ref":
                    result[key] = index("targets", item)
                elif key == "record_layout_refs":
                    result[key] = {usr: index("record_layouts", item[usr]) for usr in sorted(item)}
                else:
                    result[key] = remap(item)
            return result

        compact = remap(row)
        return _canonical({"row": compact, **{name: table for name, table in local.items() if table}})

    def _expand(self, value: Any) -> Any:
        if isinstance(value, list):
            return [self._expand(item) for item in value]
        if not isinstance(value, dict):
            return value
        if list(value) == ["target_ref"]:
            return self._expand(self._reference("targets", value["target_ref"]))
        result = {}
        for key, item in value.items():
            if key == "f":
                result["file"] = self._reference("files", item)
            elif key == "record_layout_refs":
                layouts = {}
                for usr, index in item.items():
                    entry = self._reference("record_layouts", index)
                    if entry["usr"] != usr:
                        raise ValueError("native record layout reference has the wrong USR")
                    layouts[usr] = self._expand(entry["layout"])
                result["record_layouts"] = layouts
            else:
                result[key] = self._expand(item)
        return result

    def hydrate(self, compact: dict[str, Any]) -> dict[str, Any]:
        row: dict[str, Any] = self._expand(compact)
        if row.get("kind") == "program_function":
            values = row.pop("value_table", [])

            def value(item: Any) -> Any:
                if type(item) is not int:
                    return item
                if not 0 <= item < len(values):
                    raise ValueError(f"invalid native program value reference: {item}")
                # Each consumer gets an independent v2-compatible object.
                return self._expand(compact["value_table"][item])

            for event in row["events"]:
                if "object" in event:
                    event["object"] = value(event["object"])
                for field in _VALUE_ARRAYS:
                    if field in event:
                        event[field] = [value(item) for item in event[field]]
                if "argument_uses" in event:
                    event["argument_uses"] = [
                        [value(item) for item in values] for values in event["argument_uses"]
                    ]
        return row


def wire_records(path: Path) -> Iterator[tuple[dict[str, Any], FactDictionary | None]]:
    """Read one logical record at a time, with references valid at its yield."""
    stream = gzip.open(path, "rt", encoding="utf-8") if path.suffix == ".gz" else path.open(encoding="utf-8")
    dictionary = None
    with stream:
        for ordinal, line in enumerate(stream):
            row = json.loads(line)
            if not isinstance(row, dict):
                raise ValueError("native fact must be a JSON object")
            if ordinal == 0 and row.get("protocol") == PROTOCOL:
                dictionary = FactDictionary()
            if row.get("kind") == "dictionary":
                if dictionary is None:
                    raise ValueError("dictionary received outside the v3 protocol")
                dictionary.extend(row)
            else:
                yield row, dictionary


def records(path: Path) -> Iterator[dict[str, Any]]:
    for row, dictionary in wire_records(path):
        yield dictionary.hydrate(row) if dictionary is not None else row


def verify_blob(blob_id: str, encoding: str, raw_bytes: int, payload: bytes | None) -> bytes:
    if encoding != BLOB_ENCODING or payload is None:
        raise ValueError(f"missing or unsupported native fact blob {blob_id}")
    try:
        raw = zlib.decompress(payload)
    except zlib.error as exc:
        raise ValueError(f"invalid native fact blob {blob_id}") from exc
    if len(raw) != raw_bytes or hashlib.sha256(raw).hexdigest() != blob_id:
        raise ValueError(f"native fact blob digest mismatch: {blob_id}")
    return raw


def hydrate_v3_fact(blob_id: str, encoding: str, raw_bytes: int, payload: bytes | None) -> dict[str, Any]:
    local = read_blob_record(blob_id, encoding, raw_bytes, payload)
    dictionary = FactDictionary()
    dictionary.extend({name: local.get(name, []) for name in _TABLES})
    return dictionary.hydrate(local["row"])


def read_blob_record(blob_id: str, encoding: str, raw_bytes: int, payload: bytes | None) -> dict[str, Any]:
    value = json.loads(verify_blob(blob_id, encoding, raw_bytes, payload))
    if not isinstance(value, dict):
        raise ValueError(f"invalid native fact body: {blob_id}")
    return value
