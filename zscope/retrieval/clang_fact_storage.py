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


_JSON_ENCODER = json.JSONEncoder(ensure_ascii=True, separators=(",", ":"), sort_keys=True)


def _canonical(value: Any) -> bytes:
    return _JSON_ENCODER.encode(value).encode()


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
        # Route bodies and accesses by the same native owner. A disagreeing
        # callable on older macro records must remain visible to the reader.
        symbol = owner.get("name") or row.get("name") or target.get("qualified_name") or ""
        return str(path or ""), str(symbol), str(owner.get("usr") or "")

    def pack(self, row: dict[str, Any]) -> bytes:
        files_src = self.tables["files"]
        layouts_src = self.tables["record_layouts"]
        targets_src = self.tables["targets"]
        local_files: list[Any] = []
        local_layouts: list[Any] = []
        local_targets: list[Any] = []
        idx_files: dict[int, int] = {}
        idx_layouts: dict[int, int] = {}
        idx_targets: dict[int, int] = {}

        def index_file(remote: Any) -> int:
            if type(remote) is not int or not 0 <= remote < len(files_src):
                raise ValueError(f"invalid native fact reference: files[{remote!r}]")
            mapped = idx_files.get(remote)
            if mapped is None:
                val = files_src[remote]
                if type(val) is dict or type(val) is list:
                    val = remap(val)
                mapped = len(local_files)
                idx_files[remote] = mapped
                local_files.append(val)
            return mapped

        def index_target(remote: Any) -> int:
            if type(remote) is not int or not 0 <= remote < len(targets_src):
                raise ValueError(f"invalid native fact reference: targets[{remote!r}]")
            mapped = idx_targets.get(remote)
            if mapped is None:
                val = remap(targets_src[remote])
                mapped = len(local_targets)
                idx_targets[remote] = mapped
                local_targets.append(val)
            return mapped

        def index_layout(remote: Any) -> int:
            if type(remote) is not int or not 0 <= remote < len(layouts_src):
                raise ValueError(f"invalid native fact reference: record_layouts[{remote!r}]")
            mapped = idx_layouts.get(remote)
            if mapped is None:
                val = remap(layouts_src[remote])
                mapped = len(local_layouts)
                idx_layouts[remote] = mapped
                local_layouts.append(val)
            return mapped

        def remap(value: Any) -> Any:
            t = type(value)
            if t is dict:
                result: dict[str, Any] = {}
                for key in sorted(value):
                    item = value[key]
                    if key == "f":
                        result[key] = index_file(item)
                    elif key == "target_ref":
                        result[key] = index_target(item)
                    elif key == "record_layout_refs":
                        result[key] = {usr: index_layout(item[usr]) for usr in sorted(item)}
                    else:
                        it = type(item)
                        result[key] = remap(item) if (it is dict or it is list) else item
                return result
            if t is list:
                return [
                    remap(item) if (type(item) is dict or type(item) is list) else item
                    for item in value
                ]
            return value

        compact = remap(row)
        payload: dict[str, Any] = {"row": compact}
        if local_files:
            payload["files"] = local_files
        if local_layouts:
            payload["record_layouts"] = local_layouts
        if local_targets:
            payload["targets"] = local_targets
        return _canonical(payload)

    def _make_expander(self) -> Any:
        files_tbl = self.tables["files"]
        targets_tbl = self.tables["targets"]
        layouts_tbl = self.tables["record_layouts"]
        files_len = len(files_tbl)
        targets_len = len(targets_tbl)
        layouts_len = len(layouts_tbl)

        def expand(value: Any) -> Any:
            t = type(value)
            if t is list:
                return [
                    expand(item) if (type(item) is dict or type(item) is list) else item
                    for item in value
                ]
            if t is not dict:
                return value
            if len(value) == 1 and "target_ref" in value:
                idx = value["target_ref"]
                if type(idx) is not int or not 0 <= idx < targets_len:
                    raise ValueError(f"invalid native fact reference: targets[{idx!r}]")
                return expand(targets_tbl[idx])
            result: dict[str, Any] = {}
            for key, item in value.items():
                if key == "f":
                    if type(item) is not int or not 0 <= item < files_len:
                        raise ValueError(f"invalid native fact reference: files[{item!r}]")
                    result["file"] = files_tbl[item]
                elif key == "record_layout_refs":
                    layouts: dict[str, Any] = {}
                    for usr, idx in item.items():
                        if type(idx) is not int or not 0 <= idx < layouts_len:
                            raise ValueError(
                                f"invalid native fact reference: record_layouts[{idx!r}]"
                            )
                        entry = layouts_tbl[idx]
                        if entry["usr"] != usr:
                            raise ValueError("native record layout reference has the wrong USR")
                        layout = entry["layout"]
                        lt = type(layout)
                        layouts[usr] = expand(layout) if (lt is dict or lt is list) else layout
                    result["record_layouts"] = layouts
                else:
                    it = type(item)
                    result[key] = expand(item) if (it is dict or it is list) else item
            return result

        return expand

    def _expand(self, value: Any) -> Any:
        return self._make_expander()(value)

    def hydrate(self, compact: dict[str, Any]) -> dict[str, Any]:
        expand = self._make_expander()
        row: dict[str, Any] = expand(compact)
        if row.get("kind") == "program_function":
            values = row.pop("value_table", [])
            values_len = len(values)

            def clone(val: Any) -> Any:
                t = type(val)
                if t is dict:
                    return {
                        k: clone(v) if (type(v) is dict or type(v) is list) else v
                        for k, v in val.items()
                    }
                if t is list:
                    return [
                        clone(v) if (type(v) is dict or type(v) is list) else v
                        for v in val
                    ]
                return val

            def value(item: Any) -> Any:
                if type(item) is not int:
                    return item
                if not 0 <= item < values_len:
                    raise ValueError(f"invalid native program value reference: {item}")
                # Each consumer gets an independent v2-compatible object.
                return clone(values[item])

            for event in row["events"]:
                if "object" in event:
                    event["object"] = value(event["object"])
                for field in _VALUE_ARRAYS:
                    if field in event:
                        event[field] = [value(item) for item in event[field]]
                if "argument_uses" in event:
                    event["argument_uses"] = [
                        [value(item) for item in grp] for grp in event["argument_uses"]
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
