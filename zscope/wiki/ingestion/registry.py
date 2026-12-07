"""Project-relative import receipts. Only a committed receipt makes a document visible."""

from __future__ import annotations

import hashlib
import json
import os
import re
import sys
import tempfile
from dataclasses import asdict
from datetime import datetime, timezone
from pathlib import Path, PureWindowsPath
from typing import Any

import yaml

from ...common.cancellation import CancellationError
from ..classification import classify_document
from ..identity import stable_id
from ..models import DiscoveredFile
from .converters import SensitiveDocument, convert

DEFAULT_IMPORTS_DIR = ".zscope_knowledge/imports"
DOC_KINDS = (
    "architecture",
    "api_manual",
    "protocol_spec",
    "security_policy",
    "deployment_assumption",
    "general",
)
_ID = re.compile(r"import_[0-9a-f]{32}")


def _safe_path(root: Path, relative: str) -> Path:
    from ..store.revision_store import resolve_project_state_root

    if any(ord(c) < 32 for c in str(relative)):
        raise ValueError("导入路径包含控制字符")
    return resolve_project_state_root(root, relative)


def _atomic(path: Path, data: bytes):
    path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data)
            f.close()
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def _sha(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


class ImportRegistry:
    def __init__(
        self,
        root,
        imports_dir=DEFAULT_IMPORTS_DIR,
        *,
        max_file_bytes=10 * 1024 * 1024,
        max_total_bytes=100 * 1024 * 1024,
    ):
        self.root = Path(root).resolve()
        self.relative = str(imports_dir)
        self.max_file_bytes = max_file_bytes
        self.max_total_bytes = max_total_bytes

    def path(self, *parts: str) -> Path:
        root = _safe_path(self.root, self.relative)
        return _safe_path(root, str(Path(*parts))) if parts else root

    def records(self) -> dict[str, dict[str, Any]]:
        path = self.path("registry.json")
        if not path.exists():
            return {}
        with path.open("rb") as f:
            raw = f.read(16 * 1024 * 1024 + 1)
        if len(raw) > 16 * 1024 * 1024:
            raise ValueError("导入台账过大")
        records = json.loads(raw)
        if not isinstance(records, dict):
            raise ValueError("导入台账损坏")
        for key, row in records.items():
            if (
                not _ID.fullmatch(key)
                or not isinstance(row, dict)
                or row.get("import_id") != key
                or row.get("normalized_relpath") != f"normalized/{key}.md"
                or not isinstance(row.get("original_filename"), str)
                or PureWindowsPath(row["original_filename"]).name != row["original_filename"]
                or row["original_filename"] in {"", ".", ".."}
                or row.get("doc_kind") not in DOC_KINDS
                or not isinstance(row.get("scope_paths"), list)
                or any(not isinstance(p, str) for p in row["scope_paths"])
                or type(row.get("size_bytes")) is not int
                or row["size_bytes"] < 0
            ):
                raise ValueError("非法导入收据")
        return records

    def _commit(self, records):
        raw = json.dumps(records, ensure_ascii=False, sort_keys=True, indent=2).encode()
        if len(raw) > 16 * 1024 * 1024:
            raise ValueError("导入台账过大")
        _atomic(self.path("registry.json"), raw)

    def source_path(self, relative: str) -> Path:
        path = _safe_path(self.root, relative)
        if path.is_relative_to(self.path()) or not path.is_file():
            raise ValueError("请选择工程内的原始文件")
        if path.stat().st_size > self.max_file_bytes:
            raise ValueError("超过 max_file_bytes")
        return path

    def import_file(
        self, relative: str, *, doc_kind="general", scope_paths=(), vision_client=None, max_pages=50
    ):
        path = self.source_path(relative)
        if sys.platform == "linux":
            from ...common.readonly import ReadonlyStateError, read_bytes

            try:
                raw = read_bytes(
                    self.root, path.relative_to(self.root).as_posix(), limit=self.max_file_bytes
                )
            except (ReadonlyStateError, OSError) as exc:
                raise ValueError("原文件发生变化或不可安全读取，请重新选择") from exc
        else:
            with path.open("rb") as f:
                raw = f.read(self.max_file_bytes + 1)
        return self._import(path, relative, raw, doc_kind, scope_paths, vision_client, max_pages)

    def import_bytes(self, filename, raw, *, doc_kind="general", scope_paths=(), vision_client=None, max_pages=50):
        if (not isinstance(filename, str) or PureWindowsPath(filename).name != filename
                or filename in {"", ".", ".."} or any(ord(c) < 32 for c in filename)):
            raise ValueError("上传文件名不能包含目录")
        return self._import(Path(filename), filename, raw, doc_kind, scope_paths, vision_client, max_pages)

    def _import(self, path, relative, raw, doc_kind, scope_paths, vision_client, max_pages):
        if doc_kind not in DOC_KINDS:
            raise ValueError("未知 doc_kind")
        if len(scope_paths) > 32 or any(
            not isinstance(p, str) or len(p) > 300 for p in scope_paths
        ):
            raise ValueError("作用域最多 32 项，每项最多 300 个字符")
        for scope in scope_paths:
            _safe_path(self.root, scope)
        if len(raw) > self.max_file_bytes:
            raise ValueError("超过 max_file_bytes")
        digest = _sha(raw)
        key = stable_id("import", path.name, digest)
        from ..maintenance import WikiWriterLock

        with WikiWriterLock(self.path("registry.lock")):
            records = self.records()
            others = [
                v for k, v in records.items() if k != key and v["conversion_status"] != "failed"
            ]
            total = sum(v["size_bytes"] for v in others)
            if total + len(raw) > self.max_total_bytes:
                raise ValueError("超过 max_total_bytes")
            now = datetime.now(timezone.utc).isoformat()
            metadata = dict(
                original_filename=path.name, doc_kind=doc_kind, scope_paths=list(scope_paths)
            )
            row = dict(
                import_id=key,
                source_ext=path.suffix.lower(),
                raw_sha256=digest,
                size_bytes=len(raw),
                title=path.stem,
                enabled=False,
                normalized_relpath=f"normalized/{key}.md",
                imported_at=records.get(key, {}).get("imported_at", now),
                updated_at=now,
                conversion_status="failed",
                page_count=0,
                vision_transcribed_pages=[],
                skipped_scanned_pages=[],
                warnings=[],
                **metadata,
            )
            try:
                result = convert(
                    path.name,
                    raw,
                    vision_client=vision_client,
                    max_pages=max_pages,
                    max_bytes=self.max_file_bytes,
                )
                original = DiscoveredFile(relative, path, len(raw), digest, result.text)
                classification = classify_document(original)
                if classification.classification not in {
                    "explanatory",
                    "unknown",
                } or classification.reason in {"invalid_frontmatter", "invalid_document_contract"}:
                    raise ValueError("导入来源被分类器拒绝")
                header = yaml.safe_dump(metadata, allow_unicode=True, sort_keys=True)
                normalized = ("---\n" + header + "---\n\n" + result.text.strip() + "\n").encode()
                if len(normalized) > self.max_file_bytes:
                    raise ValueError("归一化文档超过 max_file_bytes")
                if (
                    sum(v.get("normalized_size_bytes", 0) for v in others) + len(normalized)
                    > self.max_total_bytes
                ):
                    raise ValueError("归一化文档总量超过 max_total_bytes")
                receipt = asdict(result)
                receipt.pop("text")
                row.update(
                    receipt,
                    conversion_status=(
                        "partial_scanned_skipped" if result.skipped_scanned_pages else "ok"
                    ),
                    enabled=True,
                    normalized_sha256=_sha(normalized),
                    normalized_size_bytes=len(normalized),
                )
            except CancellationError:
                raise
            except Exception as exc:
                row["warnings"] = (
                    ["检测到敏感内容，已拒绝导入"]
                    if isinstance(exc, SensitiveDocument)
                    else [f"导入失败（{type(exc).__name__}），请检查格式、大小或敏感内容"]
                )
                # A failed retry must not hide an already committed successful import.
                if key not in records:
                    records[key] = row
                    self._commit(records)
                return row
            normalized_path = self.path(row["normalized_relpath"])
            raw_path = self.path("raw", key, path.name)
            previous = None
            if key in records and normalized_path.is_file():
                with normalized_path.open("rb") as f:
                    previous = f.read(self.max_file_bytes + 1)
                    if len(previous) > self.max_file_bytes:
                        raise ValueError("已有归一化文档超过 max_file_bytes")
            _atomic(raw_path, raw)
            _atomic(normalized_path, normalized)
            records[key] = row
            try:
                self._commit(records)
            except (OSError, ValueError):
                if previous is None:
                    normalized_path.unlink(missing_ok=True)
                    raw_path.unlink(missing_ok=True)
                else:
                    _atomic(normalized_path, previous)
                raise
            return row

    def preview(self, key):
        row = self.records().get(key)
        if not row:
            raise KeyError("文档不存在")
        if row["conversion_status"] == "failed":
            raise ValueError("转换失败，没有可预览的正文")
        with self.path(row["normalized_relpath"]).open("rb") as f:
            data = f.read(self.max_file_bytes + 1)
        if len(data) > self.max_file_bytes or _sha(data) != row["normalized_sha256"]:
            raise ValueError("文档摘要已改变，请重新导入")
        return data.decode("utf-8")

    def update(self, key, changes):
        from ..maintenance import WikiWriterLock

        if not changes or set(changes) - {"enabled", "title"}:
            raise ValueError("只支持更新标题与启用状态")
        if "enabled" in changes and type(changes["enabled"]) is not bool:
            raise ValueError("enabled 必须是布尔值")
        if "title" in changes and (not isinstance(changes["title"], str)
                                   or not 0 < len(changes["title"].strip()) <= 240):
            raise ValueError("标题须为 1 至 240 字")
        with WikiWriterLock(self.path("registry.lock")):
            records = self.records()
            if key not in records:
                raise KeyError("文档不存在")
            if changes.get("enabled"):
                self.preview(key)
            records[key].update(changes, updated_at=datetime.now(timezone.utc).isoformat())
            self._commit(records)
            return records[key]

    def remove(self, key: str):
        if not _ID.fullmatch(key):
            raise ValueError("非法 import_id")
        from ..maintenance import WikiWriterLock

        with WikiWriterLock(self.path("registry.lock")):
            records = self.records()
            if key not in records:
                raise KeyError("未知 import_id")
            row = records.pop(key)
            normalized = self.path(row["normalized_relpath"])
            raw = self.path("raw", key, row["original_filename"])
            self._commit(records)
            normalized.unlink(missing_ok=True)
            raw.unlink(missing_ok=True)
            if raw.parent.is_dir() and not any(raw.parent.iterdir()):
                raw.parent.rmdir()
