"""Read large machine evidence without one archive-sized UTF-8/JSON decode."""

from __future__ import annotations

import codecs
import hashlib
import json
import os
import re
from typing import Any, BinaryIO

# Most native contexts are a few hundred KiB. Leave room for several
# records per block to avoid repeatedly decoding partial contexts.
_BLOCK = 4 * 1024 * 1024
_SPACE = re.compile(r"[ \t\r\n]*")


class EvidenceProgress:
    """Publish one consistent, path-free progress record per update."""

    def __init__(self) -> None:
        self.current: dict[str, str | int] | None = None

    def update(self, stage: str, processed: int = 0, total: int = 0) -> None:
        self.current = {"stage": stage, "processed": processed, "total": total}


class _Reader:
    def __init__(self, stream: BinaryIO, progress: EvidenceProgress | None = None) -> None:
        self.stream = stream
        self.progress = progress
        self.total = os.fstat(stream.fileno()).st_size if progress else 0
        self.digest = hashlib.sha256()
        self.utf8 = codecs.getincrementaldecoder("utf-8")()
        self.json = json.JSONDecoder()
        self.buffer = ""
        self.pos = 0
        self.eof = False

    def refill(self) -> None:
        # A single record can be larger than a block. Grow geometrically
        # instead of reparsing a long string once per additional block.
        tail = self.buffer[self.pos :]
        raw = self.stream.read(max(_BLOCK, len(tail)))
        self.digest.update(raw)
        if self.progress:
            self.progress.update("decode", self.stream.tell(), self.total)
        self.eof = not raw
        self.buffer = tail + self.utf8.decode(raw, final=self.eof)
        self.pos = 0

    def peek(self) -> str:
        while True:
            match = _SPACE.match(self.buffer, self.pos)
            assert match is not None
            self.pos = match.end()
            if self.pos < len(self.buffer):
                return self.buffer[self.pos]
            if self.eof:
                return ""
            self.refill()

    def take(self, char: str) -> None:
        if self.peek() != char:
            raise ValueError(f"Expected {char!r} in evidence JSON")
        self.pos += 1

    def record(self) -> Any:
        # Delegate complete records, including all escaping, nested structures
        # and numeric conversions, to the same decoder as json.loads.
        while True:
            try:
                value, end = self.json.raw_decode(self.buffer, self.pos)
            except json.JSONDecodeError as exc:
                # A split string reports its opening quote. Other recoverable
                # failures are at the end (a literal, escape or exponent).
                # Do not buffer the rest of a huge file for a broken prefix.
                if self.eof or (
                    not exc.msg.startswith("Unterminated string")
                    and len(self.buffer) - exc.pos > 12
                ):
                    raise
            else:
                # A number at a block boundary may continue in the next one.
                remaining = len(self.buffer) - end
                if self.eof or remaining > 2 or (remaining and self.buffer[end] not in ".eE"):
                    self.pos = end
                    return value
            self.refill()

    def read(self, depth: int = 0) -> Any:
        # Only split the outer maps (archive, receipt, workflow) and their
        # arrays. A compilation context or function row is one native decode.
        first = self.peek()
        if first == "{" and depth < 3:
            self.pos += 1
            fields: dict[str, Any] = {}
            if self.peek() != "}":
                while True:
                    if self.peek() != '"':
                        raise ValueError("Expected an evidence JSON object key")
                    key = self.record()
                    self.take(":")
                    fields[key] = self.read(depth + 1)
                    if self.peek() != ",":
                        break
                    self.pos += 1
            self.take("}")
            return fields
        if first == "[":
            self.pos += 1
            rows = []
            if self.peek() != "]":
                while True:
                    rows.append(self.record())
                    if self.peek() != ",":
                        break
                    self.pos += 1
                    self.peek()
            self.take("]")
            return rows
        return self.record()


def read_evidence_json(
    stream: BinaryIO, progress: EvidenceProgress | None = None
) -> tuple[Any, bytes]:
    reader = _Reader(stream, progress)
    payload = reader.read()
    if reader.peek():
        raise ValueError("Extra data after evidence JSON")
    return payload, reader.digest.digest()
