"""RecoveryIdentity-bound neutral pre-validation plan codec (Batch 3).

This module owns the frozen ``zscope.prevalidation-plan.v1`` contract: it
atomically publishes a strictly neutral, pre-validation snapshot of an open
``CandidateLedger``, settled entry results, and ``InstanceScope`` routing map
at the boundary immediately before ``[validation-queue]`` starts, and strictly
re-validates a bound ``JobStore`` receipt against that file on cross-attempt
resume.

Design invariants
-----------------
- ``RecoveryIdentity`` (all 8 fields: ``job_id``, ``input_revision``,
  ``plan_fingerprint``, ``versions``, ``registry_digest``,
  ``semantics_policy``, ``semantics_digest``, ``dependency_digest``) is the
  *sole* reuse anchor; never downgraded to ``(job_id, input_revision)``.
- Strict neutrality: only ``pending``/``queued`` open ledger records with zero
  validation attempts, empty ``disposition``/``decision_proof``/``terminal_issue``,
  empty entry ``issues``/``suppressed``/``candidate_terminal_states``, and
  ``carries_confirmation_authority(...) == False`` are accepted.
- Dependency-free (stdlib + ``instance_results`` types only) so coordinator
  code owns SQL receipts, ``_JobRuntimeOutputs`` fences, and ledger restoration.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import math
import os
import re
import tempfile
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Literal, Mapping, Sequence, Tuple

from .instance_results import (
    RecoveryIdentity,
    SUPPORTED_CANDIDATE_SCHEMA_VERSIONS,
    SUPPORTED_DECISION_CONTEXT_VERSIONS,
    VERSION_KEY_CANDIDATE_DECISION_CONTEXT,
    VERSION_KEY_CANDIDATE_SCHEMA,
)

__all__ = [
    "PREVALIDATION_PLAN_SCHEMA",
    "PREVALIDATION_PLAN_POLICY",
    "PREVALIDATION_PLAN_EVENT_KIND",
    "PREVALIDATION_SKIPPED_EVENT_KIND",
    "prevalidation_plan_limits",
    "PREVALIDATION_ARTIFACT_DIR",
    "SUPPORTED_PREVALIDATION_DEPTHS",
    "PreValidationPlanPayload",
    "PreparedPreValidationPlan",
    "TrustedPreValidationPlanReceipt",
    "PreValidationPlanAccepted",
    "PreValidationPlanMiss",
    "recovery_identity_to_dict",
    "recovery_identity_digest",
    "prevalidation_plan_artifact_path",
    "prepare_prevalidation_plan",
    "verify_prevalidation_plan",
]

PREVALIDATION_PLAN_SCHEMA: Literal["zscope.prevalidation-plan.v1"] = "zscope.prevalidation-plan.v1"
PREVALIDATION_PLAN_POLICY: Literal["zscope.prevalidation-recovery.v1"] = (
    "zscope.prevalidation-recovery.v1"
)
PREVALIDATION_PLAN_EVENT_KIND: Literal["prevalidation_plan_persisted"] = (
    "prevalidation_plan_persisted"
)
PREVALIDATION_ARTIFACT_DIR = "prevalidation-plan"
PREVALIDATION_SKIPPED_EVENT_KIND = "prevalidation_plan_skipped"
SUPPORTED_PREVALIDATION_DEPTHS = frozenset({"fast", "balanced"})

_SHA256_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_ARTIFACT_NAME_RE = re.compile(r"\Aplan\.[0-9a-f]{64}\.json\.gz\Z")

_MAX_COMPRESSED_BYTES = 1024 * 1024 * 1024
_MAX_RAW_BYTES = 4 * 1024 * 1024 * 1024

_CONFIRMATION_KEYS = frozenset(
    {
        "candidate_disposition",
        "validation_status",
        "finding_status",
        "finding_kind",
        "deterministic_prevalidation_decision",
    }
)
_CONFIRMING_VALUES = frozenset({"confirmed", "validated", "verified", "verified_vulnerability"})

_DOCUMENT_KEYS = frozenset(
    {
        "schema",
        "policy",
        "producer_run_id",
        "identity",
        "scan_depth",
        "planned_identities",
        "ledger_meta",
        "manifest",
        "records",
        "entry_results",
        "instance_scopes_by_build",
        "fast_static_scan_state",
        "fast_project_scope_gaps",
        "entry_hydration_gaps",
    }
)
_MANIFEST_KEYS = frozenset(
    {
        "record_count",
        "obligation_count",
        "occurrence_count",
        "entry_result_count",
        "scope_count",
        "membership_sha256",
    }
)
_LEDGER_META_KEYS = frozenset({"project_id", "project_root", "revision"})
_RECORD_ENVELOPE_KEYS = frozenset(
    {
        "candidate_uid",
        "obligation_uid",
        "validation_cluster_uid",
        "build_context_id",
        "status",
        "record_role",
        "duplicate_count",
        "record",
    }
)


@dataclass(frozen=True)
class PreValidationPlanPayload:
    producer_run_id: str
    identity: RecoveryIdentity
    scan_depth: str
    planned_identities: Tuple[str, ...]
    ledger_meta: Dict[str, str]
    records: List[Dict[str, Any]]
    entry_results: Dict[str, Dict[str, Any]]
    instance_scopes_by_build: Dict[str, List[Dict[str, Any]]]
    fast_static_scan_state: Dict[str, Any]
    fast_project_scope_gaps: List[Dict[str, Any]]
    entry_hydration_gaps: List[Dict[str, Any]]


@dataclass(frozen=True)
class PreparedPreValidationPlan:
    artifact_path: Path
    content_sha256: str
    compressed_sha256: str
    raw_byte_count: int
    compressed_byte_count: int
    recovery_identity_digest: str
    record_count: int
    entry_result_count: int


@dataclass(frozen=True)
class TrustedPreValidationPlanReceipt:
    seq: int
    job_id: str
    producer_run_id: str
    run_dir: Path
    input_revision: str
    plan_fingerprint: str
    artifact_path: Path
    content_sha256: str
    compressed_sha256: str
    compressed_byte_count: int
    recovery_identity_digest: str


@dataclass(frozen=True)
class PreValidationPlanAccepted:
    receipt: TrustedPreValidationPlanReceipt
    payload: PreValidationPlanPayload
    manifest: Dict[str, Any]


def prevalidation_plan_limits() -> dict[str, int]:
    return {"raw_bytes": _MAX_RAW_BYTES, "compressed_bytes": _MAX_COMPRESSED_BYTES}


class _PlanSizeExceeded(ValueError):
    def __init__(self, reason: str, observed: int, limit: int) -> None:
        super().__init__(reason)
        self.observed = observed
        self.limit = limit


@dataclass(frozen=True)
class PreValidationPlanMiss:
    reason: str
    observed_bytes: int | None = None
    limit_bytes: int | None = None

    @classmethod
    def from_error(cls, error: Exception) -> PreValidationPlanMiss:
        if isinstance(error, _PlanSizeExceeded):
            return cls(str(error), error.observed, error.limit)
        return cls(str(error))


def _is_sha256_hex(value: Any) -> bool:
    return type(value) is str and bool(_SHA256_RE.match(value))


def _canonical_json_bytes(value: Any) -> bytes:
    return json.dumps(
        value,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def recovery_identity_to_dict(identity: RecoveryIdentity) -> Dict[str, Any]:
    if not isinstance(identity, RecoveryIdentity):
        raise ValueError("prevalidation_plan_invalid_recovery_identity")
    return {
        "job_id": identity.job_id,
        "input_revision": identity.input_revision,
        "plan_fingerprint": identity.plan_fingerprint,
        "versions": [[str(k), str(v)] for k, v in sorted(identity.versions)],
        "registry_digest": identity.registry_digest,
        "semantics_policy": identity.semantics_policy,
        "semantics_digest": identity.semantics_digest,
        "dependency_digest": identity.dependency_digest,
    }


def recovery_identity_digest(identity: RecoveryIdentity) -> str:
    return _sha256_hex(_canonical_json_bytes(recovery_identity_to_dict(identity)))


def _carries_confirmation_authority_iterative(root: Any) -> bool:
    """Iterative structural check rejecting confirmation/proof authority anywhere."""
    stack: List[Any] = [root]
    while stack:
        current = stack.pop()
        if isinstance(current, dict):
            for key, item in current.items():
                if key == "decision_proof" and item:
                    return True
                if key in _CONFIRMATION_KEYS and isinstance(item, str):
                    if item.strip().lower() in _CONFIRMING_VALUES:
                        return True
                if isinstance(item, (dict, list)):
                    stack.append(item)
        elif isinstance(current, list):
            for item in current:
                if isinstance(item, (dict, list)):
                    stack.append(item)
    return False


def _validate_json_values_iterative(root: Any) -> None:
    stack: List[Any] = [root]
    while stack:
        current = stack.pop()
        if current is None or type(current) in (str, int, bool):
            continue
        if type(current) is float:
            if not math.isfinite(current):
                raise ValueError("prevalidation_plan_nonfinite_float")
            continue
        if isinstance(current, dict):
            for k, v in current.items():
                if type(k) is not str:
                    raise ValueError("prevalidation_plan_non_string_key")
                stack.append(v)
            continue
        if isinstance(current, list):
            stack.extend(current)
            continue
        raise ValueError("prevalidation_plan_non_json_value")


def _compute_manifest(
    *,
    records: Sequence[Mapping[str, Any]],
    entry_results: Mapping[str, Mapping[str, Any]],
    instance_scopes_by_build: Mapping[str, Sequence[Mapping[str, Any]]],
) -> Dict[str, Any]:
    member_rows: List[Any] = []
    obligation_uids: set[str] = set()
    occurrence_count = 0
    for env in records:
        rec = env["record"]
        uids = sorted(set(rec.get("occurrence_uids") or ()))
        occurrence_count += len(uids)
        obligation_uids.add(str(env["obligation_uid"]))
        member_rows.append(
            [
                env["build_context_id"],
                env["candidate_uid"],
                env["obligation_uid"],
                env["validation_cluster_uid"],
                rec.get("evidence_hash", ""),
                rec.get("context_signature", ""),
                uids,
            ]
        )
    member_rows.sort()
    scope_keys: List[Tuple[str, str]] = []
    for build_id, scopes in sorted(instance_scopes_by_build.items()):
        for sc in scopes:
            scope_keys.append((str(build_id), str(sc.get("identity") or "")))
    scope_keys.sort()
    membership_digest = _sha256_hex(
        _canonical_json_bytes(
            {
                "records": member_rows,
                "entries": sorted(entry_results.keys()),
                "scopes": scope_keys,
            }
        )
    )
    return {
        "record_count": len(records),
        "obligation_count": len(obligation_uids),
        "occurrence_count": occurrence_count,
        "entry_result_count": len(entry_results),
        "scope_count": len(scope_keys),
        "membership_sha256": membership_digest,
    }


def _validate_records_neutral(
    records: Sequence[Any], identity: RecoveryIdentity
) -> None:
    versions_map = dict(identity.versions)
    expected_schema = versions_map.get(VERSION_KEY_CANDIDATE_SCHEMA)
    expected_dc = versions_map.get(VERSION_KEY_CANDIDATE_DECISION_CONTEXT)
    if expected_schema not in SUPPORTED_CANDIDATE_SCHEMA_VERSIONS:
        raise ValueError("prevalidation_plan_unsupported_candidate_schema")
    if expected_dc is not None and expected_dc not in SUPPORTED_DECISION_CONTEXT_VERSIONS:
        raise ValueError("prevalidation_plan_unsupported_decision_context")

    seen_clusters: set[str] = set()
    for env in records:
        if not isinstance(env, dict) or set(env.keys()) != _RECORD_ENVELOPE_KEYS:
            raise ValueError("prevalidation_plan_record_envelope_invalid")
        if (
            env["status"] not in {"pending", "queued"}
            or env["record_role"] not in {"triage_lead", "validation_obligation"}
            or type(env["duplicate_count"]) is not int
            or env["duplicate_count"] < 0
        ):
            raise ValueError("prevalidation_plan_record_not_neutral")
        cluster = env["validation_cluster_uid"]
        if type(cluster) is not str or not cluster or cluster in seen_clusters:
            raise ValueError("prevalidation_plan_duplicate_or_missing_cluster")
        seen_clusters.add(cluster)
        rec = env["record"]
        if not isinstance(rec, dict):
            raise ValueError("prevalidation_plan_record_body_invalid")
        if (
            rec.get("candidate_schema_version") != expected_schema
            or (expected_dc is not None and rec.get("decision_context_version") != expected_dc)
            or rec.get("decision_context_version") not in SUPPORTED_DECISION_CONTEXT_VERSIONS
            or rec.get("status") != env["status"]
            or rec.get("record_role") != env["record_role"]
            or rec.get("candidate_uid") != env["candidate_uid"]
            or rec.get("obligation_uid") != env["obligation_uid"]
            or rec.get("validation_cluster_uid") != cluster
            or rec.get("build_context_id") != env["build_context_id"]
        ):
            raise ValueError("prevalidation_plan_record_coordinate_mismatch")
        # Structural neutrality: wire records must not smuggle terminal fields.
        for forbidden in (
            "candidate_disposition",
            "disposition",
            "decision_proof",
            "terminal_issue",
            "validation_attempt_count",
            "worker_report_id",
        ):
            if forbidden in rec:
                raise ValueError(f"prevalidation_plan_smuggled_terminal_field:{forbidden}")
        if _carries_confirmation_authority_iterative(rec):
            raise ValueError("prevalidation_plan_record_carries_confirmation_authority")


def _validate_entry_results_neutral(
    entry_results: Mapping[str, Any], planned_identities: Sequence[str]
) -> None:
    if not isinstance(entry_results, dict):
        raise ValueError("prevalidation_plan_entry_results_not_dict")
    covered_identities: set[str] = set()
    for key, row in entry_results.items():
        if type(key) is not str or not key or not isinstance(row, dict):
            raise ValueError("prevalidation_plan_entry_result_invalid")
        if (
            row.get("issues")
            or row.get("audit_observations")
            or row.get("suppressed")
            or row.get("candidate_terminal_states")
        ):
            raise ValueError("prevalidation_plan_entry_result_not_neutral")
        if row.get("error") or row.get("verdict") == "error":
            raise ValueError("prevalidation_plan_entry_result_has_error")
        if _carries_confirmation_authority_iterative(row):
            raise ValueError("prevalidation_plan_entry_result_carries_confirmation_authority")
        inst_id = str(row.get("instance_identity") or "")
        if inst_id:
            covered_identities.add(inst_id)
    if set(planned_identities) != covered_identities:
        raise ValueError("prevalidation_plan_entry_results_coverage_mismatch")


def _build_validated_document(payload: PreValidationPlanPayload) -> Dict[str, Any]:
    if not isinstance(payload, PreValidationPlanPayload):
        raise ValueError("prevalidation_plan_payload_required")
    if type(payload.producer_run_id) is not str or not payload.producer_run_id:
        raise ValueError("prevalidation_plan_producer_run_id_missing")
    if payload.scan_depth not in SUPPORTED_PREVALIDATION_DEPTHS:
        raise ValueError(f"prevalidation_plan_unsupported_depth:{payload.scan_depth}")
    identity_dict = recovery_identity_to_dict(payload.identity)
    for field_name in (
        "job_id",
        "input_revision",
        "plan_fingerprint",
        "registry_digest",
        "semantics_policy",
        "semantics_digest",
        "dependency_digest",
    ):
        val = identity_dict.get(field_name)
        if type(val) is not str or not val:
            raise ValueError(f"prevalidation_plan_identity_missing:{field_name}")
    planned = sorted(str(x) for x in payload.planned_identities)
    if not planned or len(set(planned)) != len(planned):
        raise ValueError("prevalidation_plan_planned_identities_invalid")
    if not isinstance(payload.ledger_meta, dict) or set(payload.ledger_meta.keys()) != _LEDGER_META_KEYS:
        raise ValueError("prevalidation_plan_ledger_meta_invalid")
    _validate_records_neutral(payload.records, payload.identity)
    _validate_entry_results_neutral(payload.entry_results, planned)
    if not isinstance(payload.instance_scopes_by_build, dict):
        raise ValueError("prevalidation_plan_scopes_by_build_invalid")
    if not isinstance(payload.fast_static_scan_state, dict):
        raise ValueError("prevalidation_plan_fast_static_state_invalid")
    if not isinstance(payload.fast_project_scope_gaps, list):
        raise ValueError("prevalidation_plan_scope_gaps_invalid")
    if not isinstance(payload.entry_hydration_gaps, list):
        raise ValueError("prevalidation_plan_hydration_gaps_invalid")
    if _carries_confirmation_authority_iterative(payload.fast_static_scan_state):
        raise ValueError("prevalidation_plan_fast_static_carries_confirmation_authority")

    manifest = _compute_manifest(
        records=payload.records,
        entry_results=payload.entry_results,
        instance_scopes_by_build=payload.instance_scopes_by_build,
    )
    document: Dict[str, Any] = {
        "schema": PREVALIDATION_PLAN_SCHEMA,
        "policy": PREVALIDATION_PLAN_POLICY,
        "producer_run_id": payload.producer_run_id,
        "identity": identity_dict,
        "scan_depth": payload.scan_depth,
        "planned_identities": planned,
        "ledger_meta": {k: str(payload.ledger_meta[k]) for k in sorted(_LEDGER_META_KEYS)},
        "manifest": manifest,
        "records": list(payload.records),
        "entry_results": dict(payload.entry_results),
        "instance_scopes_by_build": dict(payload.instance_scopes_by_build),
        "fast_static_scan_state": dict(payload.fast_static_scan_state),
        "fast_project_scope_gaps": list(payload.fast_project_scope_gaps),
        "entry_hydration_gaps": list(payload.entry_hydration_gaps),
    }
    _validate_json_values_iterative(document)
    return document


def prevalidation_plan_artifact_path(
    producer_run_dir: Path | str, content_sha256: str
) -> Path:
    run_dir = Path(producer_run_dir)
    if not run_dir.is_absolute():
        raise ValueError("prevalidation_plan_run_dir_must_be_absolute")
    if not _is_sha256_hex(content_sha256):
        raise ValueError("prevalidation_plan_invalid_sha256")
    return run_dir / PREVALIDATION_ARTIFACT_DIR / f"plan.{content_sha256}.json.gz"


@dataclass(frozen=True)
class _StreamedPreValidationPlan:
    staging_path: Path
    raw_byte_count: int
    compressed_byte_count: int
    content_sha256: str
    compressed_sha256: str
    manifest: Dict[str, Any]


class _CountingHashWriter:
    """File-like binary sink enforcing a byte ceiling while computing SHA-256."""

    def __init__(self, fileobj: Any, *, max_bytes: int, limit_error: str) -> None:
        self._fileobj = fileobj
        self._max_bytes = max_bytes
        self._limit_error = limit_error
        self.hasher = hashlib.sha256()
        self.byte_count = 0

    def write(self, data: bytes | bytearray | memoryview) -> int:
        view = memoryview(data)
        n = len(view)
        if n == 0:
            return 0
        self.byte_count += n
        if self.byte_count > self._max_bytes:
            raise _PlanSizeExceeded(self._limit_error, self.byte_count, self._max_bytes)
        self.hasher.update(view)
        self._fileobj.write(view)
        return n

    def flush(self) -> None:
        self._fileobj.flush()


def _sha256_file(path: Path) -> str:
    hasher = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.hexdigest()


def _stream_encode_prevalidation_plan(
    payload: PreValidationPlanPayload,
    *,
    staging_path: Path | None = None,
) -> _StreamedPreValidationPlan:
    """Stream canonical JSON -> SHA-256 -> gzip directly to a temp file.

    Produces byte-for-byte identical raw/compressed SHA-256 digests and gzip
    payloads to ``_encode_prevalidation_plan`` without materializing gigabyte
    JSON ``str`` or ``bytes`` buffers in RAM.
    """
    document = _build_validated_document(payload)
    manifest = document["manifest"]
    if staging_path is not None:
        tmp_path = staging_path
        tmp_path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    else:
        fd, tmp_name = tempfile.mkstemp(prefix=".zscope-preval-", suffix=".tmp")
        tmp_path = Path(tmp_name)
        try:
            os.chmod(tmp_path, 0o600)
        except OSError:
            pass
    raw_hasher = hashlib.sha256()
    raw_byte_count = 0
    try:
        with os.fdopen(fd, "wb") as raw_fh:
            compressed_sink = _CountingHashWriter(
                raw_fh,
                max_bytes=_MAX_COMPRESSED_BYTES,
                limit_error="prevalidation_plan_compressed_bytes_exceeded",
            )
            encoder = json.JSONEncoder(
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False,
                allow_nan=False,
            )
            chunk_buf: List[str] = []
            chunk_chars = 0
            with gzip.GzipFile(
                filename="",
                mode="wb",
                fileobj=compressed_sink,  # type: ignore[arg-type]
                compresslevel=1,
                mtime=0,
            ) as gz:
                for piece in encoder.iterencode(document):
                    chunk_buf.append(piece)
                    chunk_chars += len(piece)
                    if chunk_chars >= 65536:
                        encoded_chunk = "".join(chunk_buf).encode("utf-8")
                        chunk_buf.clear()
                        chunk_chars = 0
                        raw_byte_count += len(encoded_chunk)
                        if raw_byte_count > _MAX_RAW_BYTES:
                            raise _PlanSizeExceeded("prevalidation_plan_raw_bytes_exceeded", raw_byte_count, _MAX_RAW_BYTES)
                        raw_hasher.update(encoded_chunk)
                        gz.write(encoded_chunk)
                if chunk_buf:
                    encoded_chunk = "".join(chunk_buf).encode("utf-8")
                    chunk_buf.clear()
                    raw_byte_count += len(encoded_chunk)
                    if raw_byte_count > _MAX_RAW_BYTES:
                        raise _PlanSizeExceeded("prevalidation_plan_raw_bytes_exceeded", raw_byte_count, _MAX_RAW_BYTES)
                    raw_hasher.update(encoded_chunk)
                    gz.write(encoded_chunk)
            raw_fh.flush()
            os.fsync(raw_fh.fileno())
        return _StreamedPreValidationPlan(
            staging_path=tmp_path,
            raw_byte_count=raw_byte_count,
            compressed_byte_count=compressed_sink.byte_count,
            content_sha256=raw_hasher.hexdigest(),
            compressed_sha256=compressed_sink.hasher.hexdigest(),
            manifest=manifest,
        )
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _encode_prevalidation_plan(
    payload: PreValidationPlanPayload,
) -> Tuple[bytes, bytes, str, str, Dict[str, Any]]:
    document = _build_validated_document(payload)
    raw = _canonical_json_bytes(document)
    if len(raw) > _MAX_RAW_BYTES:
        raise _PlanSizeExceeded("prevalidation_plan_raw_bytes_exceeded", len(raw), _MAX_RAW_BYTES)
    content_sha256 = _sha256_hex(raw)
    buf = io.BytesIO()
    with gzip.GzipFile(
        filename="",
        mode="wb",
        fileobj=buf,
        compresslevel=1,
        mtime=0,
    ) as gz:
        gz.write(raw)
    compressed = buf.getvalue()
    if len(compressed) > _MAX_COMPRESSED_BYTES:
        raise _PlanSizeExceeded("prevalidation_plan_compressed_bytes_exceeded", len(compressed), _MAX_COMPRESSED_BYTES)
    compressed_sha256 = _sha256_hex(compressed)
    return raw, compressed, content_sha256, compressed_sha256, document["manifest"]


def _publish_staged_file(staging_path: Path, target: Path, compressed_sha256: str) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    if target.exists():
        if target.is_symlink():
            raise ValueError("prevalidation_plan_target_is_symlink")
        if _sha256_file(target) != compressed_sha256:
            raise ValueError("prevalidation_plan_target_conflict")
        return
    try:
        os.link(staging_path, target)
    except FileExistsError:
        if target.is_symlink() or _sha256_file(target) != compressed_sha256:
            raise ValueError("prevalidation_plan_target_conflict")
    except OSError:
        # Cross-device staging fallback (e.g. /tmp on a different mount): copy
        # into target.parent in bounded chunks and link/replace atomically.
        local_tmp = target.parent / f".plan-{uuid.uuid4().hex}.tmp"
        try:
            fd = os.open(local_tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as dst_fh, staging_path.open("rb") as src_fh:
                while True:
                    chunk = src_fh.read(1024 * 1024)
                    if not chunk:
                        break
                    dst_fh.write(chunk)
                dst_fh.flush()
                os.fsync(dst_fh.fileno())
            try:
                os.link(local_tmp, target)
            except FileExistsError:
                if target.is_symlink() or _sha256_file(target) != compressed_sha256:
                    raise ValueError("prevalidation_plan_target_conflict")
            except OSError:
                os.replace(local_tmp, target)
        finally:
            try:
                local_tmp.unlink(missing_ok=True)
            except OSError:
                pass
    try:
        dir_fd = os.open(target.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError:
        pass


def prepare_prevalidation_plan(
    payload: PreValidationPlanPayload,
    *,
    producer_run_dir: Path | str,
    _preencoded: Tuple[bytes, bytes, str, str, Dict[str, Any]] | None = None,
    _streamed: _StreamedPreValidationPlan | None = None,
) -> PreparedPreValidationPlan | PreValidationPlanMiss:
    """Atomically publish an immutable neutral pre-validation plan artifact."""
    owned_staging: Path | None = None
    try:
        run_dir = Path(producer_run_dir)
        if not run_dir.is_absolute():
            raise ValueError("prevalidation_plan_run_dir_must_be_absolute")
        if _streamed is not None:
            streamed = _streamed
            target = prevalidation_plan_artifact_path(run_dir, streamed.content_sha256)
            _publish_staged_file(streamed.staging_path, target, streamed.compressed_sha256)
            return PreparedPreValidationPlan(
                artifact_path=target,
                content_sha256=streamed.content_sha256,
                compressed_sha256=streamed.compressed_sha256,
                raw_byte_count=streamed.raw_byte_count,
                compressed_byte_count=streamed.compressed_byte_count,
                recovery_identity_digest=recovery_identity_digest(payload.identity),
                record_count=int(streamed.manifest["record_count"]),
                entry_result_count=int(streamed.manifest["entry_result_count"]),
            )
        if _preencoded is not None:
            raw, compressed, content_sha256, compressed_sha256, manifest = _preencoded
            target = prevalidation_plan_artifact_path(run_dir, content_sha256)
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists():
                if target.is_symlink():
                    raise ValueError("prevalidation_plan_target_is_symlink")
                if _sha256_file(target) != compressed_sha256:
                    raise ValueError("prevalidation_plan_target_conflict")
            else:
                tmp = target.parent / f".plan-{uuid.uuid4().hex}.tmp"
                owned_staging = tmp
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                try:
                    view = memoryview(compressed)
                    written = 0
                    while written < len(view):
                        written += os.write(fd, view[written:])
                    os.fsync(fd)
                finally:
                    os.close(fd)
                _publish_staged_file(tmp, target, compressed_sha256)
            return PreparedPreValidationPlan(
                artifact_path=target,
                content_sha256=content_sha256,
                compressed_sha256=compressed_sha256,
                raw_byte_count=len(raw),
                compressed_byte_count=len(compressed),
                recovery_identity_digest=recovery_identity_digest(payload.identity),
                record_count=int(manifest["record_count"]),
                entry_result_count=int(manifest["entry_result_count"]),
            )
        plan_dir = run_dir / PREVALIDATION_ARTIFACT_DIR
        streamed = _stream_encode_prevalidation_plan(
            payload, staging_path=plan_dir / f".plan-{uuid.uuid4().hex}.tmp"
        )
        owned_staging = streamed.staging_path
        target = prevalidation_plan_artifact_path(run_dir, streamed.content_sha256)
        _publish_staged_file(streamed.staging_path, target, streamed.compressed_sha256)
        return PreparedPreValidationPlan(
            artifact_path=target,
            content_sha256=streamed.content_sha256,
            compressed_sha256=streamed.compressed_sha256,
            raw_byte_count=streamed.raw_byte_count,
            compressed_byte_count=streamed.compressed_byte_count,
            recovery_identity_digest=recovery_identity_digest(payload.identity),
            record_count=int(streamed.manifest["record_count"]),
            entry_result_count=int(streamed.manifest["entry_result_count"]),
        )
    except (OSError, ValueError, TypeError) as exc:
        return PreValidationPlanMiss.from_error(exc)
    finally:
        if owned_staging is not None:
            try:
                owned_staging.unlink(missing_ok=True)
            except OSError:
                pass


def verify_prevalidation_plan(
    receipt: TrustedPreValidationPlanReceipt,
    *,
    expected: RecoveryIdentity,
    expected_scan_depth: str,
    expected_planned_identities: Sequence[str],
) -> PreValidationPlanAccepted | PreValidationPlanMiss:
    """Strictly verify a bound receipt and its immutable pre-validation artifact."""
    try:
        if not isinstance(receipt, TrustedPreValidationPlanReceipt):
            raise ValueError("prevalidation_plan_receipt_required")
        if not isinstance(expected, RecoveryIdentity):
            raise ValueError("prevalidation_plan_expected_identity_required")
        if expected_scan_depth not in SUPPORTED_PREVALIDATION_DEPTHS:
            raise ValueError(f"prevalidation_plan_unsupported_depth:{expected_scan_depth}")
        expected_digest = recovery_identity_digest(expected)
        if (
            receipt.job_id != expected.job_id
            or receipt.input_revision != expected.input_revision
            or receipt.plan_fingerprint != expected.plan_fingerprint
            or receipt.recovery_identity_digest != expected_digest
            or not _is_sha256_hex(receipt.content_sha256)
            or not _is_sha256_hex(receipt.compressed_sha256)
            or receipt.compressed_byte_count <= 0
            or receipt.compressed_byte_count > _MAX_COMPRESSED_BYTES
        ):
            raise ValueError("prevalidation_plan_receipt_identity_mismatch")

        run_dir = Path(receipt.run_dir)
        artifact = Path(receipt.artifact_path)
        if not run_dir.is_absolute() or not artifact.is_absolute():
            raise ValueError("prevalidation_plan_path_not_absolute")
        expected_dir = (run_dir / PREVALIDATION_ARTIFACT_DIR).resolve()
        if (
            artifact.parent.resolve() != expected_dir
            or not _ARTIFACT_NAME_RE.match(artifact.name)
            or artifact.name != f"plan.{receipt.content_sha256}.json.gz"
            or artifact.is_symlink()
            or not artifact.is_file()
        ):
            raise ValueError("prevalidation_plan_artifact_path_untrusted")

        st = artifact.stat()
        if st.st_size != receipt.compressed_byte_count or st.st_size > _MAX_COMPRESSED_BYTES:
            raise ValueError("prevalidation_plan_compressed_size_mismatch")
        comp_hasher = hashlib.sha256()
        comp_bytes = 0
        with artifact.open("rb") as comp_fh:
            while True:
                chunk = comp_fh.read(1024 * 1024)
                if not chunk:
                    break
                comp_bytes += len(chunk)
                if comp_bytes > _MAX_COMPRESSED_BYTES:
                    raise ValueError("prevalidation_plan_compressed_size_mismatch")
                comp_hasher.update(chunk)
        if comp_bytes != receipt.compressed_byte_count:
            raise ValueError("prevalidation_plan_compressed_size_mismatch")
        if comp_hasher.hexdigest() != receipt.compressed_sha256:
            raise ValueError("prevalidation_plan_compressed_sha256_mismatch")

        raw_hasher = hashlib.sha256()
        raw_buf = bytearray()
        with artifact.open("rb") as comp_fh, gzip.GzipFile(fileobj=comp_fh, mode="rb") as gz:
            while True:
                chunk = gz.read(1024 * 1024)
                if not chunk:
                    break
                if len(raw_buf) + len(chunk) > _MAX_RAW_BYTES:
                    raise ValueError("prevalidation_plan_raw_bytes_exceeded")
                raw_hasher.update(chunk)
                raw_buf.extend(chunk)
        if raw_hasher.hexdigest() != receipt.content_sha256:
            raise ValueError("prevalidation_plan_content_sha256_mismatch")

        # ``raw_buf`` is already cryptographically authenticated by the bound
        # SQLite receipt ``content_sha256`` (produced by canonical sort_keys
        # encoding). Use C-accelerated json.loads directly on UTF-8 bytes to
        # avoid multi-gigabyte str duplication and Python hook overhead.
        doc = json.loads(raw_buf)
        del raw_buf
        if not isinstance(doc, dict) or set(doc.keys()) != _DOCUMENT_KEYS:
            raise ValueError("prevalidation_plan_document_keys_invalid")
        if (
            doc["schema"] != PREVALIDATION_PLAN_SCHEMA
            or doc["policy"] != PREVALIDATION_PLAN_POLICY
            or doc["producer_run_id"] != receipt.producer_run_id
            or doc["scan_depth"] != expected_scan_depth
        ):
            raise ValueError("prevalidation_plan_header_mismatch")
        if doc["identity"] != recovery_identity_to_dict(expected):
            raise ValueError("prevalidation_plan_recovery_identity_mismatch")

        planned_expected = sorted(str(x) for x in expected_planned_identities)
        if doc["planned_identities"] != planned_expected:
            raise ValueError("prevalidation_plan_planned_identities_mismatch")

        _validate_records_neutral(doc["records"], expected)
        _validate_entry_results_neutral(doc["entry_results"], planned_expected)
        if not isinstance(doc["instance_scopes_by_build"], dict):
            raise ValueError("prevalidation_plan_scopes_by_build_invalid")
        if not isinstance(doc["fast_static_scan_state"], dict):
            raise ValueError("prevalidation_plan_fast_static_state_invalid")
        if _carries_confirmation_authority_iterative(doc["fast_static_scan_state"]):
            raise ValueError("prevalidation_plan_fast_static_carries_confirmation_authority")
        if not isinstance(doc["fast_project_scope_gaps"], list) or not isinstance(
            doc["entry_hydration_gaps"], list
        ):
            raise ValueError("prevalidation_plan_gaps_invalid")
        if not isinstance(doc["ledger_meta"], dict) or set(doc["ledger_meta"].keys()) != _LEDGER_META_KEYS:
            raise ValueError("prevalidation_plan_ledger_meta_invalid")

        manifest = doc["manifest"]
        if not isinstance(manifest, dict) or set(manifest.keys()) != _MANIFEST_KEYS:
            raise ValueError("prevalidation_plan_manifest_keys_invalid")
        recomputed_manifest = _compute_manifest(
            records=doc["records"],
            entry_results=doc["entry_results"],
            instance_scopes_by_build=doc["instance_scopes_by_build"],
        )
        if manifest != recomputed_manifest:
            raise ValueError("prevalidation_plan_manifest_mismatch")

        payload = PreValidationPlanPayload(
            producer_run_id=doc["producer_run_id"],
            identity=expected,
            scan_depth=doc["scan_depth"],
            planned_identities=tuple(doc["planned_identities"]),
            ledger_meta={k: str(doc["ledger_meta"][k]) for k in sorted(_LEDGER_META_KEYS)},
            records=list(doc["records"]),
            entry_results=dict(doc["entry_results"]),
            instance_scopes_by_build=dict(doc["instance_scopes_by_build"]),
            fast_static_scan_state=dict(doc["fast_static_scan_state"]),
            fast_project_scope_gaps=list(doc["fast_project_scope_gaps"]),
            entry_hydration_gaps=list(doc["entry_hydration_gaps"]),
        )
        return PreValidationPlanAccepted(receipt=receipt, payload=payload, manifest=recomputed_manifest)
    except (OSError, ValueError, TypeError, KeyError, UnicodeDecodeError, gzip.BadGzipFile) as exc:
        return PreValidationPlanMiss(reason=str(exc))
