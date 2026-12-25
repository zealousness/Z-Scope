"""Job-driven instance work for a ScanSession (the session-side producer).

A scan session started by a job owner consumes the owner-passed
``ZSCOPE_JOB_*`` identity and drains one persistent work queue through
``SessionWorkScheduler``.  The work is the *real* per-instance analysis and the
scan-level validation/checkpoint, never a mocked callback list:

``instance_analysis``   analyze one scheduled ``(BuildContext, USR)`` instance
``instance_validation`` run the shared scan-level validation queue once
``instance_checkpoint`` project the instance report and persist the completion
                        record (data only; no saved command is ever executed)

All three share one :class:`~zscope.orchestration.parallel_analyzer.InstanceWorkBatch`,
so the candidate ledger, decision-fact cache, validation result cache and
cross-instance dedup survive every work item.  The queue itself is the resume
mechanism: on the same input revision completed identities are never reclaimed,
and a real input change re-pends every verdict.
"""

from __future__ import annotations

import gzip
import hashlib
import io
from contextlib import nullcontext
import json
import logging
import os
import sqlite3
import threading
import time
import zlib
from functools import partial
from pathlib import Path
from typing import (
    Any,
    Callable,
    Dict,
    Iterable,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    TYPE_CHECKING,
)

if TYPE_CHECKING:
    from ...semantics.instance_semantics import InstanceSemanticsSnapshot
    from .instance_results import RecoveryIdentity, TrustedInstanceResultReceipt

from ...common.cancellation import CancellationError, bind_cancellation_token
from ...common.validator_protocol import VALIDATION_POLICY_VERSION
from ...retrieval.build_context import input_validation_pass
from ...retrieval.instance_index import InstanceScope
from ..candidate_envelope import CANDIDATE_SCHEMA_VERSION
from ..entry_instances import ENTRY_INSTANCE_SCHEMA
from ..parallel_analyzer import InstanceWorkBatch, ParallelAnalyzer
from ..validation_store import ValidationRun
from .session_scheduler import ClaimedWork, HandlerOutcome, WorkComplete, WorkDefer
from .store import JobStore, InstanceCompletionRequest, InstanceSettlementAck

logger = logging.getLogger(__name__)

WORK_KIND_INSTANCE = "instance_analysis"
WORK_KIND_VALIDATION = "instance_validation"
WORK_KIND_CHECKPOINT = "instance_checkpoint"

CHECKPOINT_SCHEMA = "zscope.scan-session-instance-checkpoint.v1"
CHECKPOINT_FILENAME = "instance-checkpoint.json"
CHECKPOINT_GZIP_FILENAME = "instance-checkpoint.json.gz"
_CHECKPOINT_COMPRESS_THRESHOLD_BYTES = 64 * 1024 * 1024
CHECKPOINT_RECEIPT_KIND = "instance_checkpoint_persisted"
PLAN_FINGERPRINT_SCHEMA = "zscope.instance-plan-fingerprint.v2"

_STOP_REASON_PREFIX = "session_stop:"

__all__ = [
    "WORK_KIND_INSTANCE",
    "WORK_KIND_VALIDATION",
    "WORK_KIND_CHECKPOINT",
    "CHECKPOINT_SCHEMA",
    "CHECKPOINT_FILENAME",
    "CHECKPOINT_GZIP_FILENAME",
    "CHECKPOINT_RECEIPT_KIND",
    "PLAN_FINGERPRINT_SCHEMA",
    "instance_work_items",
    "validation_work_item",
    "checkpoint_work_item",
    "compute_plan_fingerprint",
    "instance_versions",
    "registry_fingerprint",
    "carries_confirmation_authority",
    "InstanceWorkHandlers",
    "persist_checkpoint",
    "verify_bound_checkpoint",
]


def instance_versions() -> Dict[str, str]:
    """The verifiable schema/policy versions an instance completion commits to."""

    from ..candidate_envelope import DECISION_CONTEXT_VERSION
    from ..candidates import PENDING_WIRE_ADAPTER_VERSION
    from .instance_results import RECOVERY_POLICY_VERSION, VERSION_KEY_CANDIDATE_DECISION_CONTEXT

    return {
        "entry_instances": ENTRY_INSTANCE_SCHEMA,
        "instance_analysis": "zscope.instance-analysis.v1",
        "candidate_schema": CANDIDATE_SCHEMA_VERSION,
        VERSION_KEY_CANDIDATE_DECISION_CONTEXT: DECISION_CONTEXT_VERSION,
        "instance_recovery": RECOVERY_POLICY_VERSION,
        "pending_wire_adapter": PENDING_WIRE_ADAPTER_VERSION,
        "validation_policy": VALIDATION_POLICY_VERSION,
        "snapshot_candidate_policy": _snapshot_candidate_policy_version(),
    }


def registry_fingerprint() -> Optional[Dict[str, str]]:
    """The verifiable contract-compiler / default-registry dependency, or ``None``.

    The instance path consumes only the generator's standard (default) roots, so
    its real semantic dependency is the current contract compiler version and
    the current content of the default contract registry — not a fixed label.
    Anything unreadable yields ``None`` so the caller treats the dependency as
    unverifiable and refuses to reuse a completion.
    """

    from ...semantics import contracts, standard_api
    from ...semantics.c_linux_catalog import CATALOG_VERSION, active_contracts

    compiler = str(getattr(contracts, "CONTRACT_COMPILER_VERSION", "") or "")
    api_version = str(getattr(standard_api, "STANDARD_API_VERSION", "") or "")
    try:
        standard = list(active_contracts())
    except Exception:
        return None
    if not compiler or not api_version or not isinstance(standard, list) or not standard:
        return None
    return {
        "contract_compiler": compiler,
        "standard_api": api_version,
        "c_linux_catalog": CATALOG_VERSION,
        "standard_contracts_sha256": hashlib.sha256(
            _canonical_json(standard).encode("utf-8")
        ).hexdigest(),
    }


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


def carries_confirmation_authority(value: Any) -> bool:
    """True when serialized content claims confirmation/validation/proof authority.

    Restoring a report/candidate from disk must never hand a *current* consumer
    a confirmed finding or a decision proof: such authority can only come from
    this run's native/Registry/Validator adjudication.  Any such marker makes
    the bound completion unusable, so the scan runs the current chain instead.
    """

    if isinstance(value, dict):
        for key, item in value.items():
            if key == "decision_proof" and item:
                return True
            if key in _CONFIRMATION_KEYS and isinstance(item, str):
                if item.strip().lower() in _CONFIRMING_VALUES:
                    return True
            if carries_confirmation_authority(item):
                return True
        return False
    if isinstance(value, list):
        return any(carries_confirmation_authority(item) for item in value)
    return False


def _canonical_json(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def _readonly_sqlite_uri(path: Path) -> str:
    """A true read-only SQLite URI that preserves the exact file identity.

    The path is resolved and percent-encoded via :meth:`Path.as_uri`, so
    characters like ``#``, ``?`` or spaces cannot be reinterpreted as the
    URI's query/fragment separators (a hand-built ``file:{path}?mode=ro``
    lets a ``#`` swallow the query, making SQLite open — and create — a
    truncated read-write path).  ``mode=ro`` guarantees the file is never
    created or modified by this lookup.
    """

    return path.resolve().as_uri() + "?mode=ro"


def _business_answers_digest(config: Any) -> Optional[str]:
    """Digest the project's recorded business answers, or ``None`` if unverifiable.

    Answers live in the project user-config state database, located exactly
    the way the product derives its :class:`UserConfigStore` (an ``.xlsx``
    workbook path or a directory holding ``user_config.state.db``).  Only the
    *answer history* is read (never the analyzer-written baselines, which
    change during every scan), through a read-only connection that never
    initializes or repairs anything.

    A first run with no store file yet, or a verified empty answer table,
    legitimately digests to the empty value.  A store that exists but cannot
    be verified — corrupt database, unknown/missing schema column, read
    error, unopenable path — yields ``None`` so the caller treats the
    dependency as unverifiable instead of reusing a completion whose premise
    it cannot re-establish.
    """

    analysis = getattr(config, "analysis", None)
    raw = getattr(analysis, "user_config_db", None) or getattr(analysis, "snapshot_dir", None)
    if not raw:
        return None
    path = Path(str(raw))
    if path.suffix.lower() in {".yaml", ".yml"}:
        # Match UserConfigStore's YAML facade; never interpret semantic YAML
        # as SQLite or fall back to a legacy workbook's unrelated answers.
        from ...common.layout import resolve_existing_or_new

        path = (
            resolve_existing_or_new(path.parent, ".zscope/snapshots", ".zscope_snapshots")
            / "user_config.state.db"
        )
    elif path.suffix.lower() == ".xlsx":
        path = path.with_suffix(".state.db")
    elif path.is_dir() or not path.suffix:
        path = path / "user_config.state.db"
    if not path.is_file():
        # No recorded answers yet: identical to a verified empty history.
        # This read-only path never creates or initializes the store.
        return hashlib.sha256().hexdigest()
    try:
        connection = sqlite3.connect(_readonly_sqlite_uri(path), uri=True)
    except sqlite3.Error:
        return None
    try:
        connection.row_factory = sqlite3.Row
        rows = connection.execute(
            "SELECT subject_key, revision, answer, origin, source_note "
            "FROM protocol_assumption_answers ORDER BY subject_key, revision"
        ).fetchall()
    except sqlite3.Error:
        # The store exists but its answer history cannot be verified —
        # a corrupt database, an unknown schema or a failed read is a
        # miss, never an assumed empty answer history.
        return None
    finally:
        connection.close()
    digest = hashlib.sha256()
    for row in rows:
        digest.update(
            _canonical_json(
                {
                    "subject_key": str(row["subject_key"]),
                    "revision": int(row["revision"]),
                    "answer": str(row["answer"]),
                    "origin": str(row["origin"]),
                    "source_note": str(row["source_note"]),
                }
            ).encode("utf-8")
        )
    return digest.hexdigest()


def _file_digest(path: Path) -> Optional[str]:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def compute_plan_fingerprint(
    plan: Any,
    config: Any,
    *,
    semantics_by_instance: Mapping[str, "InstanceSemanticsSnapshot"],
) -> Optional[str]:
    """A deterministic fingerprint of the exact current instance plan.

    Covers the precise ``(identity, build_context_id, usr, source)`` instance
    set, the entry coordinates, the candidate/validation/entry-instance/
    instance-analysis/snapshot-policy versions, the instance semantics marker,
    the enabled rule ids, and the verifiable semantic/feedback dependencies
    (the user-authored semantic workbook and the recorded business answers).
    Any dependency that cannot be verified yields ``None`` so the caller never
    reuses a completion whose premise it cannot re-establish.
    """

    instances = list(getattr(plan, "instances", []) or [])
    if not instances:
        return None
    from ..instance_semantics_context import SEMANTICS_POLICY, semantics_manifest_digest
    from ...retrieval.instance_index import instance_scope_from_entry_instance

    scopes = [instance_scope_from_entry_instance(instance) for instance in instances]
    if len({scope.identity for scope in scopes}) != len(scopes):
        return None
    if set(semantics_by_instance) != {scope.identity for scope in scopes}:
        return None
    for scope in scopes:
        snapshot = semantics_by_instance[scope.identity]
        if (
            snapshot.scope != scope
            or snapshot.authority_policy != SEMANTICS_POLICY
            or snapshot.schema != "zscope.instance-semantics.v1"
            or not snapshot.digest
        ):
            return None
    entries = sorted(
        {
            str(getattr(instance, "source", "") or "") + "::" + name
            for instance in instances
            for name in (getattr(instance, "function_names", ()) or ())
        }
    )
    project = getattr(config, "project", None)
    project_semantics_digest: Optional[str] = None
    project_semantics_path = getattr(project, "semantics_file", None)
    if project_semantics_path:
        project_semantics_digest = _file_digest(Path(str(project_semantics_path)))
        if project_semantics_digest is None:
            return None
    answers = _business_answers_digest(config)
    if answers is None:
        return None
    registry = registry_fingerprint()
    if registry is None:
        return None
    rules = getattr(config, "rules", None)
    rule_ids = sorted(str(value) for value in (getattr(rules, "enabled_ids", None) or []))
    disabled_ids = sorted(str(value) for value in (getattr(rules, "disabled_ids", None) or []))
    payload = {
        "schema": PLAN_FINGERPRINT_SCHEMA,
        **instance_versions(),
        "instance_semantics": SEMANTICS_POLICY,
        "instance_semantics_manifest": semantics_manifest_digest(semantics_by_instance),
        "registry": registry,
        "language": str(getattr(project, "language", "") or ""),
        "project_root": str(getattr(project, "project_root", "") or ""),
        "rule_ids": rule_ids,
        "disabled_rule_ids": disabled_ids,
        "project_semantics_sha256": project_semantics_digest,
        "business_answers_sha256": answers,
        "entries": entries,
        "instances": sorted(
            (
                str(getattr(instance, "identity", "") or ""),
                str(getattr(instance, "build_context_id", "") or ""),
                str(getattr(instance, "usr", "") or ""),
                str(getattr(instance, "source", "") or ""),
            )
            for instance in instances
        ),
    }
    return hashlib.sha256(_canonical_json(payload).encode("utf-8")).hexdigest()


def _snapshot_candidate_policy_version() -> str:
    from ...snapshots.policy import SNAPSHOT_CANDIDATE_POLICY_VERSION

    return str(SNAPSHOT_CANDIDATE_POLICY_VERSION)


def current_recovery_identity(
    *,
    analyzer: ParallelAnalyzer,
    job_id: str,
    input_revision: str,
    plan_fingerprint: str,
    scope: InstanceScope | None = None,
) -> "RecoveryIdentity":
    """Bind data reuse to the complete current semantic and policy inputs."""
    from .instance_results import RecoveryIdentity
    from ..instance_semantics_context import canonical_bytes, SEMANTICS_POLICY

    if scope is None:
        analyzer.require_current_instance_inputs()
    else:
        analyzer.require_current_instance_scope(scope)
    context = analyzer._instance_semantics_context
    registry = registry_fingerprint()
    if context is None or registry is None or not all((job_id, input_revision, plan_fingerprint)):
        raise ValueError("instance_recovery_dependencies_unverifiable")
    return RecoveryIdentity(
        job_id=job_id,
        input_revision=input_revision,
        plan_fingerprint=plan_fingerprint,
        versions=tuple(sorted(instance_versions().items())),
        registry_digest=hashlib.sha256(canonical_bytes(registry)).hexdigest(),
        semantics_policy=SEMANTICS_POLICY,
        semantics_digest=context.manifest_digest(),
        dependency_digest=context.recovery_dependency_digest,
    )


def _instance_payload(instance: Any) -> Dict[str, Any]:
    return {
        "identity": str(getattr(instance, "identity", "") or ""),
        "usr": str(getattr(instance, "usr", "") or ""),
        "source": str(getattr(instance, "source", "") or ""),
        "function_names": [str(name) for name in (getattr(instance, "function_names", ()) or ())],
    }


def instance_work_items(plan: Any) -> List[Dict[str, Any]]:
    """One work item per scheduled compile instance."""

    items: List[Dict[str, Any]] = []
    for instance in list(getattr(plan, "instances", []) or []):
        identity = str(getattr(instance, "identity", "") or "")
        if not identity:
            continue
        items.append(
            {
                "kind": WORK_KIND_INSTANCE,
                "scope_key": identity,
                "build": str(getattr(instance, "build_context_id", "") or "") or None,
                "payload": _instance_payload(instance),
            }
        )
    return items


def validation_work_item(*, identities: List[str]) -> Dict[str, Any]:
    """The single scan-level validation item, keyed to the analyzed set."""

    ordered = sorted(str(value) for value in identities)
    identities_digest = hashlib.sha256(
        json.dumps(ordered, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    payload: Dict[str, Any] = {
        "identity_count": len(ordered),
        "identities_sha256": identities_digest,
    }
    # Keep inline identities for small scans for readability/backward compatibility,
    # while guaranteeing large scans (1,000+ entries) stay well under work_queue._MAX_PAYLOAD_CHARS.
    if len(ordered) <= 64:
        payload["identities"] = ordered
    return {
        "kind": WORK_KIND_VALIDATION,
        "scope_key": "scan-validation",
        "build": None,
        "payload": payload,
    }


def checkpoint_work_item() -> Dict[str, Any]:
    return {
        "kind": WORK_KIND_CHECKPOINT,
        "scope_key": "scan-checkpoint",
        "build": None,
        "payload": {},
    }


def persist_checkpoint(
    run_dir: Path | str,
    payload: Dict[str, Any],
    *,
    store_path: Optional[Path | str] = None,
    job_id: str = "",
    run_id: str = "",
    owner_token: str = "",
    input_revision: str = "",
    plan_fingerprint: str = "",
    input_current_guard: Optional[Callable[[], None]] = None,
    runtime_outputs: Optional[Any] = None,
) -> Optional[Path]:
    """Publish the immutable completion file and its bound SQL receipt.

    The file lives inside the *producer's own run directory* under a
    run-independent name, is published atomically, and is co-signed by
    ``append_bound_event``: the store re-checks the current job/run/owner/input
    binding inside the same transaction that records the receipt, so a receipt
    can never outlive the attempt that produced it.  Any failure leaves the
    checkpoint unpublished (the caller keeps the item unresolved).
    """

    if (
        not job_id
        or not run_id
        or not owner_token
        or not input_revision
        or store_path is None
        or not plan_fingerprint
    ):
        return None
    from ...retrieval.code_index import _JobRuntimeOutputs

    if runtime_outputs is not None and (
        not isinstance(runtime_outputs, _JobRuntimeOutputs)
        or runtime_outputs._store_path != Path(store_path)
        or runtime_outputs._job_id != job_id
        or runtime_outputs._run_id != run_id
        or runtime_outputs._owner_token != owner_token
        or runtime_outputs._run_dir != Path(run_dir)
        or runtime_outputs.input_revision != input_revision
    ):
        return None
    target = Path(run_dir) / CHECKPOINT_FILENAME
    tmp = target.with_name(target.name + ".tmp")

    class _CheckpointSizeExceeded(Exception):
        pass

    class _HashingTextWriter:
        """Stream compact UTF-8 JSON to disk while computing SHA-256 in one pass."""

        def __init__(self, binary_stream: Any, *, max_bytes: Optional[int] = None) -> None:
            self._stream = binary_stream
            self._hasher = hashlib.sha256()
            self._max_bytes = max_bytes
            self.byte_count = 0

        def write(self, text: str) -> int:
            raw = text.encode("utf-8")
            self.byte_count += len(raw)
            if self._max_bytes is not None and self.byte_count > self._max_bytes:
                raise _CheckpointSizeExceeded()
            self._hasher.update(raw)
            self._stream.write(raw)
            return len(text)

        def hexdigest(self) -> str:
            return self._hasher.hexdigest()

    class _HashingBinaryWriter:
        """Hash compressed bytes written by gzip.GzipFile directly into binary_stream."""

        def __init__(self, binary_stream: Any) -> None:
            self._stream = binary_stream
            self._hasher = hashlib.sha256()

        def write(self, data: bytes | bytearray | memoryview) -> int:
            view = memoryview(data)
            if view:
                self._hasher.update(view)
                self._stream.write(view)
            return len(view)

        def flush(self) -> None:
            self._stream.flush()

        def hexdigest(self) -> str:
            return self._hasher.hexdigest()

    document = {"schema": CHECKPOINT_SCHEMA, **payload}

    # Pre-check attempt binding and currentness before writing any bytes to disk,
    # then release the jobs.db write lock during multi-GB JSON serialization so
    # owner heartbeats are never starved (caught live on FFmpeg 6.3 GB checkpoint).
    try:
        with JobStore(store_path).bound_attempt(
            job_id=job_id,
            run_id=run_id,
            owner_token=owner_token,
            expected_input_revision=input_revision,
        ) as job:
            if job.get("run_dir") != str(Path(run_dir)) or Path(run_dir).resolve() != Path(run_dir):
                return None
        if input_current_guard is not None:
            input_current_guard()
        target.parent.mkdir(parents=True, exist_ok=True)
        try:
            with tmp.open("wb") as binary_stream:
                writer = _HashingTextWriter(
                    binary_stream,
                    max_bytes=_CHECKPOINT_COMPRESS_THRESHOLD_BYTES,
                )
                json.dump(
                    document,
                    writer,  # type: ignore[arg-type]
                    separators=(",", ":"),
                    ensure_ascii=False,
                )
                digest = writer.hexdigest()
        except _CheckpointSizeExceeded:
            # Large-repo checkpoints (multi-GB raw JSON on OpenSSL/FFmpeg) can
            # exhaust free disk space if left uncompressed; switch cleanly to
            # streaming gzip compression (~15-20x smaller, <1 MiB RAM overhead).
            try:
                tmp.unlink(missing_ok=True)
            except OSError:
                pass
            target = Path(run_dir) / CHECKPOINT_GZIP_FILENAME
            tmp = target.with_name(target.name + ".tmp")
            with tmp.open("wb") as binary_stream:
                raw_sink = _HashingBinaryWriter(binary_stream)
                with gzip.GzipFile(
                    filename="",
                    mode="wb",
                    fileobj=raw_sink,  # type: ignore[arg-type]
                    compresslevel=1,
                    mtime=0,
                ) as gz:
                    text_stream = io.TextIOWrapper(gz, encoding="utf-8", newline="\n")
                    try:
                        json.dump(
                            document,
                            text_stream,
                            separators=(",", ":"),
                            ensure_ascii=False,
                        )
                        text_stream.flush()
                    finally:
                        text_stream.detach()
                binary_stream.flush()
                digest = raw_sink.hexdigest()
        # Re-verify currentness outside the jobs.db lock before the millisecond
        # atomic rename fence.
        if input_current_guard is not None:
            input_current_guard()
        if isinstance(runtime_outputs, _JobRuntimeOutputs):
            # The scope rechecks this exact job/run, attempt, directory and
            # revision under its own short publication transaction.
            with runtime_outputs.writer():
                os.replace(tmp, target)
        else:
            with JobStore(store_path).bound_attempt(
                job_id=job_id,
                run_id=run_id,
                owner_token=owner_token,
                expected_input_revision=input_revision,
            ) as job:
                if job.get("run_dir") != str(Path(run_dir)) or Path(run_dir).resolve() != Path(
                    run_dir
                ):
                    tmp.unlink(missing_ok=True)
                    return None
                os.replace(tmp, target)
        if input_current_guard is not None:
            input_current_guard()
    except OSError:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        return None
    except BaseException:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    try:
        JobStore(store_path).append_bound_event(
            str(job_id),
            run_id=str(run_id),
            owner_token=str(owner_token),
            kind=CHECKPOINT_RECEIPT_KIND,
            message="instance checkpoint persisted",
            data={
                "plan_fingerprint": str(plan_fingerprint),
                "checkpoint_sha256": digest,
                "checkpoint_path": str(target),
                "input_revision": str(input_revision or ""),
            },
            expected_input_revision=str(input_revision or "") or None,
            input_current_guard=input_current_guard,
        )
    except Exception:
        logger.warning("bound checkpoint receipt was not published", exc_info=True)
        return None
    return target


def verify_bound_checkpoint(
    receipt: Mapping[str, Any],
    *,
    plan: Any,
    input_revision: str,
) -> Optional[Dict[str, Any]]:
    """Verify a trusted completion receipt's immutable file and coordinates.

    ``receipt`` comes from ``JobStore.trusted_completion`` — a real bound SQL
    receipt for this job/input/exact-plan, possibly from an earlier run.  It
    proves coordinates only, so the file is re-read here: its bytes must match
    the recorded digest, and its JSON must name the same job, the receipt's
    producer run, the same input revision and plan fingerprint, and exactly the
    current scheduled instances.  The receipt alone never authorizes a skip.
    """

    data = receipt.get("data")
    if not isinstance(data, Mapping):
        return None
    raw_path = data.get("checkpoint_path")
    digest = data.get("checkpoint_sha256")
    if not isinstance(raw_path, str) or not isinstance(digest, str):
        return None
    checkpoint_path = Path(raw_path)
    hasher = hashlib.sha256()
    magic = b""
    try:
        with checkpoint_path.open("rb") as fh:
            while True:
                chunk = fh.read(1024 * 1024)
                if not chunk:
                    break
                if len(magic) < 2:
                    magic += chunk[: 2 - len(magic)]
                hasher.update(chunk)
    except OSError:
        return None
    if hasher.hexdigest() != digest:
        return None
    try:
        if magic == b"\x1f\x8b":
            with gzip.open(checkpoint_path, "rt", encoding="utf-8") as text_fh:
                payload = json.load(text_fh)
        else:
            with checkpoint_path.open("rt", encoding="utf-8") as text_fh:
                payload = json.load(text_fh)
    except (OSError, EOFError, zlib.error, ValueError, UnicodeDecodeError):
        return None
    if not isinstance(payload, dict) or payload.get("schema") != CHECKPOINT_SCHEMA:
        return None
    if payload.get("versions") != instance_versions():
        return None
    registry = registry_fingerprint()
    if registry is None or payload.get("registry") != registry:
        return None
    if str(payload.get("job_id") or "") != str(receipt.get("job_id") or ""):
        return None
    if str(payload.get("run_id") or "") != str(receipt.get("run_id") or ""):
        return None
    if str(payload.get("plan_fingerprint") or "") != str(receipt.get("plan_fingerprint") or ""):
        return None
    if str(payload.get("input_revision") or "") != str(input_revision or ""):
        return None
    if not isinstance(payload.get("report"), dict):
        return None
    analysis = payload.get("instance_analysis")
    if not isinstance(analysis, dict):
        return None
    if str(analysis.get("status") or "") != "analyzed":
        return None
    covered = {
        str(item.get("identity") or "")
        for item in (analysis.get("instances") or [])
        if isinstance(item, dict)
    }
    wanted = {
        str(getattr(instance, "identity", "") or "")
        for instance in (getattr(plan, "instances", []) or [])
    }
    if not wanted or covered != wanted:
        return None
    if carries_confirmation_authority(analysis) or carries_confirmation_authority(
        payload.get("report")
    ):
        # Serialized confirmation/validation/proof is not current adjudication:
        # this completion cannot authorize a current confirmed finding.
        return None
    return payload


class InstanceWorkHandlers:
    """Real handlers over one shared :class:`InstanceWorkBatch`.

    ``analyzer`` is the session's ``ParallelAnalyzer``; the batch is opened
    lazily on the first analysis item so the handler construction stays cheap
    for an empty plan.  ``run_dir`` is this attempt's own run directory: the
    immutable completion file lives there and is co-signed by a bound job-store
    receipt for ``job_id``/``run_id``/``owner_token``, so only a genuine
    completion of a current attempt can ever be honoured.
    """

    def __init__(
        self,
        *,
        plan: Any,
        analyzer: ParallelAnalyzer,
        run_dir: Path | str,
        input_revision: str,
        store_path: Optional[Path | str] = None,
        job_id: str = "",
        run_id: str = "",
        owner_token: str = "",
        plan_fingerprint: str = "",
        hook: Any = None,
        snapshot_fn: Optional[Callable[[], Dict[str, Any]]] = None,
        now_fn: Callable[[], float] = time.time,
        preloaded_batch: Optional[InstanceWorkBatch] = None,
        preloaded_recovery: Optional["RecoveryIdentity"] = None,
        restored_prevalidation_plan: bool = False,
        restored_plan_producer_run_id: str = "",
    ) -> None:
        self.plan = plan
        self.analyzer = analyzer
        self.run_dir = Path(run_dir)
        self.input_revision = str(input_revision or "")
        self.store_path = Path(store_path) if store_path is not None else None
        self.job_id = str(job_id or "")
        self.run_id = str(run_id or "")
        self.owner_token = str(owner_token or "")
        self.plan_fingerprint = str(plan_fingerprint or "")
        self.hook = hook
        self._snapshot_fn = snapshot_fn
        self._now = now_fn
        self._batch: Optional[InstanceWorkBatch] = preloaded_batch
        self._init_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._fallback_lock = threading.Lock()
        self._instances_by_id = {
            item.identity: item for item in (getattr(plan, "instances", None) or ()) if item.identity
        }
        self._planned_identities = frozenset(self._instances_by_id)
        self._expected = len(self._planned_identities)
        self._prior_receipts: dict[str, TrustedInstanceResultReceipt] | None = None
        self._analyzed = len(preloaded_batch.settled_instances) if preloaded_batch is not None else 0
        self._validated = False
        self._report_payload: Optional[Dict[str, Any]] = None
        self._combined_report: Optional[Dict[str, Any]] = None
        self._checkpoint_path: Optional[Path] = None
        self._analysis_error: Optional[str] = None
        self._stopped_reason: str = ""
        self._recovery: Optional["RecoveryIdentity"] = preloaded_recovery
        self._pending_instance_completions: Dict[str, InstanceCompletionRequest] = {}
        self._restored_prevalidation_plan = bool(restored_prevalidation_plan)
        self._restored_run_ids: Dict[str, str] = (
            {
                identity: str(restored_plan_producer_run_id)
                for identity in sorted(preloaded_batch.restored_instances)
            }
            if preloaded_batch is not None
            and restored_prevalidation_plan
            and restored_plan_producer_run_id
            else {}
        )
        self._closed_recovery_summary: Optional[Dict[str, Any]] = None

    # -- public -------------------------------------------------------------

    def handlers(self) -> Dict[str, Callable[[ClaimedWork], HandlerOutcome]]:
        return {
            WORK_KIND_INSTANCE: self.handle_instance_analysis,
            WORK_KIND_VALIDATION: self.handle_validation,
            WORK_KIND_CHECKPOINT: self.handle_checkpoint,
        }

    @property
    def report_payload(self) -> Optional[Dict[str, Any]]:
        return self._report_payload

    @property
    def checkpoint_path(self) -> Optional[Path]:
        return self._checkpoint_path

    @property
    def analysis_error(self) -> Optional[str]:
        return self._analysis_error

    @property
    def recovery_summary(self) -> Dict[str, Any]:
        batch = self._batch
        if batch is None and self._closed_recovery_summary is not None:
            closed_summary = json.loads(json.dumps(self._closed_recovery_summary))
            if not isinstance(closed_summary, dict):
                raise ValueError("instance_recovery_summary_not_mapping")
            return closed_summary
        restored = sorted(batch.restored_instances) if batch is not None else []
        executed = sorted(batch.executed_instances) if batch is not None else []
        analyzed = sorted(batch.settled_instances) if batch is not None else []
        return {
            "planned_instances": self._expected,
            "restored_instances": len(restored),
            "executed_instances": len(executed),
            "analyzed_instances": len(analyzed),
            "restored_identities": restored,
            "executed_identities": executed,
            "analyzed_identities": analyzed,
            "restored_from_run_ids": sorted(set(self._restored_run_ids.values())),
            "restored_instance_runs": dict(sorted(self._restored_run_ids.items())),
            "prevalidation_plan_restored": self._restored_prevalidation_plan,
            "current_validation_state": (
                batch.validation_state if batch is not None else "NOT_STARTED"
            ),
        }

    def release(self) -> None:
        """Release an open batch that never reached its checkpoint."""

        with self._state_lock:
            batch = self._batch
            self._closed_recovery_summary = self.recovery_summary
            self._batch = None
        if batch is None:
            return
        try:
            self.analyzer.abandon_instance_batch(batch)
        except Exception:
            logger.warning("could not release the stopped instance batch", exc_info=True)

    # -- handlers -----------------------------------------------------------

    def handle_instance_analysis(self, work: ClaimedWork) -> HandlerOutcome:
        stopped = self._stop_reason(work)
        if stopped:
            return WorkDefer(reason=f"{_STOP_REASON_PREFIX}{stopped}")
        try:
            batch = self._ensure_batch()
            stopped = self._stop_reason(work)
            if stopped:
                return WorkDefer(reason=f"{_STOP_REASON_PREFIX}{stopped}")
            context = self.analyzer._instance_semantics_context
            if context is None:
                raise ValueError("instance_result_bound_context_missing")
            scope = context.scopes[work.scope_key]
            if work.build is not None and work.build != scope.build_context_id:
                raise ValueError("instance_result_claim_build_mismatch")
            guard = partial(self._require_current_recovery, scope=scope)
            guard()
            with batch.admission_lock:
                request = self._pending_instance_completions.get(work.scope_key)
            if request is None:
                request = self._prepare_instance_completion(batch, scope, guard)
                with batch.admission_lock:
                    self._pending_instance_completions[work.scope_key] = request
        except CancellationError as exc:
            # A window/cancel that reached the real analyzer is a stop, not a
            # verdict: the item stays unresolved instead of being completed.
            return WorkDefer(reason=f"{_STOP_REASON_PREFIX}{exc}")
        except Exception as exc:  # a real failure stays a bounded deferral
            cause = exc.__cause__
            cause_suffix = f" ({type(cause).__name__}: {cause})" if cause is not None else ""
            self._analysis_error = f"{type(exc).__name__}: {exc}{cause_suffix}"
            logger.warning(
                "instance analysis error for %s: %s",
                work.scope_key,
                self._analysis_error,
                exc_info=True,
            )
            return WorkDefer(reason=f"instance_analysis_error:{self._analysis_error}")
        stopped = self._stop_reason(work)
        if stopped:
            return WorkDefer(reason=f"{_STOP_REASON_PREFIX}{stopped}")
        detail = {"identity": work.scope_key, "mode": request.mode}
        return WorkComplete(
            detail=detail,
            instance_completion=request,
            settlement_discoveries=partial(self._validation_child, work.scope_key, detail),
        )

    def _validation_child(self, identity: str, detail: dict[str, Any]) -> list[dict[str, Any]]:
        # Called by the single settlement writer just before the queue
        # transaction. A rejected/expired claim never advances this barrier.
        detail["settled_instances_before_ack"] = self._analyzed
        if self._remaining_planned_instances(identity):
            return []
        return [validation_work_item(identities=list(self._planned_identities))]

    def _require_current_recovery(self, scope: InstanceScope | None = None) -> None:
        actual = current_recovery_identity(
            analyzer=self.analyzer,
            job_id=self.job_id,
            input_revision=self.input_revision,
            plan_fingerprint=self.plan_fingerprint,
            scope=scope,
        )
        with self._state_lock:
            if self._recovery is None:
                self._recovery = actual
            elif actual != self._recovery:
                raise ValueError("instance_recovery_identity_no_longer_current")

    def _prior_receipt(
        self, current, context, identity: str
    ) -> TrustedInstanceResultReceipt | None:
        """Look up the frozen plan once, before this attempt starts adding receipts.

        These are hints only. The artifact and exact key are still verified at
        use, and the Store rechecks the latest trusted receipt at settlement.
        """
        from .instance_results import ExpectedInstance, InstanceKey

        with self._init_lock:
            if self._prior_receipts is None:
                assert self.store_path is not None and self._recovery is not None
                expected = tuple(
                    ExpectedInstance(
                        InstanceKey(item.identity, item.build_context_id, item.usr, item.source),
                        context.snapshots[item.identity].digest,
                    )
                    for item in self._instances_by_id.values()
                    if item.identity in context.snapshots
                )
                receipts = JobStore(self.store_path).trusted_instance_results(
                    current=current, expected=self._recovery, instances=expected
                )
                self._prior_receipts = {receipt.instance.identity: receipt for receipt in receipts}
            return self._prior_receipts.get(identity)

    def _prepare_instance_completion(
        self, batch: InstanceWorkBatch, scope: InstanceScope, guard: Callable[[], None]
    ) -> InstanceCompletionRequest:
        from .instance_results import (
            CurrentAttempt,
            ExpectedInstance,
            InstanceKey,
            PreparedInstanceResult,
            RecoveryAccepted,
            RecoveryMiss,
            _encode_instance_result,
            verify_instance_result,
        )

        assert self._recovery is not None
        identity = scope.identity
        instance = self._instances_by_id[identity]
        key = InstanceKey(
            instance.identity, instance.build_context_id, instance.usr, instance.source
        )
        context = self.analyzer._instance_semantics_context
        if context is None or self.store_path is None:
            raise ValueError("instance_result_bound_context_missing")
        semantics = context.snapshot(scope)
        current = CurrentAttempt(
            self.job_id, self.run_id, self.owner_token, self.input_revision, self.run_dir
        )
        expected_instance = ExpectedInstance(key, semantics.digest)
        receipt = self._prior_receipt(current, context, identity)
        if receipt is not None:
            admitted = verify_instance_result(
                receipt, expected=self._recovery, instance=expected_instance
            )
            if isinstance(admitted, RecoveryAccepted):
                try:
                    self.analyzer.restore_instance_result(batch, admitted=admitted)
                except (ValueError, TypeError, KeyError) as exc:
                    logger.debug("instance recovery projection rejected for %s: %s", identity, exc)
                else:
                    return InstanceCompletionRequest(
                        current=current,
                        expected=self._recovery,
                        instance=key,
                        semantics_digest=semantics.digest,
                        mode="restored",
                        prepared=None,
                        restored_receipt=receipt,
                        input_current_guard=guard,
                        accept_settlement=self.accept_instance_settlement,
                    )
        # Completed builds only attach metadata to existing project results.
        # Serialize the legacy fallback that can mutate the ledger.
        static = getattr(self.analyzer, "_fast_static_scan_state", {})
        projected = static.get("activated") and scope.build_context_id in static.get(
            "completed_build_contexts", ()
        )
        with nullcontext() if projected else self._fallback_lock:
            self.analyzer.run_instance_batch(batch, [identity])
        # Only the collection/export projection shares a read-only pass.
        # The artifact writer and each durable queue/receipt boundary recheck.
        with input_validation_pass():
            self.analyzer.require_instance_collection_closed(batch, identity=identity)
            exported = self.analyzer.export_instance_result(
                batch,
                identity=identity,
                recovery=self._recovery,
                producer_run_id=self.run_id,
            )
        prepared: Optional[PreparedInstanceResult] = None
        if not isinstance(exported, RecoveryMiss):
            from ...retrieval.code_index import _JobRuntimeOutputs

            runtime_outputs = getattr(context.code_index, "_job_runtime_outputs", None)
            if isinstance(runtime_outputs, _JobRuntimeOutputs):
                encoded = runtime_outputs.prepare_result(exported)
            else:
                guard()
                staged = _encode_instance_result(exported, producer_run_dir=self.run_dir)
                with JobStore(self.store_path).bound_attempt(
                    job_id=self.job_id,
                    run_id=self.run_id,
                    owner_token=self.owner_token,
                    expected_input_revision=self.input_revision,
                ) as job:
                    if job.get("run_dir") != str(self.run_dir):
                        raise ValueError("instance_result_physical_run_directory_mismatch")
                    encoded = staged if isinstance(staged, RecoveryMiss) else staged.publish()
                guard()
            if isinstance(encoded, PreparedInstanceResult):
                prepared = encoded
        return InstanceCompletionRequest(
            current=current,
            expected=self._recovery,
            instance=key,
            semantics_digest=semantics.digest,
            mode="executed",
            prepared=prepared,
            restored_receipt=None,
            input_current_guard=guard,
            accept_settlement=self.accept_instance_settlement,
        )

    def accept_instance_settlement(self, ack: InstanceSettlementAck) -> None:
        """Only the scheduler's committed queue acknowledgement changes P/R/E."""
        batch = self._require_batch()
        with batch.admission_lock:
            request = self._pending_instance_completions.get(ack.identity)
            if (
                ack.committed is not True
                or ack.mode not in {"restored", "executed"}
                or request is None
                or request.mode != ack.mode
            ):
                raise ValueError("instance_settlement_ack_mismatch")
            if ack.mode == "restored" and request.restored_receipt is None:
                raise ValueError("instance_restored_ack_receipt_missing")
            chosen = (
                batch.restored_instances if ack.mode == "restored" else batch.executed_instances
            )
            other = batch.executed_instances if ack.mode == "restored" else batch.restored_instances
            if ack.identity in other:
                raise ValueError("instance_settlement_modes_overlap")
            chosen.add(ack.identity)
            if ack.mode == "restored":
                assert request.restored_receipt is not None
                self._restored_run_ids[ack.identity] = request.restored_receipt.producer_run_id
            batch.settled_instances.add(ack.identity)
            if batch.settled_instances != batch.restored_instances | batch.executed_instances:
                raise ValueError("instance_settlement_partition_invalid")
            self._analyzed = len(batch.settled_instances)
            # The durable receipt owns the encoded result after the acknowledgement.
            del self._pending_instance_completions[ack.identity]

    def _stop_reason(self, work: ClaimedWork) -> str:
        """A real stop signalled on the claimed item or the shared analyzer."""

        if work.cancellation.is_cancelled():
            return work.cancellation.reason or "cancelled"
        token = self.analyzer.cancellation_token
        if token is not None and token.is_cancelled():
            return token.reason or "cancelled"
        return ""

    def _remaining_planned_instances(self, current_identity: str) -> int:
        """The frozen plan minus acknowledged P and this uncommitted claim.

        This route has no dynamic instance discovery. P is updated solely
        after a real settlement acknowledgement, so a missing/truncated queue
        snapshot cannot lose the final validation child or invent completion.
        """
        batch = self._require_batch()
        with batch.admission_lock:
            planned = self._planned_identities
            if current_identity not in planned or not batch.settled_instances <= planned:
                raise ValueError("instance_completion_not_in_frozen_plan")
            return len(planned) - len(batch.settled_instances) - (current_identity not in batch.settled_instances)

    def handle_validation(self, work: ClaimedWork) -> HandlerOutcome:
        stopped = self._stop_reason(work)
        if stopped:
            return WorkDefer(reason=f"{_STOP_REASON_PREFIX}{stopped}")
        batch = self._ensure_batch()
        self._note_phase("validating_instances")
        try:
            wanted = {item.identity for item in batch.instances}
            if (
                batch.settled_instances != wanted
                or batch.restored_instances & batch.executed_instances
            ):
                raise ValueError("instance_validation_analysis_set_incomplete")
            self.analyzer.require_current_instance_inputs()
            if not self._restored_prevalidation_plan:
                self._publish_prevalidation_plan(batch)
            self.analyzer.validation_run = self._validation_run()
            try:
                with bind_cancellation_token(work.cancellation):
                    self.analyzer.validate_instance_batch(batch)
            finally:
                self.analyzer.validation_run = None
        except CancellationError as exc:
            return WorkDefer(reason=f"{_STOP_REASON_PREFIX}{exc}")
        except Exception as exc:
            self._analysis_error = f"{type(exc).__name__}: {exc}"
            return WorkDefer(reason=f"instance_validation_error:{self._analysis_error}")
        self._validated = True
        return WorkComplete(detail={"validated": True}, discoveries=[checkpoint_work_item()])

    def _record_prevalidation_skip(self, miss: Any) -> None:
        """Keep degraded recovery observable without failing the current scan."""
        from .prevalidation_plan import PREVALIDATION_SKIPPED_EVENT_KIND, PreValidationPlanMiss
        from .store import JobStore

        assert self.store_path is not None
        data: dict[str, Any] = {"status": "skipped", "fallback": "standard_recovery"}
        if isinstance(miss, PreValidationPlanMiss) and miss.limit_bytes is not None:
            data.update(reason=miss.reason, observed_bytes=miss.observed_bytes, limit_bytes=miss.limit_bytes)
            kind = "压缩后" if "compressed" in miss.reason else "原始"
            # Streaming stops at the first over-budget chunk, before the final size is known.
            cause = f"{kind}数据已达 {miss.observed_bytes:,} 字节，超过 {miss.limit_bytes:,} 字节上限"
        elif isinstance(miss, PreValidationPlanMiss) and miss.reason.startswith("unsupported_scan_depth:"):
            data["reason"] = "unsupported_scan_depth"
            cause = "当前扫描模式不支持验证前快速恢复"
        else:
            data["reason"] = "plan_unavailable"
            cause = "导出或保存失败，请查看作业日志"
            logger.warning("[prevalidation-plan] %s", getattr(miss, "reason", "plan_unavailable"))
        message = f"未保存验证前快速恢复计划。{cause}。本轮扫描继续，续跑时将按常规流程核对已有进度，可能需要重算。"
        logger.warning("[prevalidation-plan] %s", message)
        JobStore(self.store_path).append_bound_event(
            self.job_id, run_id=self.run_id, owner_token=self.owner_token,
            kind=PREVALIDATION_SKIPPED_EVENT_KIND, message=message, data=data,
            expected_input_revision=self.input_revision,
            input_current_guard=self._require_current_recovery,
        )

    def _publish_prevalidation_plan(self, batch: InstanceWorkBatch) -> None:
        """Persist a bound neutral pre-validation plan before validation mutates the ledger."""
        if self.store_path is None or not all(
            (self.job_id, self.run_id, self.owner_token, self.input_revision, self.plan_fingerprint)
        ):
            return
        from .prevalidation_plan import (
            PREVALIDATION_PLAN_EVENT_KIND,
            PreValidationPlanPayload,
            PreparedPreValidationPlan,
            prepare_prevalidation_plan,
            recovery_identity_to_dict,
        )
        from .store import JobStore
        from ...retrieval.code_index import _JobRuntimeOutputs

        started = time.monotonic()
        exported: Any = None
        encoded: Any = None
        try:
            self._require_current_recovery()
            assert self._recovery is not None
            exported = self.analyzer.export_prevalidation_plan(
                batch,
                recovery=self._recovery,
                producer_run_id=self.run_id,
                detach_records=False,
            )
            if not isinstance(exported, PreValidationPlanPayload):
                self._record_prevalidation_skip(exported)
                return
            context = self.analyzer._instance_semantics_context
            runtime_outputs = (
                getattr(context.code_index, "_job_runtime_outputs", None)
                if context is not None
                else None
            )
            if isinstance(runtime_outputs, _JobRuntimeOutputs) and runtime_outputs._active:
                encoded = runtime_outputs.prepare_prevalidation_plan(exported)
            else:
                encoded = prepare_prevalidation_plan(exported, producer_run_dir=self.run_dir)
            if not isinstance(encoded, PreparedPreValidationPlan):
                self._record_prevalidation_skip(encoded)
                return
            JobStore(self.store_path).append_bound_event(
                self.job_id,
                run_id=self.run_id,
                owner_token=self.owner_token,
                kind=PREVALIDATION_PLAN_EVENT_KIND,
                message=(
                    f"persisted neutral pre-validation plan "
                    f"({encoded.entry_result_count} instances, {encoded.record_count} records)"
                ),
                data={
                    "job_id": self.job_id,
                    "producer_run_id": self.run_id,
                    "input_revision": self.input_revision,
                    "plan_fingerprint": self.plan_fingerprint,
                    "artifact_path": str(encoded.artifact_path),
                    "content_sha256": encoded.content_sha256,
                    "compressed_sha256": encoded.compressed_sha256,
                    "raw_byte_count": encoded.raw_byte_count,
                    "compressed_byte_count": encoded.compressed_byte_count,
                    "recovery_identity_digest": encoded.recovery_identity_digest,
                    "recovery_identity": recovery_identity_to_dict(self._recovery),
                    "record_count": encoded.record_count,
                    "entry_result_count": encoded.entry_result_count,
                },
                expected_input_revision=self.input_revision,
                input_current_guard=self._require_current_recovery,
            )
            logger.info(
                "[prevalidation-plan] persisted instances=%d records=%d compressed_kb=%.1f elapsed=%.2fs",
                encoded.entry_result_count,
                encoded.record_count,
                encoded.compressed_byte_count / 1024.0,
                time.monotonic() - started,
            )
        except Exception:
            logger.warning(
                "Could not persist neutral pre-validation plan; continuing without fast-resume snapshot",
                exc_info=True,
            )
        finally:
            exported = None
            encoded = None
            import gc
            from ..validation_memory import maybe_trim_allocator

            gc.collect()
            maybe_trim_allocator()

    def _validation_run(self) -> ValidationRun | None:
        if self.store_path is None or not all((
            self.job_id, self.run_id, self.owner_token, self.input_revision,
        )):
            return None
        from .fingerprint import validation_input_sha256

        store = JobStore(self.store_path)
        validation_input = ""
        try:
            job = store.get_job(self.job_id)
            components = job.get("input_components_json") if isinstance(job, dict) else None
            if isinstance(components, dict) and components:
                validation_input = validation_input_sha256(
                    components,
                    config=getattr(getattr(self, "analyzer", None), "base_config", None),
                )
        except Exception:
            validation_input = ""
        report = getattr(self.hook, "note_validation_progress", None)
        return ValidationRun(
            store.db_path.parent,
            job_id=self.job_id,
            run_id=self.run_id,
            input_revision=self.input_revision,
            fence=lambda: store.bound_attempt(
                job_id=self.job_id, run_id=self.run_id, owner_token=self.owner_token,
                expected_input_revision=self.input_revision,
            ),
            report_progress=report if callable(report) else lambda _progress: None,
            validation_input_sha256=validation_input,
        )

    def handle_checkpoint(self, work: ClaimedWork) -> HandlerOutcome:
        stopped = self._stop_reason(work)
        if stopped:
            return WorkDefer(reason=f"{_STOP_REASON_PREFIX}{stopped}")
        batch = self._ensure_batch()
        if batch.validation_state != "DONE":
            return WorkDefer(reason="checkpoint_current_validation_not_done")
        self.analyzer.require_current_instance_inputs()
        self.analyzer.release_validation_scratch()
        report = self.analyzer.finish_instance_batch(batch)
        payload = report.to_payload()
        payload["instance_recovery"] = self.recovery_summary
        self._report_payload = payload
        self._note_phase("checkpointing")
        results = self.analyzer.last_instance_results()
        combined = self.analyzer.generate_combined_report(results, None)
        self._combined_report = combined
        from ...retrieval.code_index import _JobRuntimeOutputs

        runtime_outputs = getattr(self.analyzer.code_index, "_job_runtime_outputs", None)
        markdown_path = self.run_dir / "instance-report.md"
        if isinstance(runtime_outputs, _JobRuntimeOutputs):
            with runtime_outputs.staged_reports([markdown_path]) as staged:
                markdown = self.analyzer.generate_combined_markdown_report(
                    results, staged[markdown_path]
                )
        else:
            markdown = self.analyzer.generate_combined_markdown_report(results, markdown_path)
        registry = registry_fingerprint()
        if registry is None:
            # Without a verifiable contract/registry dependency the completion
            # cannot authorize a later reuse.
            return WorkDefer(reason="checkpoint_registry_unverifiable")
        self._checkpoint_path = persist_checkpoint(
            self.run_dir,
            {
                "job_id": self.job_id,
                "run_id": self.run_id,
                "input_revision": self.input_revision,
                "plan_fingerprint": self.plan_fingerprint,
                "versions": instance_versions(),
                "registry": registry,
                "analyzed_instances": payload.get("analyzed_instances"),
                "instance_scope_complete": payload.get("instance_scope_complete"),
                "scan_coverage_complete": payload.get("scan_coverage_complete"),
                "checkpointed_at": self._now(),
                # The coverage payload is projected from the verified ledger; the
                # combined report is captured verbatim so a later run of the same
                # exact plan reproduces the findings without re-analyzing them.
                "instance_analysis": payload,
                "markdown": markdown,
                "report": combined,
            },
            store_path=self.store_path,
            job_id=self.job_id,
            run_id=self.run_id,
            owner_token=self.owner_token,
            input_revision=self.input_revision,
            plan_fingerprint=self.plan_fingerprint,
            input_current_guard=self._require_current_recovery,
            runtime_outputs=runtime_outputs,
        )
        detail = {
            "analyzed_instances": payload.get("analyzed_instances"),
            "checkpoint": str(self._checkpoint_path) if self._checkpoint_path else None,
        }
        if self._checkpoint_path is None:
            # The checkpoint record is the completion evidence; without it the
            # item stays unresolved instead of pretending the run finished.
            return WorkDefer(reason="checkpoint_not_persisted")
        return WorkComplete(detail=detail)

    # -- internals ----------------------------------------------------------

    def _ensure_batch(self) -> InstanceWorkBatch:
        with self._init_lock:
            with self._state_lock:
                if self._closed_recovery_summary is not None:
                    raise CancellationError("instance_batch_closed")
                batch = self._batch
            if batch is None:
                batch = self.analyzer.open_instance_batch(self.plan)
                # A stop can abandon the workers while the initial project
                # data is still loading. Never reopen a released lifetime.
                with self._state_lock:
                    closed = self._closed_recovery_summary is not None
                    if not closed:
                        self._batch = batch
                if closed:
                    self.analyzer.abandon_instance_batch(batch)
                    raise CancellationError("instance_batch_closed")
                self._note_phase("analyzing_instances")
            return batch

    def _require_batch(self) -> InstanceWorkBatch:
        return self._ensure_batch()

    def _note_phase(self, phase: str) -> None:
        note = getattr(self.hook, "note_phase", None)
        if callable(note):
            note(phase)
