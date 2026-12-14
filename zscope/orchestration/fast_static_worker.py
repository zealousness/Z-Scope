"""Bounded spawn workers for exact, single-TU static candidate generation."""

from __future__ import annotations

import gc
import hashlib
import logging
import multiprocessing
import os
import pickle
import signal
import time
import zlib
from collections import Counter, OrderedDict
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from contextlib import suppress
from copy import deepcopy
from dataclasses import dataclass, replace
from multiprocessing.connection import Connection
from multiprocessing.process import BaseProcess
from pathlib import Path
from queue import Empty, SimpleQueue
from threading import Event
from typing import Any, Callable, Generator, Iterator, Mapping, Sequence, cast

from ..common.cancellation import CancellationToken
from ..config.config import (
    AnalysisConfig,
    IndexingConfig,
    LLMConfig,
    ProjectConfig,
    RulesConfig,
    ZScopeConfig,
)
from ..config.function_entry import FunctionEntry
from ..core.analysis.analyzer import Analyzer
from ..core.candidates.decision_facts import DecisionFactGraphCache
from ..retrieval.build_context import input_validation_pass
from ..retrieval.clang_backend import ClangBackend
from ..retrieval.code_index import CodeIndex
from ..retrieval.indexing_runtime import (
    FAST_STATIC_HEADROOM_MB,
    FAST_STATIC_RESERVATION_MB,
    resource_limits,
)
from ..retrieval.instance_index import InstanceScope
from ..retrieval.knowledge_db import KnowledgeDB
from ..retrieval.unified_backend import UnifiedBackend
from ..rules.extensions import preflight_rules
from ..semantics.instance_semantics import FrozenJSON, _materialize_effect_payload
from .fast_static_build import (
    FastStaticBuildRunner,
    build_telemetry,
    maybe_unlinked_factory_view,
    unlinked_occurrences,
)
from .fast_static_routes import RouteRows

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class WorkerInitConfig:
    project: ProjectConfig
    indexing: IndexingConfig
    analysis: AnalysisConfig
    rules: RulesConfig
    effective_rules_sha256: str
    database: Path
    source_root: Path
    compile_commands: Path | None
    include_paths: tuple[Path, ...]
    exclude_paths: tuple[Path, ...]
    cache_root: Path | None
    revision: str
    capabilities: dict[str, dict[str, Any]]
    svf_available: bool

    @classmethod
    def from_scan(
        cls, config: ZScopeConfig, index: Any, cache_root: Path | None, *, revision: str = ""
    ) -> WorkerInitConfig | None:
        # Python providers may keep process-local state. Execute them in the
        # existing order and process, even when the machine has spare capacity.
        if (
            type(index) is not CodeIndex
            or config.rules.providers
            or index._backend_index_fallback
            or index.backend_name != config.indexing.backend
            or index.project_root.resolve() != config.project.project_root.resolve()
        ):
            return None
        backend = index.backend
        if type(backend) not in (ClangBackend, UnifiedBackend):
            return None
        database = getattr(backend, "db", None)
        if type(database) is not KnowledgeDB or not database._db_path.is_file():
            return None
        return cls(
            config.project,
            config.indexing,
            config.analysis,
            config.rules,
            config.effective_rules.provenance.effective_sha256,
            database._db_path.resolve(),
            index.source_root,
            index.compile_commands_path,
            tuple(index.include_paths),
            tuple(index.exclude_paths),
            cache_root,
            revision,
            index.capability_status(),
            isinstance(backend, UnifiedBackend)
            and backend._svf_ran
            and backend._svf_available
            and backend._svf is not None,
        )


@dataclass(frozen=True)
class BuildTask:
    scope: dict[str, Any]
    entries: tuple[tuple[FunctionEntry, dict[str, Any]], ...]
    effect_payload: FrozenJSON
    gap_usrs: tuple[str, ...]
    link_receipts: tuple[Mapping[str, Any], ...]
    effect_digest: bytes = b""


@dataclass
class BuildResult:
    build_context_id: str
    merged_candidates: list[dict[str, Any]]
    telemetry: dict[str, Any]
    validation_scopes: list[dict[str, Any]]
    seen_units: set[str]
    observed_system_interfaces: set[str]
    used_status_link_targets: set[str]
    occurrence_counts: Counter[tuple[str, str, str]]
    unlinked_factory_hit: bool


def scope_from_payload(payload: Mapping[str, Any]) -> InstanceScope:
    return InstanceScope(
        build_context_id=payload["build_context_id"],
        usr=payload["usr"],
        identity=payload["identity"],
        source=payload["source"],
        function_names=tuple(payload["function_names"]),
        selected_by=payload["selected_by"],
    )


@dataclass(frozen=True)
class RouteRequest:
    function_names: set[str]


class _EffectTransfer:
    """Compress unique effects and send references to recently transferred payloads."""

    def __init__(self) -> None:
        self.payloads: OrderedDict[bytes, FrozenJSON] = OrderedDict()

    def _remember(self, digest: bytes, payload: FrozenJSON) -> None:
        self.payloads[digest] = payload
        self.payloads.move_to_end(digest)
        if len(self.payloads) > 4:
            self.payloads.popitem(last=False)

    def pack(self, task: BuildTask) -> BuildTask:
        digest = hashlib.sha256(task.effect_payload).digest()
        compressed = b"" if digest in self.payloads else zlib.compress(task.effect_payload, 1)
        self._remember(digest, FrozenJSON(b""))
        return replace(task, effect_payload=FrozenJSON(compressed), effect_digest=digest)

    def unpack(self, task: BuildTask) -> FrozenJSON:
        payload = (
            FrozenJSON(zlib.decompress(task.effect_payload))
            if task.effect_payload
            else self.payloads[task.effect_digest]
        )
        self._remember(task.effect_digest, payload)
        return payload


class _WorkerCodeIndex(CodeIndex):
    capabilities: dict[str, dict[str, Any]]
    _navigation_ready = False

    def capability_status(self) -> dict[str, dict[str, Any]]:
        return self.capabilities

    def _ensure_navigation(self) -> None:
        # Only builds that reconstruct a candidate from navigation need the
        # full lookup projection. The attached backend only reads SQLite.
        if not self._navigation_ready:
            self._build_index()
            self._navigation_ready = True

    def get_function_impl(self, *args: Any, **kwargs: Any) -> Any:
        self._ensure_navigation()
        return super().get_function_impl(*args, **kwargs)

    def find_function_identities(self, *args: Any, **kwargs: Any) -> Any:
        self._ensure_navigation()
        return super().find_function_identities(*args, **kwargs)

    def find_function_infos(self, *args: Any, **kwargs: Any) -> Any:
        self._ensure_navigation()
        return super().find_function_infos(*args, **kwargs)


def _failed_build(_build: str, exc: Exception) -> None:
    raise exc


def _worker_main(channel: Connection, init: WorkerInitConfig) -> None:
    if os.name == "posix":
        os.setsid()
    config = ZScopeConfig(
        llm=LLMConfig(),
        llms={},
        project=init.project,
        indexing=init.indexing,
        analysis=init.analysis,
        rules=init.rules,
    )
    if preflight_rules(config).provenance.effective_sha256 != init.effective_rules_sha256:
        raise ValueError("worker_effective_rules_changed")
    database = KnowledgeDB(str(init.database), read_only=True)
    backend = (
        UnifiedBackend.attach_readonly(
            database,
            source_root=init.source_root,
            project_root=init.project.project_root,
            svf_available=init.svf_available,
        )
        if init.indexing.backend == "unified"
        else ClangBackend.attach_readonly(database, source_path=init.source_root)
    )
    index = _WorkerCodeIndex(
        init.project.project_root,
        init.compile_commands,
        source_root=init.source_root,
        indexing_config=init.indexing,
        include_paths=init.include_paths,
        exclude_paths=init.exclude_paths,
        backend=backend,
        wait_for_cpg=False,
    )
    index.capabilities = init.capabilities
    index._index_ready = True
    effects = _EffectTransfer()
    decision_cache = DecisionFactGraphCache()
    route_requested = False

    def request_routes(_entries: Any, names: set[str]) -> RouteRows:
        nonlocal route_requested
        channel.send(RouteRequest(names))
        route_requested = True
        return {}

    def receive_routes() -> RouteRows:
        nonlocal route_requested
        result = channel.recv()
        route_requested = False
        return cast(RouteRows, result)

    cancellation = CancellationToken()
    try:
        database._conn.execute("SELECT 1")
        with channel:
            channel.send("ready")
            processed = 0
            source_cache: dict[Path, str] = {}
            bytes_cache: dict[Path, bytes] = {}
            while True:
                try:
                    task = channel.recv()
                except EOFError:
                    return
                try:
                    result = _run_build(
                        config,
                        index,
                        cancellation,
                        init.cache_root,
                        task,
                        effects.unpack(task),
                        source_cache,
                        bytes_cache,
                        init.revision,
                        decision_cache,
                        request_routes,
                        receive_routes,
                    )
                except (OSError, EOFError):
                    raise
                except Exception:
                    logger.debug("[fast-static] worker build needs owner replay", exc_info=True)
                    result = None
                if route_requested:
                    receive_routes()
                channel.send(
                    zlib.compress(pickle.dumps(result, protocol=pickle.HIGHEST_PROTOCOL), 1)
                    if result is not None
                    else None
                )
                del result, task
                processed += 1
                if processed % 50 == 0:
                    source_cache.clear()
                    bytes_cache.clear()
                    gc.collect()
    except (BrokenPipeError, EOFError):
        # The owner stopped while this worker was preparing or sending a result.
        pass
    finally:
        index.close()
        database.close()


def _run_build(
    config: ZScopeConfig,
    index: CodeIndex,
    cancellation: CancellationToken,
    cache_root: Path | None,
    task: BuildTask,
    effect_payload: FrozenJSON,
    source_cache: dict[Path, str],
    bytes_cache: dict[Path, bytes],
    revision: str,
    decision_cache: DecisionFactGraphCache,
    request_routes: Callable[..., RouteRows],
    receive_routes: Callable[[], RouteRows],
) -> BuildResult | None:
    scope = scope_from_payload(task.scope)
    build = scope.build_context_id
    state = build_telemetry()
    state["backend_health"] = {"degraded": False, "degraded_units": [], "by_build_context": {}}
    state["candidate_funnel"] = {"raw": 0, "dedup": 0}
    state["completed_build_contexts"] = []
    semantics, overlay = _materialize_effect_payload(scope, effect_payload)
    # Wrapper inference augments the collection overlay. Annotation consumes
    # the original snapshot overlay, as it does in the owner.
    annotation_overlay = deepcopy(overlay)
    runner = FastStaticBuildRunner(
        config=config,
        code_index=index,
        state=state,
        cache_root=cache_root,
        materialize=lambda _: (semantics, overlay),
        make_helper=lambda selected_scope: Analyzer._for_static_rules(
            config,
            index,
            selected_scope,
            overlay=annotation_overlay,
            revision=revision,
            decision_fact_cache=decision_cache,
        ),
        cancellation_token=cancellation,
        collect_routes=request_routes,
        record_build_failure=_failed_build,
        linked_graph_builds=set(),
        link_receipts_by_build={build: task.link_receipts},
        linked_factory=index.linked_targets,
    )
    runner.shared_source_cache = source_cache
    runner.shared_bytes_cache = bytes_cache
    entries = [(entry, scope_from_payload(payload)) for entry, payload in task.entries]
    with input_validation_pass(), index.preload_build_facts(build):
        runtime = runner.prepare(build, entries, scope)
        if runtime is None:
            return None
        groups = runner.execute_unlinked(build, runtime, task.gap_usrs, defer_attribution=True)
        if groups is None:
            return None
        runtime["routes"] = receive_routes()
        merged = runner.finish(build, runtime, groups)
        if merged is None:
            return None
    counts: Counter[tuple[str, str, str]] = Counter()
    factory_hit = False
    for occurrence, view, _, _ in unlinked_occurrences(runtime):
        counts[occurrence] += 1
        factory_hit |= maybe_unlinked_factory_view(view)
    return BuildResult(
        build,
        merged,
        state,
        [value.to_payload() for value in runner.validation_scopes[build]],
        runner.seen_units,
        runner.observed_system_interfaces,
        runner.used_status_link_targets.get(build, set()),
        counts,
        factory_hit,
    )


class _InterruptedPool(Exception):
    pass


class _SpawnPool:
    def __init__(self, init: WorkerInitConfig, workers: int) -> None:
        self.context = multiprocessing.get_context("spawn")
        self.init = init
        self.processes: dict[Connection, BaseProcess] = {}
        self.active: dict[Connection, int] = {}
        self.starting: set[Connection] = set()
        self.transfers: dict[Connection, Future[Any]] = {}
        self.effects: dict[Connection, _EffectTransfer] = {}
        self.route_replies: dict[Connection, Future[RouteRows]] = {}
        self.route_requests: SimpleQueue[tuple[int, RouteRequest, Future[RouteRows]]] = (
            SimpleQueue()
        )
        self.changed = Event()
        self.io = ThreadPoolExecutor(
            max_workers=workers, thread_name_prefix="zscope-fast-static-io"
        )

    def _start(self) -> None:
        parent, child = self.context.Pipe()
        process = self.context.Process(
            target=_worker_main, args=(child, self.init), name="zscope-fast-static"
        )
        try:
            process.start()
        except BaseException:
            parent.close()
            raise
        finally:
            child.close()
        self.processes[parent] = process
        self.starting.add(parent)
        self.effects[parent] = _EffectTransfer()
        self._track(parent, self.io.submit(parent.recv))

    def _track(self, channel: Connection, transfer: Future[Any]) -> None:
        self.transfers[channel] = transfer
        transfer.add_done_callback(lambda _: self.changed.set())

    def ensure(self, count: int) -> None:
        try:
            while len(self.processes) < count:
                self._start()
        except (OSError, RuntimeError, TypeError, pickle.PickleError) as exc:
            raise _InterruptedPool(str(exc)) from exc

    def idle_channel(self) -> Connection | None:
        return next(
            (
                channel
                for channel in self.processes
                if channel not in self.active and channel not in self.starting
            ),
            None,
        )

    def submit(self, channel: Connection, position: int, task: BuildTask) -> None:
        reply: Future[RouteRows] = Future()
        self.route_replies[channel] = reply
        self._track(channel, self.io.submit(self._exchange, channel, position, task, reply))
        self.active[channel] = position

    def _exchange(
        self, channel: Connection, position: int, task: BuildTask, reply: Future[RouteRows]
    ) -> Any:
        # One thread drains each pipe independently of ordered publication.
        channel.send(self.effects[channel].pack(task) if isinstance(task, BuildTask) else task)
        message = channel.recv()
        if isinstance(message, RouteRequest):
            self.route_requests.put((position, message, reply))
            self.changed.set()
            channel.send(reply.result())
            message = channel.recv()
        if isinstance(message, bytes):
            return pickle.loads(zlib.decompress(message))
        return message

    def requested_routes(self) -> Iterator[tuple[int, RouteRequest, Future[RouteRows]]]:
        while True:
            try:
                yield self.route_requests.get_nowait()
            except Empty:
                return

    def receive(self) -> Iterator[tuple[int, BuildResult | None]]:
        ready, _ = wait(self.transfers.values(), timeout=0, return_when=FIRST_COMPLETED)
        for channel, transfer in list(self.transfers.items()):
            if transfer not in ready:
                continue
            del self.transfers[channel]
            self.route_replies.pop(channel, None)
            try:
                result = transfer.result()
            except (
                EOFError,
                OSError,
                RuntimeError,
                TypeError,
                ValueError,
                pickle.PickleError,
                zlib.error,
            ) as exc:
                raise _InterruptedPool(
                    "worker transfer failed before returning its result"
                ) from exc
            if channel in self.starting:
                self.starting.remove(channel)
                if result != "ready":
                    raise _InterruptedPool("worker initialization failed")
                continue
            yield self.active.pop(channel), result

    def trim(self, limit: int) -> None:
        for channel in list(self.processes):
            if len(self.processes) <= limit:
                return
            if channel not in self.active:
                self._close(channel)

    def _close(self, channel: Connection) -> None:
        process = self.processes.pop(channel)
        active = self.active.pop(channel, None)
        self.starting.discard(channel)
        transfer = self.transfers.pop(channel, None)
        reply = self.route_replies.pop(channel, None)
        if reply is not None:
            reply.cancel()
        if transfer is None or transfer.cancel() or transfer.done():
            channel.close()
            transfer = None
            if active is None:
                process.join(timeout=0.2)
        if (
            process.pid is not None
            and os.name == "posix"
            and (active is not None or process.is_alive())
        ):
            # The child has its own session. Also stop any Clang tooling
            # children which outlived a worker killed under memory pressure.
            with suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
        if process.is_alive():
            process.kill()
        process.join()
        # Stopping the peer unblocks the transfer. Close the parent's end only
        # after the I/O thread no longer uses it.
        if transfer is not None:
            wait((transfer,))
            channel.close()
        process.close()
        self.effects.pop(channel, None)

    def close(self) -> None:
        try:
            for channel in list(self.processes):
                self._close(channel)
        finally:
            self.io.shutdown()


def ordered_build_results(
    builds: Sequence[str],
    make_task: Callable[[str], BuildTask | None],
    init: WorkerInitConfig,
    workers: int,
    cancellation: CancellationToken,
    *,
    plan_routes: Callable[[str, set[str]], RouteRows] | None = None,
    commit_result: Callable[[str, BuildResult], bool] | None = None,
    reset_routes: Callable[[], None] | None = None,
) -> Generator[tuple[str, BuildResult | None, int], None, None]:
    """Bound active tasks and finished results independently of project size."""
    committed = 0
    while committed < len(builds) and workers > 1:
        pool = _SpawnPool(init, workers)
        pending: dict[int, BuildResult | None] = {}
        dispatch = route_position = committed
        waiting_routes: dict[int, tuple[RouteRequest, Future[RouteRows]]] = {}
        replay = None
        window = workers
        check_at = 0.0
        try:
            while committed < len(builds):
                cancellation.raise_if_cancelled()
                now = time.monotonic()
                if now >= check_at:
                    check_at = now + 0.5
                    available = resource_limits()["available_memory_bytes"]
                    if available is None or available < FAST_STATIC_HEADROOM_MB * 1024**2:
                        window = 1
                    elif (
                        available
                        >= (FAST_STATIC_HEADROOM_MB + FAST_STATIC_RESERVATION_MB) * 1024**2
                    ):
                        window = workers
                    pool.trim(window)
                # Free every completed transfer before scheduling new work,
                # even when the next build is already ready to publish.
                pending.update(pool.receive())
                for position, request, reply in pool.requested_routes():
                    waiting_routes[position] = (request, reply)
                while route_position in waiting_routes:
                    request, reply = waiting_routes.pop(route_position)
                    routes = (
                        plan_routes(builds[route_position], request.function_names)
                        if plan_routes
                        else {}
                    )
                    reply.set_result(routes)
                    route_position += 1
                if window == 1 and dispatch == committed:
                    pool.trim(0)
                    build = builds[committed]
                    committed += 1
                    dispatch = route_position = committed
                    yield build, None, 1
                    continue
                if window > 1:
                    pool.ensure(min(window, len(builds) - committed))
                # Leave room for one window of finished results so a slow TU
                # can hold the commit order without idling the other workers.
                limit = min(committed + 2 * window - 1, len(builds))
                while dispatch < limit:
                    cancellation.raise_if_cancelled()
                    channel = pool.idle_channel()
                    if channel is None:
                        break
                    task = make_task(builds[dispatch])
                    if task is None:
                        pending[dispatch] = None
                    else:
                        pool.submit(channel, dispatch, task)
                    dispatch += 1
                if committed not in pending:
                    pool.changed.wait(0.2)
                    pool.changed.clear()
                    continue
                result = pending.pop(committed)
                build = builds[committed]
                committed += 1
                if plan_routes is not None and (
                    result is None
                    or (commit_result is not None and not commit_result(build, result))
                ):
                    # An owner replay can change the route prefix of later
                    # builds. Discard their previews and retry after the replay.
                    replay = build
                    break
                yield build, result, window
        except _InterruptedPool as exc:
            workers = max(1, workers // 2)
            logger.warning(
                "[fast-static] %s; retrying unmerged builds with workers=%d", exc, workers
            )
        finally:
            pool.close()
            if reset_routes is not None:
                reset_routes()
        pending.clear()
        if replay is not None:
            yield replay, None, window
    for build in builds[committed:]:
        cancellation.raise_if_cancelled()
        yield build, None, 1
