import gc
import json
import logging
from types import MappingProxyType, SimpleNamespace
from collections import OrderedDict

from zscope.orchestration import validation_memory as memory


def observed(caplog):
    return json.loads(
        next(
            record.args[0]
            for record in reversed(caplog.records)
            if record.msg == "[validation-memory] %s"
        )
    )


def test_passive_counts_and_no_heap_walk(monkeypatch, caplog):
    def forbidden(*args, **kwargs):
        raise AssertionError("heavy observation")

    monkeypatch.setattr(gc, "get_objects", forbidden)
    monkeypatch.setattr(gc, "collect", forbidden)
    monkeypatch.setattr(memory, "_trim_diagnostic", forbidden)
    monkeypatch.delenv("ZSCOPE_DIAG_MALLOC_TRIM", raising=False)
    monkeypatch.setattr(memory, "resource_limits", lambda: {"available_memory_bytes": 123})
    db = SimpleNamespace(_connections=[1, 2], _callee_cache={"a": []})
    index = SimpleNamespace(
        _shared_cache_bytes=42, _file_lines_cache={"a": ()}, _backend=SimpleNamespace(_db=db)
    )
    owner = SimpleNamespace(code_index=index, _candidate_ledger=SimpleNamespace(_records={"x": 1}))
    with caplog.at_level(logging.INFO):
        memory.log_validation_memory(
            owner, "end", state={"scopes": [1, 2], "opaque": object()}, after_gc=True
        )
    data = observed(caplog)
    assert data["state"] == {"scopes": 2}
    assert data["code_index"]["shared_cache_bytes"] == 42
    assert data["knowledge_dbs"][0]["connections"] == 2
    assert data["ledger"]["records"] == 1


def test_weak_registration_deduplicates_and_releases():
    class Helper:
        pass

    owner = SimpleNamespace()
    helper = Helper()
    helper.validation_runner = Helper()
    helper.code_index = SimpleNamespace()  # non-weak-referenceable fixtures are accepted
    memory.track_validation_objects(owner, helper)
    memory.track_validation_objects(owner, helper)
    assert len(owner._validation_memory_objects["analyzers"]) == 1
    assert len(owner._validation_memory_objects["runners"]) == 1
    del helper
    assert len(owner._validation_memory_objects["analyzers"]) == 0
    assert len(owner._validation_memory_objects["runners"]) == 0


def test_trim_requires_opt_in_and_after_gc(monkeypatch, caplog):
    calls = []
    monkeypatch.setenv("ZSCOPE_DIAG_MALLOC_TRIM", "1")
    monkeypatch.setattr(memory, "_trim_diagnostic", lambda: calls.append(1) or {"supported": True})
    with caplog.at_level(logging.INFO):
        memory.log_validation_memory(SimpleNamespace(), "running")
        assert not calls
        memory.log_validation_memory(SimpleNamespace(), "end", after_gc=True)
    assert calls == [1]
    assert observed(caplog)["malloc_trim_diagnostic"] == {"supported": True}


def test_observation_and_trim_failures_do_not_escape(monkeypatch, caplog):
    def fail():
        raise OSError("unavailable")

    monkeypatch.setenv("ZSCOPE_DIAG_MALLOC_TRIM", "1")
    monkeypatch.setattr(memory, "_trim_diagnostic", fail)
    with caplog.at_level(logging.INFO):
        memory.log_validation_memory(SimpleNamespace(), "end", after_gc=True)
    assert observed(caplog)["malloc_trim_diagnostic"] == {"error": "OSError"}
    monkeypatch.setattr(memory, "resource_limits", fail)
    memory.log_validation_memory(SimpleNamespace(), "end")


def test_linux_status_categories_and_fd_count(monkeypatch):
    monkeypatch.setattr(
        memory.Path,
        "read_text",
        lambda self: "VmRSS: 10 kB\nRssAnon: 7 kB\nRssFile: 3 kB\nVmSwap: 2 kB\nThreads: 48\n",
    )
    data = memory._process_memory()
    assert data["VmRSS_bytes"] == 10240
    assert data["RssAnon_bytes"] == 7168
    assert data["RssFile_bytes"] == 3072
    assert data["VmSwap_bytes"] == 2048
    assert data["threads"] == 48
    assert data["fd_count"] > 0


def test_frozen_mappings_backend_and_shallow_counts(caplog):
    db = SimpleNamespace(_connections=[1], _callee_cache={}, _indirect_callee_cache={})
    index = SimpleNamespace(_backend=SimpleNamespace(_clang=SimpleNamespace(_db=db)))
    owner = SimpleNamespace(
        code_index=index,
        _instance_semantics_context=SimpleNamespace(
            snapshots=MappingProxyType({"x": object()}),
            native_input_receipts=MappingProxyType({"x": b"receipt"}),
        ),
        _validation_semantics_snapshots={"x": object()},
        _decision_fact_cache=SimpleNamespace(_items=OrderedDict(x=object()), max_entries=4096),
    )
    with caplog.at_level(logging.INFO):
        memory.log_validation_memory(owner, "end", state={"secret": "source text", "window": 2})
    data = observed(caplog)
    assert data["state"] == {"window": 2}
    assert data["frozen_context"] == {"snapshots": 1, "native_input_receipts": 1}
    assert data["validation_context"]["validation_semantics_snapshots"] == 1
    assert data["decision_facts"]["items_shallow_bytes"] > 0
    assert data["knowledge_dbs"] == [
        {"connections": 1, "callee_cache": 0, "indirect_callee_cache": 0}
    ]


def test_trim_reports_anonymous_rss(monkeypatch):
    class Trim:
        def __call__(self, value):
            assert value == 0
            return 1

    samples = iter(
        (
            {"VmRSS_bytes": 1000, "RssAnon_bytes": 800},
            {"VmRSS_bytes": 600, "RssAnon_bytes": 400},
        )
    )
    monkeypatch.setattr(memory.platform, "system", lambda: "Linux")
    monkeypatch.setattr(memory.platform, "libc_ver", lambda: ("glibc", "2.0"))
    monkeypatch.setattr(memory, "_process_memory", lambda: next(samples))
    monkeypatch.setattr(memory.ctypes, "CDLL", lambda _: SimpleNamespace(malloc_trim=Trim()))
    result = memory._trim_diagnostic()
    assert result["rss_anon_before_bytes"] == 800
    assert result["rss_anon_after_bytes"] == 400
    assert result["rss_anon_change_bytes"] == -400
    assert result["rss_change_bytes"] == -400


def test_explicit_trace_observes_existing_session_only(monkeypatch, caplog):
    import tracemalloc

    def forbidden(*args, **kwargs):
        raise AssertionError("tracing must not be started by telemetry")

    monkeypatch.setenv("ZSCOPE_DIAG_TRACEMALLOC", "1")
    monkeypatch.setattr(tracemalloc, "start", forbidden)
    monkeypatch.setattr(tracemalloc, "is_tracing", lambda: True)
    monkeypatch.setattr(tracemalloc, "get_traced_memory", lambda: (100, 200))
    with caplog.at_level(logging.INFO):
        memory.log_validation_memory(SimpleNamespace(), "end")
    assert observed(caplog)["tracemalloc"] == {"tracing": True, "current_peak_bytes": [100, 200]}
