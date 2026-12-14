"""Passive timing attribution with fake clocks and mocked I/O only."""

from types import SimpleNamespace

import pytest
import requests

from zscope.common.io_timing import io_timing_snapshot, record_io_timing
from zscope.common.scan_profile import ScanProfile, bind_profile
from zscope.framework.llm_client import LLMClient
from zscope.framework import llm_client as llm_client_module
from zscope.tools import source_access


class Clock:
    now = 1000.0

    def advance(self, seconds):
        self.now += seconds


def test_search_waits_exclude_reacquisition_from_execution(tmp_path, monkeypatch):
    clock = Clock()
    monkeypatch.setattr(source_access.time, "monotonic", lambda: clock.now)
    released = []
    monkeypatch.setattr(
        source_access,
        "_SCAN_OWNER",
        SimpleNamespace(acquire=lambda: clock.advance(2), release=lambda: released.append("owner")),
    )
    monkeypatch.setattr(source_access, "_acquire_scan_gate", lambda: clock.advance(3))
    monkeypatch.setattr(
        source_access, "_FS_IO_GATE", SimpleNamespace(release_low=lambda: released.append("gate"))
    )
    access = source_access.ProjectSourceAccess(tmp_path)

    def fake_scan(scope, query, prefix, *, yield_gate):
        clock.advance(5)
        yield_gate()
        clock.advance(7)
        return dict(
            matches=[], missing=[], watched={}, files=0, bytes=0, entries=0, last="", excluded=0
        )

    monkeypatch.setattr(access, "_scan", fake_scan)
    monkeypatch.setattr(access, "_unchanged", lambda view: True)
    profile = ScanProfile()
    with bind_profile(profile):
        result = access.search(dict(scope="text", query="private-query"))
        before_page = io_timing_snapshot()
        access.search(dict(scope="text", query="private-query", view_id=result["data"]["view_id"]))
        assert io_timing_snapshot() == before_page
    assert before_page["search_owner_wait_s"]["total_s"] == 2
    assert before_page["search_io_wait_s"]["total_s"] == 6
    assert before_page["search_exec_s"]["total_s"] == 12
    assert released == ["gate", "gate", "owner"]
    assert "private-query" not in repr(before_page)


def test_scan_profiles_do_not_share_or_expose_mutable_timing_rows():
    one, two = ScanProfile(), ScanProfile()
    record_io_timing("search_exec_s", 3, one)
    snapshot = io_timing_snapshot(one)
    snapshot["search_exec_s"]["total_s"] = 99
    assert io_timing_snapshot(one)["search_exec_s"]["total_s"] == 3
    assert io_timing_snapshot(two) == {}
    assert io_timing_snapshot() == {}


@pytest.mark.parametrize("kind", ["semaphore_wait", "cooldown_wait", "backoff_sleep"])
@pytest.mark.parametrize("with_ledger", [False, True])
def test_wait_timing_preserves_ledger_and_records_failure(monkeypatch, kind, with_ledger):
    clock = Clock()
    monkeypatch.setattr(source_access.time, "monotonic", lambda: clock.now)
    profile = ScanProfile()
    waits = []
    client = object.__new__(LLMClient)
    client.token_usage_ledger = (
        SimpleNamespace(
            profile=profile, record_wait=lambda kind, seconds: waits.append((kind, seconds))
        )
        if with_ledger
        else None
    )
    with bind_profile(profile), pytest.raises(ValueError):
        with client._measure_wait(kind):
            clock.advance(4)
            raise ValueError("cancelled wait")
    row = next(iter(io_timing_snapshot(profile).values()))
    assert row == dict(count=1, total_s=4, max_s=4)
    assert waits == ([(kind, 4)] if with_ledger else [])


@pytest.mark.parametrize("transport", ["requests", "curl"])
@pytest.mark.parametrize("failed", [False, True])
def test_http_timing_covers_stream_body_or_transport_failure(monkeypatch, transport, failed):
    clock = Clock()
    monkeypatch.setattr(source_access.time, "monotonic", lambda: clock.now)
    monkeypatch.setattr(llm_client_module, "_ENDPOINT_CAPACITY_STATES", {})
    monkeypatch.setattr(
        llm_client_module, "_GLOBAL_CAPACITY_STATE", llm_client_module._GlobalCapacityState()
    )
    monkeypatch.setenv("Z_SCOPE_LLM_TRANSPORT", transport)
    client = LLMClient(
        api_key="test-private-key",
        base_url="https://timing.invalid/v1",
        models=["timing"],
        max_retries=0,
    )
    response = SimpleNamespace(status_code=200, close=lambda: None)

    def post(*args, **kwargs):
        clock.advance(2)
        if failed:
            raise requests.ConnectionError("mock failure")
        return response

    def assemble(*args, **kwargs):
        clock.advance(3)
        return {"role": "assistant", "content": "ok"}, "stop", {}

    def curl(*args, **kwargs):
        post()
        return assemble()

    monkeypatch.setattr(client, "_session_for_thread", lambda: SimpleNamespace(post=post))
    monkeypatch.setattr(client, "_assemble_chat_response_with_usage", assemble)
    monkeypatch.setattr(client, "_curl_chat_completion", curl)
    profile = ScanProfile()
    try:
        with bind_profile(profile):
            if failed:
                with pytest.raises(RuntimeError):
                    client.chat_completion([{"role": "user", "content": "private prompt"}])
            else:
                client.chat_completion([{"role": "user", "content": "private prompt"}])
        rows = io_timing_snapshot(profile)
        assert rows["llm_http_exec_s"]["count"] == 1
        assert rows["llm_http_exec_s"]["total_s"] == (2 if failed else 5)
        assert "private" not in repr(rows)
    finally:
        client.close()
