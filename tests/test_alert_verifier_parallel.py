import threading

import pytest

from zscope.alerts.adapter import ExternalAlert
from zscope.alerts.verifier import AlertVerifier


def _alert(idx: int) -> ExternalAlert:
    return ExternalAlert(
        tool="codeql",
        rule_id=f"rule-{idx}",
        message=f"alert {idx}",
        file_path=f"src/demo_{idx}.c",
        line=idx,
    )


def test_alert_verifier_uses_workers_and_preserves_order() -> None:
    class ParallelVerifier(AlertVerifier):
        def __init__(self) -> None:
            self.barrier = threading.Barrier(2, timeout=2)
            self.thread_names: list[str] = []
            self.lock = threading.Lock()

        def _verify_single(self, alert: ExternalAlert, idx: int) -> dict:
            with self.lock:
                self.thread_names.append(threading.current_thread().name)
            if idx <= 2:
                self.barrier.wait()
            return {
                "alert_id": f"ALERT_{idx}",
                "idx": idx,
                "verdict": "confirmed",
            }

    verifier = ParallelVerifier()

    results = verifier.verify_alerts([_alert(1), _alert(2), _alert(3)], max_workers=2)

    assert [result["idx"] for result in results] == [1, 2, 3]
    assert any(name.startswith("zscope-alert-verifier") for name in verifier.thread_names)


def test_alert_verifier_worker_error_becomes_uncertain_result() -> None:
    class FailingVerifier(AlertVerifier):
        def __init__(self) -> None:
            pass

        def _verify_single(self, alert: ExternalAlert, idx: int) -> dict:
            if idx == 2:
                raise RuntimeError("validator failed")
            return {"alert_id": f"ALERT_{idx}", "verdict": "confirmed"}

    verifier = FailingVerifier()

    results = verifier.verify_alerts([_alert(1), _alert(2), _alert(3)], max_workers=3)

    assert [result["alert_id"] for result in results] == ["ALERT_1", "ALERT_2", "ALERT_3"]
    assert results[1]["verdict"] == "uncertain"
    assert results[1]["candidate_disposition"] == "engine_failed"
    assert results[1]["engine_status"] == "failed"
    assert "validator failed" in results[1]["reasoning"]


def test_alert_verifier_closes_worker_thread_llm_sessions() -> None:
    class CloseTrackingClient:
        def __init__(self) -> None:
            self.closed_threads: list[str] = []
            self.lock = threading.Lock()

        def close_thread_session(self) -> None:
            with self.lock:
                self.closed_threads.append(threading.current_thread().name)

    class ClosingVerifier(AlertVerifier):
        def __init__(self) -> None:
            self.llm_client = CloseTrackingClient()

        def _verify_single(self, alert: ExternalAlert, idx: int) -> dict:
            if idx == 2:
                raise RuntimeError("validator failed")
            return {"alert_id": f"ALERT_{idx}", "idx": idx, "verdict": "confirmed"}

    verifier = ClosingVerifier()

    results = verifier.verify_alerts([_alert(1), _alert(2), _alert(3)], max_workers=3)

    assert [result["alert_id"] for result in results] == ["ALERT_1", "ALERT_2", "ALERT_3"]
    assert len(verifier.llm_client.closed_threads) == 3
    assert all(
        name.startswith("zscope-alert-verifier") for name in verifier.llm_client.closed_threads
    )


def test_alert_llm_rejection_remains_actionable_without_deterministic_proof() -> None:
    verifier = AlertVerifier.__new__(AlertVerifier)

    result = verifier._parse_verification(
        '{"type":"alert_verification","verdict":"rejected","confidence":0.99}',
        _alert(1),
        "ALERT_1",
    )

    assert result["verdict"] == "rejected"
    assert result["candidate_disposition"] == "needs_review"
    assert result["validation_status"] == "needs_review"
    assert result["engine_status"] == "complete"


def test_unparseable_alert_validator_response_is_engine_failure() -> None:
    verifier = AlertVerifier.__new__(AlertVerifier)

    result = verifier._parse_verification(
        "not json",
        _alert(1),
        "ALERT_1",
    )

    assert result["candidate_disposition"] == "engine_failed"
    assert result["validation_status"] == "pending"
    assert result["engine_status"] == "failed"


def test_alert_validator_v3_rejection_is_policy_uncertain() -> None:
    verifier = AlertVerifier.__new__(AlertVerifier)

    result = verifier._validator_v3_result(
        {
            "pass": "initial",
            "verdict": "rejected",
            "reasoning": "No exploitable path is established.",
            "positive_evidence": [],
            "negative_evidence": [],
            "evidence_refs": [],
            "blocking_negative_evidence": False,
            "stop_reason": "decision_complete",
        },
        alert=_alert(1),
        alert_id="ALERT_1",
        candidate_uid="CAND_1",
        cluster_uid="VCL_1",
    )

    assert result["model_verdict"] == "rejected"
    assert result["verdict"] == "uncertain"
    assert result["candidate_disposition"] == "needs_review"
    assert result["attribution"]["decided_by"] == "unresolved"


def test_rejection_requires_a_cited_source_observation():
    verifier = AlertVerifier.__new__(AlertVerifier)
    data = {
        "verdict": "rejected",
        "negative_evidence": ["caller checks the bound before indexing"],
        "evidence_refs": ["TOOLFACT_read"],
        "blocking_negative_evidence": True,
        "pass": "investigation_synthesis",
    }
    args = dict(alert=_alert(1), alert_id="A", candidate_uid="C", cluster_uid="V")
    positive = verifier._validator_v3_result(data, **args, source_refs={"TOOLFACT_read"})
    assert (
        positive["verdict"] == "rejected"
        and positive["rejection_source"] == "rejected_with_evidence"
    )
    assert (
        verifier._validator_v3_result(data, **args, source_refs={"unknown"})["verdict"]
        == "uncertain"
    )


@pytest.mark.parametrize("has_flow", [True, False])
def test_uncertain_alert_investigation_can_reject_with_a_source_read(
    tmp_path, monkeypatch, has_flow
):
    from types import SimpleNamespace
    from test_semantic_cache_only import fixture
    from zscope.tools.runtime import ToolsRuntime

    store, index, _ = fixture(tmp_path)
    runtime = ToolsRuntime(index, store, access_profile="read_only")
    calls = []

    class Reviewer:
        def __init__(self, client, tools, tool_policy):
            assert tools == runtime.permitted_tools() and tool_policy is runtime.tool_policy

        def run(self, request):
            calls.append(request["evidence_slice"])
            return SimpleNamespace(success=True, data={"verdict": "uncertain"})

        def investigate(self, request, max_iterations):
            assert 0 < max_iterations <= 8
            calls.append(request["evidence_slice"])
            read = runtime.execute_tool("read_code", {"file_path": "demo.c", "start_line": 1})
            source = read["data"]["source"]
            assert "return 1" in source["code"]
            return SimpleNamespace(
                success=True,
                metadata={
                    "validator_tool_fact_catalog": {
                        "TOOLFACT_read": {"dependency_code_hash": source["revision"]}
                    }
                },
                data={
                    "verdict": "rejected",
                    "pass": "investigation_synthesis",
                    "negative_evidence": ["run returns the constant 1"],
                    "evidence_refs": ["TOOLFACT_read"],
                },
            )

    monkeypatch.setattr("zscope.agents.validator_agent.agent.ValidatorAgent", Reviewer)
    verifier = AlertVerifier.__new__(AlertVerifier)
    verifier.tools_runtime = runtime
    verifier.config = SimpleNamespace(analysis=SimpleNamespace(max_tool_iterations=16))
    verifier.llm_client = object()
    verifier._build_context = lambda _: {}
    alert = _alert(1)
    alert.code_flows = [[{"file": "demo.c", "line": 1}]] if has_flow else []
    result = verifier._verify_single(alert, 1)
    assert all(row["code_flows"] == alert.code_flows for row in calls) and len(calls) == 2
    assert result["verdict"] == "rejected" and result["attribution"]["decision_level"] == "V3"
