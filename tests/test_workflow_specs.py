from pathlib import Path

import pytest

from zscope.orchestration.specs import WorkflowSpec
from zscope.orchestration.workflow_executor import WorkflowExecutor


@pytest.mark.parametrize("required", [False, True])
def test_missing_workflow_handler_honors_required(tmp_path: Path, required: bool) -> None:
    path = tmp_path / "workflow.yaml"
    path.write_text(
        "name: local\nsteps:\n"
        f"  - {{id: optional_step, required: {str(required).lower()}, stop_policy: stop_after_step}}\n"
        "  - {id: persist_report}\n",
        encoding="utf-8",
    )
    steps = WorkflowSpec.from_yaml(path).steps
    calls = []

    def persist_report(state, step):
        calls.append(step.id)
        return False

    executor = WorkflowExecutor(
        workflow_name="local",
        scope="entry",
        handlers={"persist_report": persist_report},
    )
    if required:
        with pytest.raises(ValueError, match="optional_step"):
            executor.validate(steps)
        with pytest.raises(ValueError, match="optional_step"):
            executor.execute({}, steps)
        assert not calls
        return
    executor.validate(steps)
    executor.execute({}, steps)
    assert calls == ["persist_report"]
    assert [step["status"] for step in executor.progress] == ["skipped", "completed"]


def test_workflow_rejects_fields_that_are_not_executed(tmp_path: Path) -> None:
    workflow = tmp_path / "bad.yaml"
    workflow.write_text(
        """
name: bad
steps:
  - id: analyze
    scope: entry
    skills: [bounds]
""",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="non-executable field"):
        WorkflowSpec.from_yaml(workflow)
