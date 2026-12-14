"""Job control must remain usable before the validation engine is loaded."""

import subprocess
import sys

import pytest


@pytest.mark.parametrize(
    "module",
    [
        "zscope.orchestration.validation_store",
        "zscope.orchestration.jobs.owner",
        "zscope.orchestration.jobs.scheduler_hook",
    ],
)
def test_job_control_import_does_not_load_validation_engine(module):
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import importlib, sys; importlib.import_module(sys.argv[1]); "
            "assert 'zscope.reporting.acceptance' not in sys.modules; "
            "assert 'zscope.core.validation.runner' not in sys.modules",
            module,
        ],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode == 0, result.stdout + result.stderr
