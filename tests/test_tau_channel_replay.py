"""The historical threshold experiment remains an offline calculation."""

import pytest

from scripts.replay_tau_channel import _tau_predicate


@pytest.mark.parametrize(
    "updates,expected",
    [
        ({}, True),
        ({"confidence": 0.8}, False),
        ({"final_score": 0.55}, False),
        ({"validator_verdict": "rejected"}, False),
        ({"missing_fact_kinds": ["ownership"]}, False),
        ({"negative_evidence": ["released on this path"]}, False),
        ({"blocking_negative_evidence": True}, False),
    ],
)
def test_offline_tau_experiment(updates, expected):
    issue = {"validator_verdict": "uncertain", "confidence": 0.91, "final_score": 0.8, **updates}
    assert _tau_predicate(issue, 0.9) is expected
