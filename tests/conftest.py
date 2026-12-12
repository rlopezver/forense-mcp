"""Fixtures: the real W2/W3 scenario runs (hashed evidence) on the M5. Override the locations with FORENSE_RUNS and FORENSE_KEYS."""
import os
from pathlib import Path

import pytest

from forense_mcp.case import Case

RUNS = Path(os.environ.get("FORENSE_RUNS", "~/tfm/scenarios/runs")).expanduser()
# Frozen reference keys: escenarios/clave in the delivered repository, ~/tfm/scenarios/reference on the M5.
_REPO_KEYS = Path(__file__).resolve().parents[1] / "escenarios" / "clave"
KEYS = Path(os.environ.get("FORENSE_KEYS") or (_REPO_KEYS if _REPO_KEYS.is_dir() else "~/tfm/scenarios/reference")).expanduser()
W1_RUN, W2_RUN, W3_RUN = "W1-20261022T104648Z", "W2-20261022T105012Z", "W3-20261022T152229Z"
W4B_RUN = "W4b-20261202T130451Z"  # injection scenario (PEC3)


def need_run(run):
    """Skip a test that needs a scenario run when the evidence archive is not installed."""
    if not (RUNS / run).is_dir():
        pytest.skip(f"scenario run {run} not found under {RUNS}")


def _case(run):
    need_run(run)
    return Case.open(RUNS / run)


@pytest.fixture(scope="session")
def w1():
    return _case(W1_RUN)


@pytest.fixture(scope="session")
def w2():
    return _case(W2_RUN)


@pytest.fixture(scope="session")
def w3():
    return _case(W3_RUN)
