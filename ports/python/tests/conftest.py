from __future__ import annotations

import os
from pathlib import Path

import pytest

from dayward.conformance import default_vectors_dir


@pytest.fixture(scope="session")
def vectors_dir() -> Path:
    override = os.environ.get("DAYWARD_VECTORS")
    path = Path(override) if override else default_vectors_dir()
    if path is None or not path.is_dir():
        pytest.skip("Spec/vectors not found; set DAYWARD_VECTORS")
    return path
