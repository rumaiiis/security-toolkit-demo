"""Shared fixtures for security-toolkit-demo tests."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))


@pytest.fixture()
def output_dir(tmp_path):
    return tmp_path / "output"
