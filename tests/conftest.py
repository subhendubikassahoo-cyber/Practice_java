"""Shared pytest fixtures providing isolated temporary SQLite databases."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

# Ensure project root is importable
PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.orchestrator import GovernanceOrchestrator


@pytest.fixture()
def orchestrator(tmp_path: Path) -> GovernanceOrchestrator:
    db_file = tmp_path / "test_governed.db"
    return GovernanceOrchestrator(db_path=str(db_file))
