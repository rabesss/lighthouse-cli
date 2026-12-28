"""Aggregate CLI and remaining NET gap cases in coverage-row order."""
from __future__ import annotations

from .cases_cli import CASES as CLI_CASES
from .cases_net import CASES as NET_CASES
from .support import Case

CASES: list[Case] = [*CLI_CASES, *NET_CASES]

__all__ = ["CASES"]
