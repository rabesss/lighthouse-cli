"""Aggregate the shared-parity auth/net cases in coverage-row order."""
from __future__ import annotations

from .cases_auth import CASES as AUTH_CASES
from .cases_net import CASES as NET_CASES
from .support import Case

CASES: list[Case] = [*AUTH_CASES, *NET_CASES]

__all__ = ["CASES"]
