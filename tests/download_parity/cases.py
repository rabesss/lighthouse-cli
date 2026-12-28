"""Aggregate the download/sync parity cases in coverage-row order."""
from __future__ import annotations

from .cases_download import CASES as DOWNLOAD_CASES
from .cases_sync import CASES as SYNC_CASES
from .support import Case

CASES: list[Case] = [*DOWNLOAD_CASES, *SYNC_CASES]

__all__ = ["CASES"]
