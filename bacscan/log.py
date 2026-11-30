"""Minimal progress logging to stderr.

`bacscan run` prints its report to STDOUT, so progress must go to STDERR to keep
piped `report`/JSON output byte-exact. A long scan (discovery + thousands of
replayed variants) would otherwise look hung for many minutes. Set
BACSCAN_QUIET=1 to silence.
"""
from __future__ import annotations

import os
import sys
import time

_QUIET = os.environ.get("BACSCAN_QUIET") == "1"
_T0 = time.monotonic()


def log(msg: str) -> None:
    if _QUIET:
        return
    dt = time.monotonic() - _T0
    print(f"[bacscan +{dt:6.1f}s] {msg}", file=sys.stderr, flush=True)
