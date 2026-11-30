"""Durable state for rotating refresh tokens.

A single-use refresh token in scan.yaml is spent by the first renewal. Reading the
same config again would replay it, which a server with reuse-detection answers by
revoking the session. So each rotation is saved beside the config, keyed by a hash
of the token originally configured: pasting a new token starts a new entry.

The file holds live credentials (as scan.yaml does): mode 0600, git-ignored.
"""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import time
from pathlib import Path
from typing import Optional

MAX_AGE_S = 30 * 86400


def key_for(url: str, cookie: str) -> str:
    return hashlib.sha256(f"{url}\0{cookie}".encode()).hexdigest()


def _read(path: str) -> dict:
    try:
        data = json.loads(Path(path).read_text())
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def load(path: Optional[str], key: str) -> dict:
    return _read(path).get(key, {}) if path else {}


def save(path: Optional[str], key: str, entry: dict) -> None:
    """Atomically merge one entry, dropping stale ones."""
    if not path:
        return
    now = time.time()
    data = {k: v for k, v in _read(path).items() if now - v.get("ts", 0) < MAX_AGE_S}
    data[key] = {**entry, "ts": now}
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(os.path.abspath(path)),
                               prefix=".session-")       # mkstemp creates 0600
    try:
        with os.fdopen(fd, "w") as fh:
            json.dump(data, fh)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
