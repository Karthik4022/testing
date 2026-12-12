"""Test/bootstrap helpers (engine settings overrides without touching prod config)."""

from __future__ import annotations

import os
from contextlib import contextmanager


@contextmanager
def temporary_env(**values: str):
    old = {k: os.environ.get(k) for k in values}
    os.environ.update({k: str(v) for k, v in values.items()})
    from backend.app.core.config import reload_settings

    reload_settings()
    try:
        yield
    finally:
        for k, v in old.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v
        reload_settings()
