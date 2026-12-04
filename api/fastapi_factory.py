"""Build every MemDiver FastAPI app with FastAPI's native telemetry turned off.

fastapi >= 0.142.0 ships built-in OpenTelemetry request telemetry that is ON
by default. MemDiver turns it off for two reasons:

1. Privacy. MemDiver is a local forensic workbench. Request spans and logs
   would carry dump paths and query strings (for example ``key_hex``) to
   whatever OpenTelemetry pipeline the host process has configured.
2. Stability. fastapi 0.165.1 with opentelemetry-api 1.46.0 crashes every
   request inside that telemetry (``TypeError`` from ``get_logger()``, seen
   in CI on 2026-12-04).

When tracing, metrics and logs are all off, FastAPI bypasses its telemetry
layer completely. Older fastapi releases have no ``telemetry`` parameter, so
the factory passes the setting only when the installed fastapi accepts it
(fastapi 0.165 rejects unknown keyword arguments with ``TypeError``).

Every FastAPI app in MemDiver, and in its tests, must be built through
:func:`new_fastapi`. ``tests/test_fastapi_factory.py`` enforces this.
"""

from __future__ import annotations

import inspect
from typing import Any

from fastapi import FastAPI

#: Telemetry config that switches off every FastAPI native telemetry signal.
_TELEMETRY_OFF: dict[str, bool] = {
    "tracing": False,
    "metrics": False,
    "logs": False,
    "auto_configure": False,
}


def _supports_native_telemetry() -> bool:
    """Return True when the installed FastAPI accepts a ``telemetry`` argument."""
    return "telemetry" in inspect.signature(FastAPI.__init__).parameters


def new_fastapi(**kwargs: Any) -> FastAPI:
    """Return a FastAPI app built from *kwargs* with native telemetry turned off.

    A ``telemetry`` config supplied by the caller is kept unchanged.
    """
    if _supports_native_telemetry():
        kwargs.setdefault("telemetry", dict(_TELEMETRY_OFF))
    return FastAPI(**kwargs)
