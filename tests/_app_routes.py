"""Enumerate FastAPI endpoints in tests across router representations."""

from __future__ import annotations


def iter_app_routes(app):
    """Yield each endpoint with its effective path and methods.

    Expand deferred routers through FastAPI's route iterator when available.
    Older FastAPI versions already expand routers in ``app.routes``.
    """
    try:
        from fastapi.routing import iter_route_contexts
    except ImportError:  # older FastAPI: app.routes is already flat
        for route in app.routes:
            yield route, getattr(route, "path", None), getattr(route, "methods", None)
        return
    for context in iter_route_contexts(app.routes):
        yield context.original_route, context.path, context.methods
