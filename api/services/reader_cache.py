"""Keep the REST import paths for the shared process-wide reader cache."""

from __future__ import annotations

from memdiver.app.reader_cache import (
    DEFAULT_MAX_SIZE,
    MslReaderCache,
    cached_dump_source,
    cached_msl_reader,
    get_default_cache,
    key_material_scope,
    set_default_cache,
    shutdown_default_cache,
)

__all__ = [
    "DEFAULT_MAX_SIZE",
    "MslReaderCache",
    "cached_dump_source",
    "cached_msl_reader",
    "get_default_cache",
    "key_material_scope",
    "set_default_cache",
    "shutdown_default_cache",
]
