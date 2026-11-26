"""Provide the shared data and analysis primitives used by MemDiver."""

try:
    from memdiver import __version__
except ImportError:
    __version__ = "0.0.0+unknown"

__all__ = ["__version__"]
