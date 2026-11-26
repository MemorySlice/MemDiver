"""Hashing utilities for MSL integrity, cross-references, and block chains.

Two digest families live here:

* MemDiver-extension digests (SourceHash, RELATED_DUMP TargetHash, the
  POINTER_GRAPH self-integrity trailer, ledger row ids) are fixed BLAKE3.
  ``hash_bytes`` / ``hash_stream`` / ``hash_file`` / ``_new_hasher`` compute
  them and raise :class:`HashAlgoUnavailable` when the ``blake3`` package is
  missing (a hard dependency): a SHA-256 substitute would write different
  digests under the same field, so there is no fallback.
* The spec-governed chain (PrevHash / FileHash / SegmentHash) hashes with the
  file header's *declared* HashAlgo (spec Table 12) through
  :func:`integrity_hasher_factory`, which uses exactly that algorithm or
  refuses; without ``blake3`` new files default to SHA-256
  (:func:`default_integrity_algo`).
"""

import hashlib
from typing import Any, Callable, Dict, Iterable, Optional

from .enums import HashAlgo

_blake3: Any
try:
    import blake3 as _blake3
except ImportError:  # pragma: no cover - exercised by monkeypatching _blake3
    _blake3 = None


class HashAlgoUnavailable(ValueError):
    """A declared integrity HashAlgo has no hash function in this environment."""


def blake3_available() -> bool:
    """Whether the ``blake3`` package is importable (read at call time)."""
    return _blake3 is not None


def _new_hasher():
    """A fresh BLAKE3 hasher; raises :class:`HashAlgoUnavailable` without blake3."""
    return _blake3_hasher()


HasherFactory = Callable[[], Any]


def hash_bytes(data: bytes, factory: Optional[HasherFactory] = None) -> bytes:
    """Hash *data* with the supplied factory or the default BLAKE3 factory."""
    hasher = (factory or _new_hasher)()
    hasher.update(data)
    return hasher.digest()


def hash_stream(chunks: Iterable[bytes],
                factory: Optional[HasherFactory] = None) -> bytes:
    """Hash a stream of byte chunks without materializing the full input.

    *factory* builds the hasher (default: BLAKE3).
    """
    hasher = (factory or _new_hasher)()
    for chunk in chunks:
        if chunk:
            hasher.update(chunk)
    return hasher.digest()


def hash_file(path, chunk_size: int = 1 << 20) -> bytes:
    """Hash a file with BLAKE3. Read 1 MiB at a time by default."""
    hasher = _new_hasher()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(chunk_size)
            if not chunk:
                break
            hasher.update(chunk)
    return hasher.digest()


def _sha512_256():
    return hashlib.new("sha512_256")


def _blake3_hasher():
    if _blake3 is None:
        raise HashAlgoUnavailable(
            "BLAKE3 needs the blake3 package (pip install blake3); a file's "
            "integrity chain can use HashAlgo.SHA256 or SHA512_256 instead, "
            "MemDiver-extension digests (SourceHash, TargetHash, pointer-graph "
            "trailer, ledger ids) cannot")
    return _blake3.blake3()


_INTEGRITY_FACTORIES: Dict[HashAlgo, HasherFactory] = {
    HashAlgo.BLAKE3: _blake3_hasher,
    HashAlgo.SHA256: hashlib.sha256,
    HashAlgo.SHA512_256: _sha512_256,
}


def integrity_hasher_factory(hash_algo: int) -> HasherFactory:
    """Constructor of incremental hashers for exactly *hash_algo* (spec Table 12).

    Raises :class:`HashAlgoUnavailable` for BLAKE3 without the ``blake3``
    package (never a silent substitute) and ``ValueError`` for a code with no
    hash function (reserved codes, ``HashAlgo.OTHER``).
    """
    try:
        algo = HashAlgo(hash_algo)
    except ValueError:
        raise ValueError(f"unknown HashAlgo 0x{int(hash_algo):02X}") from None
    if algo not in _INTEGRITY_FACTORIES:
        raise ValueError(f"HashAlgo {algo.name} has no hash function")
    if algo == HashAlgo.BLAKE3:
        _blake3_hasher()  # raise now, not at the first block
    return _INTEGRITY_FACTORIES[algo]


def default_integrity_algo() -> HashAlgo:
    """The spec default (BLAKE3) when it can be computed here, else SHA-256."""
    return HashAlgo.BLAKE3 if blake3_available() else HashAlgo.SHA256
