"""Identify the operating system from an ISF profile's metadata.

A Volatility ISF names its OS by a block inside ``metadata``: ``linux`` (a banner), ``windows``
(the kernel PDB: ``database``, ``GUID``, ``age``) or ``mac``. vol3 writes the top-level keys
sorted, so ``metadata`` precedes the large ``symbols`` / ``user_types`` blocks: the sniffer
decompresses only up to it (bounded) instead of parsing a profile of tens of megabytes.

:func:`windows_symbol_dir` lays a Windows kernel ISF out where vol's PDB lookup finds it
(``windows/<database>/<GUID>-<age>.json.xz``) with
:func:`memdiver.engine.vol3_subproc.isf_symbol_dir`.
"""

from __future__ import annotations

import bz2
import copy
import gzip
import json
import lzma
import os
import re
import zlib
from functools import lru_cache
from pathlib import Path
from typing import IO, Any, Dict, Optional

from memdiver.core.service_errors import invalid_input

OS_LINUX = "linux"
OS_WINDOWS = "windows"
OS_MAC = "mac"
_OS_BLOCKS = (OS_LINUX, OS_WINDOWS, OS_MAC)
#: Decompressed bytes read while looking for ``"metadata"`` before giving up.
SNIFF_LIMIT = 256 * 1024 * 1024
_CHUNK = 1024 * 1024
#: Bytes kept after the key so the (small) metadata object decodes whole.
_METADATA_SPAN = 256 * 1024
_METADATA_KEY = re.compile(rb'"metadata"\s*:\s*')
_OPENERS = {".xz": lzma.open, ".gz": gzip.open, ".bz2": bz2.open}


def _open(path: Path) -> IO[bytes]:
    opener = _OPENERS.get(path.suffix.lower())
    return opener(path, "rb") if opener else open(path, "rb")  # type: ignore[operator]


def validate_isf_file(path: Path) -> None:
    """Check that an explicit profile is readable JSON with the core ISF sections."""
    try:
        with _open(path) as handle:
            document = json.load(handle)
    except (OSError, EOFError, ValueError, RecursionError, lzma.LZMAError, zlib.error) as exc:
        raise invalid_input(f"Could not read ISF JSON: {path} ({exc})", "isf_unreadable") from exc

    sections = ("metadata", "base_types", "user_types", "enums", "symbols")
    if not isinstance(document, dict) or any(not isinstance(document.get(section), dict) for section in sections):
        raise invalid_input(f"File is missing required ISF sections: {path}", "isf_invalid")
    format_version = document["metadata"].get("format")
    if not isinstance(format_version, str) or not format_version.strip():
        raise invalid_input(f"ISF metadata is missing its format version: {path}", "isf_invalid")


def _metadata_text(handle: IO[bytes], limit: int) -> Optional[bytes]:
    """The bytes from the ``metadata`` object's opening brace on, else None."""
    buffer, read = b"", 0
    while read < limit:
        chunk = handle.read(_CHUNK)
        if not chunk:
            break
        read += len(chunk)
        buffer = buffer[-64:] + chunk
        match = _METADATA_KEY.search(buffer)
        if match:
            return buffer[match.end():] + handle.read(_METADATA_SPAN)
    return None


def isf_metadata(isf_path: Path, limit: int = SNIFF_LIMIT) -> Optional[Dict[str, Any]]:
    """The ISF's ``metadata`` object, or None when it is not found / not readable.

    Cached per file version (resolved path, mtime, size): one discover run asks several
    times, and each ask would otherwise decompress up to the metadata again.
    """
    try:
        resolved = Path(isf_path).resolve()
        stat = resolved.stat()
    except OSError:
        return None
    return copy.deepcopy(_read_metadata(str(resolved), stat.st_mtime_ns, stat.st_size, limit))


@lru_cache(maxsize=32)
def _read_metadata(path: str, _mtime_ns: int, _size: int,
                   limit: int) -> Optional[Dict[str, Any]]:
    """:func:`isf_metadata` of one file version (the mtime/size only key the cache)."""
    try:
        with _open(Path(path)) as handle:
            text = _metadata_text(handle, limit)
    except (OSError, EOFError, lzma.LZMAError):
        return None
    if text is None:
        return None
    try:
        value, _end = json.JSONDecoder().raw_decode(text.decode("utf-8", "replace"))
    except ValueError:
        return None
    return value if isinstance(value, dict) else None


def isf_os_family(isf_path: Path) -> Optional[str]:
    """``linux`` / ``windows`` / ``mac`` from the ISF's metadata, else None (unknown)."""
    metadata = isf_metadata(isf_path) or {}
    found = [name for name in _OS_BLOCKS if isinstance(metadata.get(name), dict)]
    return found[0] if len(found) == 1 else None


def is_windows_isf(isf_path: Optional[Path]) -> bool:
    return isf_path is not None and isf_os_family(Path(isf_path)) == OS_WINDOWS


#: A PDB database name is one plain file name (``ntkrnlmp.pdb``): it becomes a directory.
_PDB_DATABASE = re.compile(r"^[A-Za-z0-9_.-]+$")
_PDB_GUID = re.compile(r"^[0-9A-Fa-f]{32}$")


def _pdb_fields_valid(database: Any, guid: Any, age: Any) -> bool:
    """The ISF's PDB fields are safe to use as path parts (they come from file content)."""
    return (isinstance(database, str) and bool(_PDB_DATABASE.match(database))
            and database not in (".", "..") and isinstance(guid, str)
            and bool(_PDB_GUID.match(guid)) and isinstance(age, int)
            and not isinstance(age, bool) and age >= 0)


def windows_pdb_identity(isf_path: Path) -> Optional[Dict[str, Any]]:
    """``{"database", "GUID", "age"}`` of a Windows kernel ISF, else None.

    The fields come from the ISF's own content and become ``vol -s`` path parts,
    so a database that is not one plain file name, a GUID that is not 32 hex
    digits or an age that is not a non-negative integer gives None.
    """
    pdb = ((isf_metadata(isf_path) or {}).get(OS_WINDOWS) or {}).get("pdb") or {}
    if not isinstance(pdb, dict):
        return None
    database, guid, age = pdb.get("database"), pdb.get("GUID"), pdb.get("age")
    if not _pdb_fields_valid(database, guid, age):
        return None
    return {"database": database, "GUID": str(guid).upper(), "age": age}


def windows_symbol_dir(isf_path: Path, work_dir: Path) -> Path:
    """*work_dir* as a ``vol -s`` directory holding the Windows kernel ISF (idempotent).

    Raises ValueError when *isf_path* is not a Windows kernel ISF with a PDB identity.
    """
    from memdiver.engine.vol3_subproc import isf_suffix, isf_symbol_dir
    resolved = Path(isf_path).resolve()
    pdb = windows_pdb_identity(resolved)
    if pdb is None:
        raise ValueError(f"{resolved.name} is not a Windows kernel ISF (no metadata.windows.pdb)")
    name = f"{pdb['GUID']}-{pdb['age']}{isf_suffix(resolved.name)}"
    root = os.path.normpath(os.path.abspath(work_dir))
    entry = os.path.normpath(os.path.join(root, OS_WINDOWS, pdb["database"], name))
    if os.path.commonpath([root, entry]) != root:  # lexical: the entry itself is a symlink
        raise ValueError(f"{resolved.name}: the PDB entry leaves the symbol directory")
    return isf_symbol_dir(resolved, work_dir, Path(OS_WINDOWS) / pdb["database"], name)


def isf_symbol_dir_for(isf_path: Path, work_dir: Path, os_family: Optional[str] = None) -> Path:
    """*work_dir* as a ``vol -s`` directory holding *isf_path*, laid out for its OS family.

    A Windows kernel ISF uses vol's PDB lookup layout (:func:`windows_symbol_dir`,
    which raises ValueError for a non-Windows ISF); any other family is linked under
    ``<work_dir>/<os_family>/`` (``linux`` when unknown). Idempotent.
    """
    from memdiver.engine.vol3_subproc import isf_symbol_dir

    if os_family == OS_WINDOWS:
        return windows_symbol_dir(isf_path, work_dir)
    return isf_symbol_dir(isf_path, work_dir, os_family or OS_LINUX)


__all__ = ["OS_LINUX", "OS_MAC", "OS_WINDOWS", "is_windows_isf", "isf_metadata",
           "isf_os_family", "isf_symbol_dir_for", "validate_isf_file", "windows_pdb_identity", "windows_symbol_dir"]
