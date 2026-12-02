"""Resolve a kernel profile for a memory image.

A :class:`ProfileChain` asks a fixed sequence of :class:`ProfileProvider`
objects for an ISF. The default order is an explicit ISF, a selected
draft, the MemDiver cache, pakunoda extraction, and local Volatility 3
symbols. The first provider that returns a profile wins. A provider miss
returns ``None`` and records its reason. Cancellation can stop the chain.

pakunoda (Apache-2.0) and volatility3 are the optional ``memdiver[image]``
extra and are imported lazily, inside ``resolve``. pakunoda is a third-party
open-source project (https://github.com/monkeywave/pakunoda) that MemDiver
integrates optionally to build Linux kernel profiles (ISF). It is not part of
MemDiver and is never vendored.

Cache layout: ``<cache_dir()>/<image sha256>/<name>.isf.json`` plus a
``provenance.json`` sidecar naming the file and its origin.
"""

from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Protocol, Sequence, Tuple
from urllib.parse import unquote, urlparse

from memdiver.core.image.context import cache_dir, file_sha256
from memdiver.core.image.view_descriptor import ProfileRef
from memdiver.core.service_errors import CapabilityError, ErrorCategory

PROVENANCE_NAME = "provenance.json"
ISF_SUFFIX = ".isf.json"
_CANCELLED_PREFIX = "Cancelled by the caller"
_BANNER_MARKER = b"Linux version "
_BANNER_MAX = 1024
_BANNER_CANDIDATES = 16
_SCAN_BLOCK = 16 * 1024 * 1024


@dataclass(frozen=True)
class ProfileResolution:
    """A resolved ISF file and where it came from."""

    isf_path: Path
    sha256: str
    origin: str                      # explicit | cache | draft | pakunoda | vol3
    banner: Optional[str] = None
    details: Dict[str, Any] = field(default_factory=dict)

    def to_profile_ref(self) -> ProfileRef:
        return ProfileRef(str(self.isf_path), self.sha256, self.origin)


class ProfileProvider(Protocol):
    """One source of kernel profiles."""

    name: str

    def resolve(self, image_path: Path, image_sha256: str) -> Optional[ProfileResolution]:
        """The profile for the image, or ``None`` when this source has none."""
        ...


class _ReasonMixin:
    """Remembers why the last ``resolve`` returned ``None``."""

    last_reason: str = ""

    def _miss(self, reason: str) -> Any:
        self.last_reason = reason
        return None


class ExplicitProvider(_ReasonMixin):
    """The caller named the ISF file."""

    name = "explicit"

    def __init__(self, isf_path: Optional[Path]) -> None:
        self._isf_path = Path(isf_path) if isf_path else None

    def resolve(self, image_path: Path, image_sha256: str) -> Optional[ProfileResolution]:
        if self._isf_path is None:
            return self._miss("no explicit ISF given")
        if not self._isf_path.is_file():
            return self._miss(f"explicit ISF not found: {self._isf_path}")
        return ProfileResolution(self._isf_path, file_sha256(self._isf_path), "explicit")


def _image_cache_dir(image_sha256: str) -> Path:
    return cache_dir() / image_sha256


def _read_provenance(directory: Path) -> Dict[str, Any]:
    try:
        return dict(json.loads((directory / PROVENANCE_NAME).read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return {}


def write_cached_isf(image_sha256: str, name: str, isf_json: Dict[str, Any],
                     origin: str, details: Dict[str, Any]) -> Path:
    """Store an ISF document and its provenance sidecar in the image's cache dir."""
    directory = _image_cache_dir(image_sha256)
    directory.mkdir(parents=True, exist_ok=True)
    isf_path = directory / f"{name}{ISF_SUFFIX}"
    _write_atomically_json(isf_path, isf_json)
    provenance = {"isf": isf_path.name, "origin": origin, **details}
    _write_atomically_json(directory / PROVENANCE_NAME, provenance, indent=1)
    return isf_path


def _write_atomically(path: Path, text: str) -> None:
    """Write via a unique temp file + rename so concurrent builds never interleave."""
    _write_atomically_with(path, lambda handle: handle.write(text))


def _write_atomically_json(path: Path, payload: Any, **dump_options: Any) -> None:
    """:func:`_write_atomically` for a JSON value, streamed into the temp file (no big string)."""
    _write_atomically_with(path, lambda handle: json.dump(payload, handle, **dump_options))


def _write_atomically_with(path: Path, write: Callable[[Any], Any]) -> None:
    fd, tmp_name = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            write(handle)
        os.replace(tmp_name, path)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


class CacheProvider(_ReasonMixin):
    """An ISF a previous resolution stored under the image's sha256."""

    name = "cache"

    def resolve(self, image_path: Path, image_sha256: str) -> Optional[ProfileResolution]:
        directory = _image_cache_dir(image_sha256)
        provenance = _read_provenance(directory)
        isf_path = directory / str(provenance.get("isf", ""))
        if not provenance.get("isf") or not isf_path.is_file():
            return self._miss(f"nothing cached under {directory}")
        details = {k: v for k, v in provenance.items() if k not in ("isf", "origin")}
        details["cached_origin"] = provenance.get("origin", "unknown")
        return ProfileResolution(isf_path, file_sha256(isf_path), "cache",
                                 banner=provenance.get("banner"), details=details)


class DraftProvider(_ReasonMixin):
    """An ISF draft from the case's analysis record (ISF workbench, plan T4.1).

    Only consulted when a draft is selected (``case_dir`` + ``draft``); the draft
    must belong to this image (its capture id is the image sha256). ``upto``
    pins a version (an operation entry id).
    """

    name = "draft"

    def __init__(self, case_dir: Optional[Path] = None, draft: Optional[str] = None,
                 upto: Optional[str] = None) -> None:
        self._case_dir = Path(case_dir) if case_dir else None
        self._draft = draft
        self._upto = upto

    def resolve(self, image_path: Path, image_sha256: str) -> Optional[ProfileResolution]:
        if self._case_dir is None or not self._draft:
            return self._miss("no ISF draft selected (pass case_dir and draft)")
        from memdiver.isf.draft import IsfDraftStore
        store = IsfDraftStore(self._case_dir)
        names = {d["name"] for d in store.list_drafts(image_sha256)}
        if self._draft not in names:
            return self._miss(f"case {self._case_dir} has no draft {self._draft!r} "
                              "for this image")
        path = store.export_isf(image_sha256, self._draft, upto=self._upto)
        draft = store.materialize(image_sha256, self._draft, upto=self._upto)
        return ProfileResolution(path, file_sha256(path), "draft",
                                 details={"draft": self._draft, "version": draft.version,
                                          "applied": draft.applied,
                                          "state_id": draft.state_id,
                                          "case_dir": str(self._case_dir)})


class PakunodaLinuxProvider(_ReasonMixin):
    """Extract an ISF from the Linux image itself with pakunoda.

    pakunoda is a third-party open-source project
    (https://github.com/monkeywave/pakunoda) that MemDiver integrates
    optionally to build Linux kernel profiles (ISF). It is not part of
    MemDiver and is never vendored; it is imported lazily inside ``resolve``.
    """

    name = "pakunoda"

    def __init__(self, arch: str = "auto", progress: Optional[Callable[[str, float], None]] = None,
                 cancel: Optional[Callable[[], bool]] = None) -> None:
        self._arch = arch
        self._progress = progress
        self._cancel = cancel

    def _controls(self) -> Dict[str, Any]:
        """The optional pakunoda job controls, only those that are set."""
        return {k: v for k, v in (("progress", self._progress), ("cancel", self._cancel))
                if v is not None}

    def resolve(self, image_path: Path, image_sha256: str) -> Optional[ProfileResolution]:
        try:
            import pakunoda
        except ImportError:
            return self._miss("pakunoda is not installed (pip install \"memdiver[image]\")")
        try:
            result = pakunoda.extract_isf(Path(image_path), arch=self._arch,
                                          **self._controls())
        except Exception as exc:  # noqa: BLE001  (extraction failure == a miss)
            return self._miss(f"pakunoda extraction failed: {exc}")
        self._raise_if_cancelled(result)
        return self._store(result, pakunoda.__version__, image_sha256)

    def _raise_if_cancelled(self, result: Any) -> None:
        """A cancel is not a miss: it must stop the chain, not fall to the next provider."""
        errors = getattr(result, "errors", None) or []
        said_cancelled = any(str(e).startswith(_CANCELLED_PREFIX) for e in errors)
        failed_after_cancel = (not getattr(result, "success", False)
                               and self._cancel is not None and self._cancel())
        if said_cancelled or failed_after_cancel:
            raise CapabilityError("kernel profile extraction was cancelled",
                                  category=ErrorCategory.PRECONDITION, code="cancelled")

    def _store(self, result: Any, version: str,
               image_sha256: str) -> Optional[ProfileResolution]:
        if not getattr(result, "success", False) or not result.isf_json:
            return self._miss("pakunoda produced no ISF: "
                              + "; ".join(getattr(result, "errors", []) or ["no reason given"]))
        loadability = getattr(result, "loadability", None)
        if loadability is not None and not loadability.loadable:
            return self._miss(loadability.reason)
        banner = _decode_banner(getattr(result, "banner_bytes", None))
        details = {"pakunoda_version": version, "banner": banner,
                   "kernel_version": getattr(result, "kernel_version", None),
                   "loadable": None if loadability is None else True}
        path = write_cached_isf(image_sha256, "pakunoda", result.isf_json, "pakunoda", details)
        return ProfileResolution(path, file_sha256(path), "pakunoda", banner, details)


def _decode_banner(raw: Optional[bytes]) -> Optional[str]:
    if not raw:
        return None
    return raw.decode("utf-8", errors="replace").rstrip("\x00\n")


def scan_linux_banners(image_path: Path, limit: int = _BANNER_CANDIDATES) -> List[bytes]:
    """Distinct ``Linux version ...`` banner strings found in the raw image bytes."""
    found: List[bytes] = []
    carry = b""
    with open(image_path, "rb") as fh:
        for block in iter(lambda: fh.read(_SCAN_BLOCK), b""):
            data = carry + block
            _collect_banners(data, found, limit)
            if len(found) >= limit:
                break
            carry = data[-_BANNER_MAX:]
    return found


#: A real kernel banner: ``Linux version <release> (<builder>) ...``. Source-code
#: comments and format strings that merely contain "Linux version " do not match.
_PLAUSIBLE_BANNER = re.compile(rb"^Linux version \d+\.\d+\S* \(")


def plausible_banners_first(banners: Sequence[bytes]) -> List[bytes]:
    """Put strings with a plausible kernel banner prefix first.

    Preserve input order within each group.
    """
    return sorted(banners, key=lambda b: _PLAUSIBLE_BANNER.match(b) is None)


def _collect_banners(data: bytes, found: List[bytes], limit: int) -> None:
    pos = data.find(_BANNER_MARKER)
    while pos != -1 and len(found) < limit:
        chunk = data[pos:pos + _BANNER_MAX]
        end = min((i for i in (chunk.find(b"\n"), chunk.find(b"\x00")) if i != -1),
                  default=len(chunk))
        banner = chunk[:end]
        if len(banner) < _BANNER_MAX and banner not in found:
            found.append(banner)
        pos = data.find(_BANNER_MARKER, pos + len(_BANNER_MARKER))


def _location_to_path(location: str) -> Optional[Path]:
    parsed = urlparse(location)
    if parsed.scheme not in ("", "file"):
        return None
    path = Path(unquote(parsed.path) if parsed.scheme else location)
    return path if path.is_file() else None


class Vol3SymbolDirProvider(_ReasonMixin):
    """An ISF in vol3's symbol directories whose ``linux_banner`` matches the image."""

    name = "vol3"

    def resolve(self, image_path: Path, image_sha256: str) -> Optional[ProfileResolution]:
        try:
            from volatility3.framework.automagic import symbol_cache
            known = symbol_cache.load_cache_manager().get_identifier_dictionary(
                operating_system="linux", local_only=True)
        except ImportError:
            return self._miss("volatility3 is not installed (pip install \"memdiver[image]\")")
        except Exception as exc:  # noqa: BLE001  (no/odd identifier cache == a miss)
            return self._miss(f"vol3 identifier cache unavailable: {exc}")
        return self._match(image_path, {k.rstrip(b"\x00\n"): v for k, v in known.items()})

    def _match(self, image_path: Path,
               known: Dict[bytes, str]) -> Optional[ProfileResolution]:
        for banner in scan_linux_banners(image_path):
            isf_path = _location_to_path(known[banner]) if banner in known else None
            if isf_path is not None:
                text = _decode_banner(banner)
                return ProfileResolution(isf_path, file_sha256(isf_path), "vol3", text)
        return self._miss("no vol3 symbol file matches the image's Linux banner")


class ProfileChain:
    """Tries providers in order; the first hit wins."""

    def __init__(self, providers: Sequence[ProfileProvider]) -> None:
        self.providers = list(providers)
        self.attempts: List[Tuple[str, str]] = []

    def resolve(self, image_path: Path, image_sha256: str) -> ProfileResolution:
        self.attempts = []
        for provider in self.providers:
            hit = provider.resolve(Path(image_path), image_sha256)
            if hit is not None:
                self.attempts.append((provider.name, "hit"))
                return hit
            reason = getattr(provider, "last_reason", "") or "no profile"
            self.attempts.append((provider.name, f"miss: {reason}"))
        raise CapabilityError(self._failure_message(image_path),
                              category=ErrorCategory.UNSUPPORTED,
                              details={"attempts": [list(a) for a in self.attempts]})

    def _failure_message(self, image_path: Path) -> str:
        lines = [f"  {name}: {outcome}" for name, outcome in self.attempts]
        return (f"no kernel profile (ISF) found for {image_path}; pass isf= explicitly "
                "or install pakunoda. Tried:\n" + "\n".join(lines))


def default_chain(explicit_isf: Optional[Path] = None,
                  progress: Optional[Callable[[str, float], None]] = None,
                  cancel: Optional[Callable[[], bool]] = None, *,
                  draft_case_dir: Optional[Path] = None, draft: Optional[str] = None,
                  draft_upto: Optional[str] = None) -> ProfileChain:
    """Build the default chain of kernel profile providers.

    Try an explicit ISF first, followed by a selected draft if provided.
    Then try the cache, pakunoda, and local Volatility symbols. The
    progress and cancellation callbacks apply to pakunoda extraction.
    """
    selected = DraftProvider(draft_case_dir, draft, draft_upto)
    if draft_case_dir is not None and draft:
        return ProfileChain([ExplicitProvider(explicit_isf), selected, CacheProvider(),
                             PakunodaLinuxProvider(progress=progress, cancel=cancel),
                             Vol3SymbolDirProvider()])
    return ProfileChain([ExplicitProvider(explicit_isf), CacheProvider(), selected,
                         PakunodaLinuxProvider(progress=progress, cancel=cancel),
                         Vol3SymbolDirProvider()])
