"""Store a physical, kernel, process, or image view of a memory image.

A descriptor starts with ``MEMDIVER-VIEW/1`` and contains a JSON
object. For example::

    MEMDIVER-VIEW/1
    {"image": "alma-9.lime", "image_sha256": "...", "view": "process", "pid": 22176,
     "profile": {"isf": "...", "sha256": "...", "origin": "pakunoda"}}

Resolve relative image and profile paths against the descriptor's
directory. The dump reader opens the view using this metadata.

An ``image`` view names the image and its ISF but no address space: it is the
session a non-Linux (e.g. Windows) image is analysed through, by running
Volatility 3 plugins as a ``vol`` subprocess. MemDiver never reads it in-process
(:func:`require_address_space` refuses it).
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any, Dict, Optional

from memdiver.core.service_errors import (CapabilityError, ErrorCategory, invalid_input,
                                          require_file)

MAGIC ="MEMDIVER-VIEW/1"
MAGIC_BYTES = (MAGIC + "\n").encode("ascii")
SUFFIX = ".mdview"


class ViewKind(Enum):
    """Which address space of the image the view exposes."""

    PHYSICAL = "physical"
    KERNEL = "kernel"
    PROCESS = "process"
    #: The image plus its profile, for ``vol`` subprocess runs only (no in-process reads).
    IMAGE = "image"

#: Refusal code of an in-process read of an ``image`` view.
NO_ADDRESS_SPACE = "image_view_no_address_space"


@dataclass(frozen=True)
class ProfileRef:
    """The symbol profile (ISF) a kernel/process view is interpreted with."""

    isf: str
    sha256: Optional[str] = None
    origin: str = "explicit"   # explicit | cache | draft | pakunoda | vol3

    def to_dict(self) -> Dict[str, Any]:
        """Return the profile path, hash, and source for serialization."""
        return {"isf": self.isf, "sha256": self.sha256, "origin": self.origin}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ProfileRef":
        """Read a profile reference and default its source to explicit."""
        return cls(str(data["isf"]), data.get("sha256"), data.get("origin", "explicit"))


@dataclass(frozen=True)
class PagingSpec:
    """Describe the paging configuration for a kernel address view.

    *pgd_phys* is the physical page-table root. *format* can hold an
    explicit pakunoda paging format. Otherwise the view derives it
    from the architecture, address width, and page size.
    *kernel_va_start* can set the lowest enumerated kernel address.
    """

    pgd_phys: Optional[int] = None
    arch: Optional[str] = None      # "x86_64", "aarch64", ...
    va_bits: Optional[int] = None   # x86_64: 48 (4-level) or 57 (LA57, 5-level)
    page_size: int = 4096
    endian: str = "little"          # "little" | "big"
    format: Optional[Dict[str, Any]] = None
    kernel_va_start: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        """Return the paging fields used by the view descriptor."""
        return {"pgd_phys": self.pgd_phys, "arch": self.arch,
                "va_bits": self.va_bits, "page_size": self.page_size,
                "endian": self.endian, "format": self.format,
                "kernel_va_start": self.kernel_va_start}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PagingSpec":
        """Read paging fields with a default page size of 4096 and little-endian byte order."""
        return cls(data.get("pgd_phys"), data.get("arch"), data.get("va_bits"),
                   int(data.get("page_size", 4096)), str(data.get("endian", "little")),
                   data.get("format"), data.get("kernel_va_start"))


@dataclass(frozen=True)
class ViewDescriptor:
    """Identify an image and the address space exposed by its view.

    A process view requires a PID and profile. A kernel view requires
    a profile or paging parameters. Only process views accept a PID.
    """

    image: str
    image_sha256: str
    view: ViewKind
    pid: Optional[int] = None
    profile: Optional[ProfileRef] = None
    paging: Optional[PagingSpec] = None

    def __post_init__(self) -> None:
        if not isinstance(self.view, ViewKind):
            raise TypeError(f"view must be a ViewKind, got {self.view!r}")
        if self.pid is not None and (isinstance(self.pid, bool) or not isinstance(self.pid, int)
                                     or self.pid < 0):
            raise ValueError(f"'pid' must be a non-negative integer, got {self.pid!r}")
        if self.view is ViewKind.PROCESS and (self.pid is None or self.profile is None):
            raise ValueError("a process view requires 'pid' and 'profile'")
        if self.view is not ViewKind.PROCESS and self.pid is not None:
            raise ValueError(f"a {self.view.value} view takes no 'pid'")
        if self.view is ViewKind.KERNEL and self.profile is None and self.paging is None:
            raise ValueError("a kernel view requires 'profile' or 'paging'")
        if self.view is ViewKind.IMAGE and (self.profile is None or self.paging is not None):
            raise ValueError("an image view requires 'profile' and takes no 'paging'")

    @property
    def capture_id(self) -> str:
        """Return the image SHA-256 shared by all views of the capture."""
        return self.image_sha256

    def image_path(self, descriptor_path: Path) -> Path:
        """The image file, resolving a relative path against the descriptor's dir."""
        return _resolve(self.image, descriptor_path)

    def isf_path(self, descriptor_path: Path) -> Optional[Path]:
        """Resolve the profile path against the descriptor directory when present."""
        return _resolve(self.profile.isf, descriptor_path) if self.profile else None

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the image and view and include optional fields when present."""
        out: Dict[str, Any] = {"image": self.image, "image_sha256": self.image_sha256,
                               "view": self.view.value}
        if self.pid is not None:
            out["pid"] = self.pid
        if self.profile is not None:
            out["profile"] = self.profile.to_dict()
        if self.paging is not None:
            out["paging"] = self.paging.to_dict()
        return out

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "ViewDescriptor":
        """Build and validate a view descriptor from decoded JSON fields."""
        profile = data.get("profile")
        paging = data.get("paging")
        return cls(
            image=str(data["image"]),
            image_sha256=str(data["image_sha256"]),
            view=ViewKind(data["view"]),
            pid=data.get("pid"),
            profile=ProfileRef.from_dict(profile) if profile else None,
            paging=PagingSpec.from_dict(paging) if paging else None,
        )

    def write(self, path: Path) -> Path:
        """Write the descriptor (magic line + JSON) and return ``path``."""
        path = Path(path)
        path.write_text(MAGIC + "\n" + json.dumps(self.to_dict(), indent=2) + "\n",
                        encoding="utf-8")
        return path

    @classmethod
    def read(cls, path: Path) -> "ViewDescriptor":
        """Read a UTF-8 descriptor and parse its JSON after checking the version line."""
        text = Path(path).read_text(encoding="utf-8")
        first, _, body = text.partition("\n")
        if first.strip() != MAGIC:
            raise ValueError(f"{path} is not a {MAGIC} descriptor")
        return cls.from_dict(json.loads(body))


def read_view_descriptor(view_path: str) -> "tuple[Path, ViewDescriptor]":
    """Read a user-supplied ``.mdview`` path into ``(path, descriptor)``.

    A missing path raises ``NOT_FOUND`` (``view_not_found``); a file that is
    not a valid descriptor raises ``INVALID_INPUT`` (``invalid_view_descriptor``).
    """
    path = require_file(view_path, param="view_path", label="view descriptor",
                        code="view_not_found")
    try:
        return path, ViewDescriptor.read(path)
    except (ValueError, KeyError, TypeError) as exc:
        raise invalid_input(f"not a valid .mdview descriptor: {path} ({exc})",
                            "invalid_view_descriptor") from exc


def require_address_space(descriptor: ViewDescriptor) -> None:
    """Refuse an in-process read of an ``image`` view (it has no address space)."""
    if descriptor.view is ViewKind.IMAGE:
        raise CapabilityError(
            "an image view has no in-process address space; run Volatility 3 plugins on it "
            "(vol3 exec-view) or open a physical view", category=ErrorCategory.UNSUPPORTED,
            code=NO_ADDRESS_SPACE)


def is_view_descriptor(header: bytes) -> bool:
    """Detector for ``open_dump``: the file starts with the magic line."""
    return header.startswith(MAGIC_BYTES)


def _resolve(target: str, descriptor_path: Path) -> Path:
    candidate = Path(target).expanduser()
    if candidate.is_absolute():
        return candidate
    return (Path(descriptor_path).parent / candidate).resolve()
