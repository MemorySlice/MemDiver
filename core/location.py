"""Describe addresses and report capture coverage for memory reads.

A :class:`Location` identifies the address space and its qualifiers.
For example, a process virtual address needs the process ID. A
module-relative offset needs the module name.

A :class:`Coverage` record counts the captured bytes and gives a
:class:`GapReason` for each missing range. A :class:`ReadResult` can
contain padding for a gap. Its serialized form includes only captured
segments and coverage metadata.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, Iterable, Iterator, Optional, Tuple


class AddressSpace(Enum):
    """The coordinate system a :class:`Location` value is expressed in."""

    PHYSICAL = "physical"          # offset in a physical address space (image)
    KERNEL_VA = "kernel_va"        # kernel virtual address (image + profile)
    PROCESS_VA = "process_va"      # VA inside one process (image + pid)
    MSL_VA = "msl_va"              # VA inside a .msl capture
    MSL_VAS = "msl_vas"            # offset in a .msl capture's packed VAS view
    MODULE_REL = "module_rel"      # offset relative to a module's base
    OBJECT_FIELD = "object_field"  # offset of a field inside one object
    FILE_OFFSET = "file_offset"    # byte offset inside the file on disk


# Qualifier each space cannot be interpreted without.
_REQUIRED_QUALIFIER: Dict[AddressSpace, str] = {
    AddressSpace.PROCESS_VA: "pid",
    AddressSpace.MODULE_REL: "module",
    AddressSpace.OBJECT_FIELD: "object_id",
}


@dataclass(frozen=True)
class Location:
    """Associate a nonnegative address or offset with its coordinates.

    Include a PID for a process virtual address, a module for a
    module-relative offset, or an object ID for a field offset.
    Use *capture_id* to identify the capture when it is not known
    from the enclosing request. *view* can identify a descriptor or
    profile used to interpret the address.
    """

    space: AddressSpace
    value: int
    capture_id: Optional[str] = None
    pid: Optional[int] = None
    module: Optional[str] = None
    object_id: Optional[str] = None
    view: Optional[str] = None

    def __post_init__(self) -> None:
        if not isinstance(self.space, AddressSpace):
            raise TypeError(f"space must be an AddressSpace, got {self.space!r}")
        if isinstance(self.value, bool) or not isinstance(self.value, int):
            raise TypeError(f"value must be an int, got {self.value!r}")
        if self.value < 0:
            raise ValueError(f"value must be >= 0, got {self.value}")
        required = _REQUIRED_QUALIFIER.get(self.space)
        if required is not None and getattr(self, required) is None:
            raise ValueError(f"a {self.space.value} Location requires '{required}'")

    def shifted(self, delta: int) -> "Location":
        """Return the location shifted by *delta* bytes in the same address space."""
        return _replace_value(self, self.value + delta)

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the address space, value, and supplied qualifiers."""
        out: Dict[str, Any] = {"space": self.space.value, "value": self.value}
        for name in ("capture_id", "pid", "module", "object_id", "view"):
            if getattr(self, name) is not None:
                out[name] = getattr(self, name)
        return out

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Location":
        """Read a location and validate its value and required qualifiers."""
        return cls(
            space=AddressSpace(data["space"]),
            value=int(data["value"]),
            capture_id=data.get("capture_id"),
            pid=data.get("pid"),
            module=data.get("module"),
            object_id=data.get("object_id"),
            view=data.get("view"),
        )


def _replace_value(loc: Location, value: int) -> Location:
    return Location(loc.space, value, loc.capture_id, loc.pid, loc.module,
                    loc.object_id, loc.view)


class GapReason(Enum):
    """Describe why part of the requested range is unavailable.

    ``FAILED`` means the mapped range could not be read.
    ``NOT_RESIDENT`` means the mapping had no resident page.
    ``UNMAPPED`` means no mapping covered the range.
    ``NOT_CAPTURED`` means the capture did not store the range.
    """

    FAILED = "failed"
    NOT_RESIDENT = "not_resident"
    UNMAPPED = "unmapped"
    NOT_CAPTURED = "not_captured"


@dataclass(frozen=True)
class CoverageGap:
    """``length`` unavailable bytes starting at absolute offset ``start``."""

    start: int
    length: int
    reason: GapReason

    @property
    def end(self) -> int:
        """Return the exclusive end address of the gap."""
        return self.start + self.length

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the gap start, length, and reason."""
        return {"start": self.start, "length": self.length, "reason": self.reason.value}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "CoverageGap":
        """Read the gap start and length as integers and decode the reason."""
        return cls(int(data["start"]), int(data["length"]), GapReason(data["reason"]))


@dataclass(frozen=True)
class Coverage:
    """Report coverage of the half-open range from start to start plus requested.

    Gaps must have positive lengths and lie in the requested range.
    They must be ordered and cannot overlap. Captured bytes equal
    requested bytes minus the sum of gap lengths. Use :meth:`from_gaps`
    to sort gaps and merge adjacent gaps with the same reason.
    """

    start: int
    requested: int
    captured: int
    gaps: Tuple[CoverageGap, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.start < 0 or self.requested < 0:
            raise ValueError("start and requested must be >= 0")
        _check_gaps(self.start, self.requested, self.gaps)
        missing = sum(g.length for g in self.gaps)
        if self.captured != self.requested - missing:
            raise ValueError(
                f"captured={self.captured} but requested={self.requested} "
                f"minus {missing} gap bytes = {self.requested - missing}")

    @classmethod
    def full(cls, start: int, requested: int) -> "Coverage":
        """Represent a requested range with all bytes captured."""
        return cls(start, requested, requested)

    @classmethod
    def from_gaps(cls, start: int, requested: int,
                  gaps: Iterable[CoverageGap]) -> "Coverage":
        """Build coverage from positive-length gaps and merge adjacent equal reasons."""
        merged = _merge_gaps(g for g in gaps if g.length > 0)
        return cls(start, requested, requested - sum(g.length for g in merged), merged)

    @property
    def complete(self) -> bool:
        """Return true when all requested bytes were captured."""
        return self.captured == self.requested

    @property
    def failed_ranges(self) -> Tuple[Tuple[int, int], ...]:
        """Return the start and length of each gap, for all gap reasons."""
        return tuple((g.start, g.length) for g in self.gaps)

    def captured_ranges(self) -> Iterator[Tuple[int, int]]:
        """Yield captured range starts and byte lengths in ascending order."""
        cursor, end = self.start, self.start + self.requested
        for gap in self.gaps:
            if gap.start > cursor:
                yield cursor, gap.start - cursor
            cursor = gap.end
        if end > cursor:
            yield cursor, end - cursor

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the requested and captured byte counts and their gaps."""
        return {"start": self.start, "requested": self.requested,
                "captured": self.captured, "gaps": [g.to_dict() for g in self.gaps]}

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Coverage":
        """Read and validate a serialized coverage result."""
        gaps = tuple(CoverageGap.from_dict(g) for g in data.get("gaps", ()))
        return cls(int(data["start"]), int(data["requested"]), int(data["captured"]), gaps)


def _check_gaps(start: int, requested: int, gaps: Tuple[CoverageGap, ...]) -> None:
    cursor, end = start, start + requested
    for gap in gaps:
        if gap.length <= 0:
            raise ValueError(f"gap at {gap.start:#x} has non-positive length")
        if gap.start < cursor or gap.end > end:
            raise ValueError(f"gap [{gap.start:#x}, {gap.end:#x}) is unsorted, "
                             f"overlapping or outside [{start:#x}, {end:#x})")
        cursor = gap.end


def _merge_gaps(gaps: Iterable[CoverageGap]) -> Tuple[CoverageGap, ...]:
    merged: list = []
    for gap in sorted(gaps, key=lambda g: g.start):
        last = merged[-1] if merged else None
        if last is not None and last.reason is gap.reason and last.end == gap.start:
            merged[-1] = CoverageGap(last.start, last.length + gap.length, gap.reason)
        else:
            merged.append(gap)
    return tuple(merged)


@dataclass(frozen=True)
class ReadResult:
    """Associate a memory read with its location and coverage.

    The data has the requested length so callers can index it directly.
    Use :meth:`segments` to inspect only captured bytes. Serialized
    results omit the padding and include the coverage needed to locate
    gaps.
    """

    location: Location
    data: bytes
    coverage: Coverage

    def __post_init__(self) -> None:
        if len(self.data) != self.coverage.requested:
            raise ValueError(f"data is {len(self.data)} bytes, coverage requested "
                             f"{self.coverage.requested}")
        if self.location.value != self.coverage.start:
            raise ValueError("location.value must equal coverage.start")

    def segments(self) -> Iterator[Tuple[int, bytes]]:
        """Yield each captured segment's address and bytes in location coordinates."""
        base = self.coverage.start
        for start, length in self.coverage.captured_ranges():
            yield start, self.data[start - base:start - base + length]

    def to_dict(self) -> Dict[str, Any]:
        """Serialize the location, coverage, and hex bytes for captured segments."""
        return {"location": self.location.to_dict(),
                "coverage": self.coverage.to_dict(),
                "segments": [{"start": s, "hex": b.hex()} for s, b in self.segments()]}

    @classmethod
    def from_dict(cls, data: Dict[str, Any], filler: int = 0) -> "ReadResult":
        """Rebuild a result; gap bytes become ``filler`` (still marked by coverage)."""
        coverage = Coverage.from_dict(data["coverage"])
        buf = bytearray([filler]) * coverage.requested
        for seg in data["segments"]:
            chunk = bytes.fromhex(seg["hex"])
            offset = int(seg["start"]) - coverage.start
            buf[offset:offset + len(chunk)] = chunk
        return cls(Location.from_dict(data["location"]), bytes(buf), coverage)
