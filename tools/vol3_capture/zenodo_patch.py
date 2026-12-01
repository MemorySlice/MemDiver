"""Protected ranges from virtual addresses, conflict-aware patch plans and clone + in-place patching.

A redaction must never touch a byte a proof reads. For LiME images ``package_zenodo`` maps the
sidecar's physical frames; this module covers the other two layouts:

* a raw physical image with a Volatility 3 ``windows.memmap --pid`` CSV (``Virtual``, ``Physical``,
  ``Size``: the physical address IS the raw file offset);
* a minidump (``MDMP``): the Memory64List / MemoryList streams map each VA to a file offset.

Each protected VA expands to ``[va - before, va + after)`` and is translated run by run, split
wherever the mapping changes (a range may cross a page boundary into a non-contiguous frame). A patch that overlaps a protected range is
skipped and reported (``plan_patches``) instead of aborting the whole build. ``clone_and_patch``
writes the redacted copy as a copy-on-write clone of the original (APFS ``cp -c`` / Linux
``cp --reflink=auto``, plain copy otherwise) and patches it in place, then proves every protected
byte unchanged.
"""

from __future__ import annotations

import bisect
import csv
import hashlib
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path

PAGE = 0x1000
USER_VA_END = 0x800000000000
PROTECT_BEFORE, PROTECT_AFTER = 16, 80
MDMP_MAGIC = b"MDMP"
STREAM_MEMORY_LIST, STREAM_MEMORY64_LIST = 5, 9


# --------------------------------------------------------------------------- translators


class IntervalTranslator:
    """VA -> file offset over sorted, non-overlapping ``(va, size, file offset)`` intervals.

    Calling it translates one VA (None when not mapped); ``span(v)`` also says for how many bytes
    from ``v`` the answer stays linear (to the end of its interval, or of the gap before the next).
    """

    def __init__(self, intervals):
        self.intervals = sorted(intervals)
        self.starts = [iv[0] for iv in self.intervals]

    def span(self, v: int):
        """``(file offset of v or None, bytes from v with the same mapping state)``."""
        i = bisect.bisect_right(self.starts, v) - 1
        if i >= 0:
            va, size, off = self.intervals[i]
            if v < va + size:
                return off + v - va, va + size - v
        following = self.starts[i + 1] if i + 1 < len(self.starts) else None
        return None, (following - v) if following is not None else float("inf")

    def __call__(self, v: int):
        return self.span(v)[0]


def memmap_translator(csv_path, user_only: bool = True):
    """VA -> raw-image file offset from a ``windows.memmap`` CSV (None when not mapped); each row
    maps whole pages."""
    rows = {}
    with open(csv_path, newline="") as f:
        for row in csv.DictReader(f):
            va, pa, size = int(row["Virtual"], 16), int(row["Physical"], 16), int(row["Size"], 16)
            if user_only and va >= USER_VA_END:
                continue
            rows[va] = (-(-size // PAGE) * PAGE, pa)
    return IntervalTranslator((va, size, pa) for va, (size, pa) in rows.items() if size)


def minidump_ranges(path) -> list:
    """``[(file offset, size, va)]`` of a minidump's Memory64List and MemoryList, by file offset."""
    with open(path, "rb") as f:
        header = f.read(32)
        if header[:4] != MDMP_MAGIC:
            raise ValueError("%s: not a minidump" % path)
        count, rva = struct.unpack_from("<II", header, 8)
        f.seek(rva)
        directory = f.read(12 * count)
        out = []
        for i in range(count):
            stream, _size, srva = struct.unpack_from("<III", directory, 12 * i)
            if stream == STREAM_MEMORY64_LIST:
                out += _memory64_list(f, srva)
            elif stream == STREAM_MEMORY_LIST:
                out += _memory_list(f, srva)
    return sorted(out)


def _memory64_list(f, rva: int) -> list:
    f.seek(rva)
    n, base = struct.unpack("<QQ", f.read(16))
    descriptors = f.read(16 * n)
    out, off = [], base
    for j in range(n):
        va, size = struct.unpack_from("<QQ", descriptors, 16 * j)
        out.append((off, size, va))
        off += size
    return out


def _memory_list(f, rva: int) -> list:
    f.seek(rva)
    n = struct.unpack("<I", f.read(4))[0]
    descriptors = f.read(16 * n)
    return [(r, size, va) for va, size, r in
            (struct.unpack_from("<QII", descriptors, 16 * j) for j in range(n))]


def minidump_translator(path):
    """VA -> minidump file offset (None when the VA is not in the dump)."""
    return IntervalTranslator((va, size, off) for off, size, va in minidump_ranges(path) if size)


# --------------------------------------------------------------------------- protected ranges


def protected_byte_ranges(vas, translate, label: str = "", before: int = PROTECT_BEFORE,
                          after: int = PROTECT_AFTER):
    """``([(start, end, label, va)], unmapped bytes)``: ``[va-before, va+after)`` of each VA,
    translated run by run (a range may cross into a non-contiguous frame) and merged into
    contiguous file ranges. ``translate`` may be a plain function (then it runs byte by byte)."""
    span = getattr(translate, "span", lambda v: (translate(v), 1))
    out, unmapped = [], 0
    for va in sorted(set(vas)):
        b, end = va - before, va + after
        while b < end:
            fo, run = span(b)
            run = min(run, end - b)
            if fo is None:
                unmapped += run
            elif out and out[-1][1] == fo and out[-1][3] == va:
                out[-1][1] = fo + run
            else:
                out.append([fo, fo + run, label, va])
            b += run
    return [tuple(x) for x in out], unmapped


def load_vas(path) -> dict:
    """``{pid: [va]}`` from a JSON file ``{"<pid>": [va or "0x..", ...]}``."""
    raw = json.loads(Path(path).read_text())
    return {int(pid): [v if isinstance(v, int) else int(v, 0) for v in vas] for pid, vas in raw.items()}


# --------------------------------------------------------------------------- planning


def plan_patches(patches, protected, priority=None):
    """Split ``patches`` into ``(keep, conflicts)``.

    A patch overlapping a protected range is skipped and reported (offset, length, nid and the
    range's label/va), never applied. ``keep`` is ordered by ``priority(nid)`` (lower first; later
    writes win where two patches overlap) and then offset.
    """
    prot = sorted(protected)
    starts = [p[0] for p in prot]
    widest = max([p[1] - p[0] for p in prot] + [0])
    keep, conflicts = [], []
    for start, new, nid in patches:
        end = start + len(new)
        i = bisect.bisect_left(starts, end) - 1
        hit = None
        while i >= 0 and prot[i][0] + widest > start:
            if prot[i][0] < end and start < prot[i][1]:
                hit = prot[i]
                break
            i -= 1
        if hit:
            conflicts.append({"offset": start, "length": len(new), "nid": nid,
                              "protected_label": hit[2], "protected_va": hex(hit[3])})
        else:
            keep.append((start, new, nid))
    keep.sort(key=lambda p: ((priority(p[2]) if priority else 0), p[0]))
    return keep, conflicts


def _ranges_digest(path, ranges) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for r in sorted(ranges):
            f.seek(r[0])
            h.update(f.read(r[1] - r[0]))
    return h.hexdigest()


def clone_file(src, dst) -> str:
    """Copy-on-write clone where the filesystem supports it; returns the method used."""
    cmd, method = (["cp", "-c"], "clonefile") if sys.platform == "darwin" else \
        (["cp", "--reflink=auto"], "reflink")
    if subprocess.run(cmd + [str(src), str(dst)], stderr=subprocess.DEVNULL).returncode == 0:
        return method
    shutil.copyfile(src, dst)
    return "copy"


def clone_and_patch(src, dst, patches, protected=()) -> dict:
    """Write ``dst`` = ``src`` with ``patches`` applied in place; refuse an existing ``dst``.

    Returns value-free stats; ``protected_identical`` proves the protected bytes unchanged.
    """
    src, dst = Path(os.path.realpath(src)), Path(dst)
    if dst.exists():
        raise FileExistsError("refusing to overwrite %s" % dst)
    method = clone_file(src, dst)
    os.chmod(dst, 0o600)
    if os.stat(src).st_ino == os.stat(dst).st_ino:
        raise RuntimeError("clone of %s shares the original inode" % src)
    written = 0
    with open(dst, "r+b") as f:
        for start, new, _nid in patches:
            f.seek(start)
            f.write(new)
            written += len(new)
        f.flush()
        os.fsync(f.fileno())
    before, after = _ranges_digest(src, protected), _ranges_digest(dst, protected)
    return {"method": method, "patches": len(patches), "bytes_written": written,
            "protected_ranges": len(protected), "protected_bytes": sum(r[1] - r[0] for r in protected),
            "protected_identical": before == after}
