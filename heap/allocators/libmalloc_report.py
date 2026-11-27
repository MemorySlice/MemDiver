"""Read an Apple heap allocation report captured alongside a macOS MSL."""

import os
import re
import stat
from bisect import bisect_right
from pathlib import Path

from memdiver.heap.model import ChunkState, HeapChunk
from memdiver.heap.registry import DetectContext, ParseOptions

_MAX_REPORT_BYTES = 32 * 1024 * 1024
_PID = re.compile(rb"^Process:\s+[^\r\n]+ \[(\d{1,10})\]\s*$", re.MULTILINE)
_BLOCK = re.compile(rb"^0x([0-9a-fA-F]{1,16}): .+ \(([0-9]{1,20}) bytes?\)\s*$")
_SECTION = b"Active blocks in all zones that match pattern"


def report_path(dump_path: Path) -> Path:
    return dump_path.with_suffix(dump_path.suffix + ".heap.txt")


def _read_report(path: Path) -> bytes:
    # A sibling report is data, and must never redirect reads via a symlink.
    if path.is_symlink():
        raise ValueError("heap report is a symlink")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    flags |= getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError("heap report is not a regular file")
        data = stream.read(_MAX_REPORT_BYTES + 1)
    if len(data) > _MAX_REPORT_BYTES:
        raise ValueError("heap report exceeds the 32 MiB limit")
    return data


def read_blocks(ctx: DetectContext, options: ParseOptions) -> tuple[list[HeapChunk], str] | None:
    path = getattr(ctx.source, "path", None)
    reader = getattr(ctx.source, "get_reader", None)
    if not path or reader is None or ctx.platform.os != "macos":
        return None
    try:
        data = _read_report(report_path(Path(path)))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        return [], f"Apple heap report unavailable: {exc.strerror if isinstance(exc, OSError) else exc}."

    pid = reader().file_header.pid
    match = _PID.search(data)
    if not pid or not match or int(match[1]) != pid:
        return [], "Apple heap report PID does not match this capture."

    header, section, body = data.partition(_SECTION)
    if not header or not section:
        return [], "Apple heap report has no active-block section."

    regions = sorted(
        (r for r in ctx.regions if r.captured and "w" in r.perms and options.selects(r)),
        key=lambda r: r.va,
    )
    starts = [r.va for r in regions]
    blocks = []
    end = 0
    for line in body.splitlines()[1:]:
        if not line.startswith(b"0x"):
            continue
        row = _BLOCK.fullmatch(line)
        if row is None:
            return [], "Apple heap report contains an unrecognized allocation row."
        va, size = int(row[1], 16), int(row[2])
        if size == 0 or va < end or va + size > 1 << 64:
            return [], "Apple heap report has invalid or overlapping allocation ranges."
        end = va + size
        index = bisect_right(starts, va) - 1
        if index < 0 or end > regions[index].end:
            continue
        if len(blocks) == options.max_chunks:
            return blocks, "Apple heap report reached the configured block limit."
        blocks.append(HeapChunk(
            va=va, size=size, header_len=0, user_va=va, user_len=size,
            state=ChunkState.IN_USE, extra={"source": "apple_heap_report"},
            confidence=0.95,
        ))
    if not blocks:
        return [], "Apple heap report has no active blocks in the selected captured mappings."
    return blocks, "Active blocks are from Apple's heap report captured alongside this dump."
