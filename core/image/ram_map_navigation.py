"""Resolve exact image addresses into captured offsets for the hex workspace."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from memdiver.core.image.adapters import PhysicalAdapter, ProcessAdapter, _vma_gap_policy, classify
from memdiver.core.image.context import image_context_for as _context_for
from memdiver.core.image.ram_map import index_path
from memdiver.core.image.run_index import RunIndex, RunState
from memdiver.core.image.view_descriptor import ViewKind
from memdiver.core.path_sandbox import contain_write_target
from memdiver.core.service_errors import invalid_input

JS_SAFE_INTEGER = 2**53 - 1


def captured_target(index: RunIndex, start: int, length: int) -> tuple[int, int]:
    """Select the first captured fragment without joining bytes across a hole."""
    for address, size, state in index.pieces(start, length):
        if state is not RunState.CAPTURED:
            continue
        offset = index.vas_of_va(address)
        if offset is not None and offset + size <= JS_SAFE_INTEGER:
            return offset, size
        break
    raise invalid_input("This selection has no addressable captured bytes.", "ram_map_unavailable_bytes")


def process_runs_through(adapter: ProcessAdapter, end: int) -> list:
    """Runs of the VMAs that start below ``end``: all a hex target in ``[start, end)`` needs.

    The packed ``"vas"`` offset of an address counts every captured byte BELOW it,
    so VMAs under the target are still classified; VMAs at or above ``end`` can
    change neither that offset nor the target's pieces, so they are skipped.
    Equal to ``RunIndex(adapter.runs())`` for every query inside ``[.., end)``.
    """
    with adapter._ctx.lock:
        return [run for vma in adapter.vmas() if vma.start < end
                for run in classify(adapter._layer, vma.start, vma.end - vma.start,
                                    missing=_vma_gap_policy(vma))]


def resolve(view_path: str, case_dir: Path, start: int, length: int,
            pid: int | None) -> dict:
    path, source, _ = index_path(view_path, case_dir)
    image = source.image_path(path)
    if pid is None:
        descriptor = replace(source, image=str(image), view=ViewKind.PHYSICAL,
                             pid=None, profile=None, paging=None)
        adapter = PhysicalAdapter(_context_for(descriptor, path))
    else:
        isf = source.isf_path(path)
        if source.profile is None or isf is None:
            raise invalid_input("Open a profiled image to inspect process bytes.", "profile_required")
        descriptor = replace(source, image=str(image), view=ViewKind.PROCESS, pid=pid,
                             profile=replace(source.profile, isf=str(isf)))
        adapter = ProcessAdapter(_context_for(descriptor, path), pid)

    runs = adapter.runs() if pid is None else process_runs_through(adapter, start + length)
    offset, size = captured_target(RunIndex(runs), start, length)
    if source.to_dict() == descriptor.to_dict():
        target = path
    else:
        workspace = (case_dir / "ram-map").resolve()
        folder = Path(contain_write_target(workspace / "views", [workspace]))
        folder.mkdir(parents=True, exist_ok=True)
        key = hashlib.sha256(json.dumps(descriptor.to_dict(), sort_keys=True).encode()).hexdigest()
        label = "physical" if pid is None else f"pid-{pid}"
        target = folder / f"{label}-{key}.mdview"
        # Atomic publication keeps simultaneous jumps from observing truncated descriptors.
        with TemporaryDirectory(dir=folder) as temporary:
            staged = descriptor.write(Path(temporary) / target.name)
            os.replace(staged, target)
    return {"view_path": str(target), "view": "vas", "offset": offset, "length": size}
