"""Resolve exact image addresses into captured offsets for the hex workspace."""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Callable

from memdiver.core.image.adapters import PhysicalAdapter, ProcessAdapter, _vma_gap_policy, classify
from memdiver.core.image.context import image_context_for as _context_for
from memdiver.core.image.ram_map import _digest, index_path
from memdiver.core.image.run_index import RunIndex, RunState
from memdiver.core.image.translate import translation_target
from memdiver.core.image.view_descriptor import ViewDescriptor, ViewKind, read_view_descriptor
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
    target = path if source.to_dict() == descriptor.to_dict() else _publish_view(case_dir, descriptor)
    return {"view_path": str(target), "view": "vas", "offset": offset, "length": size}


_VIEW_FOR_SPACE = {"kernel_va": ViewKind.KERNEL, "process_va": ViewKind.PROCESS,
                   "physical": ViewKind.PHYSICAL}


def resolve_location(view_path: str, case_dir: Path, start: int, length: int, space: str,
                     pid: int | None, capture_id: str | None,
                     translate_image_va: Callable[[ViewDescriptor, Path, int, int, str, int | None], int | None]
                     | None = None) -> dict:
    """Resolve an exact address reported by a process inventory or plugin."""
    path, source = read_view_descriptor(view_path)
    if capture_id is not None and capture_id != source.capture_id:
        raise invalid_input("This address belongs to another capture.", "view_capture_mismatch")
    image = source.image_path(path)
    if _digest(image) != source.image_sha256:
        raise invalid_input("The image changed after this view was created.", "view_capture_mismatch")
    isf = source.isf_path(path)
    if isf is not None and source.profile and source.profile.sha256 and _digest(isf) != source.profile.sha256:
        raise invalid_input("The profile changed after this view was created.", "view_profile_mismatch")

    kind = _VIEW_FOR_SPACE[space]
    if source.view is ViewKind.IMAGE and kind is not ViewKind.PHYSICAL and translate_image_va is not None:
        translated = translate_image_va(source, path, start, length, space, pid)
        if translated is None:
            raise invalid_input("This virtual address has no captured physical bytes.", "image_location_unavailable")
        start = translated
        kind = ViewKind.PHYSICAL
    if kind is source.view and (kind is not ViewKind.PROCESS or pid is None or pid == source.pid):
        descriptor = source
        image_ctx = _context_for(descriptor, path)
        index = translation_target(path, image_ctx, descriptor).index
    elif kind is ViewKind.PHYSICAL:
        descriptor = replace(source, image=str(image), view=kind, pid=None, profile=None, paging=None)
        index = RunIndex(PhysicalAdapter(_context_for(descriptor, path)).runs())
    elif kind is ViewKind.PROCESS and source.view is ViewKind.KERNEL and pid is not None and isf is not None and source.profile:
        descriptor = replace(source, image=str(image), view=kind, pid=pid,
                             profile=replace(source.profile, isf=str(isf)))
        adapter = ProcessAdapter(_context_for(descriptor, path), pid)
        index = RunIndex(process_runs_through(adapter, start + length))
    else:
        raise invalid_input("This view cannot locate the reported address space.", "image_location_space")

    first = next(index.pieces(start, length), None)
    offset = index.vas_of_va(start)
    if first is None or first[0] != start or first[2] is not RunState.CAPTURED or offset is None:
        raise invalid_input("This address has no captured bytes.", "image_location_unavailable")
    size = first[1]
    if offset + size > JS_SAFE_INTEGER:
        raise invalid_input("This address is outside the hex viewer's range.", "image_location_unavailable")
    target = path if descriptor is source else _publish_view(case_dir, descriptor)
    return {"view_path": str(target), "view": "vas", "kind": kind.value,
            "offset": offset, "length": size, "source_kind": source.view.value}


def _publish_view(case_dir: Path, descriptor: ViewDescriptor) -> Path:
    workspace = (case_dir / "ram-map").resolve()
    folder = Path(contain_write_target(workspace / "views", [workspace]))
    folder.mkdir(parents=True, exist_ok=True)
    key = hashlib.sha256(json.dumps(descriptor.to_dict(), sort_keys=True).encode()).hexdigest()
    label = "physical" if descriptor.pid is None else f"pid-{descriptor.pid}"
    target = folder / f"{label}-{key}.mdview"
    # Atomic publication keeps simultaneous jumps from observing truncated descriptors.
    with TemporaryDirectory(dir=folder) as temporary:
        staged = descriptor.write(Path(temporary) / target.name)
        os.replace(staged, target)
    return target
