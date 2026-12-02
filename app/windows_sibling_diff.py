"""The sibling differential of a Windows x64 memory image (the ``sibling_diff`` Windows path).

MemDiver's in-process image views (``.mdview``, page sharing, the task list) read Linux
kernels. A Windows image takes the route the ``memdiver.discover`` vol plugin takes: the
selected processes are written as ``.msl`` slices by the ``memdiver.extract`` plugin (its
Windows path: process layer + VAD tree, :mod:`memdiver.vol3plugins.memdiver.windows_msl`)
and the differential runs over those slices as over N dumps. vol runs as a subprocess, so
its Windows automagic (PDB scan) never touches the Linux contexts of this process.

The slices are written under ``<case>/views/windows/`` and stay there: the members'
``view_path`` is what discovery reads keys from afterwards. The kernel profile comes from
the explicit ISF (laid out as ``windows/<pdb>/<GUID>-<age>.json.xz`` for vol's PDB lookup)
plus any ``symbol_dirs``.

The payload has the shape of the Linux ``sibling_diff`` payload (members with real pids,
``view_path`` and ``comm``; ranked candidates with per-member VAs). What has no Windows
meaning is reported as such: no fork lineage (``group.identity_kind`` is the selector), no
page-frame share classes (``frames="all"``, taxonomy ``unclassified``), and no image
sha256 (``capture_id`` is None: the vol plugin does not hash a multi-GB image either).
"""

from __future__ import annotations

import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

from memdiver.core.image import sibling_diff as rules
from memdiver.core.service_errors import CapabilityError, ErrorCategory
from memdiver.core.service_result import ServiceResult

EXTRACT_PLUGIN = "memdiver.extract"
#: The whole extraction run (PDB scan + every selected process).
EXTRACT_TIMEOUT_S = 1800
FRAMES_ALL = "all"
REASON_WINDOWS = "windows_slices"
GROUP_NEEDS_LINUX = "sibling_diff.group_needs_linux"
TOO_FEW_MEMBERS = "sibling_diff.too_few_members"
EXTRACT_FAILED = "sibling_diff.windows_extract_failed"


def _error(message: str, code: str, category: ErrorCategory = ErrorCategory.PRECONDITION,
           **details: Any) -> CapabilityError:
    return CapabilityError(message, category=category, code=code, details=details or None)


def extract_args(comm: Optional[str], pids: Optional[Sequence[int]], out_dir: Path,
                 threads: bool = False) -> List[str]:
    """The ``memdiver.extract`` arguments: the pids as given, else the process name.

    *threads* also writes each thread's registers into the slice: discover's
    thread-rooted pairing (the fallback when no module-rooted path is common to the
    learners) needs them when it synthesizes, and they cost ~2 s per process.
    """
    selector = (["--pid", *[str(int(p)) for p in pids]] if pids else ["--comm", str(comm)])
    return [*selector, "--out-dir", str(out_dir), *(["--threads"] if threads else [])]


def written_slices(rows: Sequence[Dict[str, Any]]) -> Tuple[List[Dict[str, Any]], List[str]]:
    """``([{"pid", "comm", "path"}...] in pid order, [refusal text...])`` of extract rows."""
    written, refused = [], []
    for row in rows:
        if row.get("Status") == "written":
            written.append({"pid": int(row["PID"]), "comm": str(row.get("COMM") or ""),
                            "path": str(row["Path"])})
        else:
            refused.append(f"{row.get('Code', '?')}: {row.get('Detail', '')}".strip())
    return sorted(written, key=lambda m: m["pid"]), refused


def slice_dir(image: Path, case_dir: Optional[str]) -> Path:
    """A fresh directory for this run's slices under the case's ``views/windows/``."""
    from memdiver.app.tools_image import _case_views_dir
    parent = _case_views_dir(image, case_dir) / "windows"
    parent.mkdir(exist_ok=True)
    return Path(tempfile.mkdtemp(prefix=f"{image.stem}.", dir=parent))


def _symbol_dirs(isf: Path, work: Path, symbol_dirs: Sequence[str]) -> List[Path]:
    from memdiver.core.image.isf_os import OS_WINDOWS, isf_symbol_dir_for
    try:
        laid_out = isf_symbol_dir_for(isf, work, OS_WINDOWS)
    except ValueError as exc:
        raise _error(str(exc), "profile_os_mismatch", isf=str(isf)) from exc
    return [laid_out, *[Path(d).expanduser().resolve() for d in symbol_dirs]]


def extract_windows_slices(image: Path, isf: Path, comm: Optional[str],
                           pids: Optional[Sequence[int]], out_dir: Path,
                           symbol_dirs: Sequence[str] = (), vol_bin: Optional[str] = None,
                           threads: bool = False) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Run ``memdiver.extract`` over the image; return the written slices and the refusals."""
    from memdiver.app.tools_vol3_dev import require_launcher
    from memdiver.app.vol3_synth import vol3_plugin_dir
    from memdiver.engine import vol3_subproc
    launcher = require_launcher(vol_bin, None, purpose="a Windows image differential",
                                code="sibling_diff.vol_launcher_missing")
    symbols = _symbol_dirs(isf, out_dir.parent / ".symbols", symbol_dirs)
    spec = vol3_subproc.named_plugin_spec(
        EXTRACT_PLUGIN, image, plugin_dirs=[Path(vol3_plugin_dir()["path"])],
        symbol_dirs=symbols, plugin_args=extract_args(comm, pids, out_dir, threads))
    done = vol3_subproc.run_vol(launcher, spec, timeout=EXTRACT_TIMEOUT_S)
    if done.returncode != 0:
        raise _error(f"vol {EXTRACT_PLUGIN} failed on the Windows image (exit "
                     f"{done.returncode}): {done.stderr_tail.strip()[-1500:]}", EXTRACT_FAILED,
                     command=spec.display_command())
    return written_slices(done.rows)


def _group_row(selector_kind: str, identity: str,
               members: Sequence[Dict[str, Any]]) -> Dict[str, Any]:
    return {"index": 0, "identity_kind": selector_kind, "identity": identity,
            "family_root": None, "shape": "windows_processes", "pair_shapes": {},
            "layout_clusters": None,
            "members": [{"pid": m["pid"], "comm": m["comm"], "role": "member",
                         "analysed": True} for m in members]}


def _member_rows(members: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return [{"pid": m["pid"], "ppid": None, "comm": m["comm"], "role": "member",
             "layout": [], "view_path": m["path"]} for m in members]


def _regime(align_by: str) -> Dict[str, Any]:
    return {"regime": align_by, "reason": REASON_WINDOWS,
            "explanation": "Windows image: the members are .msl slices extracted from their "
                           "VAD trees and aligned as dumps (align_by=%s)" % align_by,
            "shape": "windows_processes", "layouts_differ": None, "align_by": align_by}


def _check_selector(group: Optional[int]) -> None:
    if group is not None:
        raise _error("group= indexes Linux fork-lineage sibling groups; a Windows image has "
                     "none: select the members by comm= or pids=", GROUP_NEEDS_LINUX,
                     ErrorCategory.INVALID_INPUT)


def windows_sibling_diff_result(image: Path, isf: Path, comm: Optional[str] = None,
                                pids: Optional[List[int]] = None, group: Optional[int] = None,
                                include_parent: bool = False, top: int = 50,
                                align_by: str = rules.ALIGN_BY_AUTO, propagate: bool = True,
                                case_dir: Optional[str] = None,
                                symbol_dirs: Sequence[str] = (),
                                threads: bool = False) -> ServiceResult:
    """The Windows sibling differential of *image* (see the module docstring); *threads*
    also extracts the thread registers (see :func:`extract_args`)."""
    from memdiver.app.tools_sibling_diff import _rank_members
    _check_selector(group)
    started = time.perf_counter()
    out_dir = slice_dir(image, case_dir)
    members, refused = extract_windows_slices(image, isf, comm, pids, out_dir, symbol_dirs,
                                              threads=threads)
    extracted = time.perf_counter()
    if len(members) < 2:
        raise _error(f"a differential needs >= 2 extracted processes, got {len(members)}"
                     + (f" ({'; '.join(refused)[:1500]})" if refused else ""),
                     TOO_FEW_MEMBERS, refused=refused, slices=str(out_dir))
    member_pids = [m["pid"] for m in members]
    analysis = _rank_members([m["path"] for m in members], member_pids, align_by, FRAMES_ALL,
                            propagate, top)
    analysis["timings"].update(extract_seconds=round(extracted - started, 3),
                               total_seconds=round(time.perf_counter() - started, 3))
    warnings = ([{"code": "sibling_diff.include_parent_needs_linux", "severity": "warning",
                  "message": "include_parent ignored: a Windows image has no fork lineage"}]
                if include_parent else [])
    warnings += [{"code": "sibling_diff.windows_member_skipped", "severity": "warning",
                  "message": text} for text in refused]
    warnings += analysis.pop("warnings")
    return ServiceResult.ok({
        "image": str(image), "capture_id": None, "isf": str(isf), "profile_origin": "explicit",
        "os": "windows", "slices_dir": str(out_dir),
        "selector": {"comm": comm or None, "pids": list(pids) if pids else None,
                     "group": group, "include_parent": include_parent},
        "group": _group_row("pids" if pids else "comm",
                            ",".join(map(str, pids)) if pids else str(comm), members),
        "members": _member_rows(members), "regime": _regime(align_by), "frames": FRAMES_ALL,
        "propagate": propagate,
        "entropy_from": "all", "classes": ["structural", "pointer", "key_candidate"],
        "top": top, "warnings": warnings, **analysis})


__all__ = ["extract_args", "extract_windows_slices", "slice_dir",
           "windows_sibling_diff_result", "written_slices"]
