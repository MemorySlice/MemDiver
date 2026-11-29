"""``memdiver.extract.Extract``: write a per-process ``.msl`` from a full memory image.

Usage::

    vol -p <vol3plugins> -f image.lime memdiver.extract --pid 1234 --out x.msl
    vol -p <vol3plugins> -f image.lime memdiver.extract --comm sshd --out-dir ./slices
    vol -p <vol3plugins> -f win10_x64.raw memdiver.extract --pid 9212 --threads --out-dir ./s

The Volatility front end of MemDiver's image-to-``.msl`` extractor
(:func:`memdiver.app.tools_image.image_extract_process_result`, the same call
``memdiver.sibling_diff --export-msl`` makes). Each selected process becomes one slice with
the image sha256 and the pid in its provenance note, so ``memdiver.ssh`` and the other
process plugins read it without the image and without an ISF. The share-class block is
classified against the process alone, which cannot separate private from shared frames
within a group. ``--group`` classifies it against every selected process instead (the
``share_pids`` that ``memdiver.sibling_diff --export-msl`` passes), so the written files
support ``frames=private`` on their own; it needs at least two selected processes
(refusal ``group_needs_two``). ``--threads`` also writes each thread's registers (one MSL
Thread Context block per thread, leader first, from the user registers saved on its kernel
stack), so a reader of the slice gets every thread's SP/FP/PC.

Windows x64 image (``vol -f win10_x64.raw memdiver.extract --pid 9212 --threads --out-dir
./slices``): each process is written from its Volatility process layer and VAD tree
(:mod:`windows_msl`): one region per VAD at its real VA (heap / stack / image / mapped file /
private / shared), Captured where the page translates and Failed elsewhere (never invented),
the image modules, the exe path, and with ``--threads`` the ``rsp``/``rbp``/``rip`` of each
thread's saved trap frame (main thread first). Its provenance note names the image file, its
size and mtime and the pid; the image is not hashed. ``--group`` has no Windows meaning
(share classes are a Linux page-frame analysis): refusal ``group_needs_linux``.

Selection: ``--pid`` and/or ``--comm`` (a union); nothing selected is refused (the plugin
never extracts "everything"). ``--out FILE`` takes exactly one process; ``--out-dir DIR``
takes several and names the files ``<comm>.<pid>.msl``. An existing file is never
overwritten.

One row per file: ``Status`` ``written`` with ``PID``, ``COMM``, ``Path``, ``Regions``,
``Bytes`` (the file size) and ``SHA256`` (of the file), or ``refused`` with a ``Code`` and a
``Detail``. Refusals are rows, not tracebacks: ``memdiver_not_installed``, ``no_selection``,
``pid_not_found``, ``no_kernel``, ``non_linux_kernel``, ``out_needs_one_process``, ``output_exists``,
``input_is_msl``, ``no_output``, ``image_not_a_file``, ``group_needs_two``,
``group_needs_linux``, ``extract_failed`` (Windows: a process whose VADs or pages could not
be read).

**Needs MemDiver** (``pip install memdiver``), imported only inside ``run()``.

Import rule of this directory: standard library, ``volatility3`` and sibling modules only.
"""
import hashlib
import logging
import os
import shutil
import tempfile
from typing import Any, Dict, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements

from . import process_scope, windows_msl
from .sibling_diff import image_location, isf_location, msl_name

vollog = logging.getLogger(__name__)

PLUGIN = "memdiver.extract"
COLUMNS = [("Status", str), ("Code", str), ("PID", int), ("COMM", str), ("Path", str),
           ("Regions", int), ("Bytes", int), ("SHA256", str), ("Detail", str)]
MEMDIVER_MISSING = "memdiver_not_installed"
GROUP_NEEDS_LINUX = "group_needs_linux"
EXTRACT_FAILED = "extract_failed"


def refusal_row(code: str, detail: str, pid: int = 0, comm: str = "-", path: str = "-") -> Tuple:
    return ("refused", code, pid, comm, path, 0, 0, "-", detail)


def written_row(pid: int, comm: str, path: str, regions: int, size: int, sha256: str) -> Tuple:
    return ("written", "-", pid, comm or "-", path, regions, size, sha256, "-")


def file_sha256(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


def plan_outputs(members: List[Dict[str, Any]], out: Optional[str],
                 out_dir: Optional[str]) -> Tuple[List[Tuple[Dict[str, Any], str]], List[Tuple]]:
    """Plan the output paths and return refusals before writing any files."""
    if not out and not out_dir:
        return [], [refusal_row("no_output", "give --out FILE (one process) or --out-dir DIR")]
    if out and len(members) != 1:
        return [], [refusal_row("out_needs_one_process", "--out takes exactly one process, "
                                "%d selected: use --out-dir DIR" % len(members))]
    planned, refusals = [], []
    for member in members:
        target = out if out else os.path.join(out_dir, msl_name(member))
        if os.path.lexists(target):
            refusals.append(refusal_row("output_exists", "never overwrites: %s" % target,
                                        member["pid"], member["comm"], target))
        else:
            planned.append((member, target))
    return planned, refusals


def group_share_pids(members: List[Dict[str, Any]],
                     group: bool) -> Tuple[Optional[List[int]], Optional[Tuple]]:
    """Return the PIDs for group classification or a refusal row.

    Group classification requires at least two selected processes.
    Without it, return None for both fields.
    """
    if not group:
        return None, None
    pids = [int(m["pid"]) for m in members]
    if len(pids) < 2:
        return None, refusal_row("group_needs_two", "--group classifies frames across a "
                                 "sibling group: select at least two processes, got %d"
                                 % len(pids))
    return pids, None


def extract_member(extract: Any, view_path: str, target: str,
                   share_pids: Optional[List[int]], threads: bool = False) -> Dict[str, Any]:
    """Extract one process view and return the service payload.

    Pass the optional group PIDs and thread switch when the caller selects
    them. The extraction service writes the MSL file at *target*.
    """
    if threads:
        kwargs: Dict[str, Any] = {"threads": True}
        if share_pids:
            kwargs["share_pids"] = share_pids
        return extract(view_path, target, **kwargs).payload
    if share_pids:
        return extract(view_path, target, share_pids=share_pids).payload
    return extract(view_path, target).payload


# --- Windows images (windows_msl) -----------------------------------------------------------

def windows_group_refusal() -> Tuple:
    return refusal_row(GROUP_NEEDS_LINUX, "--group classifies page frames across a Linux "
                       "sibling group (share classes); a Windows image has no such analysis: "
                       "extract without --group")


def windows_members(context, config, pids: List[int],
                    comms: List[str]) -> Tuple[List[Dict[str, Any]], List[Tuple]]:
    """The selected processes of a Windows image (each with its ``target``) and refusals."""
    selection = process_scope.windows_selection(context, config, pids, comms)
    if selection is None:
        return [], [refusal_row(process_scope.NO_WINDOWS_KERNEL,
                                process_scope.NO_WINDOWS_KERNEL_DETAIL)]
    found, missing_pids, _missing_names = selection
    members = [{"pid": int(t.pid), "comm": t.name, "target": t} for t in found]
    rows = [refusal_row("pid_not_found", "no process with an address space has pid %d" % p, p)
            for p in missing_pids]
    if comms and not members:
        rows.append(refusal_row("pid_not_found", "no process named %s" % comms))
    return sorted(members, key=lambda m: m["pid"]), rows


def windows_image_path(context, config) -> Optional[str]:
    """The image file beneath the run's layers (provenance only), else None."""
    try:
        image = image_location(context, process_scope.base_layer(context, config))
    except (KeyError, ValueError, AttributeError):
        return None
    return image if image and os.path.isfile(image) else None


def write_windows_member(context, config, member: Dict[str, Any], target: str,
                         threads: bool = False) -> Dict[str, int]:
    """Write one selected Windows process to *target* (see :mod:`windows_msl`)."""
    os.makedirs(os.path.dirname(os.path.abspath(target)), exist_ok=True)
    kernel = process_scope.windows_kernel_name(context, config) if threads else None
    return windows_msl.write_process_msl(context, kernel, member["target"], target,
                                         windows_image_path(context, config), threads)


def write_windows_all(context, config, planned: List[Tuple[Dict[str, Any], str]],
                      threads: bool = False) -> List[Tuple]:
    """One ``written`` / ``extract_failed`` row per planned Windows process."""
    rows = []
    for member, target in planned:
        try:
            out = write_windows_member(context, config, member, target, threads)
        except (ValueError, OSError, exceptions.InvalidAddressException) as err:
            rows.append(refusal_row(EXTRACT_FAILED, str(err), member["pid"], member["comm"],
                                    target))
            continue
        rows.append(written_row(member["pid"], member["comm"], target,
                                int(out["regions_written"]), os.path.getsize(target),
                                file_sha256(target)))
    return rows


class Extract(interfaces.plugins.PluginInterface):
    """Write one MSL capture per selected process of a Linux or Windows x64 memory image."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 2, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return process_scope.target_requirements("Process IDs to extract") + [
            process_scope.comm_requirement("Process names (task comm, exact match) to extract"),
            requirements.StringRequirement(
                name="out", optional=True,
                description="Output .msl file (exactly one selected process)"),
            requirements.StringRequirement(
                name="out_dir", optional=True,
                description="Output directory (several processes: <comm>.<pid>.msl)"),
            requirements.BooleanRequirement(
                name="group", optional=True, default=False,
                description="Classify the share-class block against all selected processes "
                            "(a sibling group), so the files support frames=private"),
            requirements.BooleanRequirement(
                name="threads", optional=True, default=False,
                description="Also write each thread's registers (Thread Context blocks, "
                            "from the kernel stack's saved user registers)"),
        ]

    def _members(self) -> Tuple[List[Dict[str, Any]], List[Tuple]]:
        pids = [int(p) for p in self.config.get("pid", None) or []]
        comms = list(self.config.get("comm", None) or [])
        if not pids and not comms:
            return [], [refusal_row("no_selection", "select the process: --pid PID ... "
                                                    "and/or --comm NAME ...")]
        tasks = process_scope.selected_tasks(self.context, self.config["kernel"], pids, comms)
        members = [{"pid": int(t.pid), "comm": process_scope.comm(t)} for t in tasks]
        found = set(m["pid"] for m in members)
        rows = [refusal_row("pid_not_found", "no task with an address space has pid %d" % p, p)
                for p in pids if p not in found]
        if comms and not members:
            rows.append(refusal_row("pid_not_found", "no process named %s" % comms))
        return sorted(members, key=lambda m: m["pid"]), rows

    def _source(self) -> Tuple[Optional[str], Optional[str], List[Tuple]]:
        base = process_scope.base_layer(self.context, self.config)
        if self.context.layers[base].metadata.get("msl"):
            return None, None, [refusal_row("input_is_msl", "the input is already a .msl "
                                            "slice; extract from the full image")]
        refusal = process_scope.non_linux_refusal(self.context, self.config)
        if refusal is not None:
            return None, None, [refusal_row(*refusal)]
        if process_scope.kernel_module(self.context, self.config) is None:
            return None, None, [refusal_row("no_kernel", "needs a Linux image with symbols "
                                            "(-f image.lime and an ISF)")]
        kernel_layer = self.context.modules[self.config["kernel"]].layer_name
        image = image_location(self.context, kernel_layer)
        if not image or not os.path.isfile(image):
            return None, None, [refusal_row("image_not_a_file", "MemDiver opens the image by "
                                            "path; the lowest layer is not a local file: %r"
                                            % image)]
        return image, isf_location(self.context, self.config["kernel"]), []

    def _write_all(self, image: str, isf: Optional[str],
                   planned: List[Tuple[Dict[str, Any], str]],
                   share_pids: Optional[List[int]] = None,
                   threads: bool = False) -> List[Tuple]:
        from memdiver.app.tools_image import (image_extract_process_result,
                                              image_open_view_result)
        from memdiver.core.service_errors import CapabilityError
        rows = []
        scratch = tempfile.mkdtemp(prefix="memdiver_extract_")
        try:
            for member, target in planned:
                try:
                    view = image_open_view_result(
                        image, "process", member["pid"], isf,
                        out_path=os.path.join(scratch, "%d.mdview" % member["pid"]))
                    parent = os.path.dirname(os.path.abspath(target))
                    os.makedirs(parent, exist_ok=True)
                    out = extract_member(image_extract_process_result,
                                         view.payload["view_path"], target, share_pids,
                                         threads)
                except CapabilityError as err:
                    rows.append(refusal_row(getattr(err, "code", None) or "capability_error",
                                            str(err), member["pid"], member["comm"], target))
                    continue
                rows.append(written_row(member["pid"], member["comm"], target,
                                        int(out["regions_written"]), os.path.getsize(target),
                                        file_sha256(target)))
        finally:
            shutil.rmtree(scratch, ignore_errors=True)
        return rows

    def _windows_rows(self) -> List[Tuple]:
        """The Windows image path: the process layers and VADs, no MemDiver image view."""
        pids = [int(p) for p in self.config.get("pid", None) or []]
        comms = list(self.config.get("comm", None) or [])
        if not pids and not comms:
            return [refusal_row("no_selection", "select the process: --pid PID ... "
                                                "and/or --comm NAME ...")]
        if self.config.get("group"):
            return [windows_group_refusal()]
        members, rows = windows_members(self.context, self.config, pids, comms)
        planned, more = plan_outputs(members, self.config.get("out", None),
                                     self.config.get("out_dir", None)) if members else ([], [])
        rows = rows + more
        if planned:
            try:
                rows += write_windows_all(self.context, self.config, planned,
                                          bool(self.config.get("threads", False)))
            except ImportError as err:
                return rows + [refusal_row(MEMDIVER_MISSING, "MemDiver is not installed (%s): "
                                           "pip install memdiver" % err)]
        return rows

    def _rows(self) -> List[Tuple]:
        if process_scope.is_windows_image(self.context, self.config):
            return self._windows_rows()
        image, isf, refusals = self._source()
        if refusals:
            return refusals
        members, refusals = self._members()
        planned, more = plan_outputs(members, self.config.get("out", None),
                                     self.config.get("out_dir", None)) if members else ([], [])
        rows = refusals + more
        share_pids, group_refusal = (group_share_pids(members, bool(self.config.get("group")))
                                     if members else (None, None))
        if group_refusal:
            return rows + [group_refusal]
        if planned:
            try:
                rows += self._write_all(image, isf, planned, share_pids,
                                        bool(self.config.get("threads", False)))
            except ImportError as err:
                return rows + [refusal_row(MEMDIVER_MISSING, "MemDiver is not installed (%s): "
                                           "pip install memdiver" % err)]
        return rows

    def run(self):
        rows = self._rows()
        for row in rows:
            if row[0] == "refused":
                vollog.error("%s refused (%s): %s", PLUGIN, row[1], row[8])
        return renderers.TreeGrid(COLUMNS, ((0, row) for row in rows))
