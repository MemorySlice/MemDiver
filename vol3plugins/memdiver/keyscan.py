"""Scan process memory for AES and ChaCha20 keys and check them against derived state.

Usage::

    vol -p <vol3plugins> -f client.msl memdiver.keyscan                      # a .msl slice
    vol -p <vol3plugins> -s <isf dir> -f image.lime memdiver.keyscan --pid 10138
    vol -p <vol3plugins> -s <isf dir> -f image.lime memdiver.keyscan --comm sshd dropbear
    vol -p <vol3plugins> -f win10.raw memdiver.keyscan --pid 9212   # a Windows x64 image

The protocol-blind sweep of ``linux.secrets.keyscan``: every AES-128/192/256 key whose whole
encryption schedule is stored beside it (``natural`` byte order or ``swapped`` 32-bit words),
every ChaCha20 key whose cached key-stream block re-computes (libtomcrypt ``chacha_state``,
OpenSSL ``PROV_CHACHA20_CTX``). That is memory-only proof class D: a LIVE key of that
algorithm in this process -- which session, peer or direction it serves is not known, so every
proven row says ``live key, role unknown``. A ChaCha20 state whose structure is a cipher state
but whose block is gone is ``unverified`` (``candidate key, role unknown``). Keys every library
self-test uses (``00 01 02 ...``, the SP 800-38A AES keys) are ``test-vector`` rows, never live.

Rows never hold key bytes: ``Fingerprint`` is the first 4 bytes in hex and the length.
``Copies`` counts the raw copies of the key AS STORED (the key bytes in the row's encoding)
anywhere in the memory read, the proving state included. Per process one ``summary`` row
(bytes read, seconds, counts) and, when ``--max-seconds`` stopped the scan, one ``incomplete``
row. Refusals are rows (Status ``refused``, Detail ``<code>: ...``), not tracebacks:
``no_kernel`` (a full image without symbols: pass ``-s <dir with the ISF>``),
``non_linux_kernel`` (a macOS kernel image), ``no_selection``
(a full image needs ``--pid`` and/or ``--comm``; the plugin never sweeps every process),
``pid_not_found``, ``comm_not_found``, ``output_exists``, ``export_failed``.

Selection: a ``.msl`` slice is one process (``--pid`` / ``--comm`` are ignored there). On an
image ``--pid`` and ``--comm`` select a union of processes (on a Windows image ``--comm``
matches the image name with or without ``.exe``; ``memdiver.windows_scope``). Only writable mappings are read
unless ``--all-regions``, at most ``--max-mb`` MiB per process, at most ``--max-seconds`` per
process (default :data:`DEFAULT_MAX_SECONDS`, the per-process budget of ``memdiver.ssh``'s
packet search; ``0`` = no limit).

``--export json`` writes ``--export-file`` (default ``keyscan.json``; never overwritten: an
existing file is a ``refused`` row ``output_exists``). It holds, per process, the scan stats and
the proven keys (``--export-unverified``: also the unverified ones) WITH the key in hex, as
``memdiver.ssh``'s ``ssh_keys.json`` does; test-vector keys are exported flagged as such.

It needs neither MemDiver nor a crypto library. Import rule of this directory: standard
library, ``volatility3`` and sibling modules only.
"""
import json
import logging
import os
import time
from typing import Any, Dict, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from . import recovery_report
from . import process_scope
from ..linux.secrets import aes, chacha, chacha_state_proof
from ..linux.secrets import keyscan as scanner

vollog = logging.getLogger(__name__)

PLUGIN = "memdiver.keyscan"
DEFAULT_MAX_SECONDS = 120
DEFAULT_EXPORT_FILE = "keyscan.json"
STATUS_PROVEN = "proven"
STATUS_UNVERIFIED = "unverified"
STATUS_TEST_VECTOR = "test-vector"
COLUMNS = [("PID", int), ("Process", str), ("VA", format_hints.Hex), ("Algorithm", str),
           ("Bits", int), ("Encoding", str), ("Fingerprint", str), ("Status", str),
           ("Proof", str), ("Copies", int), ("Scope", str), ("Detail", str)]
EXPORT_STATEMENT = ("memory-only proof class D: the key's own stored state re-computes from it; "
                    "a live key of that algorithm in that process, role unknown")


def fingerprint(key: bytes) -> str:
    """Format the first four key bytes and the full length for a table row."""
    return "%s/%d" % (bytes(key[:4]).hex(), len(key))


def status_of(hit: Dict[str, Any]) -> str:
    if hit["test_vector"]:
        return STATUS_TEST_VECTOR
    return STATUS_PROVEN if hit["proof"] == scanner.PROVEN else STATUS_UNVERIFIED


def proof_of(hit: Dict[str, Any]) -> str:
    """``live key, role unknown`` / ``candidate key, role unknown`` / the test-vector text."""
    status = status_of(hit)
    if status == STATUS_TEST_VECTOR:
        return scanner.TEST_VECTOR_KEY
    return scanner.LIVE_KEY if status == STATUS_PROVEN else scanner.CANDIDATE_KEY


def stored_form(hit: Dict[str, Any]) -> bytes:
    """The key bytes as memory holds them (swapped schedules keep byte-reversed words)."""
    key = bytes(hit["key"])
    if hit["encoding"] == "swapped" and len(key) % 4 == 0:
        return b"".join(key[at:at + 4][::-1] for at in range(0, len(key), 4))
    return key


def raw_copies(runs: List[Tuple[int, bytes]], needle: bytes) -> int:
    """Occurrences of ``needle`` in ``runs`` (overlapping ones too)."""
    count = 0
    for _va, data in runs:
        at = data.find(needle)
        while at != -1:
            count += 1
            at = data.find(needle, at + 1)
    return count


def hit_detail(hit: Dict[str, Any]) -> str:
    where = hit["layout"] + (" " + hit["encoding"] if hit["algorithm"] == "aes" else "")
    status = status_of(hit)
    if status == STATUS_PROVEN:
        text = "proof class %s: %s (%s)" % (hit["proof_class"], scanner.LIVE_KEY, where)
    elif status == STATUS_TEST_VECTOR:
        text = "%s: a published self-test key (%s)" % (scanner.TEST_VECTOR_KEY, where)
    else:
        text = "%s (%s)" % (scanner.CANDIDATE_KEY, where)
    if hit["proof"] != scanner.PROVEN:
        text += "; structure only, no cached key-stream block"
    if hit["copies"]:
        text += "; %d more state(s) of this key at %s" % (
            len(hit["copies"]), ", ".join("0x%x" % va for va in hit["copies"][:3]))
    return text


def refusal_row(code: str, detail: str, pid: int = -1, comm: str = "-",
                scope: str = "-") -> Tuple:
    return (pid, comm, format_hints.Hex(0), "-", 0, "-", "-", "refused", "-", 0, scope,
            "%s: %s" % (code, detail))


def export_row(status: str, path: str, detail: str) -> Tuple:
    return (-1, "-", format_hints.Hex(0), "-", 0, "-", "-", status, "-", 0, path, detail)


def write_new_file(path: str, text: str) -> None:
    """Create ``path`` and write ``text``; ``FileExistsError`` when it already exists."""
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(text)


class Scanned(object):
    """One process's scan: its target, the hits (with raw-copy counts) and the stats."""

    def __init__(self, target, hits: List[Dict[str, Any]], stats: Dict[str, Any]):
        self.target, self.hits, self.stats = target, hits, stats

    @property
    def pid(self) -> int:
        return int(self.target.pid) if self.target.pid is not None else -1

    @property
    def name(self) -> str:
        return self.target.name or "-"


class KeyScan(interfaces.plugins.PluginInterface):
    """Finds AES and ChaCha20 keys proven by the state stored beside them (class D, role unknown)."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return process_scope.target_requirements(
            "Process IDs to scan (a full image needs --pid and/or --comm)") + [
            process_scope.comm_requirement("Process names to scan (task comm, exact match)"),
        ] + process_scope.read_requirements() + [
            requirements.IntRequirement(
                name="max_seconds", optional=True, default=DEFAULT_MAX_SECONDS,
                description="Stop scanning a process after this many seconds (0 = no limit; "
                            "default %d)" % DEFAULT_MAX_SECONDS),
            requirements.ChoiceRequirement(
                name="export", choices=["json"], optional=True,
                description="Write the proven keys (with key hex) to --export-file"),
            requirements.StringRequirement(
                name="export_file", optional=True, default=DEFAULT_EXPORT_FILE,
                description="Path of the --export json file (default %s; never overwritten)"
                            % DEFAULT_EXPORT_FILE),
            requirements.BooleanRequirement(
                name="export_unverified", optional=True, default=False,
                description="Also export unverified keys"),
        ]

    # ------------------------------------------------------------------ selection

    def _targets(self) -> Tuple[List[Any], List[Tuple]]:
        """``(targets, refusal rows)``: the ``.msl`` slice, or the selected image processes."""
        base = process_scope.base_layer(self.context, self.config)
        metadata = self.context.layers[base].metadata
        if metadata.get("msl"):
            return [process_scope.msl_target(self.context, base, metadata, [],
                                             bool(self.config.get("all_regions")))], []
        refusal = process_scope.non_linux_refusal(self.context, self.config, windows_ok=True)
        if refusal is not None:
            return [], [refusal_row(*refusal)]
        windows = process_scope.is_windows_image(self.context, self.config)
        if not windows and process_scope.kernel_module(self.context, self.config) is None:
            return [], [refusal_row("no_kernel", "a full image needs its kernel symbols "
                                    "(-s <dir with the ISF>); or pass a .msl process slice")]
        pids = [int(pid) for pid in self.config.get("pid", None) or []]
        comms = list(self.config.get("comm", None) or [])
        if not pids and not comms:
            return [], [refusal_row("no_selection", "select the processes to scan: "
                                    "--pid PID ... and/or --comm NAME ...")]
        if windows:
            return self._windows_targets(pids, comms)
        return self._process_targets(pids, comms)

    def _windows_targets(self, pids: List[int], comms: List[str]) -> Tuple[List[Any], List[Tuple]]:
        """The selected processes of a Windows image (``memdiver.windows_scope``)."""
        selection = process_scope.windows_selection(self.context, self.config, pids, comms)
        if selection is None:
            return [], [refusal_row(process_scope.NO_WINDOWS_KERNEL,
                                    process_scope.NO_WINDOWS_KERNEL_DETAIL)]
        targets, missing_pids, missing_names = selection
        rows = [refusal_row("pid_not_found", "no process with an address space has pid %d"
                            % pid, pid) for pid in missing_pids]
        rows += [refusal_row("comm_not_found", "no process named %r" % name, comm=name)
                 for name in missing_names]
        return targets, rows

    def _process_targets(self, pids: List[int], comms: List[str]) -> Tuple[List[Any], List[Tuple]]:
        tasks = process_scope.selected_tasks(self.context, self.config["kernel"], pids, comms)
        tasks, dropped = process_scope.dedup_by_mm(tasks)
        for pid, owner in sorted(dropped.items()):
            vollog.info("%s: pid %d shares the address space of pid %d (scanned once)",
                        PLUGIN, pid, owner)
        targets, seen, names = [], set(dropped), set()
        all_regions = bool(self.config.get("all_regions"))
        for task in sorted(tasks, key=lambda t: int(t.pid)):
            pid, name = int(task.pid), process_scope.comm(task)
            seen.add(pid)
            names.add(name)
            try:
                layer = task.add_process_layer()
            except exceptions.InvalidAddressException:
                layer = None
            if layer:
                targets.append(process_scope.Target(
                    layer, process_scope.vma_sections(task, all_regions), pid, name,
                    "process:%d" % pid))
        rows = [refusal_row("pid_not_found", "no task with an address space has pid %d" % pid,
                            pid) for pid in pids if pid not in seen]
        rows += [refusal_row("comm_not_found", "no process named %r" % name, comm=name)
                 for name in comms if name not in names]
        return targets, rows

    # ------------------------------------------------------------------ scan

    def _deadline(self) -> Optional[float]:
        seconds = int(self.config.get("max_seconds") or 0)
        return time.monotonic() + seconds if seconds > 0 else None

    def _scan(self, target) -> Scanned:
        began = time.monotonic()
        runs = scanner.merge_runs(process_scope.target_segments(self.context, self.config,
                                                                target))
        hits, stats = scanner.scan(runs, aes=aes, chacha=chacha,
                                   chacha_proof=chacha_state_proof, deadline=self._deadline())
        for hit in hits:
            hit["raw_copies"] = raw_copies(runs, stored_form(hit))
        stats["seconds_total"] = round(time.monotonic() - began, 3)
        vollog.info("%s: pid %s (%s) %.1f MiB, %s keys, %.1f s", PLUGIN, target.pid,
                    target.name, stats["bytes_total"] / 1048576.0, stats["keys"],
                    stats["seconds_total"])
        return Scanned(target, hits, stats)

    # ------------------------------------------------------------------ rows

    @staticmethod
    def _hit_row(scanned: Scanned, hit: Dict[str, Any]) -> Tuple:
        return (scanned.pid, scanned.name, format_hints.Hex(hit["va"]), hit["algorithm"],
                int(hit["bits"]), hit["encoding"], fingerprint(hit["key"]), status_of(hit),
                proof_of(hit), int(hit["raw_copies"]), scanned.target.scope, hit_detail(hit))

    @staticmethod
    def _summary_rows(scanned: Scanned) -> List[Tuple]:
        stats, keys = scanned.stats, scanned.stats["keys"]
        lead = (scanned.pid, scanned.name, format_hints.Hex(0), "-", 0, "-", "-")
        rows = [lead + ("summary", "-", 0, scanned.target.scope,
                        "%.1f MiB read in %d run(s), %.1f s; proven %d, unverified %d, "
                        "test-vector %d" % (stats["bytes_total"] / 1048576.0, stats["runs"],
                                            stats["seconds_total"], keys["proven"],
                                            keys["unverified"], keys["test_vectors"]))]
        if not stats["complete"]:
            rows.append(lead + ("incomplete", "-", 0, scanned.target.scope,
                                "%s: stopped after %.1f of %.1f MiB (--max-seconds); keys past "
                                "that point were not scanned" % (
                                    stats["stopped"], stats["bytes_scanned"] / 1048576.0,
                                    stats["bytes_total"] / 1048576.0)))
        return rows

    def _rows(self) -> List[Tuple]:
        targets, rows = self._targets()
        results = [self._scan(target) for target in targets]
        for scanned in results:
            rows.extend(self._hit_row(scanned, hit) for hit in scanned.hits)
            rows.extend(self._summary_rows(scanned))
        if self.config.get("export") == "json":
            rows.append(self._export(results))
        return rows

    # ------------------------------------------------------------------ --export json

    def _exportable(self, hit: Dict[str, Any]) -> bool:
        return hit["proof"] == scanner.PROVEN or bool(self.config.get("export_unverified"))

    def _document(self, results: List[Scanned]) -> Dict[str, Any]:
        processes = []
        for scanned in results:
            keys = [{"va": hit["va"], "algorithm": hit["algorithm"], "bits": hit["bits"],
                     "encoding": hit["encoding"], "layout": hit["layout"],
                     "status": status_of(hit), "proof": proof_of(hit),
                     "proof_class": hit["proof_class"], "test_vector": hit["test_vector"],
                     "key_hex": bytes(hit["key"]).hex(), "fingerprint": fingerprint(hit["key"]),
                     "state_copies_va": list(hit["copies"]), "raw_copies": hit["raw_copies"]}
                    for hit in scanned.hits if self._exportable(hit)]
            processes.append({"pid": scanned.target.pid, "process": scanned.target.name,
                              "scope": scanned.target.scope, "stats": scanned.stats,
                              "keys": keys})
        return {"tool": PLUGIN, "statement": EXPORT_STATEMENT, "processes": processes}

    def _export(self, results: List[Scanned]) -> Tuple:
        path = self.config.get("export_file") or DEFAULT_EXPORT_FILE
        document = self._document(results)
        try:
            write_new_file(path, json.dumps(document, indent=1, sort_keys=True) + "\n")
        except FileExistsError:
            return refusal_row("output_exists", "never overwrites: %s" % path, scope=path)
        except (OSError, ValueError) as error:
            return refusal_row("export_failed", "%s: %s" % (type(error).__name__, error),
                               scope=path)
        count = sum(len(process["keys"]) for process in document["processes"])
        return export_row("written", path, "--export json: %d key(s) of %d process(es)" % (
            count, len(document["processes"])))

    def run(self):
        rows = self._rows()
        for row in rows:
            if row[7] == "refused":
                vollog.error("%s refused: %s", PLUGIN, row[11])
        return recovery_report.grid(
            "memdiver.keyscan", COLUMNS, ((0, row) for row in rows),
            (("Scope", "PID", "Process", "Status"),
             ("Algorithm", "Bits", "Encoding", "VA"),
             ("Fingerprint", "Copies"),
             ("Proof",),
             ("Detail",)),
            "No scan records found.")
