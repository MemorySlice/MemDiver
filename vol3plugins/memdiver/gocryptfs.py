"""Recover gocryptfs keys from process memory and check them against the mounted vault.

Usage::

    vol -p <vol3plugins> -f run.msl memdiver.gocryptfs.GocryptfsKeys --vault <cipher dir>
    vol -p <vol3plugins> -s <isf dir> -f image.lime memdiver.gocryptfs.GocryptfsKeys \\
        --pid 11970 --vault <cipher dir>
    vol -p <vol3plugins> -s <isf dir> -f image.lime memdiver.gocryptfs.GocryptfsKeys
                                                    # every task whose comm is gocryptfs

gocryptfs (Go) keeps the content key behind a ``cipher.AEAD`` and the EME filename key behind
a ``cipher.Block``. The Go module's static itabs give the needles for those interface values
in the writable mappings; ``gocryptfs_engine`` documents the key hop and the proofs. The
read-only mappings are read too (``pcHeader``, types and itabs live there).

``--vault DIR [DIR ...]`` takes host paths of gocryptfs cipher directories after ONE flag (a
repeated ``--vault`` replaces the list, so only its last value counts); every key is tried
against every vault. Proven:

* ``oracle:gocryptfs-eme-names`` -- the vault root's encrypted names decrypt (EME) to valid,
  padded names carrying at least 40 bits of evidence;
* ``oracle:gocryptfs-content`` -- block 0 of a vault content file opens (AES-GCM or
  XChaCha20-Poly1305 tag) under the key.

``rejected`` only when a vault was given and every applicable check on every vault failed;
otherwise ``unverified`` (no vault, too little name evidence, AES-SIV vault: not supported).
``--export json`` writes ``gocryptfs.json`` (key hex for proven rows only unless
``--export-unverified``). It needs neither MemDiver nor a crypto library.
"""
import json
import logging
import time
from typing import List

from volatility3.framework import exceptions, interfaces
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from . import recovery_report
from . import go_itab
from . import gocryptfs_engine as engine
from . import process_scope

vollog = logging.getLogger(__name__)

PROCESS_NAMES = ("gocryptfs",)


def is_gocryptfs_process(name: str) -> bool:
    return name in PROCESS_NAMES


def _ranges(sections):
    """Convert ``(start, size)`` sections to ``(start, end)`` ranges, passing through ``None``."""
    return None if sections is None else [(start, start + size) for start, size in sections]


class GocryptfsKeys(interfaces.plugins.PluginInterface):
    """Report gocryptfs content / EME filename keys and their vault proofs."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return process_scope.target_requirements(
            "Process IDs (default on an image: every gocryptfs task)") + \
            process_scope.read_requirements() + [
            requirements.ListRequirement(
                name="vault", element_type=str, optional=True,
                description="Host paths of gocryptfs cipher directories, all after one --vault; every "
                            "key is tried against every vault"),
            requirements.ChoiceRequirement(
                name="export", choices=["json"], optional=True,
                description="Write gocryptfs.json"),
            requirements.BooleanRequirement(
                name="export_unverified", optional=True, default=False,
                description="Also export the key of rows that are not proven"),
        ]

    # ------------------------------------------------------------------ memory

    def _readonly_sections(self, target):
        """The target's non-writable mappings ``[(start, size)]`` (module metadata/types)."""
        layer = self.context.layers[target.layer_name]
        if layer.metadata.get("msl") and hasattr(layer, "region_map"):
            return [(r.start, r.end - r.start) for r in layer.region_map()
                    if not r.protection & process_scope.MSL_WRITE and r.end > r.start]
        kernel = process_scope.kernel_module(self.context, self.config)
        if kernel is None or target.pid is None or target.process is not None:  # Windows: VADs
            return []
        from volatility3.plugins.linux import pslist  # lazy: only on a kernel image

        sections = []
        try:
            for task in pslist.PsList.list_tasks(
                    self.context, self.config["kernel"],
                    pslist.PsList.create_pid_filter([int(target.pid)])):
                for vma in task.mm.get_vma_iter():
                    start, end = int(vma.vm_start), int(vma.vm_end)
                    if end > start and not int(vma.vm_flags) & process_scope.VM_WRITE:
                        sections.append((start, end - start))
        except (exceptions.InvalidAddressException, AttributeError) as err:
            vollog.warning("memdiver.gocryptfs: pid %s read-only VMAs: %s", target.pid, err)
        return sections

    def _memory(self, target):
        """``(SegmentMemory, read-only ranges, writable ranges, MiB read)``."""
        writable = process_scope.target_segments(self.context, self.config, target)
        readonly_sections = []
        if target.sections is not None:
            taken = set(start for start, _ in target.sections)
            readonly_sections = [s for s in self._readonly_sections(target) if s[0] not in taken]
        budget = int(self.config.get("max_mb") or process_scope.DEFAULT_MAX_MB) << 20
        readonly = process_scope.read_segments(self.context.layers[target.layer_name],
                                               readonly_sections, budget, target.pid)
        size = sum(len(data) for _, data in writable + readonly) / 1048576.0
        memory = go_itab.SegmentMemory(writable + readonly)
        return memory, _ranges(readonly_sections) or None, _ranges(target.sections), size

    # ------------------------------------------------------------------ analysis

    def _analyse(self):
        vaults = [engine.load_vault(path) for path in self.config.get("vault", None) or []]
        for vault in vaults:
            vollog.info("memdiver.gocryptfs: vault %s cipher=%s %s", vault.path, vault.cipher,
                        vault.reason)
        results = []
        for target in process_scope.targets(self.context, self.config, "memdiver.gocryptfs",
                                            is_gocryptfs_process):
            began = time.time()
            memory, readonly, writable, size = self._memory(target)
            read_s = time.time() - began
            analysis = engine.analyze(memory, readonly, writable, vaults)
            vollog.info("memdiver.gocryptfs: pid %s (%s) %.1f MiB read in %.1f s, %d rows, %s, "
                        "%.1f s total%s", target.pid, target.name, size, read_s,
                        len(analysis.rows), analysis.stats, time.time() - began,
                        ", " + analysis.reason if analysis.reason else "")
            if analysis.reason and not analysis.rows:
                vollog.warning("memdiver.gocryptfs: pid %s: %s", target.pid, analysis.reason)
            results.append((target, analysis))
        return results

    # ------------------------------------------------------------------ export

    def _exportable(self, row) -> bool:
        return row.proven in engine.PROVEN or bool(self.config.get("export_unverified"))

    def _export(self, results) -> None:
        payload = [{"pid": t.pid, "process": t.name, "scope": t.scope, "stats": a.stats,
                    "reason": a.reason,
                    "rows": [r.as_dict(self._exportable(r)) for r in a.rows]}
                   for t, a in results]
        process_scope.write_text(self, "gocryptfs.json",
                                 json.dumps(payload, indent=1, sort_keys=True))

    # ------------------------------------------------------------------ output

    def _generator(self, results):
        for target, analysis in results:
            for row in analysis.rows:
                yield 0, (
                    int(target.pid) if target.pid is not None else -1,
                    target.name or "-",
                    row.role,
                    row.cipher,
                    row.iface,
                    row.concrete,
                    format_hints.Hex(row.word_va),
                    format_hints.Hex(row.key_va),
                    row.key.hex(),
                    row.proven,
                    target.scope,
                    "%s; encoding %s; %d copies" % (row.detail, row.encoding, len(row.copies)),
                )

    def run(self):
        results = self._analyse()
        if self.config.get("export"):
            self._export(results)
        columns = [("PID", int), ("Process", str), ("Role", str), ("Cipher", str),
                   ("Interface", str), ("Concrete", str), ("Address", format_hints.Hex),
                   ("KeyAddress", format_hints.Hex), ("Key", str), ("Proven", str),
                   ("Scope", str), ("Detail", str)]
        return recovery_report.grid(
            "memdiver.gocryptfs", columns, self._generator(results),
            (("Scope", "PID", "Process"),
             ("Role", "Cipher", "Proven"),
             ("Key",),
             ("Interface", "Concrete"),
             ("Address", "KeyAddress"),
             ("Detail",)),
            "No gocryptfs key records found.")
