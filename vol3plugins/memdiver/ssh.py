"""Recover SSH session keys and report how each key was checked.

Usage::

    vol -p <vol3plugins> -f client.msl memdiver.ssh.SSHKeys            # a .msl process slice
    vol -p <vol3plugins> -f image.lime memdiver.ssh.SSHKeys --pid 9929  # a Linux image
    vol -p <vol3plugins> -f image.lime memdiver.ssh.SSHKeys            # every ssh/sshd/dropbear
    vol -p <vol3plugins> -f image.lime memdiver.ssh.SSHKeys --comm sshd python3 --pid 9929
    vol -p <vol3plugins> -f win10.raw memdiver.ssh.SSHKeys --pid 9212   # a Windows x64 image

The default selection on an image is every task named like an OpenSSH/Dropbear/wolfSSH server
(``sshd``, ``sshd-session``, ``dropbear``, ...) or client (``ssh``, ``dbclient``, ``scp``,
``sftp``). A library client or server runs under its program's name (Paramiko under
``python3``, a libssh program under its own): select it with ``--pid`` or ``--comm NAME...``
(exact task names; ``--pid`` and ``--comm`` together select a union, and ``--comm`` replaces
the default set). ``--export keylog`` / ``--export wireshark`` without ``--pid`` or ``--comm``
scans every process instead (said on the log): processes whose memory holds no SSH
identification string or KEX name are skipped after the read, the others are analysed, so
the library clients and servers above are exported too. On a Windows x64 image the same
selection applies to the image names, with or without ``.exe`` (``ssh.exe``, ``sshd.exe``);
each process is read from its VADs (``memdiver.windows_scope``).

Each row is one key, IV or MAC key with its ``Tier`` and ``Proven`` verdict
(``ssh_engine`` documents the tiers):

* Tier ``A`` -- ``oracle:ssh-kdf-consistency``: K/H/session_id found in the process and at
  least two RFC 4253 keys derived from them found in the same memory (Go x/crypto/ssh,
  Paramiko -- also after NEWKEYS, from the encoded K its exchange-hash input left resident --,
  libssh, wolfSSH, or any implementation whose encoded K is still resident).
* Tier ``B`` -- ``unverified``: OpenSSH ``newkeys``/``sshenc`` structure validated.
* Tier ``C`` -- ``unverified``: a ChaCha20 state pair or an AES schedule (Dropbear, libssh2).
* Tier ``B``/``C`` AES and HMAC-SHA2 keys become ``oracle:derived-state`` (the key's AES
  schedule or HMAC midstates are in the process) or ``oracle:packet-residue`` (a leftover
  packet's MAC checks under the key) -- memory-only proof class D: a live key of that
  algorithm in this process; the direction is still the structure's.
* ``rejected`` -- only from a trusted Tier A struct whose own, layout-anchored K does not
  derive its own keys (no anchored K: no verdict).
* ``peer-bound:<pid>`` -- a process without a K of its own (the Paramiko or Dropbear server of a
  session whose client is in the same run) holds a key that process ``<pid>`` proves by Tier A:
  C/D as cipher state (an AES schedule / ChaCha20 blocks, or an unbound Tier C row), E/F as bytes
  present here, for a session whose C or D is bound. The row takes that key's letter and
  direction and stays Tier C: never a KDF proof in this process. Only when the run holds both
  processes (``--comm`` / ``--pid``, or a key export's every-process scan).

The plugin reads only the process's writable mappings unless ``--all-regions`` is given
(keys never live in read-only file mappings), at most ``--max-mb`` MiB per process.
``--export json`` writes ``ssh_keys.json``; ``--export keylog`` writes
``ssh_keys.newkeys.log`` in the OpenSSH keylog-patch format used by the KeyLifespan rigs
(``<ts> NEWKEYS MODE IN|OUT CIPHER <name> KEY <hex> IV <hex|unknown>``), proven keys only
unless ``--export-unverified``.

``--export wireshark`` writes ``ssh_keys.wireshark.log`` for Wireshark's SSH dissector
(``-o ssh.keylog_file:<file>``): ``<KEXINIT cookie> SHARED_SECRET <K>``, one line per cookie,
for every K a Tier A proof stands on whose session's KEXINIT cookie is LOCATED in the same
process from the implementation's own layout (libssh ``ssh_kex_struct``, Paramiko kex-init
bytes objects referenced next to its ``K`` int or, after NEWKEYS, its ``H`` bytes object). K is
proven; the cookie is only Wireshark's lookup key (a wrong one matches no
session, so nothing is decrypted). Wireshark re-derives the keys from K and the key exchange
in the capture. A proven K without a located cookie (Go, wolfSSH) and the sessions whose
process holds no K (OpenSSH, Dropbear free or zero it after the KEX; a Paramiko server whose
encoded K is gone) get no line; the
``wireshark-secret`` rows and the ``wireshark-export`` summary row count them. Rows carry K
fingerprints, never K.

The output depends on who renders it (``cli_epilogue.text_output_wanted``):

* Text output -- ``vol`` with its default ``quick`` renderer: one column of plain text, the
  overview (``ssh_summary.overview_lines``: process and session counts, a session table,
  material records, the checks used, the Wireshark export and the files written) and, with
  ``--details``, one block per session with its records (``ssh_text.detail_lines``: short
  fingerprints, ``--full-keys`` for the full hex). It also writes ``ssh_keys.report.txt``
  (``ssh_report``: the overview, full keys, full Proven/Detail text, the verbose export notes
  and the tier legend) unless ``--no-report``; the overview's ``Files`` lists it last.
* Machine output -- ``-r json`` / ``csv`` / ``pretty`` and library use (MemDiver's runner):
  the flat table described above, one row per key plus the export rows, and no report. The
  overview goes to stderr after the table through ``cli_epilogue``: ``--summary auto`` (the
  default) prints it when run from ``vol`` with stderr on a terminal, ``always`` / ``never``
  force it; stdout stays the table alone.

Both outputs write the same export files.

It needs neither MemDiver nor a crypto library: ``hashlib`` does the KDF.
"""
import json
import logging
import os
import time
from typing import List

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from . import cli_epilogue
from . import process_scope
from . import sibling_diff
from . import ssh_engine
from . import ssh_packets
from . import ssh_report
from . import ssh_summary
from . import ssh_text
from . import ssh_view
from ..linux import packet_dump

vollog = logging.getLogger(__name__)

IMPLEMENTATIONS = ["auto", "openssh", "dropbear", "libssh", "wolfssh", "paramiko", "go"]
SSH_PROCESS_NAMES = frozenset(ssh_engine.SERVER_NAMES + ssh_engine.CLIENT_NAMES)
WIRESHARK_KEYLOG = "ssh_keys.wireshark.log"
JSON_EXPORT = "ssh_keys.json"
NEWKEYS_KEYLOG = "ssh_keys.newkeys.log"
#: The log line of the written report, followed by its path.
REPORT_NOTE = "full keys + proof details: "
#: The ``Files`` detail of the report in the end-of-run summary.
REPORT_DETAIL = "full keys and proof details"


KEY_EXPORTS = ("keylog", "wireshark")
#: The one column of the text output: the plugin name as its header, a line of text per row.
TEXT_COLUMN = "memdiver.ssh.SSHKeys"
#: The flat table's columns (machine output).
ROW_COLUMNS = [("PID", int), ("Process", str), ("Implementation", str), ("Tier", str),
               ("Direction", str), ("Kind", str), ("Cipher", str), ("KeyHex", str),
               ("Length", int), ("Address", format_hints.Hex), ("Copies", int),
               ("Proven", str), ("Scope", str), ("Detail", str)]
#: Flat-row column indices the session footer reads.
_PID, _KIND, _PROVEN, _SCOPE, _DETAIL = 0, 5, 11, 12, 13


def display_path(path: str) -> str:
    """*path* relative to the working directory when it lies below it (``out/x.log`` for
    ``-o "$PWD/out"``), so terminal notes stay short; otherwise unchanged."""
    try:
        relative = os.path.relpath(path)
    except ValueError:  # another drive on Windows
        return path
    return path if relative.startswith(os.pardir) else relative


def is_ssh_process(name: str) -> bool:
    """Select ssh, sshd and dropbear tasks by default when scanning an image."""
    return name in SSH_PROCESS_NAMES


def any_process(_name: str) -> bool:
    """Select every task for key export when neither ``--pid`` nor ``--comm`` is set."""
    return True


def scans_every_process(export, pids, comms) -> bool:
    """A key export (``keylog``/``wireshark``) with neither ``--pid`` nor ``--comm`` scans every
    process of an image: the processes that keep the shared secret are often library
    clients/servers outside the default names (Paramiko under ``python3``, libssh programs).
    ``json`` mirrors the listing and keeps its selection."""
    return export in KEY_EXPORTS and not pids and not comms


class SSHKeys(packet_dump.PacketDumpMixin, interfaces.plugins.PluginInterface):
    """Recovers SSH session keys from processes and proves them from memory (tiers A/B/C)."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)
    _prefilter = False   # set by _every_process: skip processes without an SSH marker

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return process_scope.target_requirements(
            "Process IDs (default on an image: every OpenSSH/Dropbear server (sshd, dropbear) "
            "and client (ssh, dbclient); Paramiko/libssh programs need --pid or --comm; "
            "--export keylog/wireshark without either scans every process)") + [
            process_scope.comm_requirement(
                "Process names (task comm, exact match; with --pid a union) instead of the "
                "default ssh/sshd/dropbear set, e.g. python3 for Paramiko"),
            requirements.ChoiceRequirement(
                name="implementation", choices=IMPLEMENTATIONS, optional=True, default="auto",
                description="Only run the locators of one implementation"),
        ] + process_scope.read_requirements() + [
            requirements.BooleanRequirement(
                name="show_unbound", optional=True, default=False,
                description="Also list AES schedules that no SSH structure binds (tier C)"),
            requirements.BooleanRequirement(
                name="fast", optional=True, default=False,
                description="Faster, NOT exhaustive Tier A proof: screen each (K, H, "
                            "session_id) tuple by the first hash block of its keys and stop "
                            "once a session is proven; may miss keys found only as their "
                            "second half (e.g. a lone chacha20 K1)"),
            requirements.ChoiceRequirement(
                name="export", choices=["json", "keylog", "wireshark"], optional=True,
                description="Write ssh_keys.json, an OpenSSH NEWKEYS keylog or a Wireshark "
                            "SSH key log (SHARED_SECRET of each proven K)"),
            requirements.BooleanRequirement(
                name="export_unverified", optional=True, default=False,
                description="Also export keys that are not proven"),
            requirements.BooleanRequirement(
                name="details", optional=True, default=False,
                description="After the overview, print one block per session with its records"),
            requirements.BooleanRequirement(
                name="full_keys", optional=True, default=False,
                description="--details: print full key hex instead of fingerprints"),
            requirements.BooleanRequirement(
                name="no_report", optional=True, default=False,
                description="Do not write %s (overview, full keys, proof details, legend); "
                            "the report is written only for the text output"
                            % ssh_report.REPORT_FILENAME),
            requirements.ChoiceRequirement(
                name="summary", choices=list(cli_epilogue.MODES), optional=True,
                default="auto",
                description="The overview on stderr when a machine renderer (-r json/csv/"
                            "pretty) is used: auto|always|never (auto: when run from vol with "
                            "stderr on a terminal)"),
        ] + packet_dump.export_requirements()

    # ------------------------------------------------------------------ output

    def _is_slice(self) -> bool:
        base = process_scope.base_layer(self.context, self.config)
        return bool(self.context.layers[base].metadata.get("msl"))

    def _every_process(self):
        """The widened selection of :func:`scans_every_process`, said on the log; only the
        processes holding an SSH marker are analysed (``_prefilter``)."""
        found = process_scope.targets(self.context, self.config, "memdiver.ssh", any_process)
        vollog.warning("memdiver.ssh: --export %s without --pid/--comm: scanning all %d processes "
                       "(those holding an SSH identification string or KEX name are analysed); "
                       "use --comm to narrow", self.config.get("export"), len(found))
        self._prefilter = True
        return found

    def _targets(self):
        """``--pid`` and/or ``--comm`` (a union, as in ``memdiver.keyscan``), else every
        ssh/sshd/dropbear task -- every process for a key export (:func:`scans_every_process`);
        a ``.msl`` slice is its one process."""
        comms = list(self.config.get("comm", None) or [])
        if (scans_every_process(self.config.get("export"), self.config.get("pid", None), comms)
                and not self._is_slice()):
            return self._every_process()
        if not comms:
            return process_scope.targets(self.context, self.config, "memdiver.ssh", is_ssh_process)
        if process_scope.is_windows_image(self.context, self.config):
            pids = list(self.config.get("pid", None) or [])
            return process_scope.windows_pid_targets(self.context, self.config, "memdiver.ssh",
                                                     pids, comms, is_ssh_process)
        base = process_scope.base_layer(self.context, self.config)
        kernel = process_scope.kernel_module(self.context, self.config)
        if self.context.layers[base].metadata.get("msl") or kernel is None:
            return process_scope.targets(self.context, self.config, "memdiver.ssh", is_ssh_process)
        pids = list(self.config.get("pid", None) or [])
        tasks = process_scope.selected_tasks(self.context, self.config["kernel"], pids, comms)
        found = sorted({int(task.pid) for task in tasks})
        missing = sorted(set(comms) - {process_scope.comm(task) for task in tasks})
        if missing:
            vollog.warning("memdiver.ssh: --comm %s: no such process", " ".join(missing))
        if not found:
            return []
        return process_scope.process_targets(self.context, self.config["kernel"], found,
                                             is_ssh_process, bool(self.config.get("all_regions")))

    def _bind_peers(self, results) -> None:
        """Keys of a process without a K of its own, bound to the Tier A keys another process
        of this run proves (``peer-bound:<pid>``); its memory is read again only then."""
        def read(index):
            return ssh_engine.Memory(process_scope.target_segments(self.context, self.config,
                                                                   results[index][0]))
        bound = ssh_engine.bind_peers([(t.pid, a) for t, a in results], read)
        if bound:
            vollog.info("memdiver.ssh: %d key row(s) bound to another process's Tier A proof",
                        bound)

    def _fast_option(self):
        """``{"fast": True}`` under ``--fast``, else nothing: the default call is unchanged."""
        return {"fast": True} if self.config.get("fast") else {}

    def _analyse(self):
        results, targets, skipped = [], self._targets(), 0
        for target in targets:
            began = time.time()
            memory = ssh_engine.Memory(process_scope.target_segments(self.context, self.config,
                                                                     target))
            if self._prefilter and not ssh_engine.holds_ssh_marker(memory):
                skipped += 1
                continue
            analysis = ssh_engine.analyze(memory, target.name,
                                          self.config.get("implementation") or "auto",
                                          bool(self.config.get("show_unbound")),
                                          **self._fast_option())
            if self.config.get("export") == "wireshark":   # cookies are read while memory is held
                self._wireshark.append((target, analysis,
                                        ssh_engine.shared_secrets(memory, analysis)))
            vollog.info("memdiver.ssh: pid %s (%s) %.1f MiB read, %d rows, %s, %.1f s",
                        target.pid, target.name, memory.size / 1048576.0, len(analysis.rows),
                        analysis.stats, time.time() - began)
            if packet_dump.requested(self.config):
                try:
                    self._collect_packets(target, memory, analysis)
                except Exception as error:  # reported as a refusal row per option
                    self._collection_error = error
            results.append((target, analysis))
        if skipped:
            vollog.info("memdiver.ssh: %d of %d process(es) hold no SSH identification string or "
                        "KEX name; not analysed", skipped, len(targets))
        self._process_counts = (len(targets), len(results))
        self._bind_peers(results)
        return results

    # ------------------------------------------------------------------ --dump-packets / --dump-pcap

    def _clock_module(self):
        """The kernel module of a full kernel image; None on a ``.msl`` slice (no kernel)."""
        module = process_scope.kernel_module(self.context, self.config)
        metadata = self.context.layers[process_scope.base_layer(self.context, self.config)].metadata
        return None if metadata.get("msl") else module

    def _collect_packets(self, target, memory, analysis) -> None:
        """Packet records and the session time of one process, while its memory is read."""
        found = ssh_packets.session_time(memory, analysis)
        birth = None
        if found is not None:
            value, source, label, monotonic = found
            birth = packet_dump.boot_time_block(value, "s", source, self._kernel_clock(), label,
                                                monotonic)
        records = ssh_packets.packet_records(memory, analysis, target.pid, target.name,
                                             target.layer_name, birth=birth)
        self._packet_records.extend(records)
        self._session_times.append({"pid": target.pid, "process": target.name, "session_time": birth})

    def _export_records(self, _results):
        return self._packet_records

    def _packet_meta(self, results):
        return {"capture": ", ".join(t.scope for t, _ in results) or None,
                "tool": "memdiver.ssh --dump-packets/--dump-pcap",
                "time_reference": {"kernel_clock": self._kernel_clock() if results else None,
                                   "sessions": self._session_times,
                                   "per_packet_time": "none in memory"}}

    def _exportable(self, row) -> bool:
        return ssh_engine.is_proven(row.proven) or (
            row.proven == ssh_engine.UNVERIFIED and bool(self.config.get("export_unverified")))

    def _write(self, name: str, text: str) -> str:
        """Write an output file through vol3's file handler (``-o``); remember and return the
        path it landed at (vol3 may rename it to avoid overwriting)."""
        path = process_scope.write_text(self, name, text)
        self._written_paths()[name] = path
        return path

    def _written_paths(self):
        if getattr(self, "_written", None) is None:
            self._written = {}
        return self._written

    def _written_path(self, name: str) -> str:
        return display_path(self._written_paths().get(name, name))

    def _export_files(self) -> List[ssh_summary.ExportFile]:
        """The files of this run for the summary's ``Files``, in write order."""
        if getattr(self, "_files", None) is None:
            self._files = []
        return self._files

    def _record_file(self, label: str, name: str, detail: str) -> None:
        """Remember the written file *name* (at its written path) for the summary."""
        self._export_files().append(ssh_summary.ExportFile(label, self._written_path(name),
                                                           detail))

    def _export(self, results) -> None:
        mode = self.config.get("export")
        if mode == "json":
            document = [{"pid": t.pid, "process": t.name, "scope": t.scope, "stats": a.stats,
                         "rows": [r.as_dict() for r in a.rows if self._exportable(r)]}
                        for t, a in results]
            self._write(JSON_EXPORT, json.dumps(document, indent=1, sort_keys=True))
            keys = sum(len(d["rows"]) for d in document)
            self._record_file("json", JSON_EXPORT, ssh_summary.counted(keys, "key"))
        elif mode == "keylog":
            lines = ["# memdiver.ssh NEWKEYS keylog (OpenSSH keylog-patch format)"]
            stamp, count = int(time.time()), 0
            for target, analysis in results:
                rows = [r for r in analysis.rows if self._exportable(r)]
                body = ssh_engine.openssh_newkeys_lines(rows, stamp, analysis.role)
                lines.append("# pid %s %s: %d line(s)" % (target.pid, target.name, len(body)))
                lines.extend(body)
                count += len(body)
            self._write(NEWKEYS_KEYLOG, "\n".join(lines) + "\n")
            self._record_file("keylog", NEWKEYS_KEYLOG, ssh_summary.counted(count, "line"))
        elif mode == "wireshark":
            self._write(WIRESHARK_KEYLOG, "\n".join(self._wireshark_lines()) + "\n")
            lines, _detail = self._wireshark_summary()
            self._record_file("wireshark", WIRESHARK_KEYLOG,
                              ssh_summary.counted(lines, "SHARED_SECRET line"))

    # ------------------------------------------------------------------ --export wireshark

    def _wireshark_lines(self) -> List[str]:
        """The key log: ``#`` comments (Wireshark skips them: an odd-length cookie) and one
        ``<cookie> SHARED_SECRET <K>`` line per located cookie of each proven K."""
        lines = ["# memdiver.ssh Wireshark SSH key log (tshark -o ssh.keylog_file:<this file>)",
                 "# <KEXINIT cookie> SHARED_SECRET <K>: K proven by %s; the cookie is located in "
                 "the same process, a lookup key only" % ssh_engine.PROVEN]
        for target, _analysis, secrets in self._wireshark:
            for secret in secrets:
                lines.append("# pid %s %s: %s" % (target.pid, target.name,
                                                  self._wireshark_detail(secret)))
                lines.extend(secret.lines())
        lines.append("# %s" % self._wireshark_summary()[1])
        return lines

    @staticmethod
    def _wireshark_detail(secret) -> str:
        found = ", ".join("%s %s at 0x%x" % (c.side, c.cookie.hex(), c.va) for c in secret.cookies)
        sources = ", ".join(sorted({c.source for c in secret.cookies}))
        if secret.exportable():
            return ("%s K %s (%d bytes) proven; cookie(s) located: %s (%s); %d line(s)"
                    % (secret.implementation, secret.fingerprint(), len(secret.secret), found,
                       sources, len(secret.lines())))
        why = ("no KEXINIT cookie located for this session" if not secret.cookies else
               "K longer than Wireshark's %d bytes" % ssh_engine.WIRESHARK_MAX_SECRET)
        return "%s K %s (%d bytes) proven; %s: no line" % (
            secret.implementation, secret.fingerprint(), len(secret.secret), why)

    def _wireshark_summary(self):
        """``(line count, detail)`` of the export, with the sessions it cannot cover counted."""
        secrets = [s for _t, _a, found in self._wireshark for s in found]
        lines = sum(len(s.lines()) for s in secrets)
        exported = sum(1 for s in secrets if s.exportable())
        no_k = {}
        for target, analysis, found in self._wireshark:
            for implementation in ssh_engine.keys_without_k(analysis, found):
                label = (target.name or "?") if implementation == "?" else implementation
                pids = no_k.setdefault(label, [])   # an unbound AES row: by process name
                if str(target.pid) not in pids:
                    pids.append(str(target.pid))
        processes = len({pid for pids in no_k.values() for pid in pids})
        detail = ("%d SHARED_SECRET line(s) for %d proven K with a located cookie; %d proven K "
                  "without one: no line; %d process(es) hold session keys without a resident K "
                  "(OpenSSH/Dropbear free or zero K after the KEX, a Paramiko server may hold "
                  "no encoded K): no line%s"
                  % (lines, exported, len(secrets) - exported, processes,
                     "".join("; %s: pid %s" % (name, " ".join(pids))
                             for name, pids in sorted(no_k.items()))))
        return lines, detail

    def _wireshark_pids(self):
        """``(exported_pids, no_cookie_pids)`` for the summary: the pids with a key-log line
        for their proven K, and those with a proven K but no located KEXINIT cookie (None, empty
        without ``--export wireshark``)."""
        if self.config.get("export") != "wireshark":
            return None, frozenset()
        exported, no_cookie = set(), set()
        for target, _analysis, secrets in self._wireshark:
            pid = int(target.pid) if target.pid is not None else -1
            for secret in secrets:
                if secret.exportable():
                    exported.add(pid)
                elif not secret.cookies:
                    no_cookie.add(pid)
        return exported, frozenset(no_cookie - exported)

    def _wireshark_rows(self):
        """``--export wireshark`` only: a ``wireshark-secret`` row per proven K (Length = K bytes,
        Address = first located cookie, Copies = cookies, Proven ``exported`` / ``not-exported``,
        Detail its fingerprint and cookies) and a ``wireshark-export`` summary row."""
        if self.config.get("export") != "wireshark":
            return
        for target, _analysis, secrets in self._wireshark:
            for secret in secrets:
                first = secret.cookies[0].va if secret.cookies else 0
                yield 0, (int(target.pid) if target.pid is not None else -1, target.name or "-",
                          secret.implementation, "A", "-", "wireshark-secret", "-", "-",
                          len(secret.secret), format_hints.Hex(first), len(secret.cookies),
                          "exported" if secret.exportable() else "not-exported", target.scope,
                          self._wireshark_detail(secret))
        lines, detail = self._wireshark_summary()
        yield 0, (-1, "-", "-", "-", "-", "wireshark-export", "-", "-", lines, format_hints.Hex(0),
                  0, "written", WIRESHARK_KEYLOG, detail)

    def _generator(self, results):
        """The machine output's rows (:meth:`_flat_rows`)."""
        return self._flat_rows(results)

    def _flat_rows(self, results):
        """The machine output: one row per key, then the wireshark and packet-export rows."""
        for target, analysis in results:
            for row in analysis.rows:
                address = row.addresses[0] if row.addresses else 0
                yield 0, (
                    int(target.pid) if target.pid is not None else -1,
                    target.name or "-",
                    row.implementation,
                    row.tier,
                    row.direction,
                    row.kind + (("/" + row.letter) if row.letter else ""),
                    row.cipher,
                    row.key.hex(),
                    len(row.key),
                    format_hints.Hex(address),
                    len(row.addresses),
                    row.proven,
                    target.scope,
                    row.detail,
                )
        yield from self._wireshark_rows()
        yield from self._dump_rows()

    # ------------------------------------------------------------------ text output / overview

    @staticmethod
    def _sessions(results):
        """:func:`ssh_view.group_sessions` of every key row of *results*."""
        entries = [(int(target.pid) if target.pid is not None else -1, target.name or "-", row)
                   for target, analysis in results for row in analysis.rows]
        return ssh_view.group_sessions(entries)

    @staticmethod
    def _dump_file(summary):
        """The summary's ``Files`` entry of a ``--dump-packets``/``--dump-pcap`` export:
        ``pcap  <path>  12 packets`` when written; ``pcap  not written  refused: <reason>``
        (:func:`ssh_summary.refused_file`) when refused or failed, so its reason is shown even
        with ``--no-report``."""
        name = summary["option"].lstrip("-").replace("dump-", "")
        if summary["status"] != "written":
            return ssh_summary.refused_file(name, summary.get("reason") or "")
        return ssh_summary.ExportFile(name, display_path(summary["path"]),
                                      ssh_summary.counted(summary["packets"], "packet"))

    def _record_dump_files(self) -> None:
        """Append every dump export (written or refused) to the summary files, in write
        order."""
        self._export_files().extend(self._dump_file(summary)
                                    for summary in self._dump_summaries)

    def _summary_input(self, results) -> ssh_summary.SummaryInput:
        """The overview input of *results*: the grouped sessions, the process
        counts of :meth:`_analyse`, the key-log pids and the files written so far."""
        scanned, analysed = getattr(self, "_process_counts", None) or (len(results),
                                                                         len(results))
        exported, no_cookie = self._wireshark_pids()
        return ssh_summary.SummaryInput(self._sessions(results), scanned, analysed, exported,
                                        no_cookie, tuple(self._export_files()))

    def _schedule_summary(self, results) -> None:
        """Machine output: queue the titled overview for stderr after the table
        (``--summary``)."""
        lines = ["", TEXT_COLUMN, ""] + ssh_summary.overview_lines(self._summary_input(results))
        cli_epilogue.schedule("\n".join(lines) + "\n", self.config.get("summary") or "auto")

    def _text_lines(self, results) -> List[str]:
        """The text output: the overview, then the session blocks under ``--details``. No
        leading empty line: the quick renderer already writes one after the title column."""
        data = self._summary_input(results)
        lines = ssh_summary.overview_lines(data)
        if self.config.get("details"):
            lines += ssh_text.detail_lines(data.sessions, data, bool(self.config.get("full_keys")))
        if not self.config.get("export") and not packet_dump.requested(self.config):
            lines.extend(["", cli_epilogue.export_hint("wireshark")])
        return lines

    def _text_grid(self, results):
        """The text output as a one-column grid (one row per line)."""
        rows = ((0, (line,)) for line in self._text_lines(results))
        return renderers.TreeGrid([(TEXT_COLUMN, str)], rows)

    def _rows_grid(self, results):
        """The machine output: the flat table, with the overview queued for stderr."""
        self._schedule_summary(results)
        return renderers.TreeGrid(ROW_COLUMNS, self._generator(results))

    def _image_name(self):
        """The basename of the image file beneath the plugin's layer; None when unknown."""
        try:
            base = process_scope.base_layer(self.context, self.config)
            location = sibling_diff.image_location(self.context, base)
        except (AttributeError, KeyError, TypeError, ValueError):
            return None
        return os.path.basename(location) if location else None

    def _write_report(self, results) -> None:
        """Text output without ``--no-report``: write ``ssh_keys.report.txt``
        (:func:`ssh_report.render_report`: under its title the overview of the files written
        before it, then full keys, proof details, the verbose export notes of
        :meth:`_footer_lines` and the legend) through vol3's file handler, then list it last
        among the overview's files."""
        if self.config.get("no_report"):
            return
        scopes = {int(t.pid) if t.pid is not None else -1: t.scope for t, _a in results}
        overview = [""] + ssh_summary.overview_lines(self._summary_input(results))
        text = ssh_report.render_report(self._sessions(results), self._footer_lines(),
                                        image_name=self._image_name(), scopes=scopes,
                                        summary_lines=overview)
        path = self._write(ssh_report.REPORT_FILENAME, text)
        self._record_file("report", ssh_report.REPORT_FILENAME, REPORT_DETAIL)
        vollog.info("memdiver.ssh: %s%s", REPORT_NOTE, path)

    def _footer_lines(self) -> List[str]:
        """The flat view's trailing rows as text: the per-K ``wireshark-secret`` rows condensed
        into one line, every other row as ``<kind> <verdict> <scope>: <detail>``."""
        trailing = [values for _level, values in self._wireshark_rows()]
        trailing += [values for _level, values in self._dump_rows()]
        secrets = [v for v in trailing if v[_KIND] == "wireshark-secret"]
        lines = [self._secrets_line(secrets)] if secrets else []
        lines += ["%s %s %s: %s" % (v[_KIND], v[_PROVEN], v[_SCOPE], v[_DETAIL])
                  for v in trailing if v[_KIND] != "wireshark-secret"]
        return lines

    @staticmethod
    def _secrets_line(secrets) -> str:
        """``wireshark: N proven K exported (pids ...)`` of the ``wireshark-secret`` rows."""
        exported = [v for v in secrets if v[_PROVEN] == "exported"]
        pids = sorted({str(v[_PID]) for v in exported})
        return "wireshark: %d proven K exported%s; %d not exported" % (
            len(exported), " (pids %s)" % " ".join(pids) if pids else "",
            len(secrets) - len(exported))

    @staticmethod
    def _dump_row(summary):
        """The ``--dump-packets`` / ``--dump-pcap`` result row: Kind ``packet-export`` /
        ``pcap-export``, Length the packet count, Proven ``written`` / ``refused``, Scope the
        path, Detail the reason."""
        return (-1, "-", "-", "-", "-", summary["kind"], "-", "-", summary["packets"],
                format_hints.Hex(0), 0, summary["status"], summary["path"],
                packet_dump.detail(summary))

    def run(self):
        self._packet_records, self._session_times = [], []  # --dump-packets/--dump-pcap
        self._wireshark = []  # --export wireshark: (target, analysis, [SharedSecret])
        self._written, self._files = {}, []   # output file -> written path; summary files
        self._process_counts = None   # (in scope, analysed), set by _analyse
        results = self._analyse()
        if self.config.get("export"):
            self._export(results)
        self._write_packet_exports(results)
        self._record_dump_files()
        if not cli_epilogue.text_output_wanted():
            return self._rows_grid(results)
        self._write_report(results)   # after the exports: its Exports section lists them
        return self._text_grid(results)   # its Files section lists the report last
