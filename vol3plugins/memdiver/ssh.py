"""``memdiver.ssh.SSHKeys``: SSH session keys of several implementations, with proof tiers.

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

It needs neither MemDiver nor a crypto library: ``hashlib`` does the KDF.
"""
import json
import logging
import time
from typing import List

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from . import process_scope
from . import ssh_engine
from . import ssh_packets
from ..linux import packet_dump

vollog = logging.getLogger(__name__)

IMPLEMENTATIONS = ["auto", "openssh", "dropbear", "libssh", "wolfssh", "paramiko", "go"]
SSH_PROCESS_NAMES = frozenset(ssh_engine.SERVER_NAMES + ssh_engine.CLIENT_NAMES)
WIRESHARK_KEYLOG = "ssh_keys.wireshark.log"


KEY_EXPORTS = ("keylog", "wireshark")


def is_ssh_process(name: str) -> bool:
    """The default ``--pid``-less selection on an image: every ssh/sshd/dropbear task."""
    return name in SSH_PROCESS_NAMES


def any_process(_name: str) -> bool:
    """The widened selection of a key export without ``--pid``/``--comm``: every task."""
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
            requirements.ChoiceRequirement(
                name="export", choices=["json", "keylog", "wireshark"], optional=True,
                description="Write ssh_keys.json, an OpenSSH NEWKEYS keylog or a Wireshark "
                            "SSH key log (SHARED_SECRET of each proven K)"),
            requirements.BooleanRequirement(
                name="export_unverified", optional=True, default=False,
                description="Also export keys that are not proven"),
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
                                          bool(self.config.get("show_unbound")))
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

    def _export(self, results) -> None:
        mode = self.config.get("export")
        if mode == "json":
            document = [{"pid": t.pid, "process": t.name, "scope": t.scope, "stats": a.stats,
                         "rows": [r.as_dict() for r in a.rows if self._exportable(r)]}
                        for t, a in results]
            process_scope.write_text(self, "ssh_keys.json",
                                     json.dumps(document, indent=1, sort_keys=True))
        elif mode == "keylog":
            lines = ["# memdiver.ssh NEWKEYS keylog (OpenSSH keylog-patch format)"]
            stamp = int(time.time())
            for target, analysis in results:
                rows = [r for r in analysis.rows if self._exportable(r)]
                body = ssh_engine.openssh_newkeys_lines(rows, stamp, analysis.role)
                lines.append("# pid %s %s: %d line(s)" % (target.pid, target.name, len(body)))
                lines.extend(body)
            process_scope.write_text(self, "ssh_keys.newkeys.log", "\n".join(lines) + "\n")
        elif mode == "wireshark":
            process_scope.write_text(self, WIRESHARK_KEYLOG, "\n".join(self._wireshark_lines()) + "\n")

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
        results = self._analyse()
        if self.config.get("export"):
            self._export(results)
        self._write_packet_exports(results)
        columns = [("PID", int), ("Process", str), ("Implementation", str), ("Tier", str),
                   ("Direction", str), ("Kind", str), ("Cipher", str), ("KeyHex", str),
                   ("Length", int), ("Address", format_hints.Hex), ("Copies", int),
                   ("Proven", str), ("Scope", str), ("Detail", str)]
        return renderers.TreeGrid(columns, self._generator(results))
