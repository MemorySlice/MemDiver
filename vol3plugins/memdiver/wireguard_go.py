"""Recover wireguard-go keys and report their verification status.

Usage::

    vol -p <vol3plugins> -f wg.msl memdiver.wireguard_go.WireGuardGo              # a .msl slice
    vol -p <vol3plugins> -f image.lime memdiver.wireguard_go.WireGuardGo --pid 812
    vol -p <vol3plugins> -f image.lime memdiver.wireguard_go.WireGuardGo           # every
                                                    # wireguard-go / tailscaled / com.wireguard*

Covers every program built on wireguard-go's ``device`` package (the ``wireguard-go`` daemon,
Tailscale, wireguard-android's ``libwg-go``, wireguard-apple's ``WireGuardKitGo``).
``wireguard_go_engine`` documents the structures, locators and proofs. Rows:

* ``static-private`` -- ``oracle:x25519-pubkey``: ``X25519(private)·G`` equals the public key
  that wireguard-go stores right after it (``Device.staticIdentity``).
* ``peer-public`` -- ``oracle:x25519-dh-consistency``: ``X25519(static_private, remoteStatic)
  == precomputedStaticStatic`` of the peer's handshake.
* ``ephemeral-private`` -- ``oracle:noise-chaining-key`` for a handshake caught in
  ``initiationCreated`` (chaining key recomputed), else ``unverified``.
* ``preshared`` -- ``bound:peer-handshake`` (no PSK oracle exists: bound to a proven peer of a
  trusted handshake only), else ``unverified``.
* ``send`` / ``receive`` -- transport keys: ``oracle:packet-residue`` (O_pkt) when a WireGuard
  data message in the SAME process's memory reproduces its ChaCha20-Poly1305 tag (needle
  ``04 00 00 00 || receiver_index``: the keypair's ``localIndex`` proves ``recv``, its
  ``remoteIndex`` proves ``send``), else ``unverified``. Each direction is a check that only
  ever passes: no residue (or a hit that does not verify) is never evidence against a key.
  The Detail starts with the keypair's label, stable across dumps (``O_pkt(recv+send)``,
  ``O_pkt(send); recv:unverified (no packet residue found)``), then the evidence (form,
  counter, VA of the lowest verifying copy, copies). ``--no-packet-residue`` skips the search.
* ``rejected`` -- only from a trusted structure that contradicts its own proof.

``--export json`` writes ``wireguard_go.json``; ``--export showconf`` one
``wireguard_go.<pid>.<n>.conf`` per identity in ``wg showconf`` format (private key, listen port,
fwmark, peers and bound PSKs; endpoints and allowed IPs are not read); ``--export keylog``
writes ``wireguard_go.keylog`` in the Wireshark grammar of ``linux.wireguard`` (same writer)
plus ``wireguard_go.wg-transport.json`` (as ``linux.wireguard``'s: per keypair ``send_status`` /
``recv_status``, ``send_evidence`` / ``recv_evidence``, ``status`` (proven iff every nonzero key
is) and ``verified`` (the label); a key field only for a proven direction). Exports hold
proven/bound material only unless ``--export-unverified``.

It needs neither MemDiver nor a crypto library (``cryptography`` only speeds X25519 up).
"""
import json
import logging
import time
from typing import Any, Dict, List

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from . import cli_epilogue, process_scope, wireguard_go_text
from . import wireguard_go_engine as engine
from . import wireguard_go_packets
from ..linux import packet_dump
from ..linux import wireguard as kernel_wg

vollog = logging.getLogger(__name__)

EXPORTABLE = (engine.PROVEN_ID, engine.PROVEN_DH, engine.PROVEN_CK, engine.BOUND_PSK,
              engine.PROVEN_PKT)


class WireGuardGo(packet_dump.PacketDumpMixin, interfaces.plugins.PluginInterface):
    """Report wireguard-go key candidates and their verification results."""

    _required_framework_version = (2, 0, 0)
    _version = (1, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return process_scope.target_requirements(
            "Process IDs (default on an image: wireguard-go, tailscaled, "
            "com.wireguard*)") + process_scope.read_requirements() + [
            requirements.BooleanRequirement(
                name="details", optional=True, default=False,
                description="Show full recovered material and verification evidence in text output"),
            requirements.BooleanRequirement(
                name="no_fallback", optional=True, default=False,
                description="Skip the layout-free adjacency search for handshakes that no "
                            "Peer.device back-pointer reaches"),
            requirements.ChoiceRequirement(
                name="export", choices=["json", "showconf", "keylog"], optional=True,
                description="Write wireguard_go.json, wg showconf files or a Wireshark keylog"),
            requirements.BooleanRequirement(
                name="export_unverified", optional=True, default=False,
                description="Also export material that is not proven"),
            requirements.BooleanRequirement(
                name="no_packet_residue", optional=True, default=False,
                description="Skip O_pkt (the search for WireGuard data messages that prove "
                            "transport keys)"),
        ] + packet_dump.export_requirements()

    # ------------------------------------------------------------------ analysis

    def _analyse(self):
        results = []
        for target in process_scope.targets(self.context, self.config, "memdiver.wireguard_go",
                                            engine.is_wireguard_process):
            began = time.time()
            memory = engine.Memory(process_scope.target_segments(self.context, self.config,
                                                                 target))
            analysis = engine.analyze(memory, not self.config.get("no_fallback"),
                                      not self.config.get("no_packet_residue"))
            vollog.info("memdiver.wireguard_go: pid %s (%s) %.1f MiB read, %d rows, %s, %.1f s",
                        target.pid, target.name, memory.size / 1048576.0, len(analysis.rows),
                        analysis.stats, time.time() - began)
            if packet_dump.requested(self.config):
                self._collect_packets(target, memory, analysis)
            results.append((target, analysis))
        return results

    # ------------------------------------------------------------------ --dump-packets / --dump-pcap

    def _collect_packets(self, target, memory, analysis) -> None:
        """Collect packet records and peer timestamps while the process memory is available."""
        self._packet_records.extend(wireguard_go_packets.packet_records(
            memory, analysis, target.pid, target.name, target.layer_name))
        self._handshake_times.extend(wireguard_go_packets.handshake_times(memory, analysis,
                                                                          target.pid))

    def _export_records(self, _results):
        return self._packet_records

    def _packet_meta(self, results) -> Dict[str, Any]:
        return {"capture": ", ".join(t.scope for t, _ in results) or None,
                "tool": "memdiver.wireguard_go --dump-packets/--dump-pcap",
                "implementation": "wireguard-go",
                "time_reference": {
                    "key_birth": "Keypair.created (Go time.Time, CLOCK_REALTIME wall + monotonic)",
                    "last_handshake": self._handshake_times,
                    "per_packet_time": "none in memory"}}

    # ------------------------------------------------------------------ exports

    def _exportable(self, row) -> bool:
        return row.proven in EXPORTABLE or (
            row.proven == engine.UNVERIFIED and bool(self.config.get("export_unverified")))

    def _include(self, kind: str, record: Any) -> bool:
        """The ``linux.wireguard`` writers' gate (``record`` carries the engine verdict)."""
        if self.config.get("export_unverified"):
            return True
        if kind == "psk":  # bound only on a trusted handshake whose peer is proven
            return bool(record.memdiver_handshake.trusted and record.memdiver_handshake.dh)
        return record.memdiver_proven in EXPORTABLE

    def _interfaces(self, target, analysis) -> List[Any]:
        """One ``linux.wireguard`` ``Interface`` per identity, for its showconf/keylog writers."""
        result = []
        for index, identity in enumerate(analysis.identities.values()):
            kid = kernel_wg.Identity(identity.address, identity.public, identity.private, True)
            kid.memdiver_proven = engine.PROVEN_ID
            iface = kernel_wg.Interface(
                name="%s-%d" % (target.name or "wireguard-go", index), netns=target.pid,
                ifindex=None, net_device=0, address=identity.device or 0,
                listen_port=identity.listen_port or 0, fwmark=identity.fwmark or 0,
                num_peers=0, origin="wireguard-go", identity=kid)
            for handshake in engine.dedup(analysis.handshakes):
                if handshake.identity is identity and handshake.dh:
                    iface.peers.append(self._kernel_peer(handshake))
            result.append(iface)
        return result

    @staticmethod
    def _kernel_peer(handshake):
        peer = kernel_wg.Peer(
            address=handshake.address, remote_static=handshake.remote_static,
            psk=handshake.psk, precomputed=handshake.precomputed,
            ephemeral=handshake.local_ephemeral, remote_ephemeral=None, chaining_key=None,
            state=handshake.state, local_index=handshake.local_index,
            remote_index=handshake.remote_index)
        peer.memdiver_proven = engine.PROVEN_DH
        peer.memdiver_ephemeral_proven = handshake.ephemeral_proven
        peer.memdiver_handshake = handshake
        return peer

    def _keylog(self, results) -> List[str]:
        lines = ["# memdiver.wireguard_go keylog (Wireshark WireGuard key log format)"]
        for target, analysis in results:
            for iface in self._interfaces(target, analysis):
                if not iface.peers:
                    lines.append("# pid %s %s: no proven peer, static key in the json/showconf "
                                 "exports" % (target.pid, iface.name))
                for peer in iface.peers:
                    ephemeral = kernel_wg.nonzero(peer.ephemeral) and (
                        peer.memdiver_ephemeral_proven or self.config.get("export_unverified"))
                    lines += kernel_wg.keylog_lines(iface, peer, bool(ephemeral),
                                                    self._include("psk", peer))
        return lines

    def _transport(self, results) -> Dict[str, Any]:
        everything = bool(self.config.get("export_unverified"))
        entries = []
        for target, analysis in results:
            for handshake in engine.dedup(analysis.handshakes):
                for kp in handshake.keypairs:
                    entry = {
                        "pid": target.pid, "peer": engine.b64(handshake.remote_static),
                        "slot": kp.slot, "keypair": kp.address, "local_index": kp.local_index,
                        "remote_index": kp.remote_index, "initiator": kp.initiator}
                    for direction in ("send", "recv"):
                        key = kp.key(direction)
                        shown = key and (engine.direction_proven(kp, direction) or everything)
                        entry[direction + "_key"] = engine.b64(key) if shown else None
                    entry.update(self._direction_fields(kp))
                    entry.update({"status": engine.keypair_status(kp),
                                  "verified": engine.keypair_label(kp,
                                                                   analysis.packets_searched)})
                    entries.append(entry)
        return {"note": engine.TRANSPORT_NOTE + "; key fields are written for proven directions" + (
            " (and, with --export-unverified, all others)" if everything else
            " only (all of them with --export-unverified)"), "keypairs": entries}

    @staticmethod
    def _direction_fields(kp) -> Dict[str, Any]:
        """``send_status`` / ``recv_status`` and the O_pkt evidence (``*_evidence``, None if none)."""
        fields = {}  # type: Dict[str, Any]
        for direction in ("send", "recv"):
            if not kp.key(direction):
                fields[direction + "_status"] = "none"
            elif engine.direction_proven(kp, direction):
                fields[direction + "_status"] = "proven"
            else:
                fields[direction + "_status"] = engine.UNVERIFIED
            fields[direction + "_evidence"] = kp.packets.get(direction)
        return fields

    def _json(self, results) -> List[Dict[str, Any]]:
        return [{"pid": t.pid, "process": t.name, "scope": t.scope, "stats": a.stats,
                 "layout": engine.LAYOUT.name,
                 "devices": [{"device": i.device, "listen_port": i.listen_port,
                              "fwmark": i.fwmark, "public_key": engine.b64(i.public)}
                             for i in a.identities.values()],
                 "rows": [r.as_dict(self._exportable(r)) for r in a.rows]}
                for t, a in results]

    def _export(self, results):
        mode = self.config.get("export")
        files = []
        if mode == "json":
            files.append(("json", "wireguard_go.json",
                          json.dumps(self._json(results), indent=1, sort_keys=True)))
        elif mode == "keylog":
            files.extend([
                ("keylog", "wireguard_go.keylog", "\n".join(self._keylog(results)) + "\n"),
                ("transport JSON", "wireguard_go.wg-transport.json",
                 json.dumps(self._transport(results), indent=1)),
            ])
        elif mode == "showconf":
            for target, analysis in results:
                for index, iface in enumerate(self._interfaces(target, analysis)):
                    files.append(("showconf", "wireguard_go.%s.%d.conf" % (target.pid, index),
                                  kernel_wg.showconf(iface, self._include)))
        return [(label, process_scope.write_text(self, name, content))
                for label, name, content in files]

    # ------------------------------------------------------------------ output

    def _generator(self, results):
        for target, analysis in results:
            for row in analysis.rows:
                yield 0, (
                    int(target.pid) if target.pid is not None else -1,
                    target.name or "-",
                    row.kind,
                    engine.b64(row.key),
                    engine.b64(row.peer) or "-",
                    row.slot or "-",
                    format_hints.Hex(row.local_index if row.local_index is not None else 0),
                    format_hints.Hex(row.remote_index if row.remote_index is not None else 0),
                    format_hints.Hex(row.addresses[0] if row.addresses else 0),
                    len(row.addresses),
                    row.proven,
                    row.locator,
                    target.scope,
                    row.detail,
                )
        yield from self._dump_rows()

    @staticmethod
    def _dump_row(summary):
        """The ``--dump-packets`` / ``--dump-pcap`` result row: Kind ``packet-export`` /
        ``pcap-export``, Copies the packet count, Proven ``written`` / ``refused``, Locator the
        option, Scope the path, Detail the reason."""
        return (-1, "-", summary["kind"], "-", "-", "-", format_hints.Hex(0), format_hints.Hex(0),
                format_hints.Hex(0), summary["packets"], summary["status"], summary["option"],
                summary["path"], packet_dump.detail(summary))

    def run(self):
        self._packet_records, self._handshake_times = [], []  # --dump-packets/--dump-pcap
        results = self._analyse()
        exports = self._export(results)
        self._write_packet_exports(results)
        if cli_epilogue.text_output_wanted():
            lines = wireguard_go_text.report(results, bool(self.config.get("details")))
            if exports or self._dump_summaries or self.config.get("export"):
                lines.append("")
            lines.extend(packet_dump.detail(summary) for summary in self._dump_summaries)
            lines.extend("Exported: %s (%s)" % (label, wireguard_go_text.display_path(path))
                         for label, path in exports)
            if self.config.get("export") and not exports:
                lines.append("No %s files written" % self.config["export"])
            if not self.config.get("export") and not packet_dump.requested(self.config):
                lines.extend(["", cli_epilogue.export_hint("keylog")])
            return renderers.TreeGrid([("memdiver.wireguard_go", str)],
                                      ((0, (line,)) for line in lines))
        columns = [("PID", int), ("Process", str), ("Kind", str), ("Key", str), ("Peer", str),
                   ("Slot", str), ("LocalIndex", format_hints.Hex),
                   ("RemoteIndex", format_hints.Hex), ("Address", format_hints.Hex),
                   ("Copies", int), ("Proven", str), ("Locator", str), ("Scope", str),
                   ("Detail", str)]
        return renderers.TreeGrid(columns, self._generator(results))
